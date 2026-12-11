"""Inbox: files the owner uploads for Claude Code are stored, inspected without unpacking, and never installed by the observer."""

import contextlib
import hashlib
import io
import json
import tarfile
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path

from observer import terminal
from observer.inbox import Inbox, InboxError, inspect_archive
from observer.server import create_server
from observer.store import Store
from tests.fakes import start, start_router

APP_CONF = b"[install]\nbuild = 100656\n\n[launcher]\nversion = 0.10.6\n\n[ui]\nlabel = Example HQ\n\n[package]\nid = example_app\n"


def package(entries):
    """A gzip tar built in memory from (name, bytes | None for a folder | ('link', target))."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in entries:
            info = tarfile.TarInfo(name)
            if content is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif isinstance(content, tuple):
                info.type, info.linkname = tarfile.SYMTYPE, content[1]
                archive.addfile(info)
            else:
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


GOOD = package([("example_app", None), ("example_app/default", None), ("example_app/default/app.conf", APP_CONF),
                ("example_app/bin/readme.txt", b"hello")])


class InspectTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp.cleanup()

    def inspect(self, data, name="app.tgz"):
        path = Path(self.temp.name) / name
        path.write_bytes(data)
        return inspect_archive(path)

    def test_an_app_package_shows_its_id_version_and_build(self):
        details = self.inspect(GOOD)
        self.assertEqual((details["kind"], details["app_id"], details["version"], details["build"], details["label"], details["problem"]),
                         ("app", "example_app", "0.10.6", "100656", "Example HQ", None))

    def test_unsafe_archives_are_reported_not_trusted(self):
        cases = {
            "traversal": [("example_app/../../etc/passwd", b"x")],
            "absolute": [("/etc/passwd", b"x")],
            "link": [("example_app/default/app.conf", ("link", "/etc/passwd"))],
            "two tops": [("one/default/app.conf", APP_CONF), ("two/x", b"x")],
            "no app.conf": [("example_app/readme", b"x")],
        }
        for label, entries in cases.items():
            with self.subTest(label):
                details = self.inspect(package(entries))
                self.assertNotEqual(details["kind"], "app")
                self.assertTrue(details["problem"])

    def test_a_package_id_that_differs_from_its_folder_is_flagged(self):
        details = self.inspect(package([("other_folder/default/app.conf", APP_CONF)]))
        self.assertEqual(details["kind"], "app")
        self.assertIn("differs", details["problem"])

    def test_a_file_that_is_not_an_archive_is_kept_as_a_file(self):
        self.assertEqual(self.inspect(b"not a tar", "notes.tgz")["kind"], "file")


class InboxStoreTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.inbox = Inbox(self.temp.name, min_free_bytes=0)

    def tearDown(self):
        self.temp.cleanup()

    def test_an_upload_is_private_hashed_and_waits_for_claude(self):
        item = self.inbox.receive(io.BytesIO(GOOD), len(GOOD), "../../example app.tgz", "PR build")
        path = self.inbox.path(item["id"])
        self.assertEqual(path.name, "example_app.tgz")
        self.assertEqual(path.parent.parent, Path(self.temp.name) / "inbox")
        self.assertEqual(path.read_bytes(), GOOD)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(item["sha256"], hashlib.sha256(GOOD).hexdigest())
        self.assertEqual((item["state"], item["note"], item["details"]["app_id"]), ("waiting", "PR build", "example_app"))
        self.assertEqual([entry["id"] for entry in self.inbox.items()], [item["id"]])

    def test_size_disk_and_short_uploads_are_refused_and_leave_nothing(self):
        with self.assertRaises(InboxError):
            Inbox(self.temp.name, max_bytes=10, min_free_bytes=0).receive(io.BytesIO(GOOD), len(GOOD), "a.tgz")
        with self.assertRaises(InboxError):
            Inbox(self.temp.name, min_free_bytes=1 << 62).receive(io.BytesIO(GOOD), len(GOOD), "a.tgz")
        with self.assertRaises(InboxError):
            self.inbox.receive(io.BytesIO(GOOD[:10]), len(GOOD), "a.tgz")
        self.assertEqual(self.inbox.items(), [])
        self.assertEqual(list((Path(self.temp.name) / "inbox").iterdir()), [])

    def test_unknown_ids_and_approved_items_cannot_be_removed(self):
        item = self.inbox.receive(io.BytesIO(b"abc"), 3, "notes.txt")
        for bad in ("../x", "nothex000000", ""):
            with self.assertRaises(KeyError):
                self.inbox.get(bad)
        self.inbox.update(item["id"], "approved", "owner")
        with self.assertRaises(InboxError):
            self.inbox.remove(item["id"])
        self.inbox.update(item["id"], "installed", "Claude Code", "done")
        self.inbox.remove(item["id"])
        self.assertEqual(self.inbox.items(), [])


def send(port, method, path, body=b"", headers=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request(method, path, body=body, headers={"Origin": f"http://127.0.0.1:{port}", **(headers or {})})
    response = connection.getresponse()
    raw = response.read()
    result = response.status, json.loads(raw) if raw.startswith((b"{", b"[")) else raw.decode()
    connection.close()
    return result


class InboxServerTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(self.temp.name)
        self.inbox = Inbox(self.temp.name, min_free_bytes=0, max_bytes=1 << 20)
        self.router = start_router()
        self.observer = start(create_server(("127.0.0.1", 0), f"http://127.0.0.1:{self.router.server_port}",
                                            lab=object(), store=self.store, inbox=self.inbox))
        self.port = self.observer.server_port

    def tearDown(self):
        self.observer.shutdown()
        self.observer.server_close()
        self.router.shutdown()
        self.router.server_close()
        self.store.db.close()
        self.temp.cleanup()

    def upload(self, body=GOOD, name="example_app.tgz", note="PR%20build", content_type="application/octet-stream", origin=None):
        headers = {"Content-Type": content_type}
        if origin:
            headers["Origin"] = origin
        return send(self.port, "POST", f"/observer/api/inbox?name={name}&note={note}", body, headers)

    def test_upload_list_and_remove(self):
        status, reply = self.upload()
        self.assertEqual(status, 201)
        item = reply["item"]
        self.assertEqual((item["name"], item["note"], item["details"]["build"]), ("example_app.tgz", "PR build", "100656"))
        status, listing = send(self.port, "GET", "/observer/api/inbox")
        self.assertEqual((status, [entry["id"] for entry in listing["items"]]), (200, [item["id"]]))
        self.assertEqual(send(self.port, "POST", f"/observer/api/inbox/{item['id']}/remove")[0], 200)
        self.assertEqual(send(self.port, "GET", "/observer/api/inbox")[1]["items"], [])
        self.assertEqual(send(self.port, "POST", "/observer/api/inbox/0123456789ab/remove")[0], 404)

    def test_a_file_left_by_claude_downloads_as_an_attachment(self):
        source = Path(self.temp.name) / "guide.pdf"
        source.write_bytes(b"%PDF-1.7 guide")
        item = self.inbox.offer(source, "Customer steps")
        self.assertEqual((item["state"], item["sender"], item["note"]), ("for_owner", "Claude Code", "Customer steps"))
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("GET", f"/observer/api/inbox/{item['id']}/download", headers={"Origin": f"http://127.0.0.1:{self.port}"})
        response = connection.getresponse()
        self.assertEqual((response.status, response.read()), (200, b"%PDF-1.7 guide"))
        self.assertEqual(response.getheader("Content-Disposition"), 'attachment; filename="guide.pdf"')
        connection.close()
        self.assertEqual(send(self.port, "GET", "/observer/api/inbox/0123456789ab/download")[0], 404)

    def test_refusals(self):
        self.assertEqual(self.upload(content_type="application/json")[0], 400)
        # An oversized body is refused before it is read; the client sees the 400 or a closed connection.
        try:
            self.assertEqual(self.upload(body=b"x" * ((1 << 20) + 1))[0], 400)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.assertEqual(self.upload(origin="http://evil.example")[0], 403)
        self.assertEqual(self.inbox.items(), [])


class TerminalInboxTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.data = self.temp.name
        self.inbox = Inbox(self.data, min_free_bytes=0)
        self.item = self.inbox.receive(io.BytesIO(GOOD), len(GOOD), "example_app.tgz", "PR build")

    def tearDown(self):
        self.temp.cleanup()

    def run_terminal(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = terminal.main(["--data-dir", self.data, *argv])
        return code, out.getvalue(), err.getvalue()

    def answer(self, decision):
        """Act as the owner's page: decide the first pending approval."""
        store = Store(self.data)
        try:
            for _ in range(100):
                row = store.db.execute("SELECT id, run_id FROM approvals WHERE decision = 'pending'").fetchone()
                if row:
                    store.decide_approval(row["run_id"], row["id"], decision)
                    return
                time.sleep(0.05)
        finally:
            store.db.close()

    def install(self, decision):
        threading.Thread(target=self.answer, args=(decision,), daemon=True).start()
        return self.run_terminal("inbox", "install", self.item["id"], "--plan", "Deploy to the HQ cluster",
                                 "--reason", "Owner's upload", "--effect", "New build", "--cleanup", "Reinstall the old build")

    def test_list_show_and_an_approved_install_recorded_as_done(self):
        code, out, _ = self.run_terminal("inbox", "list")
        self.assertEqual(code, 0)
        self.assertIn("app example_app version 0.10.6 build 100656", out)
        self.assertIn("owner's note: PR build", out)
        self.assertEqual(self.run_terminal("inbox", "install", self.item["id"])[0], 1)  # no session open
        self.run_terminal("start", "Install the owner's upload")
        self.assertEqual(self.run_terminal("inbox", "done", self.item["id"], "--result", "x")[0], 1)  # not approved yet
        code, out, _ = self.install("approved")
        self.assertEqual(code, 0)
        self.assertIn(str(self.inbox.path(self.item["id"])), out)
        self.assertEqual(self.inbox.get(self.item["id"])["state"], "approved")
        self.assertEqual(self.run_terminal("inbox", "done", self.item["id"], "--result", "build 100656 on 3 members")[0], 0)
        item = self.inbox.get(self.item["id"])
        self.assertEqual((item["state"], item["plan"]), ("installed", "Deploy to the HQ cluster"))
        self.assertEqual([entry["state"] for entry in item["history"]], ["waiting", "proposed", "approved", "installed"])

    def test_a_declined_install_exits_1_and_can_be_proposed_again(self):
        self.run_terminal("start", "Install the owner's upload")
        self.assertEqual(self.install("declined")[0], 1)
        self.assertEqual(self.inbox.get(self.item["id"])["state"], "declined")
        self.assertEqual(self.install("approved")[0], 0)


if __name__ == "__main__":
    unittest.main()
