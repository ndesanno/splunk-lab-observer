"""The observer's view of Splunk sessions, lab-wide health, cached page files and event stream."""

import json
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path

from observer.capture import Capture
from observer.inbox import Inbox
from observer.lab import Lab, app_drift
from observer.monitor import Monitor, read_cpu_times
from observer.server import component_state, create_server, health_summary
from observer.store import Store
from tests.fakes import FakeSource, start, start_router


def call(port, method, path, body=None, headers=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request(method, path, body=body, headers=headers or {})
    response = connection.getresponse()
    result = response.status, dict(response.getheaders()), response.read()
    connection.close()
    return result


class ObserverTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(self.temp.name)
        self.source = FakeSource()
        self.lab = Lab(self.source, self.store)
        self.monitor = Monitor(self.lab, self.store)
        self.monitor.proc = Path(self.temp.name) / "proc"
        self.monitor.discover()
        self.router = start_router()
        self.inbox = Inbox(self.temp.name, min_free_bytes=0)
        self.observer = start(create_server(("127.0.0.1", 0), f"http://127.0.0.1:{self.router.server_port}",
                                            lab=self.lab, store=self.store, monitor=self.monitor, inbox=self.inbox))
        self.port = self.observer.server_port

    def tearDown(self):
        self.observer.shutdown()
        self.observer.server_close()
        self.router.shutdown()
        self.router.server_close()
        self.store.db.close()
        self.temp.cleanup()

    def lab_now(self):
        return json.loads(call(self.port, "GET", "/observer/api/lab")[2])


class ViewSessionTest(ObserverTest):
    def test_a_signed_out_view_is_noticed_and_cleared_by_a_working_call(self):
        call(self.port, "GET", "/lab/p-sh1/en-US/splunkd/__raw/services/search/jobs", headers={"Cookie": "splunkd_8000=gone"})
        session = self.lab_now()["view_sessions"]["p-sh1"]
        self.assertEqual(session["state"], "signed_out")
        self.assertIn("401", session["detail"])
        call(self.port, "GET", "/lab/p-sh1/en-US/splunkd/__raw/services/search/jobs", headers={"Cookie": "splunkd_8000=fine"})
        self.assertEqual(self.lab_now()["view_sessions"]["p-sh1"]["state"], "signed_in")

    def test_a_redirect_to_the_sign_in_page_means_signed_out(self):
        call(self.port, "GET", "/lab/p-sh2/en-US/app/search/search", headers={"Cookie": "splunkd_8000=gone"})
        self.assertEqual(self.lab_now()["view_sessions"]["p-sh2"]["state"], "signed_out")

    def test_a_refused_change_stays_shown_while_reads_still_work(self):
        origin = {"Origin": f"http://127.0.0.1:{self.port}", "Cookie": "splunkd_8000=fine; splunkweb_csrf_token_8000=stale"}
        call(self.port, "POST", "/lab/p-sh1/en-US/splunkd/__raw/services/search/jobs", b"search=x", origin)
        self.assertEqual(self.lab_now()["view_sessions"]["p-sh1"]["state"], "refused_changes")
        call(self.port, "GET", "/lab/p-sh1/en-US/splunkd/__raw/services/search/jobs", headers={"Cookie": "splunkd_8000=fine"})
        self.assertEqual(self.lab_now()["view_sessions"]["p-sh1"]["state"], "refused_changes")
        origin["Cookie"] = "splunkd_8000=fine; splunkweb_csrf_token_8000=new"
        call(self.port, "POST", "/lab/p-sh1/en-US/splunkd/__raw/services/search/jobs", b"search=x", origin)
        self.assertEqual(self.lab_now()["view_sessions"]["p-sh1"]["state"], "signed_in")


class HealthTest(ObserverTest):
    def test_a_feature_degraded_on_most_instances_is_one_lab_wide_issue(self):
        for name in ("p-cm", "p-idx1", "p-sh1"):
            self.store.record(name, "splunk_health", "test", {"health": "yellow", "degraded_features": {"Resource Usage/IOWait": "yellow"},
                                                              "reasons": {"Resource Usage/IOWait": "Sum of 3 highest per-cpu iowaits reached yellow"}},
                              {"splunk_health": "yellow"})
        self.store.record("p-sh2", "splunk_health", "test", {"health": "red", "degraded_features": {"Search Head Clustering/Member to Captain Connection": "red"}},
                          {"splunk_health": "red"})
        health = self.lab_now()["health"]
        self.assertEqual(health["counts"]["yellow"], 3)
        self.assertEqual(health["counts"]["red"], 1)
        self.assertEqual([item["feature"] for item in health["shared_issues"]], ["Resource Usage/IOWait"])
        self.assertEqual(sorted(health["shared_issues"][0]["components"]), ["p-cm", "p-idx1", "p-sh1"])
        self.assertIn("iowaits", health["shared_issues"][0]["reasons"][0])

    def test_an_instance_without_the_observer_account_says_so(self):
        self.source.health.pop("p-sh2")
        original = self.source.splunk_get

        def refuse(component, path, **params):
            if component == "p-sh2" and "health" in path:
                import io, urllib.error
                raise urllib.error.HTTPError(path, 401, "Unauthorized", {}, io.BytesIO())
            return original(component, path, **params)
        self.source.splunk_get = refuse
        self.monitor.collect()
        component = next(item for item in self.lab_now()["components"] if item["id"] == "p-sh2")
        self.assertEqual(component["state"], "no_access")
        self.assertEqual(component["status"]["splunk_health"]["value"]["http_status"], 401)

    def test_host_disk_wait_is_measured_between_rounds(self):
        proc = Path(self.temp.name) / "proc"
        proc.mkdir()
        (proc / "loadavg").write_text("3.10 2.00 1.00 1/100 1\n")
        (proc / "meminfo").write_text("MemTotal: 1000 kB\nMemAvailable: 400 kB\n")
        (proc / "stat").write_text("cpu  100 0 100 700 100 0 0 0 0 0\n")
        self.assertEqual(read_cpu_times(proc), (100, 1000))
        self.monitor.collect()
        self.assertIsNone(self.store.latest("lab", "host"))  # one reading is not a rate
        (proc / "stat").write_text("cpu  150 0 150 800 300 0 0 0 0 0\n")  # 200 of 400 ticks waiting
        self.monitor.collect()
        host = self.lab_now()["health"]["host"]["value"]
        self.assertEqual(host["iowait_percent"], 50.0)
        self.assertEqual(host["memory_available"], 400 * 1024)
        self.assertIn(("lab", "host_disk", "busy"), {(c["component"], c["signal"], c["current"]) for c in self.store.changes()})

    def test_a_container_that_left_the_lab_stops_counting(self):
        self.store.record("p-old", "web", "test", {"http_status": 200}, {"web": "available"})
        self.monitor.discover()
        with self.store.lock:
            left = self.store.db.execute("SELECT count(*) FROM signals WHERE component = 'p-old'").fetchone()[0]
        self.assertEqual(left, 0)
        self.assertTrue(self.store.changes("p-old"))  # its history stays

    def test_state_words(self):
        component = {"kind": "splunk_enterprise", "facts": {}, "status": {"container": {"value": {"state": "exited"}}}}
        self.assertEqual(component_state(component), "stopped")
        component["status"] = {"container": {"value": {"state": "running"}}}
        self.assertEqual(component_state(component), "unknown")
        self.assertEqual(health_summary([component])["counts"], {"unknown": 1})


class DriftTest(unittest.TestCase):
    def test_members_with_different_app_builds_are_listed(self):
        def member(version, build, disabled=False):
            return {"facts": {"installed_apps": {"value": [{"app": "pulse", "version": version, "build": build, "disabled": disabled},
                                                           {"app": "search", "version": "10", "build": None, "disabled": False}]}}}
        components = {"cm": {"facts": {}}, "a": member("0.10.6", "100656"), "b": member("0.10.6", "100655"), "c": member("0.10.6", "100656")}
        drift = app_drift({"members": ["cm", "a", "b", "c"], "manager": "cm"}, components)
        self.assertEqual(drift, [{"app": "pulse", "versions": {"a": "0.10.6 build 100656", "b": "0.10.6 build 100655", "c": "0.10.6 build 100656"}}])
        components["b"] = member("0.10.6", "100656")
        self.assertEqual(app_drift({"members": ["a", "b", "c"]}, components), [])


class StaticAndEventsTest(ObserverTest):
    def test_page_files_are_versioned_and_kept_by_the_browser(self):
        _status, _headers, page = call(self.port, "GET", "/observer/")
        version = page.decode().split("view.js?v=")[1].split('"')[0]
        self.assertNotIn("@VERSION@", page.decode())
        status, headers, body = call(self.port, "GET", f"/observer/static/view.js?v={version}")
        self.assertEqual(status, 200)
        self.assertIn("immutable", headers["Cache-Control"])
        self.assertTrue(headers["Content-Type"].startswith("application/javascript"))
        self.assertIn(b"function render", body)
        status, headers, _body = call(self.port, "GET", "/observer/static/view.css?v=old")
        self.assertEqual((status, headers["Cache-Control"]), (200, "no-cache"))
        self.assertEqual(call(self.port, "GET", "/observer/static/../server.py")[0], 404)
        self.assertEqual(call(self.port, "GET", "/observer/static/missing.js")[0], 404)

    def test_the_event_stream_says_what_changed(self):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("GET", "/observer/api/events")
        response = connection.getresponse()
        self.assertEqual(response.getheader("Content-Type"), "text/event-stream")
        seen = []

        def read():
            for raw in response:
                line = raw.decode().strip()
                if line.startswith("event: "):
                    seen.append(line[7:])
        threading.Thread(target=read, daemon=True).start()
        deadline = time.time() + 4
        while time.time() < deadline and not {"lab", "inbox", "live"} <= set(seen):
            time.sleep(0.1)
        self.assertTrue({"lab", "inbox", "live"} <= set(seen), seen)
        count = seen.count("lab")
        self.store.record("p-sh1", "web", "test", {"http_status": 503}, {"web": "unavailable"})
        deadline = time.time() + 4
        while time.time() < deadline and seen.count("lab") == count:
            time.sleep(0.1)
        self.assertGreater(seen.count("lab"), count)
        self.observer.closing.set()  # the stream ends with the server
        connection.close()


class CaptureScheduleTest(unittest.TestCase):
    def test_an_unchanged_instance_with_a_recent_preview_is_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(directory)
            lab = Lab(FakeSource(), store)
            lab.discover()
            capture = Capture(lab, store, directory)
            folder = Path(directory) / "captures" / "p-sh1"
            folder.mkdir()
            (folder / "1.jpg").write_bytes(b"jpeg")
            now = time.time()
            stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 600))
            store.record("p-sh1", "capture", "test", {"file": "p-sh1/1.jpg"}, {"capture": "captured"}, observed_at=stamp)
            self.assertTrue(capture.unchanged("p-sh1", now))
            self.assertFalse(capture.unchanged("p-sh2", now))  # no preview yet
            self.assertFalse(capture.unchanged("p-sh1", now + 4 * 3600))  # too old
            store.record("p-sh1", "splunk_health", "test", {"health": "yellow"}, {"splunk_health": "yellow"})
            self.assertFalse(capture.unchanged("p-sh1", now))
            store.db.close()

    def test_previews_of_a_component_that_left_are_removed_in_time(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(directory)
            lab = Lab(FakeSource(), store)
            lab.discover()
            capture = Capture(lab, store, directory)
            for name in ("p-sh1", "p-gone"):
                folder = Path(directory) / "captures" / name
                folder.mkdir()
                (folder / "1.jpg").write_bytes(b"jpeg")
            capture.prune(now=time.time() + 3 * 86400)
            self.assertTrue((Path(directory) / "captures" / "p-sh1" / "1.jpg").exists())
            self.assertFalse((Path(directory) / "captures" / "p-gone").exists())
            store.db.close()


if __name__ == "__main__":
    unittest.main()
