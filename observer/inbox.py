"""Files the owner hands to Claude Code from the observer page.

The owner uploads a file with a short note. The observer keeps it private on this workstation,
records its SHA-256, and reads an app package's listing and app.conf without unpacking or
running anything. Claude Code, working in a terminal conversation, lists the inbox, decides from
that conversation where the file belongs, asks the owner's approval through the usual approval
card, installs it, and records the outcome here. Nothing is installed by the observer itself.

Item states: waiting (uploaded), proposed (an install waits for the owner's approval), approved,
declined, installed, failed. Claude Code can also leave a file for the owner to download (state
for_owner, e.g. a document it wrote). The owner can remove any item that is not approved.
"""

import hashlib
import json
import os
import re
import secrets
import shutil
import tarfile
import threading
from pathlib import Path

from observer.store import utc_now

MAX_UPLOAD_BYTES = 512 * 1024 * 1024
# The lab shares this disk; an upload that would leave less than this free is refused.
MIN_FREE_BYTES = 8 * 1024 ** 3
MAX_NOTE = 2000
MAX_MEMBERS = 50_000
MAX_UNPACKED_BYTES = 4 * 1024 ** 3
MAX_APP_CONF_BYTES = 256 * 1024
ARCHIVE_SUFFIXES = (".tgz", ".tar.gz", ".spl", ".tar")
STATES = ("waiting", "proposed", "approved", "declined", "installed", "failed", "for_owner")
SAFE_NAME = re.compile(r"[^A-Za-z0-9._+-]+")
ITEM_ID = re.compile(r"^[0-9a-f]{12}$")


class InboxError(ValueError):
    """A request the inbox refuses; the message is safe to show the owner."""


def clean_name(name):
    base = SAFE_NAME.sub("_", Path(str(name or "").replace("\\", "/")).name).strip("._")
    if not base:
        raise InboxError("The file needs a name")
    return base[:120]


def read_app_conf(text):
    """The few app.conf settings the inbox shows: [stanza] key = value, comments ignored."""
    stanzas, current = {}, None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = stanzas.setdefault(line[1:-1].strip(), {})
        elif current is not None and "=" in line:
            key, value = line.split("=", 1)
            current[key.strip()] = value.strip()
    return {
        "id": stanzas.get("package", {}).get("id"),
        "label": stanzas.get("ui", {}).get("label"),
        "version": stanzas.get("launcher", {}).get("version") or stanzas.get("id", {}).get("version"),
        "build": stanzas.get("install", {}).get("build"),
    }


def inspect_archive(path):
    """Read an app package's member list and default/app.conf without extracting anything.

    Returns {"kind": "app", ...} for a package with one top folder, or {"kind": "archive",
    "problem": ...} when it is not a safe app package."""
    try:
        archive = tarfile.open(path, "r:*")
    except (tarfile.TarError, OSError, EOFError):
        return {"kind": "file", "problem": "Not a readable tar or gzip archive"}
    with archive:
        tops, unpacked, members, conf = set(), 0, 0, None
        try:
            for member in archive:
                members += 1
                if members > MAX_MEMBERS:
                    return {"kind": "archive", "problem": f"More than {MAX_MEMBERS} entries"}
                name = member.name
                parts = Path(name).parts
                if name.startswith(("/", "\\")) or ".." in parts or re.match(r"^[A-Za-z]:", name):
                    return {"kind": "archive", "problem": f"Unsafe path in the archive: {name[:120]}"}
                if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                    return {"kind": "archive", "problem": f"Link or special file in the archive: {name[:120]}"}
                unpacked += member.size
                if unpacked > MAX_UNPACKED_BYTES:
                    return {"kind": "archive", "problem": "Unpacks to more than 4 GB"}
                if parts and parts[0] != ".":
                    tops.add(parts[0])
                if len(parts) == 3 and parts[1:] == ("default", "app.conf") and member.isfile():
                    if member.size > MAX_APP_CONF_BYTES:
                        return {"kind": "archive", "problem": "default/app.conf is unusually large"}
                    handle = archive.extractfile(member)
                    conf = (parts[0], handle.read().decode("utf-8", "replace") if handle else "")
        except (tarfile.TarError, OSError, EOFError) as error:
            return {"kind": "archive", "problem": f"The archive is damaged ({error.__class__.__name__})"}
    if len(tops) != 1:
        return {"kind": "archive", "problem": f"Expected one top folder, found {len(tops)}", "members": members}
    folder = next(iter(tops))
    if conf is None or conf[0] != folder:
        return {"kind": "archive", "problem": "No default/app.conf in the top folder", "members": members, "folder": folder}
    facts = read_app_conf(conf[1])
    return {"kind": "app", "folder": folder, "app_id": facts["id"] or folder, "label": facts["label"],
            "version": facts["version"], "build": facts["build"], "members": members, "unpacked_bytes": unpacked,
            "problem": None if (facts["id"] or folder) == folder else f"[package] id {facts['id']!r} differs from the folder {folder!r}"}


class Inbox:
    def __init__(self, data_dir, min_free_bytes=MIN_FREE_BYTES, max_bytes=MAX_UPLOAD_BYTES):
        self.folder = Path(data_dir) / "inbox"
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.folder, 0o700)
        self.min_free_bytes, self.max_bytes = min_free_bytes, max_bytes
        self.lock = threading.Lock()

    # --- items -------------------------------------------------------------------------

    def _dir(self, item_id):
        if not ITEM_ID.match(str(item_id or "")):
            raise KeyError(item_id)
        path = self.folder / item_id
        if not (path / "item.json").is_file():
            raise KeyError(item_id)
        return path

    def get(self, item_id):
        return json.loads((self._dir(item_id) / "item.json").read_text())

    def path(self, item_id):
        item = self.get(item_id)
        return self._dir(item_id) / item["name"]

    def _save(self, item):
        path = self._dir_new(item["id"]) / "item.json"
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(item, indent=1))
        os.chmod(temporary, 0o600)
        temporary.replace(path)

    def _dir_new(self, item_id):
        return self.folder / item_id

    def items(self):
        found = []
        for path in self.folder.iterdir():
            if ITEM_ID.match(path.name) and (path / "item.json").is_file():
                try:
                    found.append(json.loads((path / "item.json").read_text()))
                except ValueError:
                    continue
        return sorted(found, key=lambda item: item["uploaded_at"], reverse=True)

    def version(self):
        """Changes whenever an item is added, changed or removed (also by another process)."""
        marks = []
        for path in self.folder.iterdir():
            try:
                marks.append((path.name, (path / "item.json").stat().st_mtime_ns))
            except OSError:
                continue
        return hashlib.sha256(json.dumps(sorted(marks)).encode()).hexdigest()[:12]

    # --- owner -------------------------------------------------------------------------

    def receive(self, stream, length, name, note=""):
        """Store an upload of exactly `length` bytes read from `stream`."""
        name = clean_name(name)
        note = str(note or "").strip()[:MAX_NOTE]
        if length <= 0:
            raise InboxError("The file is empty")
        if length > self.max_bytes:
            raise InboxError(f"The file is larger than {self.max_bytes // (1024 * 1024)} MB")
        free = shutil.disk_usage(self.folder).free
        if free - length < self.min_free_bytes:
            raise InboxError(f"Not enough free disk: {free // 1024 ** 3} GB free, and at least "
                             f"{self.min_free_bytes // 1024 ** 3} GB must stay free for the lab")
        item_id = secrets.token_hex(6)
        folder = self._dir_new(item_id)
        folder.mkdir(mode=0o700)
        target = folder / name
        digest, left = hashlib.sha256(), length
        try:
            with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle:
                while left:
                    block = stream.read(min(left, 1024 * 1024))
                    if not block:
                        raise InboxError("The upload ended early")
                    digest.update(block)
                    handle.write(block)
                    left -= len(block)
        except BaseException:
            shutil.rmtree(folder, ignore_errors=True)
            raise
        details = inspect_archive(target) if name.lower().endswith(ARCHIVE_SUFFIXES) else {"kind": "file", "problem": None}
        item = {"id": item_id, "name": name, "bytes": length, "sha256": digest.hexdigest(), "note": note,
                "uploaded_at": utc_now(), "state": "waiting", "details": details, "history": [
                    {"at": utc_now(), "by": "owner", "state": "waiting", "text": "Uploaded"}]}
        self._save(item)
        return item

    def offer(self, source, note="", by="Claude Code"):
        """Leave a copy of a local file in the inbox for the owner to download."""
        source = Path(source)
        if not source.is_file():
            raise InboxError(f"No file at {source}")
        with open(source, "rb") as handle:
            item = self.receive(handle, source.stat().st_size, source.name, note)
        return self.update(item["id"], "for_owner", by, "Left for the owner to download", sender=by)

    def remove(self, item_id):
        with self.lock:
            item = self.get(item_id)
            if item["state"] == "approved":
                raise InboxError("An approved install is in progress; wait for it to finish")
            shutil.rmtree(self._dir(item_id))
        return item

    # --- Claude Code -------------------------------------------------------------------

    def update(self, item_id, state, by, text="", **fields):
        if state not in STATES:
            raise InboxError(f"Unknown state {state!r}")
        with self.lock:
            item = self.get(item_id)
            item.update(fields)
            item["state"] = state
            item["history"].append({"at": utc_now(), "by": by, "state": state, "text": str(text)[:MAX_NOTE]})
            self._save(item)
        return item
