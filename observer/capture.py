"""Timestamped screen previews of every Splunk Web, taken by a headless browser.

Previews let the wall show many components without keeping every screen live. One
Playwright container signs in to each Splunk Web as the observer's read-only account
and saves a screenshot; each one is stored as an observation with its capture time.

A round loads every Splunk Web, which is real work for the lab's shared disk, so the scheduled
round runs hourly and skips an instance whose recorded state has not changed since its last
preview (up to a few hours). The owner's "Capture previews" takes every one. Wall previews are
taken at half scale; the search jobs a page load starts are deleted afterwards.
"""

import json
import os
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from observer.store import utc_now


BASE_IMAGE = "mcr.microsoft.com/playwright/python:v1.48.0-jammy"
IMAGE = "localhost/lab-observer-capture:1.48.0"
SCRIPT = Path(__file__).with_name("capture_browser.py")
PAGE_SCRIPT = Path(__file__).with_name("page_browser.py")
CAPTURE_INTERVAL_SECONDS = 60 * 60
# A scheduled round takes a new preview of an unchanged instance once its last one is this old.
UNCHANGED_MAX_AGE_SECONDS = 3 * 60 * 60
# Wall tiles show a preview at a quarter of the desktop's area or less.
PREVIEW_SCALE = "0.5"
KEEP_SECONDS = 48 * 60 * 60


class Capture:
    def __init__(self, lab, store, data_dir):
        self.lab = lab
        self.store = store
        self.directory = Path(data_dir) / "captures"
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.status = {"running": False, "last_run_at": None, "last_error": None, "last_taken": None, "last_skipped": None}

    def start(self):
        threading.Thread(target=self._loop, name="observer-capture", daemon=True).start()

    def stop(self):
        self.stop_event.set()

    def _loop(self):
        self.stop_event.wait(30)  # let discovery run first
        while not self.stop_event.is_set():
            self.run(skip_unchanged=True)
            self.stop_event.wait(CAPTURE_INTERVAL_SECONDS)

    def _ensure_image(self):
        if subprocess.run(["podman", "image", "exists", IMAGE]).returncode == 0:
            return
        containerfile = f"FROM {BASE_IMAGE}\nRUN pip install --no-cache-dir playwright==1.48.0\n"
        subprocess.run(["podman", "build", "-q", "-t", IMAGE, "-f", "-", str(SCRIPT.parent)],
                       input=containerfile, text=True, capture_output=True, check=True, timeout=900)

    def unchanged(self, component, now=None):
        """True when the component's last preview is recent and nothing about it changed since."""
        latest = self.store.latest(component, "capture")
        if not latest or not latest["value"].get("file") or not self.path_for(latest["value"]["file"]):
            return False
        taken = datetime.fromisoformat(latest["observed_at"].replace("Z", "+00:00")).timestamp()
        if (now or time.time()) - taken >= UNCHANGED_MAX_AGE_SECONDS:
            return False
        return not self.store.changed_since(component, taken, ignore={"capture"})

    def run(self, components=None, skip_unchanged=False):
        """Capture the given components (default: every Splunk Web). Returns the results."""
        if not self.lock.acquire(blocking=False):
            return {"started": False, "reason": "a capture is already running"}
        self.status["running"] = True
        results = []
        started = time.time()
        try:
            targets = sorted(components or self.lab.web_components())
            skipped = [name for name in targets if skip_unchanged and self.unchanged(name, started)]
            targets = [name for name in targets if name not in skipped]
            self.status["last_skipped"] = len(skipped)
            if not targets:
                self.status["last_run_at"] = utc_now()
                return {"started": False, "reason": "no Splunk Web components to capture", "skipped": skipped}
            self._ensure_image()
            # The credential file stays outside the served captures directory and lives only for this run.
            with tempfile.NamedTemporaryFile("w", dir=self.directory.parent, prefix=".capture-env-", delete=False) as env:
                os.chmod(env.name, 0o600)
                env.write(f"OBSERVER_USER={self.lab.source.username}\nOBSERVER_PASSWORD={self.lab.source.password_for_capture()}\n")
            try:
                result = subprocess.run(
                    ["podman", "run", "--rm", "--network", "host", "--memory", "1500m", "--env-file", env.name,
                     "-e", f"CAPTURE_SCALE={PREVIEW_SCALE}",
                     "-v", f"{SCRIPT}:/capture_browser.py:ro,Z", "-v", f"{self.directory}:/out:Z",
                     IMAGE, "python3", "/capture_browser.py", self.lab.source.router, *targets],
                    capture_output=True, text=True, timeout=60 * len(targets) + 120)
            finally:
                os.unlink(env.name)
            for line in result.stdout.splitlines():
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                results.append(item)
                source = f"headless Chromium as {self.lab.source.username} via router /lab/{item['component']}/"
                if item.get("file"):
                    self.store.record(item["component"], "capture", source,
                                      {"file": item["file"], "page": item.get("page"), "title": item.get("title")},
                                      {"capture": "captured"}, observed_at=item["captured_at"])
                else:
                    self.store.record(item["component"], "capture", source, {"error": item.get("error")},
                                      {"capture": "failed"}, observed_at=item["captured_at"])
            if result.returncode != 0 and not results:
                self.status["last_error"] = result.stderr.strip()[-300:]
            self.status["last_run_at"] = utc_now()
            self.status["last_taken"] = sum(1 for item in results if item.get("file"))
            self._forget_searches(targets, started)
            return {"started": True, "results": results, "skipped": skipped}
        except (OSError, subprocess.SubprocessError) as error:
            self.status["last_error"] = f"{error.__class__.__name__}: {error}"[:300]
            return {"started": False, "reason": self.status["last_error"]}
        finally:
            self.status["running"] = False
            self.lock.release()

    def _forget_searches(self, components, since):
        """A Splunk home page starts searches as the read-only account; they would sit in its disk
        quota until they expire."""
        forget = getattr(self.lab.source, "forget_searches", None)
        if forget is None:
            return

        def one(component):
            try:
                return forget(component, since - 5)
            except Exception:  # an instance that went away meanwhile
                return 0
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(one, components))

    def screenshot(self, component, screen, directory):
        """One screenshot of a chosen page, saved under `directory` (a run's evidence folder), not the preview cache."""
        directory = Path(directory)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._ensure_image()
        with tempfile.NamedTemporaryFile("w", dir=self.directory.parent, prefix=".capture-env-", delete=False) as env:
            os.chmod(env.name, 0o600)
            env.write(f"OBSERVER_USER={self.lab.source.username}\nOBSERVER_PASSWORD={self.lab.source.password_for_capture()}\n")
        try:
            result = subprocess.run(
                ["podman", "run", "--rm", "--network", "host", "--memory", "1500m", "--env-file", env.name,
                 "-v", f"{SCRIPT}:/capture_browser.py:ro,Z", "-v", f"{directory}:/out:Z",
                 IMAGE, "python3", "/capture_browser.py", self.lab.source.router, f"{component}::{screen}"],
                capture_output=True, text=True, timeout=180)
        finally:
            os.unlink(env.name)
        for line in result.stdout.splitlines():
            try:
                return json.loads(line)
            except ValueError:
                continue
        raise RuntimeError(result.stderr.strip()[-300:] or "no screenshot")

    def read_pages(self, targets):
        """What each page shows to the read-only account: {key: {"values", "url", "read_at", "error"}}.
        A target is {"key", "component", "path", "find": [regular expressions]}; all pages are read by
        one headless browser, signed in once per component."""
        if not targets:
            return {}
        self._ensure_image()
        work = Path(tempfile.mkdtemp(dir=self.directory.parent, prefix=".pages-"))
        try:
            (work / "targets.json").write_text(json.dumps(targets), encoding="utf-8")
            env = work / "env"
            env.touch(mode=0o600)
            env.write_text(f"OBSERVER_USER={self.lab.source.username}\nOBSERVER_PASSWORD={self.lab.source.password_for_capture()}\n")
            try:
                result = subprocess.run(
                    ["podman", "run", "--rm", "--network", "host", "--memory", "1500m", "--env-file", str(env),
                     "-v", f"{PAGE_SCRIPT}:/page_browser.py:ro,Z", "-v", f"{work / 'targets.json'}:/targets.json:ro,Z",
                     IMAGE, "python3", "/page_browser.py", self.lab.source.router, "/targets.json"],
                    capture_output=True, text=True, timeout=90 * len(targets) + 120)
            finally:
                env.unlink()
        finally:
            for path in work.iterdir():
                path.unlink()
            work.rmdir()
        readings = {}
        for line in result.stdout.splitlines():
            try:
                item = json.loads(line)
            except ValueError:
                continue
            readings[item.pop("key")] = item
        if not readings and result.returncode != 0:
            raise RuntimeError(result.stderr.strip()[-300:] or "the page reader did not run")
        return readings

    def path_for(self, file_name):
        """Resolve a capture file name from an observation, refusing anything outside the directory."""
        path = (self.directory / file_name).resolve()
        if path.suffix != ".jpg" or not path.is_relative_to(self.directory.resolve()) or not path.is_file():
            return None
        return path

    def prune(self, now=None):
        cutoff = (now or time.time()) - KEEP_SECONDS
        current = self.lab.web_components()
        for component in self.directory.iterdir():
            if not component.is_dir():
                continue
            files = sorted(component.glob("*.jpg"))
            # The newest preview is kept, unless the component has left the lab.
            keep_newest = component.name in current or not current
            for path in files[:-1] if keep_newest else files:
                if path.stat().st_mtime < cutoff:
                    path.unlink()
            if not keep_newest and not any(component.iterdir()):
                component.rmdir()
