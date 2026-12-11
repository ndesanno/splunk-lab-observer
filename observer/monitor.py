"""Lightweight background collection: discovery, health, messages, and resource use.

Each poll stores observations; a status that differs from its last value becomes a
change in the component's history, linked to the observation that showed it.
"""

import hashlib
import json
import os
import threading
import time
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from observer.store import utc_now


HEALTH_INTERVAL_SECONDS = 60
DISCOVERY_INTERVAL_SECONDS = 300
PRUNE_INTERVAL_SECONDS = 6 * 60 * 60
# Splunk's own IOWait health indicator turns yellow on this host when disk waits pass a few percent.
HOST_DISK_BUSY_PERCENT = 10
PROC = Path("/proc")


def read_cpu_times(proc=PROC):
    """The host's aggregate CPU time counters from /proc/stat: (iowait, total)."""
    fields = [int(value) for value in (proc / "stat").read_text().splitlines()[0].split()[1:]]
    return fields[4], sum(fields[:8])


def read_host(proc=PROC):
    load = (proc / "loadavg").read_text().split()
    memory = {}
    for line in (proc / "meminfo").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in {"MemTotal", "MemAvailable"}:
            memory[key] = int(value.split()[0]) * 1024
    return {"load_1m": float(load[0]), "load_5m": float(load[1]), "cpus": os.cpu_count(),
            "memory_total": memory.get("MemTotal"), "memory_available": memory.get("MemAvailable")}


def previous_signal(store, component):
    with store.lock:
        row = store.db.execute("SELECT value FROM signals WHERE component = ? AND signal = 'installed_apps'", (component,)).fetchone()
    return row["value"] if row else None


def reason_text(reasons):
    """Splunk's explanation of a degraded feature, as one short line."""
    if not isinstance(reasons, dict):
        return None
    texts = []
    for item in reasons.values():
        for entry in (item.values() if isinstance(item, dict) and "reason" not in item else [item]):
            if isinstance(entry, dict) and entry.get("reason"):
                texts.append(str(entry["reason"]))
    return "; ".join(dict.fromkeys(texts))[:300] or None


class Monitor:
    def __init__(self, lab, store, capture=None):
        self.lab = lab
        self.store = store
        self.capture = capture
        self.started = time.time()
        self.stop_event = threading.Event()
        self.thread = None
        self.last = {"discovery": 0.0, "health": 0.0, "prune": 0.0}
        self.status = {"discovery_at": None, "health_at": None, "last_error": None}
        self.proc = PROC
        self.cpu_times = None

    def start(self):
        self.thread = threading.Thread(target=self._loop, name="observer-monitor", daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()

    def _loop(self):
        while not self.stop_event.is_set():
            now = time.time()
            try:
                if now - self.last["discovery"] >= DISCOVERY_INTERVAL_SECONDS:
                    self.discover()
                if now - self.last["health"] >= HEALTH_INTERVAL_SECONDS:
                    self.collect()
                if now - self.last["prune"] >= PRUNE_INTERVAL_SECONDS:
                    self.store.prune()
                    if self.capture:
                        self.capture.prune()
                    self.last["prune"] = now
            except Exception as error:  # keep monitoring through one bad poll
                self.status["last_error"] = f"{utc_now()} {error.__class__.__name__}: {error}"
            self.stop_event.wait(5)

    def discover(self):
        registry = self.lab.discover()
        self.last["discovery"] = time.time()
        # A container that is gone keeps its history, but no longer counts as a current component.
        if registry["components"]:  # an empty answer from podman is not a lab with nothing in it
            self.store.forget_signals_except({item["id"] for item in registry["components"]} | {"lab"})
        self.status["discovery_at"] = registry["checked_at"]
        self.store.record("lab", "discovery", "podman ps + splunkd REST",
                          {"components": len(registry["components"]), "groups": len(registry["groups"]),
                           "relationships": len(registry["relationships"]), "errors": registry["errors"]},
                          {"component_count": len(registry["components"])}, observed_at=registry["checked_at"])
        # Installed apps per instance: an install, upgrade, removal, or enable/disable is a change.
        for component in registry["components"]:
            apps = component["facts"].get("installed_apps")
            if not apps:
                continue
            versions = {app["app"]: f"{app['version'] or '?'}{' (disabled)' if app['disabled'] else ''}" for app in apps["value"]}
            previous = self.store.latest(component["id"], "apps")
            if previous:
                before = previous["value"]["versions"]
                summary = "; ".join(
                    [f"{name} installed {versions[name]}" for name in sorted(set(versions) - set(before))] +
                    [f"{name} removed" for name in sorted(set(before) - set(versions))] +
                    [f"{name} {before[name]} → {versions[name]}" for name in sorted(set(versions) & set(before)) if before[name] != versions[name]])
            else:
                summary = None
            digest = hashlib.sha256(json.dumps(versions, sort_keys=True).encode()).hexdigest()[:12]
            self.store.record(component["id"], "apps", apps["source"], {"versions": versions, "summary": summary},
                              {"installed_apps": f"{len(versions)} apps, {summary or 'baseline'} [{digest}]"
                               if summary or not previous else previous_signal(self.store, component["id"])},
                              observed_at=registry["checked_at"])

    def collect(self):
        observed_at = utc_now()
        containers = {item["name"]: item for item in self.lab.source.containers()}
        known = {item["id"] for item in self.lab.snapshot()["components"]}
        for name in sorted(known - set(containers)):
            self.store.record(name, "container", "podman ps", {"state": "missing"},
                              {"container_state": "missing"}, observed_at=observed_at)
        for name, container in containers.items():
            self.store.record(name, "container", "podman ps",
                              {key: container[key] for key in ("state", "status", "health", "started_at")},
                              {"container_state": container["state"], "container_health": container["health"]},
                              observed_at=observed_at)
        stats = self.lab.source.stats()
        for name, item in stats.items():
            if name in containers:
                self.store.record(name, "resources", "podman stats", {
                    "cpu_percent": item.get("cpu_percent") or item.get("CPU"),
                    "memory": item.get("mem_usage") or item.get("MemUsage"),
                    "memory_percent": item.get("mem_percent") or item.get("MemPerc"),
                }, observed_at=observed_at)
        self._collect_host(observed_at)
        splunk = [item["id"] for item in self.lab.snapshot()["components"]
                  if item["kind"] == "splunk_enterprise" and containers.get(item["id"], {}).get("state") == "running"]
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda name: self._collect_splunk(name, observed_at), splunk))
        self.last["health"] = time.time()
        self.status["health_at"] = observed_at

    def _collect_host(self, observed_at):
        """The lab host itself: every container shares its disk, so one busy disk turns every
        instance's IOWait health yellow at once."""
        try:
            times = read_cpu_times(self.proc)
            host = read_host(self.proc)
        except (OSError, ValueError, IndexError):
            return
        previous, self.cpu_times = self.cpu_times, times
        if previous is None or times[1] <= previous[1]:
            return
        iowait = round(100 * (times[0] - previous[0]) / (times[1] - previous[1]), 1)
        host["iowait_percent"] = iowait
        self.store.record("lab", "host", "/proc/stat, /proc/loadavg and /proc/meminfo on the lab host", host,
                          {"host_disk": "busy" if iowait >= HOST_DISK_BUSY_PERCENT else "ok"}, observed_at=observed_at)

    def _collect_splunk(self, name, observed_at):
        source = self.lab.source
        status = source.web_status(name)
        self.store.record(name, "web", f"GET router /lab/{name}/en-US/account/login", {"http_status": status},
                          {"web": "available" if status and status < 500 else "unavailable"}, observed_at=observed_at)
        try:
            payload, origin = source.splunk_get(name, "/services/server/health/splunkd/details")
            content = payload["entry"][0]["content"]
            features, reasons = {}, {}

            def walk(prefix, node):
                for key, child in (node.get("features") or {}).items():
                    label = f"{prefix}/{key}" if prefix else key
                    if child.get("health") in {"yellow", "red"} and not child.get("features"):
                        features[label] = child.get("health")
                        reason = reason_text(child.get("reasons"))
                        if reason:
                            reasons[label] = reason
                    walk(label, child)
            walk("", content)
            value = {"health": content.get("health"), "degraded_features": features}
            if reasons:
                value["reasons"] = reasons
            self.store.record(name, "splunk_health", origin, value, {"splunk_health": content.get("health")}, observed_at=observed_at)
        except urllib.error.HTTPError as error:
            # 401: the read-only observer account does not exist on this instance (or its password differs).
            self.store.record(name, "splunk_health", f"splunkd {name}/services/server/health/splunkd/details",
                              {"error": f"HTTP {error.code}", "http_status": error.code},
                              {"splunk_health": "no_access" if error.code in {401, 403} else "unknown"}, observed_at=observed_at)
        except (urllib.error.URLError, OSError, ValueError, KeyError, IndexError) as error:
            self.store.record(name, "splunk_health", f"splunkd {name}/services/server/health/splunkd/details",
                              {"error": f"{error.__class__.__name__}: {error}"[:200]},
                              {"splunk_health": "unknown"}, observed_at=observed_at)
        try:
            payload, origin = source.splunk_get(name, "/services/messages")
            messages = sorted(({"name": entry["name"], "severity": entry["content"].get("severity"),
                                "message": (entry["content"].get("message") or "")[:300]}
                               for entry in payload.get("entry", [])), key=lambda item: item["name"])
            errors = [item for item in messages if item["severity"] in {"error", "critical"}]
            self.store.record(name, "splunk_messages", origin, {"count": len(messages), "messages": messages[:25]},
                              {"error_messages": len(errors)}, observed_at=observed_at)
        except (urllib.error.URLError, OSError, ValueError, KeyError) as error:
            self.store.record(name, "splunk_messages", f"splunkd {name}/services/messages",
                              {"error": f"{error.__class__.__name__}"}, observed_at=observed_at)
