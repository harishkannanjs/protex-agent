"""Single-process, bounded local state with atomic replacement and durable outbox.

The advisory OS lock is held for the service lifetime. No journal is maintained
here: outbox records are delivered to the application's existing audit writer.
"""

from __future__ import annotations

import copy
import json
import os
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .monitor_models import MonitorSettings, TERMINAL

MAX_STATE_BYTES = 20 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 6 * 1024 * 1024


class StoreUnavailable(RuntimeError):
    """Persistence or exclusive ownership failed; unattended work must stop."""


def state_directory() -> Path:
    override = os.getenv("PROTEX_MONITOR_DIR")
    if override:
        return Path(override).expanduser()
    if os.getenv("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "Protex" / "monitoring"
    return Path.home() / ".local" / "state" / "protex" / "monitoring"


def initial_state() -> dict:
    return {
        "version": 1, "settings": MonitorSettings().model_dump(), "jobs": {},
        "sites": {}, "snapshots": {}, "spend": [], "outbox": [],
        "control": None, "automation_paused": False,
    }


class MonitorStore:
    def __init__(self):
        self.lock = threading.RLock()
        self.data = initial_state()
        self.available = False
        self.reason = "not_started"
        self.directory: Path | None = None
        self._handle = None

    def open(self) -> None:
        with self.lock:
            if self._handle is not None:
                raise StoreUnavailable("already_started")
            try:
                self.directory = state_directory()
                self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
                self._handle = (self.directory / "writer.lock").open("a+b")
                if os.name == "nt":
                    import msvcrt
                    self._handle.seek(0)
                    if not self._handle.read(1):
                        self._handle.write(b"\0")
                        self._handle.flush()
                    self._handle.seek(0)
                    msvcrt.locking(self._handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                path = self.directory / "state.json"
                if path.exists():
                    if path.stat().st_size > MAX_STATE_BYTES:
                        raise ValueError("oversized_state")
                    with path.open("rb") as stream:
                        raw = stream.read(MAX_STATE_BYTES + 1)
                    if len(raw) > MAX_STATE_BYTES:
                        raise ValueError("oversized_state")
                    data = json.loads(raw)
                    self._validate(data)
                    self.data = data
                self.available, self.reason = True, "ready"
                with self.transaction():
                    pass
            except Exception as exc:
                self.available, self.reason = False, "storage_unavailable"
                self.close()
                raise StoreUnavailable("storage_unavailable") from exc

    @staticmethod
    def _validate(data: dict) -> None:
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("unsupported_state")
        MonitorSettings.model_validate(data["settings"])
        for key in ("jobs", "sites", "snapshots"):
            if not isinstance(data[key], dict):
                raise ValueError("invalid_state")
        if len(data["jobs"]) > 1000 or len(data["sites"]) > 100:
            raise ValueError("invalid_state")
        for key in ("spend", "outbox"):
            if not isinstance(data[key], list):
                raise ValueError("invalid_state")
        if not isinstance(data.get("automation_paused"), bool):
            raise ValueError("invalid_state")
        control = data.get("control")
        if control is not None and (
            not isinstance(control, dict)
            or type(control.get("kill_switch_active")) is not bool
            or type(control.get("kill_switch_generation")) is not int
            or control["kill_switch_generation"] < 0
        ):
            raise ValueError("invalid_state")

    def latch(self, reason: str = "storage_unavailable") -> None:
        with self.lock:
            self.available, self.reason = False, reason

    @contextmanager
    def transaction(self):
        with self.lock:
            if not self.available:
                raise StoreUnavailable(self.reason)
            previous = copy.deepcopy(self.data)
            try:
                yield self.data
            except BaseException:
                self.data = previous
                raise
            try:
                self._write()
            except Exception as exc:
                self.data = previous
                self.available, self.reason = False, "storage_unavailable"
                raise StoreUnavailable("storage_unavailable") from exc

    def _write(self) -> None:
        self._prune()
        raw = self._serialize()
        # Snapshots and cached terminal responses are expendable; live jobs and
        # their spend/audit reservations are never evicted to make room.
        for key in sorted(self.data["snapshots"], key=lambda k: self.data["snapshots"][k].get("checked_at", "")):
            if len(raw) <= MAX_STATE_BYTES:
                break
            del self.data["snapshots"][key]
            raw = self._serialize()
        if len(raw) > MAX_STATE_BYTES:
            for job in sorted(self.data["jobs"].values(), key=lambda j: j["created_at"]):
                if job["state"] in TERMINAL and job.pop("result", None) is not None:
                    job["result_evicted"] = True
                    raw = self._serialize()
                    if len(raw) <= MAX_STATE_BYTES:
                        break
        if len(raw) > MAX_STATE_BYTES:
            raise StoreUnavailable("state_capacity")
        assert self.directory is not None
        temporary = self.directory / "state.json.tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, self.directory / "state.json")
        if os.name != "nt":
            descriptor = os.open(self.directory, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

    def _serialize(self) -> bytes:
        return json.dumps(self.data, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")

    def _prune(self) -> None:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        jobs = self.data["jobs"]
        for key, job in list(jobs.items()):
            if job["state"] in TERMINAL and job["updated_at"] < cutoff:
                del jobs[key]
        excess = max(0, len(jobs) - 1000)
        for job in sorted(jobs.values(), key=lambda j: j["created_at"]):
            if not excess:
                break
            if job["state"] in TERMINAL:
                del jobs[job["job_id"]]
                excess -= 1
        if excess:
            raise StoreUnavailable("job_capacity")
        self.data["spend"] = [item for item in self.data["spend"] if item["at"] >= cutoff]
        snapshots = self.data["snapshots"]
        for key in list(snapshots):
            if snapshots[key]["checked_at"] < cutoff:
                del snapshots[key]
        sizes = {key: len(json.dumps(value, ensure_ascii=False).encode("utf-8")) for key, value in snapshots.items()}
        total = sum(sizes.values())
        for key in sorted(snapshots, key=lambda k: snapshots[k]["checked_at"]):
            if total <= MAX_SNAPSHOT_BYTES:
                break
            total -= sizes[key]
            del snapshots[key]
        if len(self.data["outbox"]) > 4000:
            raise StoreUnavailable("audit_capacity")

    def snapshot(self) -> dict:
        with self.lock:
            return copy.deepcopy(self.data)

    def close(self) -> None:
        with self.lock:
            handle, self._handle = self._handle, None
            self.available = False
            if handle is not None:
                # Closing releases either platform's advisory lock, including
                # the failed-acquisition path (which owns no lock).
                handle.close()
