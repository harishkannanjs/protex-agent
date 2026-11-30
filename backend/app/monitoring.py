"""Opt-in, real-only local policy jobs, daily reservations and text comparison.

This is a single-process scheduler, not a durable distributed task system. It
does not infer legal applicability, personal leaks, or email permissions. The
injected runner owns guarded retrieval (including every redirect), security
inspection and the existing shared scan/model permits.
"""

from __future__ import annotations

import asyncio
import copy
import difflib
import hashlib
import hmac
import ipaddress
import json
import os
import random
import re
import socket
import threading
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import HTTPException

from .models import AnalysisOutcome, PolicyDocument, ScanV2Request, ScanV2Response
from .monitor_models import (
    ANALYZER_REVISION, CANONICAL_REVISION, CAPABILITIES, LIMITS, TERMINAL,
    MonitorJobRequest, MonitorSettings, configured_timezone, job_summary,
    policy_source, public_origin,
)
from .monitor_store import MonitorStore, StoreUnavailable


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _error(status: int, code: str) -> HTTPException:
    return HTTPException(status, detail={"code": code})


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _hostname(site: str) -> str:
    """Hostname scope for watch limits, quarantine and daily dedupe."""
    return urlsplit(site).hostname or site


def _empty_change() -> dict:
    return {
        "state": "comparison_unavailable", "previous_hash": None, "current_hash": None,
        "previous_checked_at": None, "checked_at": None, "source_url": "",
        "added_excerpt": "", "removed_excerpt": "",
        "limitations": ["No successful public-policy comparison is available; applicability remains unverified."],
    }


class MonitorService:
    def __init__(self, scan_runner, audit_writer: Callable[[dict], None], kill_state: Callable[[], dict]):
        self.scan_runner = scan_runner
        self.audit_writer = audit_writer
        self.kill_state = kill_state
        self.store = MonitorStore()
        token = os.getenv("PROTEX_MONITOR_TOKEN", "")
        extension = os.getenv("PROTEX_EXTENSION_ID", "")
        self.configured = re.fullmatch(r"[\x21-\x7e]{32,512}", token) is not None and (
            not extension or re.fullmatch(r"[a-p]{32}", extension) is not None
        )
        self._token = token.encode("utf-8") if self.configured else b""
        self._extension = extension
        self._started = False
        self._stopping = False
        self._tasks: list[asyncio.Task] = []
        self._loop: asyncio.AbstractEventLoop | None = None
        self._queue: asyncio.Queue[str] | None = None
        self._wake: asyncio.Event | None = None
        self._cancel_tokens: dict[str, threading.Event] = {}
        self._audit_flush_lock = threading.Lock()

    @property
    def available(self) -> bool:
        return self.configured and self._started and not self._stopping and self.store.available

    @property
    def restored_control(self) -> dict | None:
        with self.store.lock:
            return copy.deepcopy(self.store.data.get("control"))

    def authenticate(self, authorization: str | None, origin: str | None) -> None:
        # Origin is a browser CSRF boundary, not an enrollment or token source.
        if origin is not None and (
            re.fullmatch(r"chrome-extension://[a-p]{32}", origin) is None
            or (self._extension and origin != f"chrome-extension://{self._extension}")
        ):
            raise _error(403, "ORIGIN_DENIED")
        if not self.configured:
            raise _error(503, "SETUP_REQUIRED")
        supplied = authorization[7:] if authorization and authorization.startswith("Bearer ") else ""
        if not hmac.compare_digest(supplied.encode("utf-8"), self._token):
            raise _error(401, "UNAUTHORIZED")

    async def configure_token(self, token: str) -> None:
        token = token.strip()
        if not re.fullmatch(r"[\x21-\x7e]{32,512}", token):
            raise _error(400, "INVALID_TOKEN")
        self._token = token.encode("utf-8")
        self.configured = True
        os.environ["PROTEX_MONITOR_TOKEN"] = token

        # Persist to backend/.env
        env_path = Path(__file__).resolve().parents[1] / ".env"
        try:
            content = env_path.read_text(encoding="utf-8") if env_path.exists() else ""
            if "PROTEX_MONITOR_TOKEN=" in content:
                content = re.sub(r"PROTEX_MONITOR_TOKEN=[^\r\n]*", f"PROTEX_MONITOR_TOKEN={token}", content)
            else:
                if content and not content.endswith("\n"):
                    content += "\n"
                content += f"PROTEX_MONITOR_TOKEN={token}\n"
            env_path.write_text(content, encoding="utf-8")
        except Exception:
            pass

        if not self._started:
            await self.start()

    def readiness(self) -> dict:
        return {
            "configured": self.configured, "setup_required": not self.configured,
            "available": self.available,
            "reason": "setup_required" if not self.configured else ("ready" if self.available else self.store.reason),
        }

    def _require_available(self) -> None:
        if not self.available:
            raise _error(503, "SETUP_REQUIRED" if not self.configured else "MONITOR_UNAVAILABLE")

    def _live_control(self) -> dict:
        # Never called under the store lock: main may hold its own control lock
        # while calling record_control in the opposite direction.
        value = self.kill_state()
        return {
            "kill_switch_active": bool(value["kill_switch_active"]),
            "kill_switch_generation": int(value["kill_switch_generation"]),
        }

    def _control(self) -> dict:
        current = self._live_control()
        saved = self.restored_control
        if saved and (
            saved["kill_switch_generation"] > current["kill_switch_generation"]
            or (saved["kill_switch_generation"] == current["kill_switch_generation"] and saved["kill_switch_active"])
        ):
            return saved
        return current

    async def start(self) -> None:
        if not self.configured or self._started:
            return
        try:
            self.store.open()
            # Process death never silently replays old-generation work, even
            # when its last durable state was only queued. A persisted kill
            # stays paused; an ordinary restart may resume the user's schedule.
            with self.store.transaction() as data:
                for job in data["jobs"].values():
                    if job["state"] not in TERMINAL:
                        self._terminal(data, job, "interrupted", "PROCESS_RESTART")
                control = data.get("control") or {}
                if control.get("kill_switch_active"):
                    data["automation_paused"] = True
            self._started = True
            self._stopping = False
            self._loop = asyncio.get_running_loop()
            self._queue = asyncio.Queue(maxsize=LIMITS["pending_jobs"])
            self._wake = asyncio.Event()
            self._flush_outbox()
            if self.store.available:
                self._tasks = [asyncio.create_task(self._worker()), asyncio.create_task(self._scheduler())]
        except StoreUnavailable:
            self.store.latch()

    async def stop(self) -> None:
        self._stopping = True
        for token in self._cancel_tokens.values():
            token.set()
        if self.store.available:
            try:
                with self.store.transaction() as data:
                    for job in data["jobs"].values():
                        if job["state"] not in TERMINAL:
                            self._terminal(data, job, "interrupted", "SERVICE_STOPPED")
                self._flush_outbox()
            except StoreUnavailable:
                pass
        # The coordinator must retain security workers/permits when its awaiter
        # is cancelled. Its persistent cancelled callback remains set above.
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        self._started = False
        self.store.close()

    def _signal(self) -> None:
        if self._loop and self._wake and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._wake.set)

    def _event(self, data: dict, action: str, job: dict | None = None, **fields) -> None:
        record = {
            "event_id": uuid4().hex, "action": action, "timestamp": _now(), "url": "",
            "canary_detected": False, "kill_switch_triggered": False,
        }
        if job:
            record.update({
                "url": job["site"], "job_id": job["job_id"], "request_id": job["job_id"],
                "scan_id": job.get("scan_id", ""), "activity_date": job["activity_date"],
                "trigger": job["trigger"], "state": job["state"], "attempts": job["attempts"],
                "error_code": job.get("error_code"),
            })
        record.update(fields)
        data["outbox"].append(record)

    def _flush_outbox(self) -> None:
        if not self.store.available or not self._audit_flush_lock.acquire(blocking=False):
            return
        try:
            while self.store.available:
                with self.store.lock:
                    record = copy.deepcopy(self.store.data["outbox"][0]) if self.store.data["outbox"] else None
                if record is None:
                    break
                # Main's idempotent writer must fsync and raise on failure.
                # A crash between append and acknowledgment replays event_id.
                try:
                    self.audit_writer(record)
                except Exception:
                    self.store.latch("audit_unavailable")
                    break
                try:
                    with self.store.transaction() as data:
                        data["outbox"] = [item for item in data["outbox"] if item["event_id"] != record["event_id"]]
                except StoreUnavailable:
                    break
        finally:
            self._audit_flush_lock.release()

    def record_control(self, active: bool, generation: int) -> None:
        """Persist main's control transition without acquiring any main locks."""
        if not self.configured or not self.store.available:
            return
        try:
            with self.store.transaction() as data:
                previous = data.get("control")
                if previous and generation < previous["kill_switch_generation"]:
                    return
                current = {"kill_switch_active": bool(active), "kill_switch_generation": int(generation)}
                if current == previous:
                    return
                data["control"] = current
                if active:
                    data["automation_paused"] = True
                for job in data["jobs"].values():
                    if job["state"] not in TERMINAL and (active or job["generation"] != generation):
                        token = self._cancel_tokens.get(job["job_id"])
                        if token:
                            token.set()
                        if active and job["state"] == "running":
                            hostname = _hostname(job["site"])
                            for record in data["sites"].values():
                                if _hostname(record["site"]) == hostname:
                                    record["quarantined"] = True
                        self._terminal(data, job, "interrupted", "KILL_SWITCH_ACTIVE" if active else "SCAN_SUPERSEDED")
                self._event(data, "monitor_control", **current)
            # record_control can be called with a main lock held: flushing the
            # callback here could reenter it. The event-loop worker flushes later.
            self._signal()
        except StoreUnavailable:
            pass

    @staticmethod
    def _date(data: dict) -> str:
        return datetime.now(configured_timezone(data["settings"]["timezone"])).date().isoformat()

    @staticmethod
    def _usage(data: dict) -> dict:
        zone = configured_timezone(data["settings"]["timezone"])
        today = datetime.now(zone).date()
        reservations = [item for item in data["spend"] if datetime.fromisoformat(item["at"]).astimezone(zone).date() == today]
        return {
            "date": today.isoformat(), "jobs": sum(item["kind"] == "job" for item in reservations),
            "model_calls": sum(item["kind"] == "model" for item in reservations),
        }

    def status(self) -> dict:
        self._require_available()
        control = self._control()
        data = self.store.snapshot()
        jobs = sorted(data["jobs"].values(), key=lambda j: (j["created_at"], j["job_id"]), reverse=True)
        sites = []
        for site in data["sites"].values():
            latest = data["jobs"].get(site.get("latest_job_id"))
            sites.append({
                "site": site["site"], "url": site["site"], "quarantined": site.get("quarantined", False),
                "latest_job": job_summary(latest) if latest else None,
            })
        return {
            **self.readiness(), "settings": data["settings"], "limits": dict(LIMITS),
            "usage": self._usage(data), "jobs": [job_summary(job) for job in jobs[:50]],
            "sites": sites, **control, "automation_paused": data["automation_paused"],
            "capabilities": copy.deepcopy(CAPABILITIES),
        }

    def history(self, before: str | None, limit: int) -> dict:
        self._require_available()
        data = self.store.snapshot()
        jobs = sorted(data["jobs"].values(), key=lambda j: (j["created_at"], j["job_id"]), reverse=True)
        if before:
            cursor = next((i for i, job in enumerate(jobs) if job["job_id"] == before), None)
            if cursor is None:
                raise _error(400, "INVALID_CURSOR")
            jobs = jobs[cursor + 1:]
        selected = jobs[:limit]
        return {
            "jobs": [job_summary(job) for job in selected],
            "next_cursor": selected[-1]["job_id"] if selected and len(jobs) > limit else None,
        }

    def get_job(self, job_id: str) -> dict:
        self._require_available()
        with self.store.lock:
            job = copy.deepcopy(self.store.data["jobs"].get(job_id))
        if job is None:
            raise _error(404, "JOB_NOT_FOUND")
        return {"job": job_summary(job), "result": job.get("result"), "result_evicted": job.get("result_evicted", False)}

    def settings(self, settings: MonitorSettings) -> dict:
        self._require_available()
        control = self._control()
        if control["kill_switch_active"] and (settings.passive_enabled or settings.scheduled_enabled):
            raise _error(409, "KILL_SWITCH_ACTIVE")
        with self.store.transaction() as data:
            previous = data["settings"]
            current = settings.model_dump()
            resumed = data["automation_paused"] and (settings.passive_enabled or settings.scheduled_enabled)
            data["settings"] = current
            if settings.passive_enabled or settings.scheduled_enabled:
                data["automation_paused"] = False
                # Explicit opt-in after review is the only quarantine release.
                for site in data["sites"].values():
                    site["quarantined"] = False
            for job in data["jobs"].values():
                if job["state"] not in TERMINAL and (
                    job["site"] in settings.excluded_sites
                    or (job["trigger"] in {"visit", "signup_hint"} and not settings.passive_enabled)
                    or (job["trigger"] == "schedule" and not settings.scheduled_enabled)
                ):
                    token = self._cancel_tokens.get(job["job_id"])
                    if token:
                        token.set()
                    self._terminal(data, job, "cancelled", "CONSENT_REVOKED")
            # Excluding an exact origin also releases its watch-list slot. The
            # job history remains as audit evidence.
            for origin in settings.excluded_sites:
                data["sites"].pop(origin, None)
            if current != previous or resumed:
                # No raw context, browsing path, policy text or user identifier.
                self._event(data, "monitor_settings", passive_enabled=settings.passive_enabled,
                            scheduled_enabled=settings.scheduled_enabled, timezone=settings.timezone,
                            excluded_site_count=len(settings.excluded_sites), automation_resumed=bool(resumed))
        self._flush_outbox()
        self._signal()
        self._require_available()
        return self.status()

    def _compact_queue(self) -> None:
        assert self._queue is not None
        retained = []
        while not self._queue.empty():
            job_id = self._queue.get_nowait()
            self._queue.task_done()
            with self.store.lock:
                job = self.store.data["jobs"].get(job_id)
                if job and job["state"] == "queued":
                    retained.append(job_id)
        for job_id in dict.fromkeys(retained):
            self._queue.put_nowait(job_id)

    async def submit(self, payload: MonitorJobRequest) -> dict:
        self._require_available()
        if payload.force and payload.trigger != "manual":
            raise _error(400, "FORCE_REQUIRES_MANUAL")
        control = self._control()
        if control["kill_switch_active"]:
            raise _error(409, "KILL_SWITCH_ACTIVE")
        site = public_origin(payload.url)
        context = payload.context.model_dump()
        context_key = _digest(context)
        self._compact_queue()
        with self.store.transaction() as data:
            settings = data["settings"]
            if site in settings["excluded_sites"]:
                raise _error(403, "SITE_EXCLUDED")
            automatic = payload.trigger != "manual"
            if automatic and data["automation_paused"]:
                raise _error(409, "AUTOMATION_PAUSED")
            if payload.trigger in {"visit", "signup_hint"} and not settings["passive_enabled"]:
                raise _error(403, "PASSIVE_CONSENT_REQUIRED")
            if payload.trigger == "schedule" and not settings["scheduled_enabled"]:
                raise _error(403, "SCHEDULE_CONSENT_REQUIRED")
            hostname = _hostname(site)
            host_records = [
                record for record in data["sites"].values()
                if _hostname(record["site"]) == hostname
            ]
            # Quarantine is a hostname-level stop: a control event on one
            # scheme must not be bypassed by visiting the other scheme.
            if any(record.get("quarantined") for record in host_records):
                raise _error(409, "SITE_QUARANTINED")
            watched = data["sites"].get(site) or (host_records[0] if host_records else None)
            day = self._date(data)
            # The user-facing contract is one automatic check per hostname per
            # local day; scheme changes must not create a second automatic job.
            key = _digest([day, hostname, context_key])
            matching = sorted((job for job in data["jobs"].values() if job["dedupe_key"] == key),
                              key=lambda j: (j["created_at"], j["job_id"]), reverse=True)
            active = next((job for job in matching if job["state"] not in TERMINAL), None)
            success = next((job for job in matching if job["state"] == "completed"), None)
            # Only a successful comparable result satisfies a daily visit. A
            # failed/cancelled/interrupted attempt must not silence later
            # bounded retries for the rest of the day.
            reused = active or (None if payload.force else success)
            if reused:
                return {"job": job_summary(reused), "reused": True}
            if not host_records and len({_hostname(record["site"]) for record in data["sites"].values()}) >= 100:
                raise _error(429, "WATCH_LIMIT")
            if self._usage(data)["jobs"] >= LIMITS["daily_jobs"]:
                raise _error(429, "DAILY_JOB_BUDGET")
            if sum(job["state"] not in TERMINAL for job in data["jobs"].values()) >= LIMITS["pending_jobs"]:
                raise _error(429, "QUEUE_CAPACITY")
            assert self._queue is not None
            if self._queue.full():
                raise _error(429, "QUEUE_CAPACITY")
            now = _now()
            job = {
                "job_id": uuid4().hex, "site": site, "url": site, "activity_date": day,
                "timezone": settings["timezone"], "context": context, "context_key": context_key,
                "dedupe_key": key, "trigger": payload.trigger, "state": "queued", "attempts": 0,
                "created_at": now, "updated_at": now, "next_attempt_at": None, "error_code": None,
                "generation": control["kill_switch_generation"], "policy_change": _empty_change(),
                "summary": "Queued public-policy retrieval; no safety conclusion.", "coverage": {},
            }
            data["jobs"][job["job_id"]] = job
            if watched is None:
                data["sites"][site] = {
                    "site": site, "context": context, "latest_job_id": job["job_id"],
                    "quarantined": False, "last_scheduled_date": None,
                }
            else:
                # One watch entry per hostname; a second scheme is evidence in
                # job history, not a duplicate watch-list row.
                watched["latest_job_id"] = job["job_id"]
            data["spend"].append({"at": now, "kind": "job", "job_id": job["job_id"]})
            self._event(data, "monitor_submitted", job)
            response = {"job": job_summary(copy.deepcopy(job)), "reused": False}
        self._flush_outbox()
        self._require_available()
        self._queue.put_nowait(job["job_id"])
        self._signal()
        return response

    def cancel(self, job_id: str) -> dict:
        self._require_available()
        with self.store.transaction() as data:
            job = data["jobs"].get(job_id)
            if job is None:
                raise _error(404, "JOB_NOT_FOUND")
            if job["state"] not in TERMINAL:
                token = self._cancel_tokens.get(job_id)
                if token:
                    token.set()
                self._terminal(data, job, "cancelled", "USER_CANCELLED")
            result = job_summary(copy.deepcopy(job))
        self._flush_outbox()
        self._signal()
        return {"job": result}

    async def check_now(self) -> dict:
        self._require_available()
        sites = list(self.store.snapshot()["sites"].values())
        results, skipped = [], []
        seen = set()
        for site in sites:
            hostname = _hostname(site["site"])
            if hostname in seen:
                continue
            try:
                results.append(await self.submit(MonitorJobRequest(
                    url=site["site"], trigger="manual", context=site["context"], force=True,
                )))
                seen.add(hostname)
            except HTTPException as exc:
                code = exc.detail.get("code", "MONITOR_REJECTED") if isinstance(exc.detail, dict) else "MONITOR_REJECTED"
                skipped.append({"site": site["site"], "reason": code})
                if code in {"SITE_QUARANTINED", "KILL_SWITCH_ACTIVE", "AUTOMATION_PAUSED"}:
                    seen.add(hostname)
                if exc.status_code in {429, 503} or code in {"KILL_SWITCH_ACTIVE", "AUTOMATION_PAUSED"}:
                    break
        return {"jobs": results, "skipped": skipped, "remaining_sites": max(0, len(sites) - len(results) - len(skipped))}

    def _terminal(self, data: dict, job: dict, state: str, code: str | None, **audit) -> None:
        if job["state"] in TERMINAL:
            return
        job.update(state=state, error_code=code, updated_at=_now(), next_attempt_at=None)
        if state != "completed":
            job["summary"] = "Public-policy job did not complete; evidence is unavailable or incomplete."
        self._event(data, "monitor_scan", job, **audit)

    async def _scheduler(self) -> None:
        while not self._stopping:
            try:
                if self.available:
                    data = self.store.snapshot()
                    settings = data["settings"]
                    if settings["scheduled_enabled"] and not data["automation_paused"]:
                        day = self._date(data)
                        seen = set()
                        for site in data["sites"].values():
                            if self._stopping or not self.available:
                                break
                            if site.get("last_scheduled_date") == day or site.get("quarantined"):
                                continue
                            if site["site"] in settings["excluded_sites"]:
                                continue
                            hostname = _hostname(site["site"])
                            if hostname in seen:
                                continue
                            try:
                                await self.submit(MonitorJobRequest(url=site["site"], trigger="schedule", context=site["context"]))
                                with self.store.transaction() as current:
                                    record = current["sites"].get(site["site"])
                                    if record is not None:
                                        record["last_scheduled_date"] = day
                                seen.add(hostname)
                            except HTTPException as exc:
                                if exc.status_code in {429, 503, 409}:
                                    break
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                raise
            except StoreUnavailable:
                return
            except Exception:
                # Unexpected scheduling failure is fail-closed, not an
                # unbounded autonomous retry loop.
                self.store.latch("scheduler_unavailable")
                return

    async def _worker(self) -> None:
        assert self._queue is not None
        while not self._stopping:
            job_id = None
            try:
                self._flush_outbox()
                if not self.available:
                    return
                try:
                    job_id = await asyncio.wait_for(self._queue.get(), timeout=1)
                except TimeoutError:
                    continue
                with self.store.lock:
                    job = copy.deepcopy(self.store.data["jobs"].get(job_id))
                if not job or job["state"] != "queued":
                    continue
                if job.get("next_attempt_at"):
                    delay = (datetime.fromisoformat(job["next_attempt_at"]) - datetime.now(timezone.utc)).total_seconds()
                    if delay > 0:
                        assert self._wake is not None
                        self._wake.clear()
                        try:
                            await asyncio.wait_for(self._wake.wait(), timeout=min(delay, 60))
                        except TimeoutError:
                            pass
                        with self.store.lock:
                            pending = self.store.data["jobs"].get(job_id)
                            if pending and pending["state"] == "queued":
                                self._queue.put_nowait(job_id)
                        continue
                await self._execute(job_id)
            except asyncio.CancelledError:
                raise
            except StoreUnavailable:
                return
            except Exception:
                self.store.latch("worker_unavailable")
                return
            finally:
                if job_id is not None:
                    self._queue.task_done()

    async def _public_dns(self, origin: str) -> None:
        parsed = urlsplit(public_origin(origin))
        try:
            async with asyncio.timeout(4):
                infos = await asyncio.get_running_loop().getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        except (OSError, TimeoutError) as exc:
            raise _error(503, "NETWORK_UNAVAILABLE") from exc
        if not infos or any(not ipaddress.ip_address(info[4][0]).is_global for info in infos):
            raise _error(400, "BLOCKED_TARGET")

    async def _execute(self, job_id: str) -> None:
        control = self._control()
        with self.store.transaction() as data:
            job = data["jobs"].get(job_id)
            if not job or job["state"] != "queued":
                return
            if control["kill_switch_active"] or control["kill_switch_generation"] != job["generation"]:
                self._terminal(data, job, "interrupted", "SCAN_SUPERSEDED")
                data["automation_paused"] = True
                return
            if data["automation_paused"] and (job["trigger"] != "manual" or job["attempts"]):
                self._terminal(data, job, "interrupted", "AUTOMATION_PAUSED")
                return
            job.update(state="running", attempts=job["attempts"] + 1, updated_at=_now(), next_attempt_at=None)
            captured = copy.deepcopy(job)
        token = threading.Event()
        self._cancel_tokens[job_id] = token
        candidates: dict[str, dict] = {}
        candidate_lock = threading.RLock()

        def cancelled() -> bool:
            if token.is_set() or not self.available:
                return True
            try:
                live = self._control()
            except Exception:
                return True
            if live["kill_switch_active"] or live["kill_switch_generation"] != captured["generation"]:
                return True
            with self.store.lock:
                current = self.store.data["jobs"].get(job_id)
                return not current or current["state"] != "running"

        def before_model() -> bool:
            if cancelled():
                return False
            try:
                with self.store.transaction() as data:
                    job = data["jobs"].get(job_id)
                    if token.is_set() or not job or job["state"] != "running":
                        return False
                    if self._usage(data)["model_calls"] >= LIMITS["daily_model_calls"]:
                        return False
                    data["spend"].append({"at": _now(), "kind": "model", "job_id": job_id})
                return True
            except StoreUnavailable:
                token.set()
                return False

        def observer(document: PolicyDocument, text: str) -> AnalysisOutcome | None:
            if cancelled() or not document.selected or document.retrieval_state != "retrieved" or document.type != "privacy_policy":
                return None
            try:
                source = policy_source(document.final_url or document.requested_url)
                # A query-specific source cannot be safely identified after
                # redaction; do not create a misleading comparable baseline.
                if urlsplit(document.final_url or document.requested_url).query:
                    return None
            except ValueError:
                return None
            canonical = " ".join(unicodedata.normalize("NFC", text).split())
            if not canonical:
                return None
            content_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            key = _digest([captured["site"], captured["context_key"]])
            with self.store.lock:
                previous = copy.deepcopy(self.store.data["snapshots"].get(key))
            candidate = {
                "document_id": document.document_id, "source_url": source, "hash": content_hash,
                "text": canonical[:200_000], "text_complete": len(canonical) <= 200_000,
                "checked_at": _now(), "canonical_revision": CANONICAL_REVISION,
                "analyzer_revision": ANALYZER_REVISION, "context_key": captured["context_key"],
            }
            with candidate_lock:
                candidates[document.document_id] = {"key": key, "snapshot": candidate, "previous": previous}
            if (
                previous and previous.get("hash") == content_hash
                and all(previous.get(field) == candidate[field] for field in (
                    "source_url", "document_id", "context_key", "canonical_revision", "analyzer_revision",
                )) and previous.get("analysis")
            ):
                try:
                    cached = AnalysisOutcome.model_validate(previous["analysis"])
                except Exception:
                    # Corrupt cached analysis is not evidence; rerun bounded
                    # analysis rather than failing an otherwise valid retrieval.
                    return None
                if cached.state in {"partial", "complete"} and cached.coverage.declared_document_ids == [document.document_id] and all(
                    finding.document_id == document.document_id for finding in cached.findings
                ):
                    return cached.model_copy(deep=True)
            return None

        try:
            await self._public_dns(captured["site"])
            if cancelled():
                raise _error(409, "SCAN_SUPERSEDED")
            response: ScanV2Response = await self.scan_runner(
                ScanV2Request(request_id=job_id, url=captured["site"], context=captured["context"]),
                policy_observer=observer, before_model=before_model, cancelled=cancelled,
            )
            if cancelled():
                raise _error(409, "SCAN_SUPERSEDED")
            if response.security.kill_switch_state != "clear":
                raise _error(409, "SECURITY_UNRESOLVED")
            with candidate_lock:
                pending = copy.deepcopy(candidates)
            selected = [doc for doc in response.documents if doc.selected and doc.document_id in response.discovery.selected_document_ids]
            candidate = next((pending.get(doc.document_id) for doc in selected if doc.retrieval_state == "retrieved" and pending.get(doc.document_id)), None)
            if not candidate:
                transient = any(doc.retrieval_state in {"timeout", "failed"} for doc in response.documents)
                await self._failed(job_id, "POLICY_UNAVAILABLE", retry=transient)
                return
            change = self._compare(candidate["previous"], candidate["snapshot"])
            result = self._bounded_result(response)
            snapshot = candidate["snapshot"]
            analysis = response.analysis
            if (
                analysis.state in {"partial", "complete"}
                and analysis.coverage.declared_document_ids == [snapshot["document_id"]]
                and all(finding.document_id == snapshot["document_id"] for finding in analysis.findings)
                and len(analysis.model_dump_json().encode("utf-8")) <= 48_000
            ):
                snapshot["analysis"] = analysis.model_dump(mode="json")
            # No external callback may run under this transaction. Cancellation
            # and control transitions serialize on the same store lock.
            with self.store.transaction() as data:
                job = data["jobs"][job_id]
                if token.is_set() or job["state"] != "running" or not self.available:
                    return
                job.update(
                    policy_change=change, result=result, scan_id=response.scan_id[:128],
                    summary=analysis.summary[:1000], coverage=analysis.coverage.model_dump(mode="json"),
                )
                data["snapshots"][candidate["key"]] = snapshot
                evidence = response.breach.evidence
                self._terminal(data, job, "completed", None, breach_status="success" if response.breach.state == "success" else "error",
                               breach_found=evidence.found, breach_count=evidence.count, breach_checksum=evidence.checksum[:64])
        except asyncio.CancelledError:
            token.set()
            if self._stopping:
                raise
            # The coordinator signals cooperative cancellation with
            # CancelledError. That must interrupt this job, not terminate the
            # long-lived monitoring worker and strand the queue.
            try:
                await self._failed(job_id, "SCAN_CANCELLED", retry=False)
            except StoreUnavailable:
                pass
            return
        except HTTPException as exc:
            code = exc.detail.get("code", "SCAN_FAILED") if isinstance(exc.detail, dict) else "SCAN_FAILED"
            known = {
                "SCAN_CAPACITY", "MODEL_CAPACITY", "NETWORK_UNAVAILABLE", "CANARY_DETECTED", "KILL_SWITCH_ACTIVE",
                "SCAN_SUPERSEDED", "INVALID_TARGET", "BLOCKED_TARGET", "SECURITY_UNRESOLVED", "SCAN_CANCELLED",
            }
            code = code if code in known else "SCAN_FAILED"
            await self._failed(job_id, code, retry=code in {"SCAN_CAPACITY", "MODEL_CAPACITY", "NETWORK_UNAVAILABLE"})
        except (TimeoutError, OSError):
            await self._failed(job_id, "NETWORK_UNAVAILABLE", retry=True)
        except StoreUnavailable:
            token.set()
        except Exception:
            await self._failed(job_id, "SCAN_FAILED", retry=False)
        finally:
            # Keep the closure token permanently cancelled for any late runner
            # callbacks, even after removing the service's lookup entry.
            token.set()
            self._cancel_tokens.pop(job_id, None)
            self._flush_outbox()

    async def _failed(self, job_id: str, code: str, *, retry: bool) -> None:
        if not self.store.available:
            return
        control = self._control()
        with self.store.transaction() as data:
            job = data["jobs"].get(job_id)
            if not job or job["state"] in TERMINAL:
                return
            killed = control["kill_switch_active"] or code in {"CANARY_DETECTED", "KILL_SWITCH_ACTIVE"}
            superseded = control["kill_switch_generation"] != job["generation"] or code == "SCAN_SUPERSEDED"
            if killed or superseded:
                data["automation_paused"] = True
                if killed:
                    hostname = _hostname(job["site"])
                    for record in data["sites"].values():
                        if _hostname(record["site"]) == hostname:
                            record["quarantined"] = True
                self._terminal(data, job, "interrupted", code, canary_detected=code == "CANARY_DETECTED", kill_switch_triggered=killed)
            elif retry and job["attempts"] < 3 and not data["automation_paused"] and not self._stopping:
                delay = min(60, 3 * (2 ** (job["attempts"] - 1))) + random.uniform(0, 2)
                job.update(state="queued", error_code=code, updated_at=_now(),
                           next_attempt_at=(datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat())
                assert self._queue is not None
                self._queue.put_nowait(job_id)
            else:
                self._terminal(data, job, "failed", code)

    @staticmethod
    def _compare(previous: dict | None, current: dict) -> dict:
        change = _empty_change()
        change.update(current_hash=current["hash"], checked_at=current["checked_at"], source_url=current["source_url"])
        change["limitations"] = [
            "Public-policy text comparison only; audience/product/region applicability is provisional and unverified.",
            "Excerpts are bounded deterministic differences, not a complete legal interpretation or personal-exposure finding.",
            "A text change may be non-substantive (dates, formatting or boilerplate); review the evidence before acting.",
        ]
        if not previous:
            change["state"] = "baseline_created"
            return change
        change.update(previous_hash=previous["hash"], previous_checked_at=previous["checked_at"])
        if any(previous.get(field) != current.get(field) for field in ("source_url", "document_id", "context_key", "canonical_revision")):
            change["limitations"].append("Source, selected document, context or extraction revision changed; documents are not directly comparable.")
            return change
        if previous["hash"] == current["hash"]:
            change["state"] = "unchanged"
            return change
        change["state"] = "changed"
        if not previous.get("text_complete") or not current.get("text_complete"):
            change["limitations"].append("Full-text hashes differ, but stored text was truncated; excerpts cannot cover omitted text.")
        # Compare bounded chunks rather than an unbounded character-level LCS.
        # SequenceMatcher on adversarial repeated policy text can be expensive.
        def chunks(text: str) -> list[str]:
            return [text[index:index + 160] for index in range(0, len(text), 160)]
        old, new = chunks(previous.get("text", "")), chunks(current["text"])
        added, removed = [], []
        for tag, i, j, k, l in difflib.SequenceMatcher(None, old, new, autojunk=True).get_opcodes():
            if tag in {"insert", "replace"} and sum(map(len, added)) < 1000:
                added.extend(new[k:min(l, k + 7)])
            if tag in {"delete", "replace"} and sum(map(len, removed)) < 1000:
                removed.extend(old[i:min(j, i + 7)])
        change["added_excerpt"] = "".join(added)[:1000]
        change["removed_excerpt"] = "".join(removed)[:1000]
        return change

    @staticmethod
    def _bounded_result(response: ScanV2Response) -> dict:
        result = response.model_dump(mode="json")
        result["requested_url"] = public_origin(response.requested_url)
        for document in result["documents"] + result["discovery"]["candidates"]:
            for field in ("requested_url", "final_url"):
                try:
                    document[field] = policy_source(document[field]) if document[field] else ""
                except ValueError:
                    document[field] = ""
            document["title"] = document["title"][:500]
            document["rejection_reason"] = document["rejection_reason"][:500]
        result["analysis"]["summary"] = result["analysis"]["summary"][:1000]
        result["analysis"]["errors"] = [error[:500] for error in result["analysis"]["errors"][:10]]
        result["analysis"]["findings"] = result["analysis"]["findings"][:20]
        for finding in result["analysis"]["findings"]:
            for field in ("exact_quote", "explanation", "source_location"):
                finding[field] = finding[field][:1000]
            finding["applicability_caveats"] = [item[:500] for item in finding["applicability_caveats"][:10]]
        # Real coordinator output is small; fail closed on unexpectedly huge
        # serialization instead of quietly presenting a partial response as full.
        if len(json.dumps(result, ensure_ascii=False).encode("utf-8")) > 128_000:
            return {
                "request_id": response.request_id, "scan_id": response.scan_id,
                "requested_url": result["requested_url"], "security": result["security"],
                "analysis": {"state": response.analysis.state, "summary": "Full result omitted by local storage limit.",
                             "coverage": {"stop_reasons": ["Result serialization exceeded the 128 KB storage limit."]}},
                "result_truncated": True,
            }
        return result
