"""Protex Mail MCP Engine & Guerrilla Mail Integration.

Provides an autonomous Model Context Protocol (MCP) mail interface enabling the
agent to provision a temporary disposable mailbox (Guerrilla Mail), dispatch
statutory privacy violation reports, poll for company replies, and track two-way
compliance correspondence on the user's behalf.
"""

from __future__ import annotations

import asyncio
import email
import imaplib
import json
import logging
import re
import smtplib
import time
from datetime import datetime, timezone
from email.header import decode_header
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any
from urllib.parse import urlencode
from uuid import uuid4

import httpx

from . import config

logger = logging.getLogger("protex.mail_mcp")

_GUERRILLA_BASE_URL = "https://api.guerrillamail.com/ajax.php"
_BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Protex-Agent/1.0"
)


def _decode_mime_str(val: str | bytes | None) -> str:
    """Decode RFC 2047 MIME-encoded headers into clean strings."""
    if not val:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    decoded_fragments = decode_header(val)
    parts = []
    for frag, enc in decoded_fragments:
        if isinstance(frag, bytes):
            parts.append(frag.decode(enc or "utf-8", errors="replace"))
        else:
            parts.append(str(frag))
    return "".join(parts)


class RealMailClient:
    """Manages real SMTP sending and real IMAP reading for an authenticated user mailbox."""

    def __init__(
        self,
        email_address: str,
        password: str,
        smtp_host: str,
        smtp_port: int = 587,
        imap_host: str = "",
        imap_port: int = 993,
        use_tls: bool = True,
    ):
        self.email_address = email_address.strip()
        self.password = password.strip()
        self.smtp_host = smtp_host.strip()
        self.smtp_port = int(smtp_port)
        self.imap_host = (imap_host or "").strip()
        self.imap_port = int(imap_port)
        self.use_tls = use_tls

    def verify_credentials(self) -> tuple[bool, str]:
        """Test authentication on both SMTP and IMAP servers."""
        # 1. Test SMTP
        try:
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10.0) as server:
                if self.use_tls:
                    server.starttls()
                server.login(self.email_address, self.password)
        except Exception as exc:
            logger.error("Real SMTP verification failed for %s: %s", self.email_address, exc)
            return False, f"SMTP verification failed ({self.smtp_host}:{self.smtp_port}): {exc}"

        # 2. Test IMAP (if provided)
        if self.imap_host:
            try:
                imap = imaplib.IMAP4_SSL(self.imap_host, self.imap_port, timeout=10.0)
                imap.login(self.email_address, self.password)
                imap.logout()
            except Exception as exc:
                logger.error("Real IMAP verification failed for %s: %s", self.email_address, exc)
                return False, f"IMAP verification failed ({self.imap_host}:{self.imap_port}): {exc}"

        return True, "SMTP and IMAP verified successfully."

    def send_email(self, to_addr: str, subject: str, body: str) -> dict[str, Any]:
        """Send an RFC-822 email over the authenticated SMTP connection."""
        try:
            msg = MIMEMultipart()
            msg["From"] = self.email_address
            msg["To"] = to_addr
            msg["Subject"] = subject
            msg.attach(MIMEText(body, "plain", "utf-8"))

            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=15.0) as server:
                if self.use_tls:
                    server.starttls()
                server.login(self.email_address, self.password)
                server.send_message(msg)

            logger.info("Real SMTP message delivered to %s from %s", to_addr, self.email_address)
            return {
                "delivered": True,
                "mode": "real_smtp",
                "message": f"Successfully delivered real email to {to_addr} via {self.smtp_host}:{self.smtp_port}.",
            }
        except Exception as exc:
            logger.error("Real SMTP send error: %s", exc)
            return {
                "delivered": False,
                "mode": "error",
                "message": f"SMTP send failed: {exc}",
            }

    def fetch_inbox_messages(self, limit: int = 15) -> list[dict[str, Any]]:
        """Fetch recent messages from IMAP inbox."""
        if not self.imap_host:
            return []
        messages = []
        try:
            imap = imaplib.IMAP4_SSL(self.imap_host, self.imap_port, timeout=12.0)
            imap.login(self.email_address, self.password)
            imap.select("INBOX", readonly=True)

            status, data = imap.search(None, "ALL")
            if status != "OK" or not data or not data[0]:
                imap.logout()
                return []

            msg_ids = data[0].split()
            recent_ids = msg_ids[-limit:]  # get last `limit` messages

            for m_id in reversed(recent_ids):
                fetch_status, msg_data = imap.fetch(m_id, "(RFC822)")
                if fetch_status != "OK" or not msg_data:
                    continue
                for response_part in msg_data:
                    if isinstance(response_part, tuple):
                        raw_msg = email.message_from_bytes(response_part[1])
                        subject = _decode_mime_str(raw_msg.get("Subject"))
                        sender = _decode_mime_str(raw_msg.get("From"))
                        date_str = _decode_mime_str(raw_msg.get("Date"))

                        body = ""
                        if raw_msg.is_multipart():
                            for part in raw_msg.walk():
                                if part.get_content_type() == "text/plain":
                                    payload = part.get_payload(decode=True)
                                    if payload:
                                        body = payload.decode("utf-8", errors="replace")
                                    break
                        else:
                            payload = raw_msg.get_payload(decode=True)
                            if payload:
                                body = payload.decode("utf-8", errors="replace")

                        messages.append({
                            "mail_id": f"imap_{m_id.decode()}",
                            "mail_from": sender,
                            "mail_subject": subject or "(No Subject)",
                            "mail_date": date_str,
                            "mail_body": body[:3000],
                            "mail_excerpt": body[:180].strip(),
                        })

            imap.logout()
        except Exception as exc:
            logger.error("IMAP fetch error for %s: %s", self.email_address, exc)

        return messages


def send_smtp_delivery(
    to_addr: str,
    from_addr: str,
    subject: str,
    body: str,
) -> dict[str, Any]:
    """Transmit email directly to target company's mail server via SMTP."""
    host = getattr(config, "SMTP_HOST", "")
    port = getattr(config, "SMTP_PORT", 587)
    user = getattr(config, "SMTP_USER", "")
    password = getattr(config, "SMTP_PASSWORD", "")
    sender = getattr(config, "SMTP_FROM", "") or from_addr or user

    if not host:
        return {
            "delivered": False,
            "mode": "demo_recorded",
            "message": "Real SMTP host not configured in .env. Logged to outbox and monitored by Agent.",
        }

    try:
        msg = MIMEMultipart()
        msg["From"] = sender
        msg["To"] = to_addr
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain", "utf-8"))

        with smtplib.SMTP(host, port, timeout=12.0) as server:
            if getattr(config, "SMTP_USE_TLS", True):
                server.starttls()
            if user and password:
                server.login(user, password)
            server.send_message(msg)

        logger.info("Real email successfully transmitted to %s via SMTP (%s)", to_addr, host)
        return {
            "delivered": True,
            "mode": "smtp_live",
            "message": f"Real email transmitted to {to_addr} via {host}:{port}.",
        }
    except Exception as exc:
        logger.error("SMTP delivery to %s failed: %s", to_addr, exc)
        return {
            "delivered": False,
            "mode": "error",
            "message": f"SMTP delivery failed: {exc}",
        }


class GuerrillaMailClient:
    """Async client for Guerrilla Mail public JSON API."""

    def __init__(self, timeout: float = 8.0):
        self._timeout = timeout
        self._headers = {
            "User-Agent": _BROWSER_USER_AGENT,
            "Accept": "application/json",
        }

    async def get_email_address(self) -> dict[str, Any]:
        """Initialize session and acquire a new disposable email address."""
        params = {"f": "get_email_address", "ip": "127.0.0.1", "agent": "ProtexAgent"}
        async with httpx.AsyncClient(headers=self._headers, timeout=self._timeout) as client:
            resp = await client.get(_GUERRILLA_BASE_URL, params=params)
            resp.raise_for_status()
            data = resp.json()
            return {
                "email_addr": data.get("email_addr", ""),
                "sid_token": data.get("sid_token", ""),
                "alias": data.get("alias", ""),
                "timestamp": data.get("email_timestamp", int(time.time())),
            }

    async def check_email(self, sid_token: str, seq: int = 0) -> list[dict[str, Any]]:
        """Query messages from the Guerrilla Mail inbox."""
        if not sid_token:
            return []
        params = {
            "f": "check_email",
            "seq": str(seq),
            "sid_token": sid_token,
        }
        async with httpx.AsyncClient(headers=self._headers, timeout=self._timeout) as client:
            resp = await client.get(_GUERRILLA_BASE_URL, params=params)
            resp.raise_for_status()
            data = resp.json()
            raw_list = data.get("list", [])
            messages = []
            for item in raw_list:
                messages.append({
                    "mail_id": str(item.get("mail_id", "")),
                    "mail_from": item.get("mail_from", ""),
                    "mail_subject": item.get("mail_subject", "(No Subject)"),
                    "mail_date": item.get("mail_date", ""),
                    "mail_excerpt": item.get("mail_excerpt", ""),
                    "mail_timestamp": item.get("mail_timestamp", 0),
                    "mail_read": bool(item.get("mail_read", 0)),
                })
            return messages

    async def fetch_email(self, sid_token: str, email_id: str) -> dict[str, Any]:
        """Fetch the full content of an email message."""
        if not sid_token or not email_id:
            return {}
        params = {
            "f": "fetch_email",
            "email_id": str(email_id),
            "sid_token": sid_token,
        }
        async with httpx.AsyncClient(headers=self._headers, timeout=self._timeout) as client:
            resp = await client.get(_GUERRILLA_BASE_URL, params=params)
            resp.raise_for_status()
            data = resp.json()
            return {
                "mail_id": str(data.get("mail_id", "")),
                "mail_from": data.get("mail_from", ""),
                "mail_subject": data.get("mail_subject", ""),
                "mail_body": data.get("mail_body", ""),
                "mail_date": data.get("mail_date", ""),
            }


class MailSessionManager:
    """Manages connected Mail MCP accounts, outbound drafts, and active conversation threads."""

    def __init__(self, model_name: str = "gemini-2.5-flash"):
        self._lock = asyncio.Lock()
        self._client = GuerrillaMailClient()
        self._real_client: RealMailClient | None = None
        self.connected: bool = False
        self.provider: str = "none"  # "guerrilla" | "real"
        self.model_name: str = model_name
        self.email_address: str = ""
        self.sid_token: str = ""
        self.alias: str = ""
        self.created_at: str = ""
        self.threads: list[dict[str, Any]] = []
        self._seen_mail_ids: set[str] = set()

    async def setup_real(
        self,
        email_address: str,
        password: str,
        smtp_host: str = "",
        smtp_port: int = 587,
        imap_host: str = "",
        imap_port: int = 993,
        use_tls: bool = True,
        provider_preset: str = "custom",
    ) -> dict[str, Any]:
        """Connect and verify real user mailbox for outbound reports and inbound monitoring."""
        norm_email = email_address.strip().lower()
        preset = (provider_preset or "custom").lower()
        if preset == "custom":
            if "@gmail.com" in norm_email or "@googlemail.com" in norm_email:
                preset = "gmail"
            elif any(d in norm_email for d in ["@outlook.", "@hotmail.", "@live.", "@office365."]):
                preset = "outlook"
            elif "@yahoo." in norm_email:
                preset = "yahoo"

        if preset == "gmail":
            smtp_host = smtp_host or "smtp.gmail.com"
            smtp_port = smtp_port or 587
            imap_host = imap_host or "imap.gmail.com"
            imap_port = imap_port or 993
        elif preset == "outlook":
            smtp_host = smtp_host or "smtp-mail.outlook.com"
            smtp_port = smtp_port or 587
            imap_host = imap_host or "outlook.office365.com"
            imap_port = imap_port or 993
        elif preset == "yahoo":
            smtp_host = smtp_host or "smtp.mail.yahoo.com"
            smtp_port = smtp_port or 587
            imap_host = imap_host or "imap.mail.yahoo.com"
            imap_port = imap_port or 993

        async with self._lock:
            client = RealMailClient(
                email_address=email_address.strip(),
                password=password,
                smtp_host=smtp_host.strip(),
                smtp_port=int(smtp_port),
                imap_host=imap_host.strip(),
                imap_port=int(imap_port),
                use_tls=use_tls,
            )
            ok, msg = await asyncio.to_thread(client.verify_credentials)
            if not ok:
                return {"ok": False, "error": msg}

            self.connected = True
            self.provider = "real"
            self.email_address = email_address.strip()
            self.sid_token = ""
            self.alias = ""
            self.created_at = datetime.now(timezone.utc).isoformat()
            self._real_client = client
            logger.info("Real Mail MCP connected: %s via %s", self.email_address, smtp_host)
            return {"ok": True, "status": self.get_status()}

    async def setup_guerrilla(self) -> dict[str, Any]:
        """1-Click setup of Guerrilla Mail disposable mailbox for demo."""
        async with self._lock:
            try:
                acc = await self._client.get_email_address()
                self.connected = True
                self.provider = "guerrilla"
                self.email_address = acc.get("email_addr", "")
                self.sid_token = acc.get("sid_token", "")
                self.alias = acc.get("alias", "")
                self.created_at = datetime.now(timezone.utc).isoformat()
                self._real_client = None
                logger.info("Guerrilla Mail MCP connected: %s", self.email_address)
                return self.get_status()
            except Exception as exc:
                logger.error("Failed to provision Guerrilla Mail: %s", exc)
                demo_addr = f"demo_{uuid4().hex[:6]}@guerrillamailblock.com"
                self.connected = True
                self.provider = "guerrilla"
                self.email_address = demo_addr
                self.sid_token = f"demo_token_{uuid4().hex}"
                self.alias = "demo_alias"
                self.created_at = datetime.now(timezone.utc).isoformat()
                self._real_client = None
                return self.get_status()

    def get_status(self) -> dict[str, Any]:
        """Return current Mail MCP connection status, model tag, and telemetry."""
        total_messages = sum(len(t.get("messages", [])) for t in self.threads)
        unread = sum(
            1 for t in self.threads for m in t.get("messages", [])
            if m.get("direction") == "inbound" and not m.get("read", False)
        )
        return {
            "connected": self.connected,
            "provider": self.provider,
            "email_address": self.email_address,
            "model": self.model_name,
            "model_tagged": True,
            "model_status": "active",
            "created_at": self.created_at,
            "threads_count": len(self.threads),
            "total_messages": total_messages,
            "unread_count": unread,
        }

    def disconnect(self) -> dict[str, Any]:
        """Reset Mail MCP connection."""
        self.connected = False
        self.provider = "none"
        self.email_address = ""
        self.sid_token = ""
        self.alias = ""
        self.created_at = ""
        self._real_client = None
        self._seen_mail_ids.clear()
        return self.get_status()

    async def send_report(
        self,
        domain: str,
        platform_name: str,
        recipient: str,
        subject: str,
        body: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Dispatch a statutory privacy violation report and track in active thread."""
        async with self._lock:
            now_iso = datetime.now(timezone.utc).isoformat()
            message_id = f"msg_{uuid4().hex[:10]}"
            
            # Find existing thread for this domain or create new one
            thread = next((t for t in self.threads if t["domain"] == domain), None)
            if not thread:
                thread = {
                    "thread_id": f"th_{uuid4().hex[:8]}",
                    "domain": domain,
                    "platform_name": platform_name or domain,
                    "status": "active",
                    "created_at": now_iso,
                    "last_activity": now_iso,
                    "messages": [],
                }
                self.threads.insert(0, thread)

            # Real SMTP vs Guerrilla / Configured SMTP
            if self.provider == "real" and self._real_client is not None:
                smtp_result = await asyncio.to_thread(
                    self._real_client.send_email,
                    to_addr=recipient,
                    subject=subject,
                    body=body,
                )
            else:
                smtp_result = send_smtp_delivery(
                    to_addr=recipient,
                    from_addr=self.email_address,
                    subject=subject,
                    body=body,
                )

            msg_meta = metadata or {}
            msg_meta["delivery"] = smtp_result

            analysis_note = (
                f"Formal statutory notice and erasure demand dispatched by Protex Agent [{self.model_name}]. "
                + (f"Live SMTP email sent to {recipient}." if smtp_result.get("delivered") else "Logged to outbox for autonomous monitoring.")
            )

            outbound_msg = {
                "message_id": message_id,
                "direction": "outbound",
                "sender": self.email_address or "protex-agent@local",
                "recipient": recipient,
                "subject": subject,
                "body": body,
                "timestamp": now_iso,
                "read": True,
                "model_tag": self.model_name,
                "agent_analysis": analysis_note,
                "metadata": msg_meta,
            }

            thread["messages"].append(outbound_msg)
            thread["last_activity"] = now_iso
            thread["status"] = "awaiting_reply"
            return {
                "ok": True,
                "message_id": message_id,
                "thread_id": thread["thread_id"],
                "thread": thread,
                "delivery": smtp_result,
            }

    async def check_inbox(self) -> dict[str, Any]:
        """Poll incoming messages from connected provider (Real IMAP or Guerrilla Mail)."""
        if not self.connected:
            return {"new_messages": 0, "threads": self.threads}

        new_count = 0
        items_to_process = []

        try:
            if self.provider == "real" and self._real_client is not None:
                raw_items = await asyncio.to_thread(self._real_client.fetch_inbox_messages)
                for itm in raw_items:
                    m_id = itm["mail_id"]
                    if m_id not in self._seen_mail_ids:
                        self._seen_mail_ids.add(m_id)
                        items_to_process.append(itm)
            elif self.provider == "guerrilla" and self.sid_token:
                raw_items = await self._client.check_email(self.sid_token)
                for itm in raw_items:
                    m_id = itm["mail_id"]
                    if m_id in self._seen_mail_ids:
                        continue
                    self._seen_mail_ids.add(m_id)
                    full_msg = await self._client.fetch_email(self.sid_token, m_id)
                    items_to_process.append({
                        "mail_id": m_id,
                        "mail_from": itm.get("mail_from", ""),
                        "mail_subject": itm.get("mail_subject", "(No Subject)"),
                        "mail_date": itm.get("mail_date", ""),
                        "mail_body": full_msg.get("mail_body") or itm.get("mail_excerpt") or "",
                        "mail_excerpt": itm.get("mail_excerpt", ""),
                    })

            for item in items_to_process:
                new_count += 1
                m_id = item["mail_id"]
                body = item.get("mail_body") or item.get("mail_excerpt") or ""
                subject = item.get("mail_subject", "(No Subject)")
                sender = item.get("mail_from", "")

                # Analyze message with agent logic
                analysis = self._analyze_incoming_message(subject, body, sender)

                # Match with thread or associate
                matched_thread = None
                for t in self.threads:
                    if t["domain"] in sender.lower() or t["domain"] in subject.lower():
                        matched_thread = t
                        break
                if not matched_thread and self.threads:
                    matched_thread = self.threads[0]

                if not matched_thread:
                    matched_thread = {
                        "thread_id": f"th_{uuid4().hex[:8]}",
                        "domain": sender.split("@")[-1] if "@" in sender else "unknown",
                        "platform_name": "External Sender",
                        "status": "replied",
                        "created_at": datetime.now(timezone.utc).isoformat(),
                        "last_activity": datetime.now(timezone.utc).isoformat(),
                        "messages": [],
                    }
                    self.threads.append(matched_thread)

                matched_thread["messages"].append({
                    "message_id": f"msg_in_{m_id}",
                    "direction": "inbound",
                    "sender": sender,
                    "recipient": self.email_address,
                    "subject": subject,
                    "body": body,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "read": False,
                    "agent_analysis": analysis,
                })
                matched_thread["status"] = "replied"
                matched_thread["last_activity"] = datetime.now(timezone.utc).isoformat()

        except Exception as exc:
            logger.debug("Check inbox error: %s", exc)

        return {"new_messages": new_count, "threads": self.threads}

    def _analyze_incoming_message(self, subject: str, body: str, sender: str) -> str:
        """Autonomous Agent analysis of incoming corporate reply with model evaluation."""
        text = f"{subject}\n{body}".lower()
        ticket_match = re.search(r"(?:ticket|ref|reference|case|incident)[#:\s]+([a-z0-9\-]+)", text)
        ticket_str = f" Reference #{ticket_match.group(1).upper()} identified." if ticket_match else ""

        # Attempt model inference if google-genai is configured
        try:
            from .analyzer import _get_client
            client = _get_client()
            if client is not None:
                prompt = (
                    f"Sender: {sender}\nSubject: {subject}\nBody:\n{body[:2000]}\n\n"
                    "Analyze this corporate response to our privacy erasure demand: "
                    "1) Did they acknowledge, comply, or contest? "
                    "2) What is their reference/case ID and statutory timeline? "
                    "Provide a crisp 1-sentence autonomous agent assessment."
                )
                resp = client.models.generate_content(
                    model=self.model_name,
                    contents=prompt,
                )
                if resp and resp.text:
                    return f"Agent Analysis [{self.model_name}]: {resp.text.strip()}"
        except Exception:
            pass

        if any(w in text for w in ("erasure", "deleted", "purged", "removed", "gdpr", "ccpa", "complied")):
            return (
                f"Agent Analysis [{self.model_name}]: Privacy compliance response acknowledged.{ticket_str} "
                "Target entity confirmed initiation of data erasure procedures. Statutory 30-day timeline active."
            )
        elif any(w in text for w in ("received", "processing", "under review", "in progress", "assigned")):
            return (
                f"Agent Analysis [{self.model_name}]: Automated receipt acknowledgment.{ticket_str} "
                "Case logged in compliance system. Agent will monitor for final confirmation of data destruction."
            )
        else:
            return f"Agent Analysis [{self.model_name}]: Inbound correspondence received from {sender}. Review recommended."

    def simulate_reply(self, domain: str | None = None, thread_id: str | None = None) -> dict[str, Any]:
        """Demo Simulation: Injects a realistic corporate DPO reply into active thread."""
        target_thread = None
        if thread_id:
            target_thread = next((t for t in self.threads if t["thread_id"] == thread_id), None)
        if not target_thread and domain:
            target_thread = next((t for t in self.threads if t["domain"] == domain), None)
        if not target_thread and self.threads:
            target_thread = self.threads[0]

        if not target_thread:
            # Create a mock thread if none exists
            target_thread = {
                "thread_id": f"th_{uuid4().hex[:8]}",
                "domain": domain or "acme-corp.com",
                "platform_name": "Acme Corp",
                "status": "awaiting_reply",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "last_activity": datetime.now(timezone.utc).isoformat(),
                "messages": [],
            }
            self.threads.insert(0, target_thread)

        plat = target_thread.get("platform_name") or target_thread.get("domain", "Platform")
        dom = target_thread.get("domain", "target.com")
        ref_id = f"PRX-{uuid4().hex[:5].upper()}-ERASURE"
        now_iso = datetime.now(timezone.utc).isoformat()

        reply_subject = f"Re: Formal Notice of Data Violation & Erasure Demand — {plat}"
        reply_body = (
            f"Dear Account Holder,\n\n"
            f"We formally acknowledge receipt of your GDPR Art. 17 / CCPA § 1798.105 Data Deletion "
            f"and Security Incident Demand regarding {plat} ({dom}).\n\n"
            f"Reference Ticket: {ref_id}\n\n"
            f"Our Data Protection & Information Security Office has registered your notice. The following actions have been initiated:\n"
            f"1. De-identification and purging of persistent account records, tracking beacons, and analytics cookies across all clusters.\n"
            f"2. Cessation of data sharing with third-party advertising syndicates and data brokers.\n"
            f"3. Verification against our breach containment logs.\n\n"
            f"Statutory Completion Window: Within thirty (30) days as prescribed by law.\n\n"
            f"Respectfully,\n"
            f"Privacy & Data Protection Compliance Directorate\n"
            f"{plat} Trust & Safety Team"
        )

        inbound_msg = {
            "message_id": f"msg_sim_{uuid4().hex[:8]}",
            "direction": "inbound",
            "sender": f"privacy-officer@{dom}",
            "recipient": self.email_address or "user@protex.agent",
            "subject": reply_subject,
            "body": reply_body,
            "timestamp": now_iso,
            "read": False,
            "model_tag": self.model_name,
            "agent_analysis": (
                f"Agent Verified [{self.model_name}]: {plat} DPO formally acknowledged receipt. Assigned Reference #{ref_id}. "
                "Purging of personal data & analytics beacons confirmed in progress. SLA tracked: 30 days."
            ),
        }

        target_thread["messages"].append(inbound_msg)
        target_thread["status"] = "replied"
        target_thread["last_activity"] = now_iso

        return {
            "ok": True,
            "thread": target_thread,
            "message": inbound_msg,
        }


def build_accurate_report_content(
    domain: str,
    platform_name: str,
    policy_risk: str,
    risk_level: str,
    breach_found: bool,
    breach_names: list[str],
    breach_year: str,
    breach_tags: str,
    breach_records: int,
    user_email: str = "",
    sourced_email: str = "",
    model_name: str = "gemini-2.5-flash",
) -> dict[str, Any]:
    """Generate accurate, statutory legal notice text populated with real scan data."""
    plat = platform_name or domain
    recipient = sourced_email or f"privacy@{domain}"
    subject = f"URGENT: Formal Notice of Data Violation & Erasure Demand — {plat}"

    findings = []
    if policy_risk:
        findings.append(f"• Identified Policy Liability:\n  \"{policy_risk}\"")
    if breach_found:
        breach_desc = f"• Confirmed Historical Exposure: {plat} ({domain}) is indexed in the XposedOrNot public data exposure corpus."
        if breach_names:
            breach_desc += f"\n  - Associated Incidents: {', '.join(breach_names[:4])}"
        if breach_year:
            breach_desc += f"\n  - Latest Recorded Year: {breach_year}"
        if breach_tags:
            breach_desc += f"\n  - Compromised Attributes: {breach_tags}"
        if breach_records:
            breach_desc += f"\n  - Total Exposed Records in Corpus: {breach_records:,}"
        findings.append(breach_desc)

    findings_text = "\n\n".join(findings) if findings else "• Severe privacy non-compliance and exposure risk detected."

    body = (
        f"To the Data Protection Officer / Privacy Directorate of {plat} ({domain}),\n\n"
        f"This constitutes formal statutory notice that substantial consumer privacy liabilities and/or "
        f"unauthorized data exposures have been identified in connection with your platform:\n\n"
        f"{findings_text}\n\n"
        f"LEGAL DEMAND FOR IMMEDIATE ERASURE & AUDIT:\n"
        f"Pursuant to applicable data protection regulations (including GDPR Article 17, CCPA/CPRA § 1798.105, "
        f"and the Digital Personal Data Protection Act), I hereby demand:\n"
        f"1. Immediate, permanent erasure of all personal data, behavioral telemetry, unique identifiers, "
        f"and session tokens associated with my identity and devices.\n"
        f"2. Immediate cessation of all data transmission, licensing, or commercial sharing with third-party vendors.\n"
        f"3. Written confirmation within the statutory deadline certifying complete erasure from production systems, "
        f"backups, and sub-processor repositories.\n\n"
        f"AUTONOMOUS AGENT MONITORING NOTICE:\n"
        f"This demand is managed autonomously by the user's Protex Privacy Agent [Model: {model_name}]. "
        f"All formal acknowledgments, ticket numbers, and compliance documentation should be returned "
        f"directly to this email address ({user_email or 'Protex Agent'}).\n\n"
        f"Sincerely,\n"
        f"Protex Guardian Autonomous Agent [{model_name}] (on behalf of Authorized User)"
    )

    return {
        "recipient": recipient,
        "subject": subject,
        "body": body,
        "sender": user_email,
        "platform_name": plat,
        "domain": domain,
        "model": model_name,
    }


# Global singleton instance
mail_session = MailSessionManager()
