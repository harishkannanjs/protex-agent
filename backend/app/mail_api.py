"""FastAPI router exposing Mail MCP capabilities and Guerrilla Mail integration."""

from __future__ import annotations

import logging
from typing import Any
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from .mail_mcp import build_accurate_report_content, mail_session

logger = logging.getLogger("protex.mail_api")


class SendReportRequest(BaseModel):
    domain: str = Field(..., min_length=1)
    platform_name: str = Field(default="")
    recipient: str = Field(..., min_length=3)
    subject: str = Field(..., min_length=1)
    body: str = Field(..., min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)


class GenerateReportRequest(BaseModel):
    domain: str = Field(..., min_length=1)
    platform_name: str = Field(default="")
    policy_risk: str = Field(default="")
    risk_level: str = Field(default="NONE")
    breach_found: bool = Field(default=False)
    breach_names: list[str] = Field(default_factory=list)
    breach_year: str = Field(default="")
    breach_tags: str = Field(default="")
    breach_records: int = Field(default=0)
    user_email: str = Field(default="")
    sourced_email: str = Field(default="")


class SimulateReplyRequest(BaseModel):
    domain: str | None = Field(default=None)
    thread_id: str | None = Field(default=None)


class RealMailSetupRequest(BaseModel):
    email: str = Field(..., min_length=3)
    password: str = Field(..., min_length=1)
    smtp_host: str = Field(default="")
    smtp_port: int = Field(default=587)
    imap_host: str = Field(default="")
    imap_port: int = Field(default=993)
    use_tls: bool = Field(default=True)
    provider_preset: str = Field(default="custom")


def create_mail_router() -> APIRouter:
    router = APIRouter(prefix="/v2/mcp/mail", tags=["mail_mcp"])

    @router.post("/setup-guerrilla")
    async def setup_guerrilla() -> dict[str, Any]:
        """One-click provision of a Guerrilla Mail disposable mailbox for demo."""
        return await mail_session.setup_guerrilla()

    @router.post("/setup-real")
    async def setup_real(req: RealMailSetupRequest) -> dict[str, Any]:
        """Connect real mailbox (IMAP + SMTP) with live credential verification."""
        res = await mail_session.setup_real(
            email_address=req.email,
            password=req.password,
            smtp_host=req.smtp_host,
            smtp_port=req.smtp_port,
            imap_host=req.imap_host,
            imap_port=req.imap_port,
            use_tls=req.use_tls,
            provider_preset=req.provider_preset,
        )
        if not res.get("ok", False):
            raise HTTPException(status_code=400, detail=res.get("error", "Failed to connect to mailbox."))
        return res

    @router.get("/status")
    async def get_status() -> dict[str, Any]:
        """Return active Mail MCP connection status, address, and unread counts."""
        return mail_session.get_status()

    @router.post("/disconnect")
    async def disconnect() -> dict[str, Any]:
        """Disconnect Mail MCP and reset session state."""
        return mail_session.disconnect()

    @router.post("/generate-report")
    async def generate_report(req: GenerateReportRequest) -> dict[str, Any]:
        """Compile an evidence-grounded formal notice with real scan findings."""
        user_addr = req.user_email or mail_session.email_address
        return build_accurate_report_content(
            domain=req.domain,
            platform_name=req.platform_name,
            policy_risk=req.policy_risk,
            risk_level=req.risk_level,
            breach_found=req.breach_found,
            breach_names=req.breach_names,
            breach_year=req.breach_year,
            breach_tags=req.breach_tags,
            breach_records=req.breach_records,
            user_email=user_addr,
            sourced_email=req.sourced_email,
        )

    @router.post("/send")
    async def send_report(req: SendReportRequest) -> dict[str, Any]:
        """Dispatch a formal report and track it in active agent conversation thread."""
        return await mail_session.send_report(
            domain=req.domain,
            platform_name=req.platform_name,
            recipient=req.recipient,
            subject=req.subject,
            body=req.body,
            metadata=req.metadata,
        )

    @router.get("/inbox")
    async def check_inbox() -> dict[str, Any]:
        """Poll incoming messages from Guerrilla Mail and update threads."""
        return await mail_session.check_inbox()

    @router.get("/threads")
    async def get_threads() -> dict[str, Any]:
        """Return all active conversation threads and message logs."""
        return {"threads": mail_session.threads}

    @router.post("/simulate-reply")
    async def simulate_reply(req: SimulateReplyRequest) -> dict[str, Any]:
        """Demo simulation: inject corporate DPO response into thread for verification."""
        return mail_session.simulate_reply(domain=req.domain, thread_id=req.thread_id)

    @router.get("/tools")
    async def get_mcp_tools() -> dict[str, Any]:
        """Expose standard Model Context Protocol (MCP) tool definitions."""
        return {
            "tools": [
                {
                    "name": "mail_setup_guerrilla",
                    "description": "Provisions a live Guerrilla Mail temporary inbox for autonomous agent mail handling.",
                    "parameters": {"type": "object", "properties": {}},
                },
                {
                    "name": "mail_setup_real",
                    "description": "Connects user real mailbox (IMAP + SMTP) with credential verification for autonomous agent mail handling.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "email": {"type": "string"},
                            "password": {"type": "string"},
                            "smtp_host": {"type": "string"},
                            "smtp_port": {"type": "integer"},
                            "imap_host": {"type": "string"},
                            "imap_port": {"type": "integer"},
                            "provider_preset": {"type": "string"},
                        },
                        "required": ["email", "password"],
                    },
                },
                {
                    "name": "mail_get_status",
                    "description": "Checks the current mail connection status and unread count.",
                    "parameters": {"type": "object", "properties": {}},
                },
                {
                    "name": "mail_send_report",
                    "description": "Sends a formal privacy erasure report to a target company on behalf of the user.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "domain": {"type": "string"},
                            "platform_name": {"type": "string"},
                            "recipient": {"type": "string"},
                            "subject": {"type": "string"},
                            "body": {"type": "string"},
                        },
                        "required": ["domain", "recipient", "subject", "body"],
                    },
                },
                {
                    "name": "mail_check_inbox",
                    "description": "Polls for incoming emails and analyzes responses with the agent.",
                    "parameters": {"type": "object", "properties": {}},
                },
                {
                    "name": "mail_simulate_reply",
                    "description": "Simulates a realistic corporate DPO reply for hackathon demonstration.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "domain": {"type": "string"},
                            "thread_id": {"type": "string"},
                        },
                    },
                },
            ]
        }

    return router
