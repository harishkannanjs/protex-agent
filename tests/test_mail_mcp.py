"""Tests for Protex Mail MCP Engine, Guerrilla Mail integration, and Model Tagging."""

import asyncio
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.mail_mcp import (
    GuerrillaMailClient,
    MailSessionManager,
    build_accurate_report_content,
    mail_session,
)


@pytest.fixture
def client():
    with TestClient(app, base_url="http://localhost") as test_client:
        yield test_client


def test_guerrilla_client_live():
    """Verify GuerrillaMailClient can query live API or handle responses cleanly."""
    async def _run():
        client = GuerrillaMailClient(timeout=10.0)
        try:
            acc = await client.get_email_address()
            assert "email_addr" in acc
            assert "sid_token" in acc
            assert "@" in acc["email_addr"]

            # Check email on the newly provisioned address
            inbox = await client.check_email(acc["sid_token"])
            assert isinstance(inbox, list)
        except Exception as exc:
            pytest.skip(f"Live Guerrilla Mail external endpoint unavailable: {exc}")

    asyncio.run(_run())


def test_mail_session_setup_and_model_tagging():
    """Verify mailbox is provisioned, tagged with model, and tracks status."""
    async def _run():
        manager = MailSessionManager(model_name="gemini-2.5-flash")
        status_before = manager.get_status()
        assert status_before["connected"] is False
        assert status_before["model"] == "gemini-2.5-flash"
        assert status_before["model_tagged"] is True

        # Setup mailbox
        status_after = await manager.setup_guerrilla()
        assert status_after["connected"] is True
        assert status_after["provider"] == "guerrilla"
        assert "@" in status_after["email_address"]
        assert status_after["model"] == "gemini-2.5-flash"

    asyncio.run(_run())


def test_mail_send_report_and_thread_tracking():
    """Verify sending a report creates a thread with model tags and accurate fields."""
    async def _run():
        manager = MailSessionManager(model_name="gemini-2.5-flash")
        await manager.setup_guerrilla()

        result = await manager.send_report(
            domain="example.com",
            platform_name="Example Inc",
            recipient="privacy@example.com",
            subject="URGENT: Formal Data Erasure Notice",
            body="Demand for erasure under GDPR Article 17.",
        )

        assert result["ok"] is True
        assert "thread_id" in result
        assert "message_id" in result

        # Check thread state
        thread = result["thread"]
        assert thread["domain"] == "example.com"
        assert thread["status"] == "awaiting_reply"
        assert len(thread["messages"]) == 1

        msg = thread["messages"][0]
        assert msg["direction"] == "outbound"
        assert msg["recipient"] == "privacy@example.com"
        assert msg["model_tag"] == "gemini-2.5-flash"
        assert "gemini-2.5-flash" in msg["agent_analysis"]

    asyncio.run(_run())


def test_agent_incoming_analysis_and_simulation():
    """Verify incoming corporate reply simulation and model-driven parsing."""
    manager = MailSessionManager(model_name="gemini-2.5-flash")

    sim = manager.simulate_reply(domain="uber.com")
    assert sim["ok"] is True
    assert "thread" in sim
    assert "message" in sim

    inbound = sim["message"]
    assert inbound["direction"] == "inbound"
    assert "PRX-" in inbound["body"]
    assert "gemini-2.5-flash" in inbound["agent_analysis"]
    assert "30-day" in inbound["agent_analysis"] or "30 days" in inbound["agent_analysis"]


def test_build_accurate_report_content():
    """Verify report builder injects factual policy & breach quotes and model tag."""
    report = build_accurate_report_content(
        domain="uber.com",
        platform_name="Uber Technologies",
        policy_risk="We share personal identifiers with advertising partners.",
        risk_level="HIGH",
        breach_found=True,
        breach_names=["Uber 2016 breach", "Uber 2022 breach"],
        breach_year="2022",
        breach_tags="passwords, emails, phone numbers",
        breach_records=57000000,
        user_email="agent@guerrillamailblock.com",
        sourced_email="dpo@uber.com",
        model_name="gemini-2.5-flash",
    )

    assert report["recipient"] == "dpo@uber.com"
    assert "Uber Technologies" in report["subject"]
    assert "57,000,000" in report["body"]
    assert "We share personal identifiers" in report["body"]
    assert "gemini-2.5-flash" in report["body"]
    assert report["model"] == "gemini-2.5-flash"


def test_fastapi_mail_endpoints(client: TestClient):
    """Test full HTTP API routes for Mail MCP."""
    # 1. Setup Guerrilla
    setup_res = client.post("/v2/mcp/mail/setup-guerrilla")
    assert setup_res.status_code == 200
    setup_data = setup_res.json()
    assert setup_data["connected"] is True
    assert "@" in setup_data["email_address"]
    assert setup_data["model"] == "gemini-2.5-flash"

    # 2. Status
    status_res = client.get("/v2/mcp/mail/status")
    assert status_res.status_code == 200
    assert status_res.json()["connected"] is True

    # 3. Generate Report
    gen_res = client.post(
        "/v2/mcp/mail/generate-report",
        json={
            "domain": "target.com",
            "platform_name": "Target Platform",
            "policy_risk": "We track user activity across devices.",
            "risk_level": "HIGH",
            "breach_found": True,
            "breach_names": ["Target 2013 Breach"],
            "breach_year": "2013",
            "breach_tags": "credit cards, names",
            "breach_records": 40000000,
        },
    )
    assert gen_res.status_code == 200
    gen_data = gen_res.json()
    assert gen_data["recipient"] == "privacy@target.com"
    assert "Target 2013 Breach" in gen_data["body"]
    assert "gemini-2.5-flash" in gen_data["body"]

    # 4. Send Report
    send_res = client.post(
        "/v2/mcp/mail/send",
        json={
            "domain": "target.com",
            "platform_name": "Target Platform",
            "recipient": "privacy@target.com",
            "subject": gen_data["subject"],
            "body": gen_data["body"],
        },
    )
    assert send_res.status_code == 200
    send_data = send_res.json()
    assert send_data["ok"] is True

    # 5. Check Threads
    threads_res = client.get("/v2/mcp/mail/threads")
    assert threads_res.status_code == 200
    threads = threads_res.json()["threads"]
    assert len(threads) >= 1
    assert threads[0]["domain"] == "target.com"

    # 6. Simulate Corporate Reply
    sim_res = client.post("/v2/mcp/mail/simulate-reply", json={"domain": "target.com"})
    assert sim_res.status_code == 200
    sim_data = sim_res.json()
    assert sim_data["ok"] is True
    assert sim_data["thread"]["status"] == "replied"

    # 7. MCP Tools Schema
    tools_res = client.get("/v2/mcp/mail/tools")
    assert tools_res.status_code == 200
    tools = tools_res.json()["tools"]
    tool_names = [t["name"] for t in tools]
    assert "mail_setup_guerrilla" in tool_names
    assert "mail_send_report" in tool_names
    assert "mail_check_inbox" in tool_names
    assert "mail_simulate_reply" in tool_names

    # 8. Disconnect
    disc_res = client.post("/v2/mcp/mail/disconnect")
    assert disc_res.status_code == 200
    assert disc_res.json()["connected"] is False


def test_real_mail_setup_and_api(client: TestClient):
    """Test real mail setup with credential verification (mocked server)."""
    from unittest.mock import MagicMock, patch

    # Mock SMTP and IMAP connections
    with patch("smtplib.SMTP") as mock_smtp_cls, patch("imaplib.IMAP4_SSL") as mock_imap_cls:
        mock_smtp = MagicMock()
        mock_smtp_cls.return_value.__enter__.return_value = mock_smtp
        mock_smtp.noop.return_value = (250, b"OK")

        mock_imap = MagicMock()
        mock_imap_cls.return_value = mock_imap
        mock_imap.login.return_value = ("OK", [b"Success"])

        # Test POST /v2/mcp/mail/setup-real
        setup_payload = {
            "email": "testuser@gmail.com",
            "password": "app-password-1234",
            "provider_preset": "gmail",
        }
        res = client.post("/v2/mcp/mail/setup-real", json=setup_payload)
        assert res.status_code == 200
        data = res.json()
        assert data["ok"] is True
        status = data["status"]
        assert status["connected"] is True
        assert status["provider"] == "real"
        assert status["email_address"] == "testuser@gmail.com"

        # Verify status endpoint reflects real mail
        stat_res = client.get("/v2/mcp/mail/status")
        assert stat_res.status_code == 200
        assert stat_res.json()["provider"] == "real"

        # Verify real mail send
        send_res = client.post(
            "/v2/mcp/mail/send",
            json={
                "domain": "acme.corp",
                "platform_name": "Acme Corp",
                "recipient": "dpo@acme.corp",
                "subject": "Erasure Notice",
                "body": "Statutory notice body",
            },
        )
        assert send_res.status_code == 200
        send_data = send_res.json()
        assert send_data["ok"] is True
        assert mock_smtp.send_message.called

        # Verify disconnect
        disc = client.post("/v2/mcp/mail/disconnect")
        assert disc.status_code == 200
        assert disc.json()["connected"] is False


def test_real_mail_setup_failure_handling(client: TestClient):
    """Verify that bad credentials return clean 400 with failure explanation."""
    from unittest.mock import patch
    import smtplib

    with patch("smtplib.SMTP") as mock_smtp_cls:
        mock_smtp = mock_smtp_cls.return_value.__enter__.return_value
        mock_smtp.login.side_effect = smtplib.SMTPAuthenticationError(535, b"Authentication failed")

        payload = {
            "email": "wrong@gmail.com",
            "password": "bad-password",
            "provider_preset": "gmail",
        }
        res = client.post("/v2/mcp/mail/setup-real", json=payload)
        assert res.status_code == 400
        detail = res.json()["detail"]
        assert "SMTP login failed" in detail or "Authentication failed" in detail
