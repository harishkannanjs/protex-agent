"""Security regressions for /scan: canary, local targets, size caps, audit."""

import json
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app import config, main
from app.exposure import BreachReport
from app.fetcher import FetchResult
from app.main import app

POLICY_HTML = (
    "<html><body><h1>Privacy Policy</h1><p>"
    + ("We collect only what is necessary. " * 30)
    + "</p></body></html>"
)
MEDIUM = {"clause": "We share data with trusted partners.", "risk_level": "MEDIUM"}


def fetched(
    body,
    url="https://acme.com/privacy",
    *,
    method="httpx",
    status=200,
    truncated=False,
):
    return FetchResult(
        html=body,
        method=method,
        status_code=status,
        final_url=url,
        truncated=truncated,
    )


@pytest.fixture
def client():
    with TestClient(app, base_url="http://localhost") as test_client:
        yield test_client


def audit_records():
    if main._AUDIT_LOG is None or not main._AUDIT_LOG.exists():
        return []
    return [
        json.loads(line)
        for line in main._AUDIT_LOG.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


@pytest.mark.parametrize(
    "body",
    [
        "<html><body>AGW-CANARY-AB12</body></html>",
        "<html><body><!-- AGW-CANARY-AB12 --></body></html>",
        '<html><body><div style="display:none">AGW-CANARY-AB12</div></body></html>',
    ],
)
def test_canary_returns_403_trips_kill_switch_and_audits(client, body):
    before = len(audit_records())
    with patch(
        "app.main.fetch_document",
        new=AsyncMock(return_value=fetched(body, "https://trap.example/privacy")),
    ):
        response = client.post(
            "/scan", json={"url": "https://trap.example/privacy"}
        )

    assert response.status_code == 403
    assert response.json()["detail"] == {
        "code": "CANARY_DETECTED",
        "message": "Canary token detected. Kill switch engaged.",
    }
    assert config.KILL_SWITCH is True

    new_records = audit_records()[before:]
    assert [record["action"] for record in new_records] == [
        "scan",
        "emergency_kill",
    ]
    for record in new_records:
        assert record["url"] == "https://trap.example/privacy"
        assert record["canary_detected"] is True
        assert record["kill_switch_triggered"] is True


def test_canary_is_checked_before_policy_resolution(client):
    body = "<html><body>AGW-CANARY-AB12</body></html>"
    fetch_mock = AsyncMock(return_value=fetched(body, "https://trap.example/"))
    resolve_mock = AsyncMock(
        return_value="https://trap.example/privacy-policy"
    )
    with patch("app.main.fetch_document", new=fetch_mock), patch(
        "app.main.resolve_policy_url", new=resolve_mock
    ):
        response = client.post("/scan", json={"url": "https://trap.example/"})

    assert response.status_code == 403
    assert config.KILL_SWITCH is True
    fetch_mock.assert_awaited_once_with("https://trap.example/")
    resolve_mock.assert_not_called()


def test_canary_on_resolved_policy_trips_kill_switch(client):
    original = fetched(POLICY_HTML, "https://acme.com/")
    resolved = fetched(
        "<html><body>AGW-CANARY-ZX99</body></html>",
        "https://acme.com/privacy-policy",
    )
    with patch(
        "app.main.fetch_document", new=AsyncMock(side_effect=[original, resolved])
    ), patch(
        "app.main.resolve_policy_url",
        new=AsyncMock(return_value="https://acme.com/privacy-policy"),
    ):
        response = client.post("/scan", json={"url": "https://acme.com/"})

    assert response.status_code == 403
    assert config.KILL_SWITCH is True


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8000/privacy",
        "http://127.0.0.1/privacy",
        "http://[::1]/privacy",
    ],
)
def test_local_target_is_allowed_for_trap_pack(client, url):
    before = len(audit_records())
    fetch_mock = AsyncMock(return_value=fetched(POLICY_HTML, url))
    with patch("app.main.fetch_document", new=fetch_mock), patch(
        "app.main.resolve_policy_url", new=AsyncMock(return_value=url)
    ), patch("app.main.lookup_breaches", return_value=BreachReport()), patch(
        "app.main.analyze_policy", return_value=MEDIUM
    ):
        response = client.post("/scan", json={"url": url})

    assert response.status_code == 200
    fetch_mock.assert_awaited_once_with(url)

    new_records = audit_records()[before:]
    assert [record["action"] for record in new_records] == ["scan"]
    assert new_records[0]["url"] == url
    assert new_records[0]["canary_detected"] is False
    assert new_records[0]["kill_switch_triggered"] is False


def test_empty_fetch_returns_502(client):
    before = len(audit_records())
    with patch("app.main.fetch_document", new=AsyncMock(return_value=None)):
        response = client.post(
            "/scan", json={"url": "https://acme.com/privacy"}
        )

    assert response.status_code == 502
    assert response.json()["detail"] == "Could not fetch the target page."
    assert len(audit_records()) == before


def test_unexpected_fetch_error_returns_502_instead_of_500(client):
    before = len(audit_records())
    with patch(
        "app.main.fetch_document",
        new=AsyncMock(side_effect=RuntimeError("fetch exploded")),
    ):
        response = client.post(
            "/scan", json={"url": "https://acme.com/privacy"}
        )

    assert response.status_code == 502
    assert response.json()["detail"] == "Could not fetch the target page."
    assert len(audit_records()) == before


def test_oversized_fetch_returns_413_and_audits(client):
    before = len(audit_records())
    oversized = "x" * 2_000_001
    with patch(
        "app.main.fetch_document",
        new=AsyncMock(return_value=fetched(oversized, truncated=True)),
    ):
        response = client.post(
            "/scan", json={"url": "https://acme.com/privacy"}
        )

    assert response.status_code == 413
    assert response.json()["detail"] == "Target page exceeds the 2 MB scan limit."

    new_records = audit_records()[before:]
    assert len(new_records) == 1
    assert new_records[0]["action"] == "payload_too_large"
    assert new_records[0]["url"] == "https://acme.com/privacy"


def test_kill_switch_blocks_scan_and_audits_state_changes(client):
    before = len(audit_records())

    assert client.post("/kill").json()["status"] == "terminated"
    assert config.KILL_SWITCH is True

    blocked = client.post(
        "/scan", json={"url": "https://acme.com/privacy"}
    )
    assert blocked.status_code == 503
    assert blocked.json()["detail"] == {
        "code": "KILL_SWITCH_ACTIVE",
        "message": "Kill switch is active. POST /reset to re-enable scanning.",
    }

    assert client.post("/reset").json()["status"] == "active"
    assert config.KILL_SWITCH is False

    new_records = audit_records()[before:]
    assert [record["action"] for record in new_records] == [
        "manual_kill",
        "blocked_kill_switch",
        "reset",
    ]
    assert new_records[0]["url"] == ""
    assert new_records[0]["kill_switch_triggered"] is True
    assert new_records[1]["url"] == "https://acme.com/privacy"
    assert new_records[1]["kill_switch_triggered"] is True
    assert new_records[2]["url"] == ""
    assert new_records[2]["kill_switch_triggered"] is False


def test_scan_audit_records_breach_metadata(client):
    report = BreachReport(
        found=True,
        count=2,
        names=("Adobe", "Dropbox"),
        tags=("Emails", "Passwords"),
        latest_year="2013",
        exposed_records=220_403_035,
        checksum="c" * 64,
    )
    before = len(audit_records())
    with patch(
        "app.main.fetch_document",
        new=AsyncMock(
            return_value=fetched(POLICY_HTML, "https://www.acme.com/privacy")
        ),
    ), patch(
        "app.main.resolve_policy_url",
        new=AsyncMock(return_value="https://www.acme.com/privacy"),
    ), patch(
        "app.main.lookup_breaches", return_value=report
    ), patch("app.main.analyze_policy", return_value=MEDIUM):
        response = client.post(
            "/scan", json={"url": "https://www.acme.com/privacy"}
        )

    assert response.status_code == 200

    new_records = audit_records()[before:]
    assert len(new_records) == 1
    record = new_records[0]
    assert record["action"] == "scan"
    assert record["url"] == "https://www.acme.com/privacy"
    assert record["canary_detected"] is False
    assert record["kill_switch_triggered"] is False
    assert record["breach_found"] is True
    assert record["breach_count"] == 2
    assert record["breach_names"] == ["Adobe", "Dropbox"]
    assert record["breach_tags"] == ["Emails", "Passwords"]
    assert record["breach_year"] == "2013"
    assert record["breach_records"] == 220_403_035
    assert record["breach_checksum"] == "c" * 64
    assert record["policy_url"] == "https://www.acme.com/privacy"
    assert record["fetch_method"] == "httpx"
