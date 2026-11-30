"""Unit and integration tests for the /v2/exposure/audit personal data exposure engine."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.exposure_audit import (
    _resolve_card_brand,
    audit_financial_exposure,
    audit_username_footprint,
    execute_exposure_audit,
)
from app.main import app
from app.models import BreachExposureItem, ExposureAuditRequest


@pytest.fixture
def client():
    with TestClient(app, base_url="http://localhost") as test_client:
        yield test_client


def test_resolve_card_brand():
    assert _resolve_card_brand("411122")[0] == "Visa"
    assert _resolve_card_brand("520000")[0] == "Mastercard"
    assert _resolve_card_brand("340000")[0] == "American Express"
    assert _resolve_card_brand("601100")[0] == "Discover"
    assert _resolve_card_brand("")[0] == "Unknown"


def test_audit_financial_exposure_clean():
    res = audit_financial_exposure("411122", "1234", [])
    assert res is not None
    assert res.brand == "Visa"
    assert res.last4 == "1234"
    assert res.compromised_in_breaches is False
    assert res.compromised_breach_names == []


def test_audit_financial_exposure_compromised():
    breach = BreachExposureItem(
        breach="RetailBreach",
        data_classes=["Email", "Credit cards", "Passwords"],
    )
    res = audit_financial_exposure("411122", "1234", [breach])
    assert res is not None
    assert res.compromised_in_breaches is True
    assert "RetailBreach" in res.compromised_breach_names


def test_audit_clean_identity_returns_safe():
    req = ExposureAuditRequest(
        email="clean_user_test@example.com",
        username="clean_user_handle",
    )

    with patch("app.exposure_audit._xon_client.breach_analytics", side_effect=Exception("Not found")), \
         patch("app.exposure_audit._xon_client.check_email", return_value=SimpleNamespace(breaches=[])), \
         patch("app.exposure_audit.audit_username_footprint", new_callable=AsyncMock, return_value=[]), \
         patch("app.exposure_audit.audit_avatar_exposure", new_callable=AsyncMock, return_value=None):

        response = asyncio.run(execute_exposure_audit(req))
        assert response.safe is True
        assert response.verdict == "You are safe still now."
        assert response.overall_risk == "SAFE"
        assert response.total_breaches == 0
        assert len(response.agent_recommendations) > 0


def test_audit_breached_identity_returns_exposure():
    req = ExposureAuditRequest(
        email="breached_user@example.com",
        username="breached_dev",
        card_bin="411122",
        card_last4="4321",
    )

    fake_breach = SimpleNamespace(
        breach="MassiveDataDump",
        domain="datadump.com",
        xposed_date="2025",
        xposed_records=1_000_000,
        xposed_data="Passwords;Credit cards;Phone numbers",
        details="Compromised via unauthorized database extraction.",
        references="https://example.com/advisory",
        password_risk="plaintext",
        verified="Yes",
    )
    fake_analytics = SimpleNamespace(
        breaches_details=[fake_breach],
        pastes_count=2,
        breach_names=["MassiveDataDump"],
    )

    with patch("app.exposure_audit._xon_client.breach_analytics", return_value=fake_analytics), \
         patch("app.exposure_audit.audit_username_footprint", new_callable=AsyncMock, return_value=[]), \
         patch("app.exposure_audit.audit_avatar_exposure", new_callable=AsyncMock, return_value=None), \
         patch("app.exposure_audit._get_client", return_value=None):

        response = asyncio.run(execute_exposure_audit(req))
        assert response.safe is False
        assert response.overall_risk in ("HIGH", "CRITICAL")
        assert response.total_breaches == 1
        assert response.total_pastes == 2
        assert response.financial is not None
        assert response.financial.compromised_in_breaches is True
        assert "MassiveDataDump" in response.financial.compromised_breach_names
        assert len(response.agent_recommendations) > 0


def test_exposure_audit_api_endpoint(client):
    payload = {
        "name": "Alex Test",
        "email": "test_api@example.com",
        "username": "alextest",
        "card_bin": "411122",
        "card_last4": "9999",
    }

    with patch("app.exposure_audit._xon_client.breach_analytics", side_effect=Exception("Not found")), \
         patch("app.exposure_audit._xon_client.check_email", return_value=SimpleNamespace(breaches=[])), \
         patch("app.exposure_audit.audit_username_footprint", new_callable=AsyncMock, return_value=[]), \
         patch("app.exposure_audit.audit_avatar_exposure", new_callable=AsyncMock, return_value=None):

        res = client.post("/v2/exposure/audit", json=payload)
        assert res.status_code == 200
        data = res.json()
        assert data["safe"] is True
        assert data["verdict"] == "You are safe still now."
        assert data["overall_risk"] == "SAFE"


def test_audit_hourly_rotation_themes():
    req0 = ExposureAuditRequest(email="safe@example.com", hour_cycle=0)
    req1 = ExposureAuditRequest(email="safe@example.com", hour_cycle=1)
    req2 = ExposureAuditRequest(email="safe@example.com", hour_cycle=2)

    with patch("app.exposure_audit._xon_client.breach_analytics", side_effect=Exception("Not found")), \
         patch("app.exposure_audit._xon_client.check_email", return_value=SimpleNamespace(breaches=[])), \
         patch("app.exposure_audit.audit_username_footprint", new_callable=AsyncMock, return_value=[]), \
         patch("app.exposure_audit.audit_avatar_exposure", new_callable=AsyncMock, return_value=None):

        res0 = asyncio.run(execute_exposure_audit(req0))
        res1 = asyncio.run(execute_exposure_audit(req1))
        res2 = asyncio.run(execute_exposure_audit(req2))

        assert res0.hour_cycle == 0
        assert res1.hour_cycle == 1
        assert res2.hour_cycle == 2

        assert res0.cycle_theme != res1.cycle_theme
        assert res1.cycle_theme != res2.cycle_theme
        assert "Hour #1:" in res0.hourly_rotation_info
        assert "Hour #2:" in res1.hourly_rotation_info
        assert "Credentials" in res0.cycle_theme
        assert "Financial" in res1.cycle_theme


def test_audit_hourly_rotation_breach_prioritization():
    b_passwords = SimpleNamespace(
        breach="CredDump",
        domain="creddump.com",
        xposed_date="2024",
        xposed_records=1000,
        xposed_data="Passwords;Usernames",
        details="Compromised passwords",
        references="",
        password_risk="plaintext",
        verified="Yes",
    )
    b_financial = SimpleNamespace(
        breach="BankPortalLeak",
        domain="bankportal.com",
        xposed_date="2025",
        xposed_records=2000,
        xposed_data="Credit cards;Bank account numbers",
        details="Compromised cards",
        references="",
        password_risk="none",
        verified="Yes",
    )
    fake_analytics = SimpleNamespace(
        breaches_details=[b_passwords, b_financial],
        pastes_count=0,
        breach_names=["CredDump", "BankPortalLeak"],
    )

    req_cycle0 = ExposureAuditRequest(email="victim@example.com", hour_cycle=0)  # Theme: Credentials & Password Risks
    req_cycle1 = ExposureAuditRequest(email="victim@example.com", hour_cycle=1)  # Theme: Financial & Merchant Compromises

    with patch("app.exposure_audit._xon_client.breach_analytics", return_value=fake_analytics), \
         patch("app.exposure_audit.audit_username_footprint", new_callable=AsyncMock, return_value=[]), \
         patch("app.exposure_audit.audit_avatar_exposure", new_callable=AsyncMock, return_value=None), \
         patch("app.exposure_audit._get_client", return_value=None):

        res0 = asyncio.run(execute_exposure_audit(req_cycle0))
        res1 = asyncio.run(execute_exposure_audit(req_cycle1))

        # In Cycle 0 (Credentials theme), CredDump should be prioritized at top
        assert res0.breaches[0].breach == "CredDump"
        assert "Credentials" in res0.cycle_theme

        # In Cycle 1 (Financial theme), BankPortalLeak should be prioritized at top
        assert res1.breaches[0].breach == "BankPortalLeak"
        assert "Financial" in res1.cycle_theme
