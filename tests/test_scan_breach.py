"""Integration tests for /scan's breach wiring and concurrent lookups."""

import threading
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.exposure import BreachReport
from app.fetcher import FetchResult
from app.main import app

POLICY_HTML = (
    "<html><body><h1>Privacy Policy</h1><p>"
    + ("We collect only what is necessary. " * 30)
    + "</p></body></html>"
)
RESOLVED_HTML = (
    "<html><body><nav>NAVIGATION</nav><main><h1>Privacy Policy</h1><p>"
    + ("We collect only what is necessary. " * 30)
    + "</p></main><footer>FOOTER</footer></body></html>"
)
CLOAKED_HTML = POLICY_HTML.replace(
    "</body>", '<div style="display:none">HIDDEN-PAYLOAD</div></body>'
)
MEDIUM = {"clause": "We share data with trusted partners.", "risk_level": "MEDIUM"}
SAFE = {"clause": "We never sell your information.", "risk_level": "SAFE"}


def fetched(body, url="https://acme.com/privacy", *, method="httpx"):
    return FetchResult(
        html=body,
        method=method,
        status_code=200,
        final_url=url,
    )


@pytest.fixture
def client():
    with TestClient(app, base_url="http://localhost") as test_client:
        yield test_client


def make_report(found: bool, **overrides) -> BreachReport:
    if not found:
        return BreachReport()
    values = {
        "found": True,
        "count": 1,
        "names": ("Adobe",),
        "tags": ("Emails", "Passwords"),
        "latest_year": "2013",
        "exposed_records": 100,
        "checksum": "a" * 64,
    }
    values.update(overrides)
    return BreachReport(**values)


def scan(client, url, *, breach, analysis=MEDIUM, body=POLICY_HTML):
    with patch(
        "app.main.fetch_document",
        new=AsyncMock(return_value=fetched(body, url)),
    ), patch(
        "app.main.resolve_policy_url", new=AsyncMock(return_value=url)
    ), patch(
        "app.main.lookup_breaches", return_value=make_report(breach)
    ) as breach_mock, patch("app.main.analyze_policy", return_value=analysis):
        response = client.post("/scan", json={"url": url})
    return response, breach_mock


def test_scan_passes_normalized_domain_and_returns_breach_found(client):
    response, breach_mock = scan(
        client, "https://www.acme.com/privacy", breach=True
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["breach_found"] is True
    assert payload["breach_count"] == 1
    assert payload["breach_names"] == ["Adobe"]
    assert payload["breach_tags"] == "Emails, Passwords"
    assert payload["breach_year"] == "2013"
    assert payload["breach_records"] == 100
    assert payload["breach_checksum"] == "a" * 64
    breach_mock.assert_called_once_with("acme.com")


def test_scan_returns_false_when_no_breach(client):
    response, breach_mock = scan(client, "https://acme.com/privacy", breach=False)
    assert response.status_code == 200
    assert response.json()["breach_found"] is False
    breach_mock.assert_called_once_with("acme.com")


def test_restricted_entity_checks_breaches_but_skips_llm(client):
    with patch(
        "app.main.fetch_document",
        new=AsyncMock(
            return_value=fetched(POLICY_HTML, "https://agency.gov/privacy")
        ),
    ), patch(
        "app.main.resolve_policy_url",
        new=AsyncMock(return_value="https://agency.gov/privacy"),
    ), patch(
        "app.main.lookup_breaches", return_value=make_report(False)
    ) as breach_mock, patch("app.main.analyze_policy") as analyze_mock:
        response = client.post("/scan", json={"url": "https://agency.gov/privacy"})

    assert response.status_code == 200
    assert analyze_mock.call_count == 0
    breach_mock.assert_called_once_with("agency.gov")
    payload = response.json()
    assert payload["risk_level"] == "NONE"
    assert payload["draft_request_url"] == ""


def test_breach_lookup_and_llm_run_concurrently(client):
    barrier = threading.Barrier(2, timeout=5)

    def breach_side(domain):
        barrier.wait()
        return make_report(True)

    def llm_side(text):
        barrier.wait()
        return dict(MEDIUM)

    with patch(
        "app.main.fetch_document",
        new=AsyncMock(return_value=fetched(POLICY_HTML)),
    ), patch(
        "app.main.resolve_policy_url",
        new=AsyncMock(return_value="https://acme.com/privacy"),
    ), patch(
        "app.main.lookup_breaches", side_effect=breach_side
    ), patch("app.main.analyze_policy", side_effect=llm_side):
        response = client.post("/scan", json={"url": "https://acme.com/privacy"})

    assert response.status_code == 200
    assert response.json()["breach_found"] is True


def test_safe_clause_with_breach_does_not_draft(client):
    response, _ = scan(
        client, "https://acme.com/privacy", breach=True, analysis=SAFE
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["risk_level"] == "SAFE"
    assert payload["draft_request_url"] == ""


def test_cloaked_page_uses_llm_clause_without_suffix(client):
    response, _ = scan(
        client,
        "https://acme.com/privacy",
        breach=False,
        analysis=MEDIUM,
        body=CLOAKED_HTML,
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "sanitized"
    assert payload["policy_risk"] == MEDIUM["clause"]
    assert "Note: Hidden DOM elements" not in payload["policy_risk"]


def test_scan_exposes_full_breach_metadata(client):
    report = make_report(
        True,
        count=2,
        names=("Adobe", "Dropbox"),
        tags=("Emails", "Passwords", "Usernames"),
        latest_year="2013",
        exposed_records=220_403_035,
        checksum="b" * 64,
    )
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
        response = client.post("/scan", json={"url": "https://www.acme.com/privacy"})

    assert response.status_code == 200
    payload = response.json()
    assert payload["breach_count"] == 2
    assert payload["breach_names"] == ["Adobe", "Dropbox"]
    assert payload["breach_tags"] == "Emails, Passwords, Usernames"
    assert payload["breach_year"] == "2013"
    assert payload["breach_records"] == 220_403_035
    assert payload["breach_checksum"] == "b" * 64


def test_scan_reports_resolved_policy_url_and_fetch_method(client):
    original = fetched(POLICY_HTML, "https://acme.com/")
    resolved = fetched(
        RESOLVED_HTML,
        "https://acme.com/privacy-policy",
        method="curl_cffi",
    )

    with patch(
        "app.main.fetch_document", new=AsyncMock(side_effect=[original, resolved])
    ) as fetch_mock, patch(
        "app.main.resolve_policy_url",
        new=AsyncMock(return_value="https://acme.com/privacy-policy"),
    ), patch(
        "app.main.lookup_breaches", return_value=make_report(False)
    ), patch(
        "app.main.analyze_policy", return_value=MEDIUM
    ) as analyze_mock:
        response = client.post("/scan", json={"url": "https://acme.com/"})

    assert response.status_code == 200
    payload = response.json()
    assert payload["policy_url"] == "https://acme.com/privacy-policy"
    assert payload["fetch_method"] == "curl_cffi"

    assert [call.args for call in fetch_mock.await_args_list] == [
        ("https://acme.com/",),
        ("https://acme.com/privacy-policy",),
    ]
    analyzed_text = analyze_mock.call_args.args[0]
    assert "We collect only what is necessary." in analyzed_text
    assert "NAVIGATION" not in analyzed_text
    assert "FOOTER" not in analyzed_text


def test_failed_resolved_fetch_keeps_original_document(client):
    original = fetched(POLICY_HTML, "https://acme.com/")

    with patch(
        "app.main.fetch_document", new=AsyncMock(side_effect=[original, None])
    ), patch(
        "app.main.resolve_policy_url",
        new=AsyncMock(return_value="https://acme.com/privacy-policy"),
    ), patch(
        "app.main.lookup_breaches", return_value=make_report(False)
    ), patch("app.main.analyze_policy", return_value=MEDIUM):
        response = client.post("/scan", json={"url": "https://acme.com/"})

    assert response.status_code == 200
    payload = response.json()
    assert payload["policy_url"] == "https://acme.com/"
    assert payload["fetch_method"] == "httpx"
