"""Unit tests for the XposedOrNot adapter: guard, cache, timeout, failures."""

import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from xposedornot import NotFoundError

from app import config, exposure


@pytest.fixture(autouse=True)
def clear_breach_cache(monkeypatch):
    exposure.clear_cache()
    monkeypatch.setattr(exposure, "_CACHE_TTL_SECONDS", 60.0)
    yield
    exposure.clear_cache()


class FakeClient:
    def __init__(self, result=None, error=None):
        self.result = [] if result is None else result
        self.error = error
        self.calls = []

    def get_breaches(self, domain=None):
        self.calls.append(domain)
        if self.error is not None:
            raise self.error
        return self.result


def make_breach(name, date, exposed_data, exposed_records):
    return SimpleNamespace(
        breach_id=name,
        breached_date=date,
        exposed_data=exposed_data,
        exposed_records=exposed_records,
    )


def test_returns_true_when_breaches_exist():
    fake = FakeClient(result=[object()])
    with patch.object(exposure, "xon", fake):
        assert exposure.check_breaches("acme.com") is True
    assert fake.calls == ["acme.com"]


def test_returns_false_when_breaches_are_empty():
    fake = FakeClient(result=[])
    with patch.object(exposure, "xon", fake):
        assert exposure.check_breaches("acme.com") is False
    assert fake.calls == ["acme.com"]


def test_empty_or_whitespace_domain_short_circuits():
    fake = FakeClient(result=[object()])
    with patch.object(exposure, "xon", fake):
        assert exposure.check_breaches("") is False
        assert exposure.check_breaches("   ") is False
        assert exposure.check_breaches(None) is False  # type: ignore[arg-type]
    assert fake.calls == []


def test_domain_is_normalized_before_lookup():
    fake = FakeClient(result=[])
    with patch.object(exposure, "xon", fake):
        assert exposure.check_breaches("  WWW.Acme.COM.  ") is False
    assert fake.calls == ["acme.com"]


def test_api_error_degrades_to_false_and_logs(caplog):
    fake = FakeClient(error=RuntimeError("429 rate limited"))
    with patch.object(exposure, "xon", fake):
        with caplog.at_level("WARNING", logger="protex.exposure"):
            assert exposure.check_breaches("acme.com") is False
    assert "429 rate limited" in caplog.text


def test_cache_avoids_duplicate_lookups():
    fake = FakeClient(result=[object()])
    with patch.object(exposure, "xon", fake):
        assert exposure.check_breaches("acme.com") is True
        assert exposure.check_breaches("ACME.COM") is True
        assert exposure.check_breaches("www.acme.com") is True
    assert fake.calls == ["acme.com"]


def test_cache_expires_after_ttl(monkeypatch):
    monkeypatch.setattr(exposure, "_CACHE_TTL_SECONDS", 0.1)
    fake = FakeClient(result=[])
    with patch.object(exposure, "xon", fake):
        assert exposure.check_breaches("acme.com") is False
        time.sleep(0.15)
        assert exposure.check_breaches("acme.com") is False
    assert fake.calls == ["acme.com", "acme.com"]


def test_errors_are_not_cached():
    fake = FakeClient(error=RuntimeError("rate limit"))
    with patch.object(exposure, "xon", fake):
        assert exposure.check_breaches("acme.com") is False
        fake.error = None
        fake.result = [object()]
        assert exposure.check_breaches("acme.com") is True
    assert fake.calls == ["acme.com", "acme.com"]


def test_cache_is_bounded(monkeypatch):
    monkeypatch.setattr(exposure, "_CACHE_MAX_ENTRIES", 2)
    fake = FakeClient(result=[])
    with patch.object(exposure, "xon", fake):
        for domain in ("a.com", "b.com", "c.com"):
            assert exposure.check_breaches(domain) is False
    assert len(exposure._breach_cache) == 2


def test_lookup_breaches_builds_evidence_report():
    fake = FakeClient(
        result=[
            make_breach(
                "Adobe",
                "2013-10-01T00:00:00+00:00",
                ["Emails", "Passwords"],
                152_403_035,
            ),
            make_breach(
                "Dropbox",
                "2012-07-01T00:00:00+00:00",
                ["Emails"],
                68_000_000,
            ),
        ]
    )
    with patch.object(exposure, "xon", fake):
        report = exposure.lookup_breaches("www.acme.com")

    assert report.found is True
    assert report.count == 2
    assert report.names == ("Adobe", "Dropbox")
    assert report.tags == ("Emails", "Passwords")
    assert report.latest_year == "2013"
    assert report.exposed_records == 220_403_035
    assert len(report.checksum) == 64
    assert fake.calls == ["acme.com"]


def test_lookup_breaches_empty_result_is_checksummed():
    fake = FakeClient(result=[])
    with patch.object(exposure, "xon", fake):
        report = exposure.lookup_breaches("acme.com")

    assert report.found is False
    assert report.count == 0
    assert report.names == ()
    assert report.tags == ()
    assert report.latest_year == ""
    assert report.exposed_records == 0
    assert len(report.checksum) == 64


def test_lookup_breaches_error_returns_empty_report_and_is_not_cached():
    fake = FakeClient(error=RuntimeError("429 rate limited"))
    with patch.object(exposure, "xon", fake):
        report = exposure.lookup_breaches("acme.com")

    assert report == exposure.BreachReport(error=True)
    assert report.checksum == ""
    assert exposure._breach_cache == {}
    assert fake.calls == ["acme.com"]


def test_sdk_null_breach_payload_is_clean_and_cached():
    # xposedornot 1.1.0 iterates exposedBreaches without a None guard; the
    # live API returns null for a clean domain, which surfaces as TypeError.
    fake = FakeClient(error=TypeError("'NoneType' object is not iterable"))
    with patch.object(exposure, "xon", fake):
        report = exposure.lookup_breaches("acme.com")
        assert exposure.check_breaches("acme.com") is False

    assert report.found is False
    assert report.count == 0
    assert len(report.checksum) == 64
    assert "acme.com" in exposure._breach_cache
    assert fake.calls == ["acme.com"]


def test_sdk_not_found_is_clean_and_cached():
    fake = FakeClient(error=NotFoundError("Resource not found"))
    with patch.object(exposure, "xon", fake):
        report = exposure.lookup_breaches("acme.com")

    assert report.found is False
    assert len(report.checksum) == 64
    assert "acme.com" in exposure._breach_cache
    assert fake.calls == ["acme.com"]


def test_lookup_breaches_caches_the_full_report():
    fake = FakeClient(
        result=[
            make_breach("Adobe", "2013-10-01T00:00:00+00:00", ["Emails"], 100)
        ]
    )
    with patch.object(exposure, "xon", fake):
        first = exposure.lookup_breaches("acme.com")
        second = exposure.lookup_breaches("ACME.COM")

    assert first == second
    assert fake.calls == ["acme.com"]


def test_checksum_is_order_independent():
    first_fake = FakeClient(
        result=[
            make_breach("Adobe", "2013-10-01T00:00:00+00:00", ["Emails"], 100),
            make_breach("Dropbox", "2012-07-01T00:00:00+00:00", ["Passwords"], 200),
        ]
    )
    with patch.object(exposure, "xon", first_fake):
        first = exposure.lookup_breaches("acme.com")

    exposure.clear_cache()
    second_fake = FakeClient(
        result=[
            make_breach("Dropbox", "2012-07-01T00:00:00+00:00", ["Passwords"], 200),
            make_breach("Adobe", "2013-10-01T00:00:00+00:00", ["Emails"], 100),
        ]
    )
    with patch.object(exposure, "xon", second_fake):
        second = exposure.lookup_breaches("acme.com")

    assert first.checksum == second.checksum
    assert first.count == second.count == 2


def test_checksum_changes_with_domain():
    fake = FakeClient(
        result=[
            make_breach("Adobe", "2013-10-01T00:00:00+00:00", ["Emails"], 100)
        ]
    )
    with patch.object(exposure, "xon", fake):
        first = exposure.lookup_breaches("acme.com")

    exposure.clear_cache()
    with patch.object(exposure, "xon", fake):
        second = exposure.lookup_breaches("other.com")

    assert first.checksum != second.checksum


def test_report_lists_are_bounded(monkeypatch):
    monkeypatch.setattr(exposure, "_MAX_REPORT_NAMES", 2)
    monkeypatch.setattr(exposure, "_MAX_REPORT_TAGS", 2)
    fake = FakeClient(
        result=[
            make_breach("A", "2020-01-01", ["Email", "Password", "Phone"], 1),
            make_breach("B", "2021-01-01", ["Email"], 2),
            make_breach("C", "2022-01-01", ["Address"], 3),
        ]
    )
    with patch.object(exposure, "xon", fake):
        report = exposure.lookup_breaches("acme.com")

    assert report.count == 3
    assert report.names == ("A", "B")
    assert report.tags == ("Email", "Password")


def test_client_uses_configured_timeout():
    assert exposure.xon._timeout == pytest.approx(
        max(0.1, config.BREACH_LOOKUP_TIMEOUT)
    )
