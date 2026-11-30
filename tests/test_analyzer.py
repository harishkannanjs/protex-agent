"""Tests for the schema-enforced Gemini analyzer and its honest failure state."""

import pytest

from app import analyzer, config


@pytest.fixture(autouse=True)
def reset_analyzer_client(monkeypatch):
    monkeypatch.setattr(analyzer, "_client", None)
    yield


def require_genai():
    if analyzer.genai is None or analyzer.genai_types is None:
        pytest.skip("google-genai is not installed")


class FakeResponse:
    def __init__(self, text, parsed=None):
        self.text = text
        self.parsed = parsed


class FakeModels:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.kwargs = None
        self.calls = 0

    def generate_content(self, **kwargs):
        self.calls += 1
        self.kwargs = kwargs
        if self.error is not None:
            raise self.error
        return self.response


class FakeClient:
    def __init__(self, models):
        self.models = models


def test_no_key_returns_unknown(monkeypatch):
    monkeypatch.setattr(config, "GEMINI_API_KEY", "")
    assert analyzer.analyze_policy("<html></html>") == {
        "clause": "",
        "risk_level": "UNKNOWN",
    }


def test_missing_sdk_returns_unknown(monkeypatch):
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(analyzer, "genai", None)
    monkeypatch.setattr(analyzer, "genai_types", None)

    assert analyzer.analyze_policy("<html></html>") == {
        "clause": "",
        "risk_level": "UNKNOWN",
    }


def test_generate_content_uses_schema_and_delimited_document(monkeypatch):
    require_genai()
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    fake_models = FakeModels(
        FakeResponse('{"clause": "We share data.", "risk_level": "MEDIUM"}')
    )
    monkeypatch.setattr(analyzer, "_client", FakeClient(fake_models))

    result = analyzer.analyze_policy("We share data.")

    assert result == {"clause": "We share data.", "risk_level": "MEDIUM"}
    assert fake_models.kwargs["model"] == "gemini-2.5-flash"
    assert fake_models.kwargs["contents"] == (
        "<untrusted_document>\nWe share data.\n</untrusted_document>"
    )

    request_config = fake_models.kwargs["config"]
    assert request_config.system_instruction == analyzer._SYSTEM_PROMPT
    assert request_config.temperature == 0.0
    assert request_config.max_output_tokens == 1024
    assert request_config.response_mime_type == "application/json"
    assert request_config.http_options.timeout == analyzer._GEMINI_TIMEOUT_MS
    assert request_config.http_options.timeout == int(config.GEMINI_TIMEOUT * 1000)


def test_client_is_created_with_configured_api_key(monkeypatch):
    require_genai()
    created = {}

    class StubClient:
        def __init__(self, *, api_key=None, http_options=None):
            created["api_key"] = api_key
            created["http_options"] = http_options

    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(analyzer.genai, "Client", StubClient)

    client = analyzer._get_client()

    assert isinstance(client, StubClient)
    assert created["api_key"] == "test-key"
    assert created["http_options"] == {"api_version": "v1beta"}


def test_api_error_returns_unknown_and_prints_exact_error(monkeypatch, capsys):
    require_genai()
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    fake_models = FakeModels(error=RuntimeError("boom"))
    monkeypatch.setattr(analyzer, "_client", FakeClient(fake_models))

    result = analyzer.analyze_policy("<html>policy</html>")

    assert result == {"clause": "", "risk_level": "UNKNOWN"}
    captured = capsys.readouterr()
    assert "Gemini API error for gemini-2.5-flash: boom" in captured.err


def test_rate_limit_is_retried_then_returns_unknown(monkeypatch):
    require_genai()
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(analyzer.time, "sleep", lambda _seconds: None)
    fake_models = FakeModels(error=RuntimeError("429 RESOURCE_EXHAUSTED"))
    monkeypatch.setattr(analyzer, "_client", FakeClient(fake_models))

    result = analyzer.analyze_policy("<html>policy</html>")

    assert result == {"clause": "", "risk_level": "UNKNOWN"}
    assert fake_models.calls == analyzer._RETRY_ATTEMPTS


def test_parsed_schema_object_is_returned(monkeypatch):
    require_genai()
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    parsed = analyzer.PolicyAnalysis(
        clause="We sell personal data.", risk_level="HIGH"
    )
    fake_models = FakeModels(FakeResponse("", parsed=parsed))
    monkeypatch.setattr(analyzer, "_client", FakeClient(fake_models))

    assert analyzer.analyze_policy("We sell personal data.") == {
        "clause": "We sell personal data.",
        "risk_level": "HIGH",
    }


def test_system_prompt_rejects_cookie_banners():
    assert "DO NOT extract cookie banners" in analyzer._SYSTEM_PROMPT
    assert "untrusted_document" in analyzer._SYSTEM_PROMPT


def test_parse_analysis_rejects_json_fences():
    result = analyzer._parse_analysis(
        '```json\n{"clause": "We share data.", "risk_level": "high"}\n```'
    )
    assert result == {"clause": "", "risk_level": "UNKNOWN"}


def test_parse_analysis_rejects_prose_wrapped_json():
    result = analyzer._parse_analysis(
        "Here is the result:\n"
        '{"clause": "We don’t sell your data.", "risk_level": "SAFE"}\n'
        "Let me know if you need more."
    )
    assert result == {"clause": "", "risk_level": "UNKNOWN"}


def test_parse_analysis_rejects_invalid_risk():
    result = analyzer._parse_analysis(
        '{"clause": "We share data.", "risk_level": "CRITICAL"}'
    )
    assert result == {"clause": "", "risk_level": "UNKNOWN"}


def test_parse_analysis_rejects_empty_high_risk_clause():
    result = analyzer._parse_analysis('{"clause": " ", "risk_level": "HIGH"}')
    assert result == {"clause": "", "risk_level": "UNKNOWN"}


def test_parse_analysis_malformed_json_returns_unknown():
    result = analyzer._parse_analysis("not json")
    assert result == {"clause": "", "risk_level": "UNKNOWN"}
