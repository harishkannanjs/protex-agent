"""Shared pytest setup: isolate traces, force the mock LLM, reset state."""

import os
import shutil
import tempfile

import pytest

_TRACES_DIR = tempfile.mkdtemp(prefix="protex-tests-")
os.environ["PROTEX_TRACES_DIR"] = _TRACES_DIR
_MONITOR_DIR = tempfile.mkdtemp(prefix="protex-monitor-tests-")
os.environ["PROTEX_MONITOR_DIR"] = _MONITOR_DIR
# Unit tests exercise manual scanning unless a test opts into monitoring.
os.environ.pop("PROTEX_MONITOR_TOKEN", None)
os.environ.pop("PROTEX_EXTENSION_ID", None)
# load_dotenv() does not override existing variables, so an empty key keeps
# the suite on the deterministic UNKNOWN path even if backend/.env has a key.
os.environ["GEMINI_API_KEY"] = ""
os.environ.pop("OPENAI_API_KEY", None)
# The Trap Pack fixtures are served on loopback. SSRF tests clear this flag
# explicitly to exercise the production default.
os.environ["PROTEX_ALLOW_PRIVATE"] = "1"


@pytest.fixture(autouse=True)
def reset_kill_switch():
    """Keep the process-wide switch from leaking between tests."""
    from app import config, main

    def _reset():
        with main._KILL_STATE_LOCK:
            config.KILL_SWITCH = False
            main._KILL_GENERATION = 0
        if hasattr(main, "_monitor_service") and hasattr(main._monitor_service, "store"):
            store = main._monitor_service.store
            with store.lock:
                store.data["control"] = None
                if store.directory:
                    state_file = store.directory / "state.json"
                    if state_file.exists():
                        try:
                            state_file.unlink()
                        except Exception:
                            pass

    _reset()
    yield
    _reset()


def pytest_sessionfinish(session, exitstatus):
    shutil.rmtree(_TRACES_DIR, ignore_errors=True)
    shutil.rmtree(_MONITOR_DIR, ignore_errors=True)
