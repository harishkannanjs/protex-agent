"""Runtime configuration for the Protex API.

Environment variables are loaded from `backend/.env` (see `.env.example`).
`KILL_SWITCH` is mutable process state, so every module must mutate it as
`config.KILL_SWITCH = ...` -- never `from app.config import KILL_SWITCH`,
which would bind a stale local copy and silently desync the switch.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

_root = Path(__file__).resolve().parents[2]
load_dotenv(_root / ".env")
load_dotenv(_root / "backend" / ".env")
load_dotenv()

# Global circuit breaker. /scan trips it on a canary hit, /kill trips it on
# demand, and /reset clears it without restarting the process.
KILL_SWITCH = False

# Timeout (seconds) for the outbound page fetch performed by /scan.
REQUEST_TIMEOUT = int(os.getenv("REQUEST_TIMEOUT", "10"))

# Comma-separated list of allowed browser origins, or "*" for any origin.
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "*").split(",")
    if origin.strip()
]

# XposedOrNot breach lookup. Keep the timeout short so a slow third-party API
# cannot stall /scan; cache successful answers to avoid repeated calls and
# rate limits. Both values are in seconds.
BREACH_LOOKUP_TIMEOUT = float(os.getenv("BREACH_LOOKUP_TIMEOUT", "5"))
BREACH_CACHE_TTL = float(os.getenv("BREACH_CACHE_TTL", "3600"))

# LLM credentials. Gemini is the primary policy analyzer; OpenAI is provisioned
# for a future fallback provider.
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")

# Timeout (seconds) for the Gemini policy-analysis call. google-genai expects
# milliseconds, so analyzer.py converts this value before building the request.
GEMINI_TIMEOUT = float(os.getenv("GEMINI_TIMEOUT", "20"))

# Authorized paired browser capture
EXTENSION_ORIGIN = os.getenv("EXTENSION_ORIGIN", "chrome-extension://*")
INSTALLATION_TOKEN = os.getenv("INSTALLATION_TOKEN", "protex-local-dev-key")

# Outbound Mail MCP Dispatcher (SMTP delivery to real target companies)
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", "")
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").lower() in ("true", "1", "yes")
