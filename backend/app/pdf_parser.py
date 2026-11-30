"""Isolated PDF parser invoking worker subprocess with timeout and memory guard."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import tempfile
from pathlib import Path

from .models import PdfPageOutcome, PdfParseResult

logger = logging.getLogger("protex.pdf_parser")
_MAX_PDF_BYTES = 10_000_000


async def parse_pdf(data: bytes, timeout: float = 15.0) -> PdfParseResult:
    """Parse PDF bytes in an isolated subprocess with strict timeouts."""
    if len(data) > _MAX_PDF_BYTES:
        return PdfParseResult(
            state="too_large",
            error_message=f"PDF payload ({len(data)} bytes) exceeds the 10 MB limit.",
        )

    if not data.startswith(b"%PDF-"):
        return PdfParseResult(
            state="failed",
            error_message="Document does not contain a valid %PDF- file signature.",
        )

    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name

        worker_path = os.path.join(os.path.dirname(__file__), "pdf_worker.py")
        cmd = [sys.executable, worker_path, "--file", tmp_path, "--max-pages", "100", "--max-chars", "2000000"]

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            return PdfParseResult(
                state="timeout",
                error_message=f"PDF parsing worker timed out after {timeout} seconds.",
            )

        if proc.returncode != 0:
            err_msg = stderr.decode(errors="replace").strip() if stderr else f"Exit code {proc.returncode}"
            return PdfParseResult(state="failed", error_message=f"PDF worker process terminated abnormally: {err_msg}")

        out_text = stdout.decode("utf-8", errors="replace").strip()
        if not out_text:
            return PdfParseResult(state="failed", error_message="PDF worker returned empty output.")

        parsed = json.loads(out_text)
        pages = [PdfPageOutcome(**p) for p in parsed.get("pages", [])]
        return PdfParseResult(
            state=parsed.get("state", "failed"),
            total_pages=parsed.get("total_pages", 0),
            extracted_pages=parsed.get("extracted_pages", 0),
            total_characters=parsed.get("total_characters", 0),
            pages=pages,
            error_message=parsed.get("error_message", ""),
        )

    except Exception as exc:
        logger.exception("Failed to run PDF worker: %s", exc)
        return PdfParseResult(state="failed", error_message=f"PDF extraction error: {exc}")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
