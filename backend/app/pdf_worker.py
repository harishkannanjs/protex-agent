"""Isolated PDF extraction worker process.

Runs in an isolated child process to guard against parser vulnerabilities, unbounded
memory allocations, or malformed input crashing the primary FastAPI service.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import zlib


def parse_pdf_file(file_path: str, max_pages: int = 100, max_chars: int = 2_000_000) -> dict:
    if not os.path.exists(file_path):
        return {"state": "failed", "error_message": "Input file not found."}

    file_size = os.path.getsize(file_path)
    if file_size > 10_000_000:
        return {"state": "too_large", "error_message": f"PDF size ({file_size} bytes) exceeds 10 MB limit."}

    with open(file_path, "rb") as f:
        data = f.read()

    if not data.startswith(b"%PDF-"):
        return {"state": "failed", "error_message": "File lacks valid %PDF- magic signature."}

    if b"/Encrypt" in data:
        return {"state": "encrypted", "error_message": "PDF document is encrypted."}

    # Attempt extraction via pypdf if installed
    try:
        import pypdf
        reader = pypdf.PdfReader(file_path)
        if reader.is_encrypted:
            return {"state": "encrypted", "error_message": "PDF document is password protected."}
        
        num_pages = len(reader.pages)
        pages_out = []
        total_chars = 0
        extracted_count = 0

        for i, page in enumerate(reader.pages[:max_pages]):
            try:
                page_text = page.extract_text() or ""
                page_text = page_text.strip()
                if not page_text:
                    pages_out.append({"page_number": i + 1, "state": "image_only", "text": ""})
                else:
                    pages_out.append({"page_number": i + 1, "state": "extracted", "text": page_text})
                    extracted_count += 1
                    total_chars += len(page_text)
                    if total_chars >= max_chars:
                        break
            except Exception as err:
                pages_out.append({"page_number": i + 1, "state": "unreadable", "error": str(err)})

        if num_pages > max_pages:
            for i in range(max_pages, num_pages):
                pages_out.append({"page_number": i + 1, "state": "skipped", "error": "Exceeded max page limit"})

        if extracted_count == 0:
            return {
                "state": "image_only",
                "total_pages": num_pages,
                "extracted_pages": 0,
                "total_characters": 0,
                "pages": pages_out,
                "error_message": "Document contains scanned images without extractable text layers.",
            }

        return {
            "state": "success",
            "total_pages": num_pages,
            "extracted_pages": extracted_count,
            "total_characters": total_chars,
            "pages": pages_out,
            "error_message": "",
        }

    except ImportError:
        pass
    except Exception as exc:
        return {"state": "failed", "error_message": f"PDF parse failure: {exc}"}

    # Fallback stream parser when pypdf is not installed
    try:
        stream_pattern = re.compile(rb"stream[\r\n]+(.*?)[\r\n]+endstream", re.DOTALL)
        text_matches = []
        total_extracted = 0

        for m in stream_pattern.finditer(data):
            stream_bytes = m.group(1)
            decompressed = None
            try:
                decompressed = zlib.decompress(stream_bytes)
            except Exception:
                try:
                    decompressed = zlib.decompress(stream_bytes, -zlib.MAX_WBITS)
                except Exception:
                    pass

            target = decompressed if decompressed is not None else stream_bytes
            # Extract text blocks inside parentheses (text) Tj or [(text)] TJ
            strings = re.findall(rb"\(([^)]+)\)\s*(?:Tj|'|\")", target)
            for s in strings:
                try:
                    decoded = s.decode("latin1", errors="ignore").strip()
                    if decoded and len(decoded) > 1:
                        text_matches.append(decoded)
                        total_extracted += len(decoded)
                        if total_extracted >= max_chars:
                            break
                except Exception:
                    continue
            if total_extracted >= max_chars:
                break

        full_text = " ".join(text_matches).strip()
        if not full_text:
            return {
                "state": "image_only",
                "total_pages": 1,
                "extracted_pages": 0,
                "total_characters": 0,
                "pages": [{"page_number": 1, "state": "image_only", "text": ""}],
                "error_message": "No extractable text found in unencrypted streams; OCR required.",
            }

        return {
            "state": "success",
            "total_pages": 1,
            "extracted_pages": 1,
            "total_characters": len(full_text),
            "pages": [{"page_number": 1, "state": "extracted", "text": full_text}],
            "error_message": "",
        }
    except Exception as exc:
        return {"state": "failed", "error_message": f"Stream parse failure: {exc}"}


def main():
    parser = argparse.ArgumentParser(description="PDF worker")
    parser.add_argument("--file", required=True, help="Path to input PDF file")
    parser.add_argument("--max-pages", type=int, default=100, help="Max pages")
    parser.add_argument("--max-chars", type=int, default=2_000_000, help="Max extracted characters")
    args = parser.parse_args()

    result = parse_pdf_file(args.file, max_pages=args.max_pages, max_chars=args.max_chars)
    json.dump(result, sys.stdout)
    sys.stdout.flush()


if __name__ == "__main__":
    main()
