#!/usr/bin/env python3
"""Check the Stock CDN response without downloading any file content."""

import sys
from urllib.parse import quote, urlsplit

from downloader import build_session, request_get, resolve_mailru_stock


def main() -> int:
    if len(sys.argv) != 2 or not sys.argv[1].startswith("https://cloud.mail.ru/stock/"):
        print("usage: diagnose_stock.py https://cloud.mail.ru/stock/<id>", file=sys.stderr)
        return 2
    try:
        session = build_session()
        jobs = resolve_mailru_stock(session, sys.argv[1])
        print("stock files found:", len(jobs))
        for job in jobs[:1]:
            parsed = urlsplit(job.direct_url)
            parts = parsed.path.split("/")
            token = parts[3] if len(parts) >= 5 and parts[1:3] == ["stock", "get"] else ""
            safe_path = parsed.path.replace("/" + token + "/", "/<redacted>/", 1) if token else "<redacted>"
            print("filename:", job.file_name, "CDN:", parsed.hostname, "path:", safe_path)
            with request_get(
                session, job.direct_url, None, stream=True,
                timeout=(10, 20), headers={"Referer": job.referer},
            ) as response:
                print(
                    "HTTP:", response.status_code,
                    "final host:", urlsplit(response.url).hostname,
                    "Content-Type:", response.headers.get("Content-Type"),
                    "Content-Length:", response.headers.get("Content-Length"),
                )
                if response.status_code >= 400:
                    # Only a bounded preview of the error body, never a PDF.
                    body = next(response.iter_content(chunk_size=512), b"")
                    preview = body[:512].decode("utf-8", errors="replace")
                    if token:
                        preview = preview.replace(token, "<redacted>")
                        preview = preview.replace(quote(token, safe=""), "<redacted>")
                    print("error preview:", repr(preview))
        return 0
    except Exception as exc:
        # Network exceptions can embed the signed query string.
        print("diagnostic failed:", type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
