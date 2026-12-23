#!/usr/bin/env python3
"""Read-only diagnostic for a public Mail.ru link; never reads file bodies."""

import sys
from urllib.parse import urlsplit

from downloader import (
    build_session,
    mailru_base_url_from_public_page,
    mailru_collect_files,
    mailru_list_dir,
    request_get,
)


def main() -> int:
    if len(sys.argv) != 2 or not sys.argv[1].startswith("https://cloud.mail.ru/public/"):
        print("usage: diagnose_mailru.py https://cloud.mail.ru/public/<id>/<id>", file=sys.stderr)
        return 2
    url = sys.argv[1].split("?", 1)[0].split("#", 1)[0]
    path = urlsplit(url).path.removeprefix("/public/").strip("/")
    session = build_session()
    try:
        base = mailru_base_url_from_public_page(session, url)
        if not base:
            print("public page: no weblink_get base URL")
            return 1
        print("base host:", urlsplit(base).hostname)
        print("base path:", urlsplit(base).path)
        print("base query present:", bool(urlsplit(base).query))
        payload = mailru_list_dir(session, path)
        items = payload.get("list", [])
        print("first API items:", [(item.get("type"), item.get("name"), item.get("weblink")) for item in items[:5]])
        files = mailru_collect_files(session, path, base)
        print("files found:", len(files))
        for direct, name in files[:5]:
            parsed = urlsplit(direct)
            print("file:", name, "assembled host:", parsed.hostname, "assembled path:", parsed.path, "query present:", bool(parsed.query))
            with request_get(session, direct, None, stream=True, timeout=(10, 20)) as response:
                final = urlsplit(response.url)
                print("  status:", response.status_code, "final host:", final.hostname,
                      "final path:", final.path, "final query present:", bool(final.query))
        return 0
    except Exception as exc:
        # Requests exceptions may include signed CDN URLs; never print them.
        print("diagnostic failed:", type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
