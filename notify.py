from __future__ import annotations

import json
import os
import re
import socket
import struct
import time

# ---------------------------------------------------------------------------
# Zabbix notification integration.
#
# Pushes a "download requested" event (client IP + the link the user
# submitted) to a Zabbix trapper item using the native zabbix_sender
# protocol (no zabbix_sender binary / external library needed).
#
# This only gets data INTO Zabbix. To actually receive a chat/Telegram/
# email/Bitrix24 notification, a Zabbix admin still needs to, on the
# Zabbix server:
#   1) create a host named ZABBIX_HOST,
#   2) add a Zabbix-trapper item on it with key ZABBIX_ITEM_KEY (type: Text),
#   3) add a trigger on that item (e.g. firing on every received value —
#      in the trigger's configuration enable "Multiple PROBLEM events
#      generation" for a trapper item like this, since we're using it as a
#      log/event feed, not a numeric metric),
#   4) add an Action + Media type (Telegram/Email/webhook/...) tied to
#      that trigger.
# ---------------------------------------------------------------------------

ZABBIX_ENABLED = os.environ.get("ZABBIX_NOTIFY", "0").lower() in ("1", "true")
ZABBIX_SERVER = os.environ.get("ZABBIX_SERVER", "127.0.0.1")
ZABBIX_PORT = int(os.environ.get("ZABBIX_PORT", "10051"))
ZABBIX_HOST = os.environ.get("ZABBIX_HOST", "cloudgrab")
ZABBIX_ITEM_KEY = os.environ.get("ZABBIX_ITEM_KEY", "cloudgrab.download.request")
ZABBIX_TIMEOUT = float(os.environ.get("ZABBIX_TIMEOUT", "5"))
ZABBIX_MAX_RESPONSE = 1024 * 1024

_HEADER = b"ZBXD\x01"


def _send_zabbix_packet(payload: dict) -> tuple[bool, str]:
    body = json.dumps(payload).encode("utf-8")
    packet = _HEADER + struct.pack("<Q", len(body)) + body

    try:
        with socket.create_connection((ZABBIX_SERVER, ZABBIX_PORT), timeout=ZABBIX_TIMEOUT) as sock:
            sock.sendall(packet)

            resp_header = _recv_exact(sock, 13)
            if len(resp_header) < 13 or resp_header[:5] != _HEADER:
                return False, f"unexpected/truncated response header: {resp_header!r}"
            (resp_len,) = struct.unpack("<Q", resp_header[5:13])
            if resp_len > ZABBIX_MAX_RESPONSE:
                return False, f"response too large: {resp_len} bytes"
            resp_body = _recv_exact(sock, resp_len)
            if len(resp_body) != resp_len:
                return False, f"truncated response body: {len(resp_body)} of {resp_len} bytes"
            return True, resp_body.decode("utf-8", errors="ignore")
    except (OSError, socket.timeout, struct.error) as exc:
        return False, str(exc)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _validate_zabbix_response(info: str, expected_count: int) -> None:
    try:
        response = json.loads(info)
    except ValueError as exc:
        raise RuntimeError(f"zabbix returned malformed JSON: {info[:300]}") from exc

    if response.get("response") != "success":
        raise RuntimeError(f"zabbix rejected the value: {info}")

    details = str(response.get("info") or "")
    failed = re.search(r"\bfailed:\s*(\d+)", details, re.I)
    processed = re.search(r"\bprocessed:\s*(\d+)", details, re.I)
    if failed and int(failed.group(1)) > 0:
        raise RuntimeError(f"zabbix failed to process items: {info}")
    if processed and int(processed.group(1)) < expected_count:
        raise RuntimeError(f"zabbix processed fewer items than sent: {info}")


def notify_download_requests(ip: str, user: str, urls: list[str]) -> None:
    """
    Best-effort push of "download requested" events in ONE Zabbix packet.

    Raises on failure so the caller can log it. Event value format for every
    item: "<client IP> | <AD username> | <URL>".
    """
    if not ZABBIX_ENABLED or not urls:
        return

    clock = int(time.time())
    payload = {
        "request": "sender data",
        "data": [
            {
                "host": ZABBIX_HOST,
                "key": ZABBIX_ITEM_KEY,
                "value": f"{ip} | {user} | {url}",
                "clock": clock,
            }
            for url in urls
        ],
    }

    ok, info = _send_zabbix_packet(payload)
    if not ok:
        raise RuntimeError(f"zabbix sender failed: {info}")

    _validate_zabbix_response(info, len(payload["data"]))


def notify_download_request(ip: str, user: str, url: str) -> None:
    """Backward-compatible single-link wrapper."""
    notify_download_requests(ip, user, [url])
