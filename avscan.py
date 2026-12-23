from __future__ import annotations

import json
import os
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

# ---------------------------------------------------------------------------
# Antivirus scanning via a shared-volume handoff to a host-side watcher
# (scan_watcher.py).
#
# Kaspersky Endpoint Security for Linux (KESL) runs as a host daemon
# (`kesld`) that reads files from the HOST's filesystem — a container has no
# way to make it see a path that only exists inside the container. So
# instead of calling `kesl-control` from inside the container, this module:
#
#   1) copies the downloaded file into <CLOUDGRAB_SCAN_DIR>/pending/,
#   2) scan_watcher.py — running natively on the HOST, outside Docker, where
#      KESL is actually installed — picks it up, runs
#      `kesl-control --scan-file` on it directly, and writes a verdict to
#      <CLOUDGRAB_SCAN_DIR>/results/<id>.json,
#   3) this module polls for that verdict file and returns the result.
#
# CLOUDGRAB_SCAN_DIR must point at a directory backed by a Docker volume/bind
# mount that is shared between this container and the host running
# scan_watcher.py (same content, can be mounted at different paths on each
# side — only the shared directory's *content* needs to match).
# ---------------------------------------------------------------------------

AV_SCAN_ENABLED = os.environ.get("CLOUDGRAB_AV_SCAN", "1").lower() not in ("0", "false", "")
AV_SCAN_TIMEOUT = float(os.environ.get("CLOUDGRAB_AV_SCAN_TIMEOUT", "120"))
# Fail-closed by default: if the watcher never responds (down, misconfigured,
# KESL missing on the host), the file is treated as NOT clean.
AV_FAIL_OPEN = os.environ.get("CLOUDGRAB_AV_FAIL_OPEN", "0").lower() in ("1", "true")
SCAN_DIR = Path(os.environ.get("CLOUDGRAB_SCAN_DIR", "/app/scan"))
POLL_INTERVAL = 0.5


@dataclass
class ScanResult:
    clean: bool
    verdict: str  # human-readable reason: "clean", "scan disabled", a threat name, or an error
    warning: str = ""  # non-fatal policy exemption, e.g. "password-protected"


def _pending_dir() -> Path:
    d = SCAN_DIR / "pending"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _results_dir() -> Path:
    d = SCAN_DIR / "results"
    d.mkdir(parents=True, exist_ok=True)
    return d


def scan_path(path: Path) -> ScanResult:
    """
    Hand a downloaded file off to the host-side scan_watcher.py for a KESL
    scan, and block until a verdict arrives or AV_SCAN_TIMEOUT elapses.
    """
    if not AV_SCAN_ENABLED:
        return ScanResult(clean=True, verdict="scan disabled")

    request_id = uuid.uuid4().hex
    # Copy (not move) — `path` must still exist afterwards so the caller can
    # add it to the ZIP if it turns out clean.
    pending_dir = _pending_dir()
    # systemd's ReadWritePaths can bind-mount staging/ and pending/ separately,
    # making renames between them fail with EXDEV. Keep both names in pending/.
    # The watcher only scans * __ * names, never this unfinished upload name.
    staging_path = pending_dir / f"upload-{request_id}"
    pending_path = pending_dir / f"{request_id}__{path.name}"
    result_path = _results_dir() / f"{request_id}.json"

    try:
        # Copy to a name the watcher ignores, then publish with an atomic
        # rename inside the same directory (and hence the same mount).
        with path.open("rb") as source, staging_path.open("xb") as staged:
            shutil.copyfileobj(source, staged)
        os.replace(staging_path, pending_path)
    except OSError as exc:
        try:
            staging_path.unlink(missing_ok=True)
        except OSError:
            pass
        return ScanResult(clean=AV_FAIL_OPEN, verdict=f"не удалось передать файл на проверку: {exc}")

    deadline = time.monotonic() + AV_SCAN_TIMEOUT
    while time.monotonic() < deadline:
        if result_path.exists():
            # Do NOT unlink result_path here: results/ is root-owned by
            # design, so the webapp user cannot (and must not) delete or
            # replace verdicts. scan_watcher.py sweeps old results.
            try:
                data = json.loads(result_path.read_text(encoding="utf-8"))
                return ScanResult(
                    clean=bool(data.get("clean")),
                    verdict=str(data.get("verdict", "")),
                    warning=str(data.get("warning", "")),
                )
            except (ValueError, OSError) as exc:
                return ScanResult(clean=AV_FAIL_OPEN, verdict=f"повреждённый ответ антивируса: {exc}")
        time.sleep(POLL_INTERVAL)

    # Timed out. The pending copy is left for scan_watcher.py to pick up
    # late (and its own housekeeping sweeps orphaned files eventually) —
    # we just stop waiting on this side.
    return ScanResult(
        clean=AV_FAIL_OPEN,
        verdict=f"таймаут ожидания антивирусной проверки ({AV_SCAN_TIMEOUT:.0f}с) — хост-вотчик недоступен?",
    )
