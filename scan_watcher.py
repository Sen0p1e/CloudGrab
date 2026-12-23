#!/usr/bin/env python3
"""
Host-side companion to cloudgrab's avscan.py.

Runs directly on the host where Kaspersky Endpoint Security for Linux
(KESL) is installed — NOT inside Docker. Watches the "pending/" subfolder
of a directory shared (via Docker volume/bind mount) with the cloudgrab
container, scans each dropped file with `kesl-control --scan-file`, and
writes a verdict JSON to "results/" for the container to pick up.

Confirmed on a real KESL install: `kesl-control --scan-file <path>` prints a
structured ":"-delimited summary report, e.g.:

    Scanned objects                     : 1
    Total detected objects              : 0
    Infected objects and other objects  : 0
    Disinfected objects                 : 0
    Moved to Backup                     : 0
    Removed objects                     : 0
    Non-disinfected objects             : 0
    Scan errors                         : 0
    Password-protected objects          : 0
    Skipped objects                     : 0
    Detected by Cloud Sandbox           : 0

Detection is decided from these COUNTERS, not from searching the text for
words like "detected" — the word "detected" appears in the label of a
counter that reads 0 on a perfectly clean file, so naive substring matching
false-positives on every single scan. The exit code is not a reliable
clean/infected signal on its own (observed a clean file come back as exit
code 2, not 0). It is only used as an explicitly enabled fallback when the
report cannot be parsed at all.

Policy decisions:
  - unrecognised report        -> fail closed (blocked)
  - Scan errors > 0            -> fail closed
  - Skipped objects > 0        -> fail closed
  - Scanned objects == 0       -> fail closed
  - password-protected objects -> allowed by default (contents unverified),
    controlled by CLOUDGRAB_AV_ALLOW_PASSWORD_PROTECTED=0 to block.
  - password-protected + any detection/error -> blocked

Usage:
    python3 scan_watcher.py /opt/cloudgrab/scan --kesl-control kesl-control
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

POLL_INTERVAL = 1.0
STALE_SWEEP_INTERVAL = 300  # how often to check for leftover files
STALE_AFTER_SECONDS = 3600  # sweep pending/results files older than this
PREFLIGHT_INTERVAL = float(os.environ.get("KESL_PREFLIGHT_INTERVAL", "60"))

# Password-protected files are allowed by default: KESL cannot inspect their
# contents, but blocking them is worse for the service owner's workflow.
# Set CLOUDGRAB_AV_ALLOW_PASSWORD_PROTECTED=0 to restore fail-closed.
ALLOW_PASSWORD_PROTECTED = os.environ.get(
    "CLOUDGRAB_AV_ALLOW_PASSWORD_PROTECTED", "1"
).lower() in ("1", "true", "yes", "on")

# Only used when the summary report is completely unparseable. Disabled by
# default because "exit code 0" is not proof that KESL actually scanned a file.
ALLOW_EXIT_CODE_FALLBACK = os.environ.get(
    "KESL_EXIT_CODE_FALLBACK", "0"
).lower() in ("1", "true", "yes", "on")

CLEAN_EXIT_CODES = {0} | {
    int(code)
    for code in os.environ.get("KESL_CLEAN_EXIT_CODES", "").split(",")
    if code.strip().lstrip("-").isdigit()
}

THREAT_COUNTERS = (
    "Total detected objects",
    "Infected objects and other objects",
    "Detected by Cloud Sandbox",
)

# Counters that mean the file was not fully verified even if no "threat"
# counter fired. Moved/Removed/Disinfected mean KESL changed or removed the
# object, so its contents cannot be trusted as-is.
FAILURE_COUNTERS = (
    "Non-disinfected objects",
    "Moved to Backup",
    "Removed objects",
    "Disinfected objects",
    "Scan errors",
    "Skipped objects",
)

_REPORT_LINE_RE = re.compile(r"^(.+?)\s*:\s*(-?\d+)\s*$")

# Canonical labels plus aliases for common KESL output variants and Russian
# localisation. English is forced via LC_ALL=C, but aliases make the parser
# resilient if a particular build ignores the locale.
COUNTER_ALIASES = {
    "scanned objects": "Scanned objects",
    "objects scanned": "Scanned objects",
    "total detected objects": "Total detected objects",
    "total objects detected": "Total detected objects",
    "infected objects and other objects": "Infected objects and other objects",
    "infected objects": "Infected objects and other objects",
    "disinfected objects": "Disinfected objects",
    "moved to backup": "Moved to Backup",
    "moved to quarantine": "Moved to Backup",
    "removed objects": "Removed objects",
    "non-disinfected objects": "Non-disinfected objects",
    "scan errors": "Scan errors",
    "password-protected objects": "Password-protected objects",
    "password protected objects": "Password-protected objects",
    "skipped objects": "Skipped objects",
    "detected by cloud sandbox": "Detected by Cloud Sandbox",
    "cloud sandbox detections": "Detected by Cloud Sandbox",
    # Russian aliases (normalised: lower-case, ё -> е).
    "просканировано объектов": "Scanned objects",
    "объектов просканировано": "Scanned objects",
    "всего обнаружено объектов": "Total detected objects",
    "зараженные объекты и другие объекты": "Infected objects and other objects",
    "зараженные объекты": "Infected objects and other objects",
    "обезвреженные объекты": "Disinfected objects",
    "перемещено в карантин": "Moved to Backup",
    "перемещенные в карантин объекты": "Moved to Backup",
    "удаленные объекты": "Removed objects",
    "необезвреженные объекты": "Non-disinfected objects",
    "ошибки сканирования": "Scan errors",
    "объекты, защищенные паролем": "Password-protected objects",
    "объекты защищенные паролем": "Password-protected objects",
    "пропущенные объекты": "Skipped objects",
    "обнаружено cloud sandbox": "Detected by Cloud Sandbox",
}


def _kesl_env() -> dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["LANGUAGE"] = "C"
    return env


def _normalise_label(label: str) -> str:
    return re.sub(r"\s+", " ", label.strip().lower().replace("ё", "е"))


def _parse_kesl_report(output: str) -> dict[str, int]:
    """
    Parse kesl-control's "<label> : <count>" summary lines.

    Only labels from COUNTER_ALIASES are accepted; random "foo: 123" lines
    are ignored instead of becoming fake counters.
    """
    counters: dict[str, int] = {}
    for line in output.splitlines():
        match = _REPORT_LINE_RE.match(line.strip())
        if not match:
            continue
        canonical = COUNTER_ALIASES.get(_normalise_label(match.group(1)))
        if canonical is None:
            continue
        value = int(match.group(2))
        # A duplicated or negative counter means the report is malformed.
        # Never let a later duplicate silently overwrite the first value.
        if canonical in counters or value < 0:
            return {}
        counters[canonical] = value
    return counters


def _first_line(text: str, limit: int = 300) -> str:
    for line in (text or "").splitlines():
        line = line.strip()
        if line:
            return line[:limit]
    return ""


def _stderr_reason(stderr: str) -> str | None:
    """Turn known kesl-control stderr errors into a clear Russian verdict."""
    line = _first_line(stderr)
    if not line:
        return None
    low = (stderr or "").lower()

    if "protection is disabled" in low or "protection disabled" in low:
        return f"защита KESL отключена: {line}"
    if "invalid path" in low or "no such file" in low or "cannot access" in low:
        return f"файл не найден или недоступен для KESL: {line}"
    if "permission denied" in low:
        return f"нет доступа к файлу для KESL: {line}"
    if "license" in low and any(
        word in low for word in ("expired", "invalid", "unavailable", "not valid", "error", "failed")
    ):
        return f"проблема с лицензией KESL: {line}"
    return None


def _evaluate_report(counters: dict[str, int]) -> tuple[bool, str]:
    """Apply fail-closed policy to a parsed KESL summary report."""
    required = {
        "Scanned objects",
        "Password-protected objects",
        *THREAT_COUNTERS,
        *FAILURE_COUNTERS,
    }
    missing = sorted(required - counters.keys())
    if missing:
        return False, f"неполный отчёт KESL, отсутствуют счётчики: {', '.join(missing)}"
    if counters["Scanned objects"] <= 0:
        return False, "KESL не просканировал ни одного объекта"

    threats = [name for name in THREAT_COUNTERS if counters.get(name, 0) > 0]
    if threats:
        details = ", ".join(f"{name}={counters[name]}" for name in threats)
        return False, f"обнаружена угроза ({details})"

    failures = [name for name in FAILURE_COUNTERS if counters.get(name, 0) > 0]
    if failures:
        details = ", ".join(f"{name}={counters[name]}" for name in failures)
        return False, f"файл не проверен полностью или изменён KESL ({details})"

    if counters.get("Password-protected objects", 0) > 0:
        if ALLOW_PASSWORD_PROTECTED:
            return True, "password-protected — пропущен по политике, содержимое не проверено"
        return False, "файл защищён паролем — антивирус не может проверить содержимое"

    return True, "clean"


def scan_file(kesl_control: str, path: Path, timeout: float) -> tuple[bool, str]:
    try:
        # No --action flag: the scanned object is always a disposable copy
        # sitting in pending/ (never the caller's original file), so
        # whatever kesl-control's default action does to it on detection is
        # harmless — we only care about the report it prints either way.
        # ("--action Skip" isn't a valid value on this KESL install.)
        proc = subprocess.run(
            [kesl_control, "--scan-file", str(path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=_kesl_env(),
        )
    except subprocess.TimeoutExpired:
        return False, "таймаут сканирования"
    except OSError as exc:
        return False, f"ошибка запуска антивируса: {exc}"

    counters = _parse_kesl_report(proc.stdout or "")
    stderr_reason = _stderr_reason(proc.stderr or "")
    if stderr_reason:
        return False, stderr_reason

    if not counters:
        # No recognisable report. Exit code alone is not trusted unless the
        # operator explicitly enables the fallback.
        if ALLOW_EXIT_CODE_FALLBACK and proc.returncode in CLEAN_EXIT_CODES:
            return True, "clean (fallback по коду возврата; отчёт не распознан)"
        generic = _first_line(proc.stderr or "")
        reason = f"отчёт KESL не распознан (код возврата {proc.returncode})"
        if generic:
            reason += f": {generic}"
        return False, reason

    return _evaluate_report(counters)


def _app_info_field(output: str, name: str) -> str | None:
    match = re.search(
        rf"^\s*{re.escape(name)}\s*:\s*(.+?)\s*$",
        output,
        re.MULTILINE | re.IGNORECASE,
    )
    return match.group(1).strip() if match else None


def check_kesl_ready(kesl_control: str, timeout: float = 30.0) -> tuple[bool, str]:
    """
    Preflight check: licence, File Threat Protection and databases.

    Returns (False, reason) if KESL is not ready. The caller then blocks
    pending files with that reason instead of trying a doomed scan for each
    one. This is deliberately fail-closed.
    """
    try:
        proc = subprocess.run(
            [kesl_control, "--app-info"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=_kesl_env(),
        )
    except subprocess.TimeoutExpired:
        return False, "таймаут kesl-control --app-info"
    except OSError as exc:
        return False, f"ошибка запуска kesl-control --app-info: {exc}"

    output = "\n".join(part for part in (proc.stdout or "", proc.stderr or "") if part)
    if not output.strip():
        return False, f"kesl-control --app-info не вернул данных (код {proc.returncode})"

    stderr_reason = _stderr_reason(proc.stderr or "")
    if stderr_reason:
        return False, stderr_reason

    if proc.returncode != 0:
        return False, (
            f"kesl-control --app-info вернул код {proc.returncode}: "
            f"{_first_line(output)}"
        )

    app_status = _app_info_field(output, "Application status")
    if app_status and app_status.lower() != "ok":
        return False, f"Application status: {app_status}"

    ftp = _app_info_field(output, "File Threat Protection")
    if ftp is None:
        return False, "в --app-info нет строки File Threat Protection"
    ftp_low = ftp.lower()
    if any(
        bad in ftp_low
        for bad in ("unavailable", "stopped", "disabled", "not running", "error", "license issue")
    ):
        return False, f"File Threat Protection: {ftp}"

    databases = _app_info_field(output, "Application databases loaded")
    if databases is not None and databases.lower() not in ("yes", "true"):
        return False, f"базы KESL не загружены: {databases}"

    license_info = _app_info_field(output, "Application license information")
    if license_info:
        license_low = license_info.lower()
        if any(
            bad in license_low
            for bad in ("expired", "invalid", "not valid", "unavailable", "error")
        ):
            return False, f"лицензия KESL: {license_info}"

    expiration = _app_info_field(output, "License expiration date")
    if expiration:
        expires = None
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                expires = datetime.strptime(expiration, fmt)
                break
            except ValueError:
                continue
        if expires is not None and expires <= datetime.now():
            return False, f"лицензия KESL истекла: {expiration}"

    return True, "KESL готов"


def _prepare_scan_copy(source: Path, work_dir: Path) -> Path:
    """
    Copy a pending file into a root-only directory without following links.

    Opening the source with O_NOFOLLOW and scanning the copied regular file
    closes the symlink and lstat/scan time-of-check/time-of-use races. The
    cloudgrab-writable pending path itself is never passed to KESL.
    """
    work_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(work_dir, 0o700)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK
    source_fd = os.open(source, flags)
    with os.fdopen(source_fd, "rb") as source_handle:
        if not stat.S_ISREG(os.fstat(source_handle.fileno()).st_mode):
            raise OSError("pending entry is not a regular file")
        work_fd, work_name = tempfile.mkstemp(prefix="scan_", dir=work_dir)
        try:
            with os.fdopen(work_fd, "wb") as work_handle:
                shutil.copyfileobj(source_handle, work_handle)
        except Exception:
            Path(work_name).unlink(missing_ok=True)
            raise
    return Path(work_name)


def process_pending(
    pending_dir: Path,
    results_dir: Path,
    kesl_control: str,
    scan_timeout: float,
    preflight_ok: bool,
    preflight_reason: str,
    work_dir: Path | None = None,
) -> None:
    """Scan every pending file and publish an atomic verdict JSON."""
    work_dir = work_dir or results_dir.parent / "watcher-work"
    for f in sorted(pending_dir.glob("*__*")):
        request_id = f.name.split("__", 1)[0]
        result_path = results_dir / f"{request_id}.json"
        if result_path.exists():
            # Already scanned (e.g. crashed after scan, before cleanup).
            try:
                f.unlink()
            except OSError:
                pass
            continue

        work_path: Path | None = None
        if preflight_ok:
            try:
                work_path = _prepare_scan_copy(f, work_dir)
                clean, verdict = scan_file(kesl_control, work_path, scan_timeout)
            except OSError as exc:
                clean, verdict = False, f"небезопасный или недоступный pending-файл: {exc}"
            finally:
                if work_path is not None:
                    work_path.unlink(missing_ok=True)
        else:
            clean, verdict = False, f"антивирус не готов: {preflight_reason}"

        payload: dict[str, object] = {"clean": clean, "verdict": verdict}
        if clean and "password-protected" in verdict:
            payload["warning"] = "password-protected"

        # Write to a temp file + rename: os.rename is atomic on the same
        # filesystem, so avscan.py (polling from another process) never
        # observes a partially-written JSON file.
        tmp_result_path = result_path.with_suffix(".json.tmp")
        tmp_result_path.write_text(
            json.dumps(payload, ensure_ascii=False), encoding="utf-8"
        )
        os.replace(tmp_result_path, result_path)
        print(
            f"[scan_watcher] {f.name}: {'clean' if clean else 'BLOCKED'} ({verdict})",
            flush=True,
        )

        try:
            f.unlink()
        except OSError:
            pass


def sweep_stale(
    pending_dir: Path,
    results_dir: Path,
    staging_dir: Path | None = None,
    work_dir: Path | None = None,
) -> None:
    cutoff = time.time() - STALE_AFTER_SECONDS
    # A very large staging copy may legitimately take a while; only remove
    # files abandoned for at least a day. watcher-work copies are normally
    # removed immediately after each scan, so the normal cutoff is safe there.
    directories = [(pending_dir, cutoff), (results_dir, cutoff)]
    if work_dir is not None:
        directories.append((work_dir, cutoff))
    if staging_dir is not None:
        directories.append((staging_dir, time.time() - 86400))

    for directory, directory_cutoff in directories:
        for f in directory.glob("*"):
            try:
                info = f.lstat()
                # An in-progress upload in pending/ can take longer than the
                # normal pending verdict timeout. Treat it like old staging/.
                file_cutoff = (
                    time.time() - 86400
                    if directory == pending_dir and f.name.startswith("upload-")
                    else directory_cutoff
                )
                if info.st_mtime < file_cutoff and not stat.S_ISDIR(info.st_mode):
                    f.unlink()
            except OSError:
                pass


def watch(scan_dir: Path, kesl_control: str, scan_timeout: float) -> None:
    pending_dir = scan_dir / "pending"
    results_dir = scan_dir / "results"
    staging_dir = scan_dir / "staging"
    work_dir = scan_dir / "watcher-work"
    pending_dir.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)
    staging_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(work_dir, 0o700)

    print(f"[scan_watcher] watching {pending_dir}", flush=True)

    preflight_ok, preflight_reason = check_kesl_ready(kesl_control)
    last_preflight = time.time()
    if preflight_ok:
        print("[scan_watcher] preflight: KESL ready", flush=True)
    else:
        print(
            f"[scan_watcher] WARNING: KESL not ready: {preflight_reason} — "
            "files will be blocked until it recovers",
            flush=True,
        )

    last_sweep = 0.0
    while True:
        if time.time() - last_preflight >= PREFLIGHT_INTERVAL:
            preflight_ok, preflight_reason = check_kesl_ready(kesl_control)
            last_preflight = time.time()
            if preflight_ok:
                print("[scan_watcher] preflight: KESL ready", flush=True)
            else:
                print(
                    f"[scan_watcher] WARNING: KESL not ready: {preflight_reason}",
                    flush=True,
                )

        process_pending(
            pending_dir,
            results_dir,
            kesl_control,
            scan_timeout,
            preflight_ok,
            preflight_reason,
            work_dir,
        )

        if time.time() - last_sweep > STALE_SWEEP_INTERVAL:
            sweep_stale(pending_dir, results_dir, staging_dir, work_dir)
            last_sweep = time.time()

        time.sleep(POLL_INTERVAL)


def main() -> None:
    parser = argparse.ArgumentParser(description="Host-side KESL scan watcher for cloudgrab")
    parser.add_argument(
        "scan_dir",
        help="Shared directory — the same one mounted into the cloudgrab container as CLOUDGRAB_SCAN_DIR",
    )
    parser.add_argument("--kesl-control", default="kesl-control", help="Path to kesl-control (default: look up in PATH)")
    parser.add_argument(
        "--scan-timeout",
        type=float,
        default=float(os.environ.get("KESL_SCAN_TIMEOUT", "110")),
        help=(
            "Per-file scan timeout in seconds (env KESL_SCAN_TIMEOUT; keep "
            "below the webapp CLOUDGRAB_AV_SCAN_TIMEOUT)"
        ),
    )
    args = parser.parse_args()

    if shutil.which(args.kesl_control) is None and not Path(args.kesl_control).exists():
        print(f"ERROR: '{args.kesl_control}' not found — is KESL installed on this host?", file=sys.stderr)
        sys.exit(1)

    watch(Path(args.scan_dir), args.kesl_control, args.scan_timeout)


if __name__ == "__main__":
    main()
