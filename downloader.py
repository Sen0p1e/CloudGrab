from __future__ import annotations

import html as html_lib
import ipaddress
import json
import os
import re
import tempfile
import time
import urllib.parse
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

import requests

import avscan
from safe_http import PublicHTTPAdapter
from extractor import AttachmentLink, extract_attachments, parse_urls_text

ProgressCallback = Callable[[dict], None]

DEFAULT_ALLOWED_HOSTS = {
    "cloud.mail.ru",
    "disk.yandex.ru",
    "yadi.sk",
    "yandex.ru",
    "disk.yandex.com",
    "disk.yandex.net",
    "dropmefiles.com",
}

DROPMeFILES_HOST = "dropmefiles.com"
DROPMeFILES_CDN_HOSTS = {"dropmefiles.com", "dropmefile.com"}
DROPMeFILES_ID_RE = re.compile(r"^[A-Za-z0-9]{5}$")

# Public services often redirect to separate CDN hosts. These suffixes are
# trusted for resolved file downloads, in addition to the user-facing hosts.
DOWNLOAD_CDN_HOSTS = {"yandex.net", "mail.ru", "dropmefile.com"}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
RETRY_STATUSES = {429, 500, 502, 503, 504}


def _env_number(name: str, default, cast):
    try:
        value = cast(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default
    return max(0, value)


HTTP_RETRIES = _env_number("CLOUDGRAB_HTTP_RETRIES", 2, int)
HTTP_BACKOFF = _env_number("CLOUDGRAB_HTTP_BACKOFF", 0.5, float)
HTTP_MAX_REDIRECTS = _env_number("CLOUDGRAB_HTTP_MAX_REDIRECTS", 20, int)


class DropMeFilesError(Exception):
    """Raised when a DropMeFiles page cannot be turned into download jobs."""


class YandexResolveError(Exception):
    """The public-download API did not return a usable file URL."""


class DownloadHTTPError(IOError):
    """HTTP status and hostname without a signed download URL."""


@dataclass
class ResolvedJob:
    source_url: str
    direct_url: str
    file_name: str
    source: str
    referer: str | None = None


@dataclass
class GrabResult:
    zip_path: str
    saved_files: list[str]
    failed: list[tuple[str, str]]
    discovered: int  # len(attachments) after dedup — how many distinct links were found
    queued: int
    av_blocked: list[dict] = None  # [{"source_url", "file_name", "verdict"}, ...]
    av_warnings: list[dict] = None  # allowed but unverified, e.g. password-protected

    def __post_init__(self) -> None:
        if self.av_blocked is None:
            self.av_blocked = []
        if self.av_warnings is None:
            self.av_warnings = []


def host_allowed(url: str, allowed_hosts: set[str] | None = None) -> bool:
    """Accept public HTTP(S) targets; optional allowlist for a specific API."""
    try:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https"):
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host or parsed.port not in (None, 80, 443):
            return False
        try:
            if not ipaddress.ip_address(host).is_global:
                return False
        except ValueError:
            if "." not in host or host.endswith((".local", ".localhost", ".internal", ".test", ".invalid", ".home.arpa")):
                return False
        return allowed_hosts is None or any(
            host == allowed.lower().rstrip(".") or host.endswith("." + allowed.lower().rstrip("."))
            for allowed in allowed_hosts
        )
    except (TypeError, ValueError):
        return False


def _close_response(response) -> None:
    close = getattr(response, "close", None)
    if callable(close):
        close()


def request_get(
    session: requests.Session,
    url: str,
    allowed_hosts: set[str] | None,
    **kwargs,
):
    """
    GET with retries and manually validated redirects.

    Checking response.url only *after* requests followed a redirect would be
    too late: the SSRF request would already have happened. Every Location is
    therefore validated before the next connection.
    """
    if not host_allowed(url, allowed_hosts):
        raise IOError(f"URL или хост не разрешён: {url}")

    kwargs.pop("allow_redirects", None)
    current_url = url
    seen: set[str] = set()
    attempt = 0
    redirect_count = 0

    while True:
        try:
            response = session.get(current_url, allow_redirects=False, **kwargs)
        except requests.RequestException:
            if attempt >= HTTP_RETRIES:
                raise
            attempt += 1
            time.sleep(HTTP_BACKOFF * attempt)
            continue

        status = getattr(response, "status_code", 0)
        if status in RETRY_STATUSES and attempt < HTTP_RETRIES:
            _close_response(response)
            attempt += 1
            time.sleep(HTTP_BACKOFF * attempt)
            continue

        if status in REDIRECT_STATUSES:
            location = response.headers.get("Location")
            if location:
                redirect_count += 1
                if redirect_count > HTTP_MAX_REDIRECTS:
                    _close_response(response)
                    raise IOError("слишком много редиректов")
                next_url = urllib.parse.urljoin(current_url, location)
                if current_url in seen:
                    _close_response(response)
                    raise IOError("циклический редирект при скачивании")
                seen.add(current_url)
                _close_response(response)
                if not host_allowed(next_url):
                    raise IOError(f"редирект на неразрешённый хост: {next_url}")
                current_url = next_url
                continue

        final_url = getattr(response, "url", None) or current_url
        if not host_allowed(final_url):
            _close_response(response)
            raise IOError(f"конечный URL не разрешён: {final_url}")
        return response


def _download_hosts(allowed_hosts: set[str] | None) -> set[str] | None:
    return None if allowed_hosts is None else set(allowed_hosts) | DOWNLOAD_CDN_HOSTS


# ---------- Yandex ----------
def is_yandex(url: str) -> bool:
    return any(marker in url for marker in ("disk.yandex.", "yadi.sk/", "yandex.ru/d/", "disk.yandex.ru/d/"))


def yandex_direct(session: requests.Session, public_url: str) -> str:
    api = "https://cloud-api.yandex.net/v1/disk/public/resources/download"
    response = request_get(
        session,
        api,
        {"cloud-api.yandex.net"},
        params={"public_key": public_url},
        timeout=30,
    )
    try:
        payload = response.json()
    except ValueError:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    # API error codes are identifiers, not arbitrary server text/URLs: don't
    # leak public_key tokens or HTML error pages into logs and reports.
    code = payload.get("error")
    safe_code = code if isinstance(code, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,99}", code) else ""
    if response.status_code != 200:
        raise YandexResolveError(
            f"API Яндекс.Диска: HTTP {response.status_code}"
            + (f" ({safe_code})" if safe_code else "")
        )
    href = payload.get("href")
    if not isinstance(href, str) or not href.strip():
        raise YandexResolveError(
            "API Яндекс.Диска не вернул href"
            + (f" ({safe_code})" if safe_code else "")
        )
    return href


def yandex_original_name(session: requests.Session, public_url: str) -> str | None:
    # The download href's path is a content hash, not the original filename
    # (e.g. for a pasted link with no anchor text to fall back on) — this
    # metadata endpoint has an explicit "name" field with the real name.
    api = "https://cloud-api.yandex.net/v1/disk/public/resources"
    try:
        response = request_get(
            session,
            api,
            {"cloud-api.yandex.net"},
            params={"public_key": public_url},
            timeout=30,
        )
    except (requests.RequestException, IOError):
        return None
    if response.status_code != 200:
        return None
    try:
        payload = response.json()
    except ValueError:
        return None
    name = payload.get("name")
    return name if isinstance(name, str) and name.strip() else None


# ---------- Mail.ru ----------
def is_mailru(url: str) -> bool:
    return "cloud.mail.ru/public/" in url


def is_mailru_stock(url: str) -> bool:
    parsed = urllib.parse.urlsplit(url)
    return parsed.hostname == "cloud.mail.ru" and parsed.path.startswith("/stock/")


class MailruStockError(Exception):
    """A stock page is missing usable public download metadata."""


def _stock_page_object(page: str, field: str) -> dict:
    """Decode one embedded JSON object without executing the page's JS."""
    marker = "window.cloudSettings="
    start = page.find(marker)
    if start == -1:
        raise MailruStockError("страница Stock не содержит cloudSettings")
    end = page.lower().find("</script>", start)
    script = page[start:end if end != -1 else None]
    match = re.search(r'"' + re.escape(field) + r'"\s*:\s*\{', script)
    if not match:
        raise MailruStockError(f"в странице Stock отсутствует {field}")
    try:
        value, _ = json.JSONDecoder().raw_decode(script[match.end() - 1:])
    except ValueError as exc:
        raise MailruStockError(f"не удалось прочитать {field} из Stock") from exc
    if not isinstance(value, dict):
        raise MailruStockError(f"некорректный {field} в Stock")
    return value


def parse_mailru_stock_page(page: str, page_url: str) -> list[ResolvedJob]:
    """Resolve stock file metadata from the public page, never trusting its AV flag."""
    stock_id = urllib.parse.urlsplit(page_url).path.removeprefix("/stock/").strip("/")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", stock_id):
        raise MailruStockError("некорректный идентификатор Stock")

    dispatcher = _stock_page_object(page, "dispatcher")
    base = (dispatcher.get("stock") or {}).get("url")
    if not isinstance(base, str) or not host_allowed(base, {"datacloudmail.ru", "cloud.mail.ru"}):
        raise MailruStockError("Stock CDN указывает на недоверенный хост")
    parsed_base = urllib.parse.urlsplit(base)
    if parsed_base.scheme != "https" or not parsed_base.path.rstrip("/").endswith("/stock") or parsed_base.query or parsed_base.fragment:
        raise MailruStockError("некорректный адрес Stock CDN")

    folder = _stock_page_object(page, "folder")
    if folder.get("bundle") not in ("/", stock_id):
        raise MailruStockError("страница Stock не соответствует ссылке")
    expiry = folder.get("dwl_exp")
    if isinstance(expiry, (int, float)) and expiry <= time.time():
        raise MailruStockError("токен загрузки Stock истёк")
    items = folder.get("list")
    counts = folder.get("count")
    if not isinstance(items, list) or not isinstance(counts, dict):
        raise MailruStockError("страница Stock не содержит полного списка файлов")
    if counts.get("folders") or counts.get("files") != len(items) or not items:
        raise MailruStockError("список файлов Stock неполный или содержит папки")

    jobs = []
    for item in items:
        if not isinstance(item, dict) or item.get("type") != "file" or item.get("bundle") != stock_id:
            raise MailruStockError("неподдерживаемый элемент Stock")
        stock_path = item.get("stockId")
        token = item.get("dwl_token")
        name = item.get("name")
        if (
            # Older Stock pages include stockId; current pages identify the
            # file with id/stock instead. Neither is used in the CDN URL, but
            # validate stockId's bundle when it is present.
            (stock_path is not None and (
                not isinstance(stock_path, str)
                or not stock_path.startswith(stock_id + "/")
                or any(part in ("", ".", "..") for part in stock_path.split("/"))
            ))
            or not isinstance(token, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]+", token)
            or not isinstance(name, str)
            or not name.strip()
        ):
            raise MailruStockError("у файла Stock отсутствует ID, имя или токен")
        # A browser HAR for this Stock share confirms the successful request:
        # /stock/get/<dwl_token>/<filename> (no ?key=). The optional stockId
        # identifies the item in older page metadata, not the download path.
        direct = (
            base.rstrip("/") + "/get/" +
            urllib.parse.quote(token, safe="") + "/" +
            urllib.parse.quote(name, safe="")
        )
        # Cross-origin browser navigation sends the Cloud origin as Referer.
        jobs.append(ResolvedJob(page_url, direct, name, "mailru-stock", referer="https://cloud.mail.ru/"))
    return jobs


def resolve_mailru_stock(session: requests.Session, public_url: str) -> list[ResolvedJob]:
    response = request_get(session, public_url, {"cloud.mail.ru"}, timeout=30)
    if response.status_code != 200 or urllib.parse.urlsplit(response.url).hostname != "cloud.mail.ru":
        raise MailruStockError(f"страница Stock недоступна (HTTP {response.status_code})")
    return parse_mailru_stock_page(response.text, public_url)


# ---------- DropMeFiles ----------
def is_dropmefiles(url: str) -> bool:
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host == DROPMeFILES_HOST or host.endswith("." + DROPMeFILES_HOST)


def _dropmefiles_page_url(public_url: str) -> str:
    parsed = urllib.parse.urlsplit(public_url)
    path = parsed.path.strip("/")
    if not path:
        raise DropMeFilesError("пустая ссылка DropMeFiles")
    if path.startswith("g/") or "/" in path:
        raise DropMeFilesError("групповые ссылки и вложенные пути DropMeFiles пока не поддерживаются")
    if not DROPMeFILES_ID_RE.match(path):
        raise DropMeFilesError("неожиданный формат ссылки DropMeFiles")
    return urllib.parse.urlunsplit(("https", DROPMeFILES_HOST, "/" + path, "", ""))


def _dropmefiles_js_var(page: str, name: str) -> str | None:
    match = re.search(rf"\bvar\s+{re.escape(name)}\s*=\s*'([^']*)'", page)
    return match.group(1) if match else None


def _dropmefiles_js_int(page: str, name: str) -> int | None:
    match = re.search(rf"\bvar\s+{re.escape(name)}\s*=\s*(-?\d+)", page)
    return int(match.group(1)) if match else None


def _parse_dropmefiles_downloadurl(value: str) -> tuple[str, str, str] | None:
    # data-downloadurl looks like "mime:filename:https://cdn/...". Filenames
    # may themselves contain a colon, so anchor on the first colon (MIME has
    # none) and on the trailing http(s) URL instead of a plain split(":", 2).
    match = re.match(r"^([^:]+):(.*):(https?://.+)$", html_lib.unescape(value), re.S)
    if not match:
        return None
    mime, file_name, direct_url = match.groups()
    return mime, file_name, direct_url


def parse_dropmefiles_page(page: str, page_url: str) -> list[ResolvedJob]:
    """
    Turn a public DropMeFiles upload page into one job per file.

    We intentionally do not download the site's aggregate ZIP: downloading
    each file separately lets the existing pipeline AV-scan every file and
    keep original names. The page normally lists every file; if the listed
    count differs from UFILES, we fail closed instead of silently dropping
    files.
    """
    upload_id = _dropmefiles_js_var(page, "UPLOADID")
    files_count = _dropmefiles_js_int(page, "UFILES")
    status = _dropmefiles_js_int(page, "USTATUS")
    expires = _dropmefiles_js_int(page, "UTIMEOUT")

    if not upload_id:
        raise DropMeFilesError("страница не содержит UPLOADID (недействительная или просроченная ссылка)")
    if status not in (None, 0):
        raise DropMeFilesError("ссылка просрочена или файлы удалены")
    if expires is not None and expires > 0 and expires <= int(time.time()):
        raise DropMeFilesError("срок хранения файлов истёк")
    if files_count is None:
        raise DropMeFilesError("страница не содержит количество файлов")
    if files_count <= 0:
        raise DropMeFilesError("файлы отсутствуют (ссылка просрочена или удалена)")
    if 'id="passwordForm"' in page or 'name="upass"' in page:
        raise DropMeFilesError("ссылка защищена паролем DropMeFiles; пароль не передаётся в приложении")

    jobs: list[ResolvedJob] = []
    for tag_match in re.finditer(r"<li\b[^>]*>", page, re.I):
        tag = tag_match.group(0)
        id_match = re.search(r'\bid="(\d+)"', tag)
        dl_match = re.search(r'\bdata-downloadurl="([^"]+)"', tag, re.I)
        if not id_match or not dl_match:
            continue

        parsed = _parse_dropmefiles_downloadurl(dl_match.group(1))
        if parsed is None:
            continue
        _mime, file_name, direct_url = parsed
        if not host_allowed(direct_url, DROPMeFILES_CDN_HOSTS):
            continue

        fallback_name = urllib.parse.unquote(
            os.path.basename(urllib.parse.urlsplit(direct_url).path)
        )
        final_name = sanitize_filename(file_name or fallback_name or f"dropmefiles_{id_match.group(1)}")
        jobs.append(
            ResolvedJob(
                source_url=page_url,
                direct_url=direct_url,
                file_name=final_name,
                source="dropmefiles",
                referer=page_url,
            )
        )

    if not jobs:
        raise DropMeFilesError("на странице не найдено ни одного файла для скачивания")
    if len(jobs) != files_count:
        raise DropMeFilesError(
            f"страница содержит {len(jobs)} из {files_count} файлов; "
            "не скачиваю частичный список"
        )
    return jobs


def resolve_dropmefiles(session: requests.Session, public_url: str) -> list[ResolvedJob]:
    page_url = _dropmefiles_page_url(public_url)
    response = request_get(session, page_url, {DROPMeFILES_HOST}, timeout=30)
    if response.status_code != 200:
        raise DropMeFilesError(f"HTTP {response.status_code} при открытии страницы")

    final_path = urllib.parse.urlsplit(response.url).path.rstrip("/")
    expected_path = urllib.parse.urlsplit(page_url).path.rstrip("/")
    if final_path != expected_path:
        raise DropMeFilesError("ссылка просрочена или перенаправляет на главную страницу")

    return parse_dropmefiles_page(response.text, page_url)


def mailru_base_url_from_public_page(session: requests.Session, public_url: str) -> str | None:
    response = request_get(session, public_url, {"cloud.mail.ru"}, timeout=30)
    if response.status_code != 200:
        return None
    # Mail.ru has served this either as an array (`"weblink_get":[{"count":1,...}]`,
    # legacy) or a plain object (`"weblink_get":{"count":"1",...}`, current) —
    # match either, and don't hardcode "count"'s type (str vs int).
    match = re.search(r'"weblink_get":\[?\{[^{}]*"url":"([^"]+)"', response.text)
    return match.group(1) if match else None


def mailru_list_dir(session: requests.Session, weblink_path: str, offset: int = 0, limit: int = 500) -> dict:
    api = "https://cloud.mail.ru/api/v2/folder"
    response = request_get(
        session,
        api,
        {"cloud.mail.ru"},
        params={"weblink": weblink_path, "offset": offset, "limit": limit, "api": 2},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()["body"]


def mailru_collect_files(session: requests.Session, weblink_path: str, base_url: str) -> list[tuple[str, str]]:
    # Mail.ru's public download links no longer need a "?key=" token appended
    # (the old /api/v2/tokens/download endpoint now 403s for anonymous
    # sessions) — base_url + item path alone already serves the file.
    results: list[tuple[str, str]] = []

    def safe(path: str) -> str:
        # Only path separators stay literal. In particular '?', '#', '%' and
        # backslashes in real filenames must not change URL semantics.
        return urllib.parse.quote(path, safe="/")

    def walk(path: str) -> None:
        offset = 0
        limit = 500
        while True:
            payload = mailru_list_dir(session, path, offset=offset, limit=limit)
            items = payload.get("list", [])
            if not items:
                break
            for item in items:
                name = item.get("name") or "file"
                item_type = item.get("type")
                # Mail.ru's weblink is the opaque resource ID, NOT a parent
                # directory: a file named sample.pdf may have weblink
                # Demo/fixture-id. Appending /sample.pdf gives CDN HTTP 404.
                wl = item.get("weblink") or ""
                item_path = wl.strip("/") or f"{path.strip('/')}/{name}"
                if item_type == "folder":
                    walk(item_path)
                elif item_type == "file":
                    direct_url = f"{base_url}/{safe(item_path)}"
                    results.append((direct_url, name))
            offset += limit
            if len(items) < limit:
                break

    walk(weblink_path.strip("/"))
    return results


def build_session() -> requests.Session:
    session = requests.Session()
    # Ignore system proxy settings: a proxy could resolve a different (private)
    # address after our validation. The adapter validates and pins each TCP IP.
    session.trust_env = False
    adapter = PublicHTTPAdapter()
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers["User-Agent"] = "Mozilla/5.0 (X11; Linux) CloudGrab/1.0"
    return session


MAX_FILENAME_BYTES = 200

# HTML attachment labels sometimes include a display-size after the actual
# extension: "report.pdf (1,5 МБ)". Without removing it Windows sees an
# extension of ".pdf (1,5 МБ)" and does not open the file as a PDF.
_TRAILING_DISPLAY_SIZE = re.compile(
    r"(?P<filename>.+\.[^.\s()]{1,16})\s*"
    r"\(\s*\d[\d\s\u00a0\u202f]*(?:[.,]\d+)?\s*"
    r"(?:[KMGTPE]?i?B|[КМГТ]?и?Б|bytes?|байт(?:а|ов)?)\s*\)$",
    re.IGNORECASE,
)


def _is_windows_reserved(name: str) -> bool:
    # Windows treats CON, CON.txt and even "CON .txt" as device names.
    stem = os.path.splitext(name)[0].strip(" .").upper()
    return stem in _WINDOWS_RESERVED_NAMES


def _truncate_filename(name: str, limit: int = MAX_FILENAME_BYTES) -> str:
    """Limit a UTF-8 filename while trying to keep its extension."""
    if len(name.encode("utf-8")) <= limit:
        return name

    root, ext = os.path.splitext(name)
    ext_bytes = ext.encode("utf-8")
    if len(ext_bytes) > 32:
        # An absurdly long "extension" is just part of the name.
        root, ext, ext_bytes = name, "", b""

    budget = max(1, limit - len(ext_bytes))
    root_bytes = root.encode("utf-8")
    if len(root_bytes) > budget:
        root = root_bytes[:budget].decode("utf-8", errors="ignore")

    result = (root + ext).rstrip(" .")
    if result in ("", ".", ".."):
        result = "file"
    return result


def sanitize_filename(name: str) -> str:
    """
    Strip any path components/traversal so a name coming from untrusted
    input (e.g. narod-attachment anchor text, fully attacker-controlled)
    can never escape the download directory when joined with Path("/").

    os.path.basename() alone neutralizes both "../../etc/x" (keeps only the
    last component) and "/etc/passwd" (same) — but re-check the result isn't
    empty/"."/".." (e.g. name ending in "/", or name == "..").

    Clients extract the resulting ZIP on Windows, so also replace characters
    Windows does not allow (including backslash, which would otherwise act as
    a path separator), avoid reserved device names, and cap the UTF-8 length.
    """
    candidate = os.path.basename((name or "").strip().replace("\\", "/"))
    candidate = _TRAILING_DISPLAY_SIZE.sub(r"\g<filename>", candidate)
    candidate = _WINDOWS_INVALID_CHARS.sub("_", candidate)
    candidate = candidate.rstrip(" .")
    if candidate in ("", ".", ".."):
        candidate = "file"
    if _is_windows_reserved(candidate):
        candidate = "_" + candidate
    candidate = _truncate_filename(candidate)
    if _is_windows_reserved(candidate):
        candidate = "_" + candidate
    return candidate


_WINDOWS_INVALID_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def safe_arcname(name: str) -> str:
    """
    Final ZIP-entry guard: only a plain Windows-safe basename is allowed.

    saved_files are produced by sanitize_filename(), but this deliberately
    rejects anything unexpected instead of silently repairing it, so a bug
    elsewhere cannot create a ZIP that escapes the extraction directory.
    """
    candidate = name or ""
    if (
        candidate in ("", ".", "..")
        or candidate != os.path.basename(candidate)
        or _WINDOWS_INVALID_CHARS.search(candidate)
        or candidate != candidate.rstrip(" .")
        or _is_windows_reserved(candidate)
        or len(candidate.encode("utf-8")) > MAX_FILENAME_BYTES
    ):
        raise IOError(f"недопустимое имя файла для ZIP: {name!r}")
    return candidate


def make_unique_name(name: str, used_names: set[str]) -> str:
    candidate = sanitize_filename(name)
    root, ext = os.path.splitext(candidate)
    idx = 1
    # Windows extraction is case-insensitive, and _report.json belongs to the
    # service rather than to downloaded content.
    while candidate.casefold() == "_report.json" or candidate.casefold() in used_names:
        if candidate.casefold() == "_report.json":
            candidate = "_" + candidate
            root, ext = os.path.splitext(candidate)
            continue
        idx += 1
        candidate = _truncate_filename(f"{root}__{idx}{ext}")
    used_names.add(candidate.casefold())
    return candidate


def resolve_jobs(attachments: Iterable[AttachmentLink], allowed_hosts: set[str] | None = None) -> tuple[list[ResolvedJob], list[tuple[str, str]]]:
    allowed = allowed_hosts
    download_hosts = _download_hosts(allowed)
    session = build_session()
    jobs: list[ResolvedJob] = []
    failed: list[tuple[str, str]] = []

    for item in attachments:
        if not host_allowed(item.url, allowed):
            failed.append((item.url, "host not allowed"))
            continue
        try:
            if is_yandex(item.url):
                try:
                    direct = yandex_direct(session, item.url)
                except YandexResolveError as exc:
                    failed.append((item.url, f"yandex: {exc}"))
                    continue
                if not host_allowed(direct, download_hosts):
                    failed.append((item.url, "yandex: direct link points to an untrusted host"))
                    continue
                file_name = (
                    item.name.strip()
                    or yandex_original_name(session, item.url)
                    or os.path.basename(urllib.parse.urlparse(direct).path)
                    or "yandex_file"
                )
                jobs.append(ResolvedJob(source_url=item.url, direct_url=direct, file_name=file_name, source=item.source))
            elif is_mailru(item.url):
                # Strip any query string/fragment (e.g. "?utm_source=..." —
                # routinely added by chat apps when a link is shared) before
                # extracting the weblink path: Mail.ru's folder API rejects
                # it outright (400 "invalid") if it leaks through.
                parsed = urllib.parse.urlsplit(item.url)
                clean_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
                base_url = mailru_base_url_from_public_page(session, clean_url)
                if not base_url:
                    failed.append((item.url, "mailru: cannot read public page"))
                    continue
                if not host_allowed(base_url, download_hosts):
                    failed.append((item.url, "mailru: download base URL points to an untrusted host"))
                    continue
                weblink_path = clean_url.split("cloud.mail.ru/public/", 1)[1].strip("/")
                files = mailru_collect_files(session, weblink_path, base_url)
                if not files:
                    failed.append((item.url, "mailru: no files found"))
                    continue
                for direct_url, file_name in files:
                    jobs.append(ResolvedJob(source_url=item.url, direct_url=direct_url, file_name=file_name, source=item.source))
            elif is_dropmefiles(item.url):
                try:
                    jobs.extend(resolve_dropmefiles(session, item.url))
                except DropMeFilesError as exc:
                    failed.append((item.url, f"dropmefiles: {exc}"))
            elif is_mailru_stock(item.url):
                try:
                    jobs.extend(resolve_mailru_stock(session, item.url))
                except MailruStockError as exc:
                    failed.append((item.url, f"mailru stock: {exc}"))
            else:
                name = item.name.strip() or urllib.parse.unquote(
                    os.path.basename(urllib.parse.urlsplit(item.url).path)
                ) or "download"
                jobs.append(ResolvedJob(item.url, item.url, name, item.source))
        except Exception as exc:  # noqa: BLE001
            failed.append((item.url, f"resolve failed: {exc}"))

    return jobs, failed


def stream_download(
    session: requests.Session,
    url: str,
    destination: Path,
    referer: str | None = None,
    allowed_hosts: set[str] | None = None,
) -> None:
    """
    Download to a temporary file and only publish the final name after the
    body was received completely.

    The old version wrote directly to `destination`; if the connection died
    mid-transfer, the caller could still pack that truncated file into the
    output ZIP. That is especially dangerous for large DropMeFiles uploads.
    """
    headers = {"Referer": referer} if referer else None
    download_hosts = _download_hosts(allowed_hosts)
    tmp_path: Path | None = None
    try:
        with request_get(
            session,
            url,
            download_hosts,
            stream=True,
            timeout=(30, 300),
            headers=headers,
        ) as response:
            # requests.HTTPError includes the full download URL, which may
            # contain private CDN tokens. Surface the actual failing host and
            # status without logging or packing those tokens into _report.json.
            if response.status_code >= 400:
                final_host = urllib.parse.urlsplit(
                    getattr(response, "url", None) or url
                ).hostname or "неизвестный хост"
                raise DownloadHTTPError(
                    f"HTTP {response.status_code} при скачивании с {final_host}"
                )
            response.raise_for_status()

            content_type = (response.headers.get("Content-Type") or "").lower()
            content_disposition = response.headers.get("Content-Disposition")
            if content_type.startswith("text/html") and not content_disposition:
                raise IOError("сервер вернул HTML вместо файла (ссылка просрочена?)")

            expected_length: int | None = None
            raw_length = response.headers.get("Content-Length")
            content_encoding = (response.headers.get("Content-Encoding") or "").lower()
            if raw_length and raw_length.isdigit() and content_encoding in ("", "identity"):
                expected_length = int(raw_length)

            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{destination.name}.",
                suffix=".part",
                dir=str(destination.parent),
            )
            tmp_path = Path(tmp_name)
            written = 0
            with os.fdopen(fd, "wb") as file_handle:
                for chunk in response.iter_content(chunk_size=1024 * 1024):
                    if not chunk:
                        continue
                    file_handle.write(chunk)
                    written += len(chunk)

            if expected_length is not None and written != expected_length:
                raise IOError(
                    f"неполная загрузка: получено {written} из {expected_length} байт"
                )

            os.replace(tmp_path, destination)
            tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def pack_zip_from_saved_files(
    out_zip: Path,
    files_dir: Path,
    saved_files: list[str],
    report_path: Path,
) -> None:
    """
    Build the output ZIP from the explicit list of successfully saved files.

    Never iterate the download directory: a partial/stray file that was not
    accepted by avscan must not leak into the archive.
    """
    arcnames: list[str] = []
    seen_names: set[str] = set()
    for name in saved_files:
        arcname = safe_arcname(name)
        key = arcname.casefold()
        if key == "_report.json" or key in seen_names:
            raise IOError(f"дубликат или зарезервированное имя в ZIP: {name!r}")
        seen_names.add(key)
        arcnames.append(arcname)

    missing = [name for name in saved_files if not (files_dir / name).is_file()]
    if missing:
        raise IOError(f"не найдены скачанные файлы для ZIP: {', '.join(missing)}")

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, arcname in sorted(zip(saved_files, arcnames), key=lambda item: item[1]):
            path = files_dir / name
            archive.write(path, arcname=arcname)
        archive.write(report_path, arcname="_report.json")


def write_report(
    report_path: Path,
    discovered: int,
    queued: int,
    saved: list[str],
    failed: list[tuple[str, str]],
    av_blocked: list[dict] | None = None,
    av_warnings: list[dict] | None = None,
) -> None:
    report = {
        "discovered_links": discovered,
        "queued_downloads": queued,
        "saved_files": saved,
        "failed": [{"url": url, "reason": reason} for url, reason in failed],
        "av_blocked": av_blocked or [],
        "av_warnings": av_warnings or [],
    }
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")


def dedupe_attachments(attachments: Iterable[AttachmentLink]) -> list[AttachmentLink]:
    seen: set[str] = set()
    result: list[AttachmentLink] = []
    for item in attachments:
        if item.url in seen:
            continue
        seen.add(item.url)
        result.append(item)
    return result


def grab_from_attachments_to_zip(
    attachments: Iterable[AttachmentLink],
    out_zip_path: str,
    allowed_hosts: set[str] | None = None,
    progress_cb: ProgressCallback | None = None,
) -> GrabResult:
    def report_progress(**fields) -> None:
        if progress_cb is not None:
            try:
                progress_cb(fields)
            except Exception:  # noqa: BLE001 - progress reporting must never break the grab
                pass

    attachments = dedupe_attachments(attachments)

    report_progress(stage="resolving")
    jobs, failed = resolve_jobs(attachments, allowed_hosts)
    download_hosts = _download_hosts(allowed_hosts)
    session = build_session()
    saved_files: list[str] = []
    av_blocked: list[dict] = []
    av_warnings: list[dict] = []
    used_names: set[str] = set()
    total_jobs = len(jobs)

    out_zip = Path(out_zip_path)
    out_zip.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="cloudgrab_") as tmp_dir_name:
        tmp_dir = Path(tmp_dir_name)
        files_dir = tmp_dir / "files"
        files_dir.mkdir(parents=True, exist_ok=True)

        for index, job in enumerate(jobs, start=1):
            final_name = make_unique_name(job.file_name, used_names)
            destination = files_dir / final_name
            report_progress(stage="downloading", done=index - 1, total=total_jobs, current=final_name)
            try:
                stream_download(
                    session,
                    job.direct_url,
                    destination,
                    referer=job.referer,
                    allowed_hosts=download_hosts,
                )
            except Exception as exc:
                destination.unlink(missing_ok=True)
                # CDN URLs contain a short-lived signed stock token. Requests
                # exceptions may embed the full URL: never put it in reports.
                reason = (
                    (str(exc) if isinstance(exc, DownloadHTTPError) else
                     f"{type(exc).__name__}: stock CDN недоступен")
                    if job.source == "mailru-stock"
                    else str(exc)
                )
                failed.append((job.source_url, f"download failed: {reason}"))
                report_progress(stage="downloading", done=index, total=total_jobs, current=final_name)
                continue

            report_progress(stage="scanning", done=index - 1, total=total_jobs, current=final_name)
            scan_result = avscan.scan_path(destination)
            if not scan_result.clean:
                destination.unlink(missing_ok=True)
                failed.append((job.source_url, f"virus scan: {final_name}: {scan_result.verdict}"))
                av_blocked.append({
                    "source_url": job.source_url,
                    "file_name": final_name,
                    "verdict": scan_result.verdict,
                })
            else:
                saved_files.append(final_name)
                if scan_result.warning:
                    av_warnings.append({
                        "source_url": job.source_url,
                        "file_name": final_name,
                        "warning": scan_result.warning,
                        "verdict": scan_result.verdict,
                    })
            report_progress(stage="downloading", done=index, total=total_jobs, current=final_name)

        report_progress(stage="packing")
        write_report(
            tmp_dir / "_report.json",
            len(attachments),
            len(jobs),
            saved_files,
            failed,
            av_blocked,
            av_warnings,
        )

        pack_zip_from_saved_files(
            out_zip,
            files_dir,
            saved_files,
            tmp_dir / "_report.json",
        )

    report_progress(stage="done")
    return GrabResult(
        zip_path=str(out_zip),
        saved_files=saved_files,
        failed=failed,
        discovered=len(attachments),
        queued=len(jobs),
        av_blocked=av_blocked,
        av_warnings=av_warnings,
    )


def grab_from_html_text_to_zip(html_text: str, out_zip_path: str, allowed_hosts: set[str] | None = None) -> GrabResult:
    attachments = extract_attachments(html_text)
    return grab_from_attachments_to_zip(attachments, out_zip_path, allowed_hosts)


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Download public Yandex/Mail.ru/DropMeFiles links from HTML and/or a plain link list, and pack them into a ZIP")
    parser.add_argument("zip_file", help="Output ZIP file")
    parser.add_argument("--html", dest="html_file", help="Input HTML file")
    parser.add_argument("--links", dest="links_file", help="Text file with one public link per line")
    args = parser.parse_args()

    if not args.html_file and not args.links_file:
        parser.error("provide --html and/or --links")

    attachments: list[AttachmentLink] = []
    if args.html_file:
        html_text = Path(args.html_file).read_text(encoding="utf-8", errors="ignore")
        attachments.extend(extract_attachments(html_text))
    if args.links_file:
        links_text = Path(args.links_file).read_text(encoding="utf-8", errors="ignore")
        attachments.extend(parse_urls_text(links_text))

    result = grab_from_attachments_to_zip(attachments, args.zip_file)
    print(f"ZIP: {result.zip_path}")
    print(f"Discovered links: {result.discovered}")
    print(f"Queued downloads: {result.queued}")
    print(f"Saved files: {len(result.saved_files)}")
    print(f"Failed: {len(result.failed)}")
    if result.av_blocked:
        print(f"Blocked by antivirus: {len(result.av_blocked)}")


if __name__ == "__main__":
    main()
