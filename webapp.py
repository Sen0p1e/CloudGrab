from __future__ import annotations

import hmac
import ipaddress
import tempfile
import threading
from pathlib import Path

from flask import (
    Flask,
    abort,
    has_request_context,
    jsonify,
    redirect,
    render_template_string,
    request,
    send_file,
    session,
    url_for,
)

import auth
import notify
from downloader import dedupe_attachments, grab_from_attachments_to_zip
from extractor import extract_attachments, parse_urls_text, summarize_extensions

import os
import json
import secrets
import uuid
import time
import logging

from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024

# Sessions are signed with a server-side secret. install.sh generates one in
# /etc/cloudgrab/cloudgrab.env. If it is missing (local development), a random
# key is used and every restart invalidates existing sessions.
_secret_key = os.environ.get("CLOUDGRAB_SECRET_KEY", "").strip()
if not _secret_key:
    _secret_key = secrets.token_hex(32)
app.config["SECRET_KEY"] = _secret_key

# AD password must never travel over plain HTTP in production. Enable the
# Secure cookie flag together with HTTPS; it is configurable so local
# `python webapp.py` development over http:// still works.
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get(
    "CLOUDGRAB_COOKIE_SECURE", "1"
).lower() in ("1", "true", "yes", "on")
try:
    _session_hours = max(1, int(os.environ.get("CLOUDGRAB_SESSION_HOURS", "8")))
except ValueError:
    _session_hours = 8
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=_session_hours)

# ---------------------------
# in-memory job registry
#
# NOTE: state lives in this process's memory, so gunicorn must run with a
# single worker (-w 1) — a request that lands on a different worker than the
# one running the job would not see its progress. See README.
# ---------------------------

JOBS: dict[str, dict] = {}
JOBS_LOCK = threading.Lock()
JOB_TTL_SECONDS = 3600  # finished jobs older than this get swept
JOB_STALE_SECONDS = 86400  # dead/incomplete jobs are marked failed after this
JOB_SWEEP_INTERVAL = 300.0


def _update_job(job_id: str, **fields) -> None:
    with JOBS_LOCK:
        job = JOBS.setdefault(job_id, {})
        job.update(fields)
        job["updated"] = time.time()


def _get_job(job_id: str) -> dict | None:
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        return dict(job) if job is not None else None


def _remove_zip(zip_path: str | None) -> None:
    if not zip_path:
        return
    try:
        Path(zip_path).unlink(missing_ok=True)
    except OSError:
        pass


def _sweep_old_jobs() -> None:
    """
    Remove expired finished jobs and fail abandoned jobs whose worker died.

    A living download thread is never killed: large files and long jobs are
    intentionally not subject to an execution-time limit.
    """
    now = time.time()
    stale_jobs = []
    abandoned_zips = []
    with JOBS_LOCK:
        stale_ids = []
        for job_id, job in JOBS.items():
            updated = job.get("updated", job.get("created", now))
            status = job.get("status")
            if status in ("done", "error") and now - updated >= JOB_TTL_SECONDS:
                stale_ids.append(job_id)
                continue
            if status not in ("done", "error") and now - updated >= JOB_STALE_SECONDS:
                worker = job.get("worker")
                if worker is not None and worker.is_alive():
                    continue
                job.update(
                    status="error",
                    stage="error",
                    error="Задача прервана: рабочий поток завершился без результата",
                    updated=now,
                )
                abandoned_zips.append(job.get("zip_path"))
        stale_jobs = [JOBS.pop(job_id) for job_id in stale_ids]

    for job in stale_jobs:
        _remove_zip(job.get("zip_path"))
    for zip_path in abandoned_zips:
        _remove_zip(zip_path)


def _cleanup_orphan_zips() -> None:
    """Delete old cloudgrab temporary ZIPs not referenced by a live job."""
    cutoff = time.time() - JOB_TTL_SECONDS
    with JOBS_LOCK:
        active = {
            job["zip_path"]
            for job in JOBS.values()
            if job.get("zip_path")
        }
    try:
        candidates = Path(tempfile.gettempdir()).glob("cloudgrab_*.zip")
        for path in candidates:
            try:
                if str(path) not in active and path.stat().st_mtime < cutoff:
                    path.unlink(missing_ok=True)
            except OSError:
                pass
    except OSError:
        pass


_MAINTENANCE_LOCK = threading.Lock()
_MAINTENANCE_STARTED = False
_MAINTENANCE_STOP = threading.Event()


def _maintenance_loop() -> None:
    while not _MAINTENANCE_STOP.wait(JOB_SWEEP_INTERVAL):
        try:
            _sweep_old_jobs()
            _cleanup_orphan_zips()
        except Exception as exc:  # noqa: BLE001 - housekeeping must not kill the thread
            logger.exception("job maintenance failed: %s", exc)


def _start_maintenance() -> None:
    global _MAINTENANCE_STARTED
    with _MAINTENANCE_LOCK:
        if _MAINTENANCE_STARTED:
            return
        _MAINTENANCE_STARTED = True
    _cleanup_orphan_zips()
    thread = threading.Thread(
        target=_maintenance_loop,
        name="cloudgrab-maintenance",
        daemon=True,
    )
    thread.start()

# ---------------------------
# logging
# ---------------------------

LOG_DIR = os.environ.get("CLOUDGRAB_LOG_DIR", "./logs")
os.makedirs(LOG_DIR, exist_ok=True)

logger = logging.getLogger("cloudgrab")
logger.setLevel(logging.INFO)

if not logger.handlers:
    handler = RotatingFileHandler(
        os.path.join(LOG_DIR, "access.log"),
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)

if not os.environ.get("CLOUDGRAB_SECRET_KEY", "").strip():
    logger.warning(
        "CLOUDGRAB_SECRET_KEY is not set - using a random key; sessions will "
        "not survive a restart"
    )


def now_iso():
    """One timezone for every event, regardless of host/container TZ."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_trusted_proxies(
    value: str,
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    networks = []
    for item in (value or "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return tuple(networks)


# Forwarding headers are trusted only when the TCP peer is one of these
# proxies. nginx on the same host is covered by the loopback entries. If nginx
# runs on a different host, add its address/CIDR to CLOUDGRAB_TRUSTED_PROXIES.
TRUSTED_PROXIES = _parse_trusted_proxies(
    os.environ.get("CLOUDGRAB_TRUSTED_PROXIES", "127.0.0.1/32,::1/128")
)


def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _is_trusted_proxy(value: str | None) -> bool:
    if not value:
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in TRUSTED_PROXIES)


def get_client_ip() -> str:
    """
    Return the real client address without trusting arbitrary forwarding
    headers from the network.

    nginx sets X-Real-IP itself and overwrites X-Forwarded-For with
    $remote_addr (see nginx.conf). Forwarding headers are only read when the
    immediate TCP peer is a configured trusted proxy.
    """
    remote = request.remote_addr or "-"
    if not _is_trusted_proxy(remote):
        return remote

    real_ip = _valid_ip(request.headers.get("X-Real-IP"))
    if real_ip:
        return real_ip

    forwarded = request.headers.get("X-Forwarded-For", "")
    # Walk right-to-left: the rightmost entry is the one added by the closest
    # proxy. Skip further trusted proxies; return the first untrusted address.
    for candidate in reversed([part.strip() for part in forwarded.split(",")]):
        ip = _valid_ip(candidate)
        if ip and not _is_trusted_proxy(ip):
            return ip

    return remote


def log_event(event: str, **fields):
    # Request handlers get the authenticated user automatically. Background
    # job threads have no request context, so they pass user= explicitly.
    if "user" not in fields and has_request_context():
        fields["user"] = get_current_user()

    payload = {
        "ts": now_iso(),
        "event": event,
        **fields,
    }
    logger.info(json.dumps(payload, ensure_ascii=False))


# ---------------------------
# authentication helpers
# ---------------------------

PUBLIC_ENDPOINTS = {"login", "login_post", "static"}


def get_current_user() -> str:
    """Plain domain login from the session, or '-' when not authenticated."""
    if not has_request_context():
        return "-"
    return str(session.get("user") or "-")


def _csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _csrf_valid() -> bool:
    expected = session.get("csrf_token") or ""
    supplied = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token")
        or ""
    )
    return bool(expected and supplied and hmac.compare_digest(expected, supplied))


def _safe_next(target: str | None) -> str:
    """Only allow same-site relative redirects."""
    target = (target or "").strip()
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        return ""
    return target


def _is_https_request() -> bool:
    forwarded = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip()
    return request.is_secure or forwarded.lower() == "https"


def _env_number(name: str, default, cast):
    try:
        value = cast(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


LOGIN_LIMITER = auth.LoginRateLimiter(
    max_failures=_env_number("CLOUDGRAB_LOGIN_MAX_FAILURES", 5, int),
    window_seconds=_env_number("CLOUDGRAB_LOGIN_WINDOW_SECONDS", 300.0, float),
    lockout_seconds=_env_number("CLOUDGRAB_LOGIN_LOCKOUT_SECONDS", 900.0, float),
)


@app.before_request
def require_login():
    """AD authentication is mandatory for every route except the login form."""
    if request.endpoint in PUBLIC_ENDPOINTS:
        return None
    if get_current_user() != "-":
        return None

    if request.path.endswith("/status"):
        return jsonify({"error": "auth_required", "login_url": url_for("login")}), 401
    return redirect(url_for("login", next=_safe_next(request.path)))


@app.before_request
def protect_csrf():
    """Reject state-changing requests without the session CSRF token."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and request.endpoint != "static":
        if not _csrf_valid():
            log_event(
                "csrf_rejected",
                ip=get_client_ip(),
                method=request.method,
                path=request.path,
            )
            abort(400, "CSRF token отсутствует или неверен")
    return None


def _render_login(
    error: str = "",
    status: int = 200,
    retry_after: int = 0,
    next_target: str = "",
):
    ad_config = auth.ADConfig.from_env()
    response = app.response_class(
        render_template_string(
            LOGIN_TEMPLATE,
            csrf_token=_csrf_token(),
            ad_domain=ad_config.domain,
            ad_short_domain=ad_config.domain.split(".", 1)[0].upper(),
            error=error,
            ad_hint=auth.config_error(),
            https_warning=not _is_https_request(),
            retry_after=retry_after,
            next_target=_safe_next(next_target),
        ),
        status=status,
        mimetype="text/html",
    )
    if retry_after:
        response.headers["Retry-After"] = str(retry_after)
    return response

LOGIN_TEMPLATE = """
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CloudGrab — вход</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 420px; margin: 80px auto; padding: 0 16px; }
    .box { border: 1px solid #ddd; border-radius: 14px; padding: 22px; }
    label { display: block; margin-top: 14px; font-weight: 600; }
    input[type=text], input[type=password] { width: 100%; box-sizing: border-box; padding: 9px; border-radius: 8px; border: 1px solid #ccc; margin-top: 6px; }
    button { width: 100%; padding: 11px 14px; border-radius: 10px; border: 1px solid #ccc; background: #fafafa; cursor: pointer; margin-top: 18px; }
    .hint { color: #666; font-size: 14px; }
    .error { color: #b91c1c; background: #fef2f2; border: 1px solid #fecaca; border-radius: 8px; padding: 10px; }
    .warn { color: #92400e; background: #fffbeb; border: 1px solid #fde68a; border-radius: 8px; padding: 10px; font-size: 14px; }
  </style>
</head>
<body>
  <h1>CloudGrab</h1>
  <div class="box">
    <p class="hint">Вход по учётной записи домена <b>{{ ad_domain }}</b>.</p>
    {% if https_warning %}
      <p class="warn">Соединение не защищено HTTPS. Пароль домена передаётся по сети — администратору нужно включить HTTPS.</p>
    {% endif %}
    {% if ad_hint %}
      <p class="warn">{{ ad_hint }}</p>
    {% endif %}
    {% if error %}
      <p class="error">{{ error }}</p>
    {% endif %}
    <form action="/login" method="post" autocomplete="on">
      <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
      {% if next_target %}<input type="hidden" name="next" value="{{ next_target }}" />{% endif %}
      <label for="username">Доменный логин</label>
      <input id="username" name="username" type="text" autocomplete="username" autofocus placeholder="demo.user" />
      <label for="password">Пароль</label>
      <input id="password" name="password" type="password" autocomplete="current-password" />
      <button type="submit">Войти</button>
    </form>
    <p class="hint">Можно ввести <code>demo.user</code>, <code>demo.user@{{ ad_domain }}</code> или <code>{{ ad_short_domain }}\\demo.user</code>.</p>
  </div>
</body>
</html>
"""


INDEX_TEMPLATE = """
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CloudGrab</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 760px; margin: 40px auto; padding: 0 16px; }
    .box { border: 1px solid #ddd; border-radius: 14px; padding: 18px; }
    input[type=file] { display: block; margin: 12px 0; }
    textarea { width: 100%; min-height: 90px; box-sizing: border-box; font-family: inherit; padding: 8px; border-radius: 8px; border: 1px solid #ccc; }
    label { display: block; margin-top: 14px; font-weight: 600; }
    button { padding: 10px 14px; border-radius: 10px; border: 1px solid #ccc; background: #fafafa; cursor: pointer; margin-top: 14px; }
    .hint { color: #666; font-size: 14px; }
    .topbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin: 0 0 14px 0; color: #444; font-size: 14px; }
    .topbar form { margin: 0; }
    .topbar button { margin: 0; padding: 6px 10px; font-size: 13px; }
  </style>
</head>
<body>
  <div class="topbar">
    <span>Пользователь: <b>{{ current_user }}</b></span>
    <form action="/logout" method="post">
      <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
      <button type="submit">Выйти</button>
    </form>
  </div>
  <h1>CloudGrab</h1>
  <div class="box">
    <form action="/upload" method="post" enctype="multipart/form-data">
      <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
      <label>HTML со ссылками на Яндекс.Диск / Облако Mail.ru / DropMeFiles (необязательно):</label>
      <input type="file" name="file" accept=".html,.htm,text/html" />
      <label>...и/или вставь ссылки прямо сюда, по одной на строку (необязательно):</label>
      <textarea name="links" placeholder="https://disk.yandex.ru/d/...&#10;https://cloud.mail.ru/public/...&#10;https://dropmefiles.com/..."></textarea>
      <button type="submit">Скачать архив</button>
    </form>
    <p class="hint">Подходит и для писем/выгрузок с блоками <code>a.narod-attachment</code>. Нужно заполнить хотя бы одно из полей.</p>
  </div>
</body>
</html>
"""

JOB_TEMPLATE = """
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CloudGrab — статус</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 760px; margin: 40px auto; padding: 0 16px; }
    .box { border: 1px solid #ddd; border-radius: 14px; padding: 18px; }
    .progress { background: #eee; border-radius: 8px; height: 14px; overflow: hidden; margin: 14px 0; }
    .bar { background: #3b82f6; height: 100%; width: 0%; transition: width .3s ease; }
    .bar.error { background: #dc2626; }
    .hint { color: #666; font-size: 14px; }
    .stats { display: flex; gap: 18px; flex-wrap: wrap; margin-top: 10px; }
    .stats div { font-size: 14px; }
    .stats b { display: block; font-size: 20px; }
    a.button { display: inline-block; margin-top: 14px; padding: 10px 14px; border-radius: 10px; border: 1px solid #ccc; background: #fafafa; text-decoration: none; color: #111; }
    ul.failed { font-size: 13px; color: #a33; padding-left: 18px; }
    .topbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin: 0 0 14px 0; color: #444; font-size: 14px; }
    .topbar form { margin: 0; }
    .topbar button { margin: 0; padding: 6px 10px; font-size: 13px; border: 1px solid #ccc; border-radius: 10px; background: #fafafa; cursor: pointer; }
  </style>
</head>
<body>
  <div class="topbar">
    <span>Пользователь: <b>{{ current_user }}</b></span>
    <form action="/logout" method="post">
      <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
      <button type="submit">Выйти</button>
    </form>
  </div>
  <h1>CloudGrab</h1>
  <div class="box">
    <p id="stage">Ставим задачу в очередь…</p>
    <div class="progress"><div class="bar" id="bar"></div></div>
    <p class="hint" id="detail"></p>
    <div id="result"></div>
  </div>
  <p><a href="/">← Новая загрузка</a></p>
  <script>
    const jobId = {{ job_id | tojson }};

    function renderStats(data) {
      const avRow = data.av_blocked ? `<div><b>${data.av_blocked}</b>заблокировано антивирусом</div>` : '';
      const warnRow = data.av_warnings ? `<div><b>${data.av_warnings}</b>не проверено внутри (пароль)</div>` : '';
      return `<div class="stats">
        <div><b>${data.discovered ?? '-'}</b>найдено ссылок</div>
        <div><b>${data.queued ?? '-'}</b>файлов в очереди</div>
        <div><b>${data.saved ?? '-'}</b>скачано</div>
        <div><b>${data.failed ?? '-'}</b>не скачано</div>
        ${avRow}
        ${warnRow}
      </div>`;
    }

    async function poll() {
      let data;
      try {
        const r = await fetch(`/jobs/${jobId}/status`);
        if (r.status === 401) {
          window.location.href = '/login';
          return;
        }
        if (r.status === 404 || r.status === 410) {
          document.getElementById('stage').textContent = 'Задача больше недоступна';
          document.getElementById('detail').textContent = 'Срок хранения результата истёк или сервис был перезапущен.';
          return;
        }
        if (!r.ok) throw new Error('status ' + r.status);
        data = await r.json();
      } catch (e) {
        document.getElementById('stage').textContent = 'Не удалось получить статус, повтор через 2с…';
        setTimeout(poll, 2000);
        return;
      }

      const bar = document.getElementById('bar');
      const stageEl = document.getElementById('stage');
      const detailEl = document.getElementById('detail');
      const resultEl = document.getElementById('result');

      if (data.status === 'error') {
        bar.classList.add('error');
        bar.style.width = '100%';
        stageEl.textContent = 'Ошибка';
        detailEl.textContent = data.error || 'Неизвестная ошибка';
        return;
      }

      if (data.status === 'done') {
        bar.style.width = '100%';
        stageEl.textContent = 'Готово';
        detailEl.textContent = '';
        resultEl.innerHTML = renderStats(data) +
          `<a class="button" href="/jobs/${jobId}/download">Скачать ZIP</a>`;
        return;
      }

      const stageNames = {
        queued: 'В очереди…',
        resolving: 'Ищем прямые ссылки…',
        downloading: 'Скачиваем файлы…',
        scanning: 'Проверяем на вирусы…',
        packing: 'Упаковываем в ZIP…',
      };
      stageEl.textContent = stageNames[data.stage] || 'Обрабатываем…';

      if (data.stage === 'downloading' || data.stage === 'scanning') {
        const total = data.total || 0;
        const done = data.done || 0;
        const pct = total > 0 ? Math.round((done / total) * 100) : 0;
        bar.style.width = pct + '%';
        detailEl.textContent = total > 0 ? `${done} / ${total}${data.current ? ' — ' + data.current : ''}` : '';
      } else {
        bar.style.width = '15%';
      }

      setTimeout(poll, 1200);
    }

    poll();
  </script>
</body>
</html>
"""


@app.get("/login")
def login():
    if get_current_user() != "-":
        return redirect(url_for("index"))
    return _render_login(next_target=request.args.get("next", ""))


@app.post("/login")
def login_post():
    if get_current_user() != "-":
        return redirect(url_for("index"))

    client_ip = get_client_ip()
    retry_after = LOGIN_LIMITER.retry_after(client_ip)
    if retry_after:
        log_event(
            "login_blocked",
            ip=client_ip,
            user="-",
            retry_after=retry_after,
        )
        return _render_login(
            error=f"Слишком много неудачных попыток входа. Повторите через {retry_after} с.",
            status=429,
            retry_after=retry_after,
            next_target=request.form.get("next", ""),
        )

    raw_username = request.form.get("username", "")
    password = request.form.get("password", "")
    result = auth.authenticate(raw_username, password)

    if not result.ok:
        LOGIN_LIMITER.record_failure(client_ip)
        log_event(
            "login_failed",
            ip=client_ip,
            user=result.username or "-",
            attempted_user=(raw_username or "")[:64],
            reason=result.reason,
            error=result.error,
            detail=(result.detail or "")[:500],
        )
        status = 503 if result.reason in ("config", "unavailable", "tls") else 401
        return _render_login(
            error=result.error,
            status=status,
            next_target=request.form.get("next", ""),
        )

    LOGIN_LIMITER.reset(client_ip)
    session.clear()
    session.permanent = True
    session["user"] = result.username
    session["upn"] = result.upn
    session["login_at"] = now_iso()
    session["csrf_token"] = secrets.token_urlsafe(32)

    log_event(
        "login_success",
        ip=client_ip,
        user=result.username,
        upn=result.upn,
    )

    target = _safe_next(request.form.get("next"))
    return redirect(target or url_for("index"))


@app.post("/logout")
def logout():
    client_ip = get_client_ip()
    user = get_current_user()
    session.clear()
    log_event("logout", ip=client_ip, user=user)
    return redirect(url_for("login"))


@app.get("/")
def index() -> str:

    log_event(
        "page_view",
        ip=get_client_ip(),
        method=request.method,
        path=request.path,
        user_agent=request.headers.get("User-Agent", ""),
    )

    return render_template_string(
        INDEX_TEMPLATE,
        csrf_token=_csrf_token(),
        current_user=get_current_user(),
    )


def _notify_downloads_async(
    request_id: str,
    client_ip: str,
    username: str,
    urls: list[str],
) -> None:
    """Send all links in one packet off the request path."""
    try:
        notify.notify_download_requests(client_ip, username, urls)
    except Exception as exc:  # noqa: BLE001 - notifications never block downloads
        log_event(
            "notify_error",
            request_id=request_id,
            ip=client_ip,
            user=username,
            url_count=len(urls),
            error=str(exc),
        )


def _run_job(
    job_id: str,
    attachments: list,
    request_id: str,
    client_ip: str,
    username: str,
    start_time: float,
) -> None:
    def progress_cb(info: dict) -> None:
        _update_job(job_id, **info)

    zip_path: str | None = None
    try:
        fd, zip_path = tempfile.mkstemp(prefix="cloudgrab_", suffix=".zip")
        os.close(fd)
        result = grab_from_attachments_to_zip(attachments, zip_path, progress_cb=progress_cb)

        for blocked in result.av_blocked:
            log_event(
                "av_blocked",
                request_id=request_id,
                ip=client_ip,
                user=username,
                url=blocked["source_url"],
                file_name=blocked["file_name"],
                verdict=blocked["verdict"],
            )

        for warning in result.av_warnings:
            log_event(
                "av_warning",
                request_id=request_id,
                ip=client_ip,
                user=username,
                url=warning["source_url"],
                file_name=warning["file_name"],
                warning=warning["warning"],
                verdict=warning["verdict"],
            )

        for url, reason in result.failed:
            if reason.startswith("virus scan:"):
                continue  # already logged as av_blocked with the final filename
            log_event(
                "download_failed",
                request_id=request_id,
                ip=client_ip,
                user=username,
                url=url,
                reason=reason,
            )

        duration_ms = int((time.time() - start_time) * 1000)
        log_event(
            "upload_finished",
            request_id=request_id,
            ip=client_ip,
            user=username,
            found_links=result.discovered,
            saved_files=len(result.saved_files),
            failed_files=len(result.failed),
            av_blocked=len(result.av_blocked),
            av_warnings=len(result.av_warnings),
            duration_ms=duration_ms,
        )

        _update_job(
            job_id,
            status="done",
            stage="done",
            zip_path=zip_path,
            discovered=result.discovered,
            queued=result.queued,
            saved=len(result.saved_files),
            failed=len(result.failed),
            av_blocked=len(result.av_blocked),
            av_warnings=len(result.av_warnings),
            download_name=f"cloudgrab_{len(result.saved_files)}_files.zip",
        )
    except Exception as exc:  # noqa: BLE001
        log_event(
            "upload_error",
            request_id=request_id,
            ip=client_ip,
            user=username,
            reason="job_failed",
            error=str(exc),
        )
        # mkstemp already created the file (empty, or a partially-written
        # zip if the failure happened mid-write) — it never gets a zip_path
        # on the job dict on this path, so _sweep_old_jobs can't clean it up.
        if zip_path and os.path.exists(zip_path):
            try:
                os.remove(zip_path)
            except OSError:
                pass
        _update_job(job_id, status="error", error=str(exc))


@app.post("/upload")
def upload():

    request_id = str(uuid.uuid4())
    start_time = time.time()
    client_ip = get_client_ip()
    username = get_current_user()

    _sweep_old_jobs()

    uploaded = request.files.get("file")
    links_text = (request.form.get("links") or "").strip()

    if not uploaded and not links_text:
        log_event(
            "upload_error",
            request_id=request_id,
            ip=client_ip,
            reason="no_input"
        )
        abort(400, "Загрузи HTML или вставь ссылки")

    attachments = []
    html_size = 0
    if uploaded and uploaded.filename:
        html_bytes = uploaded.read()
        html_size = len(html_bytes)
        html_text = html_bytes.decode("utf-8", errors="ignore")
        attachments.extend(extract_attachments(html_text))
    if links_text:
        attachments.extend(parse_urls_text(links_text))
    attachments = dedupe_attachments(attachments)

    if not attachments:
        log_event(
            "upload_error",
            request_id=request_id,
            ip=client_ip,
            reason="no_links_found"
        )
        abort(400, "Ссылок не найдено")

    log_event(
        "upload_started",
        request_id=request_id,
        ip=client_ip,
        html_size=html_size,
        pasted_links_size=len(links_text),
        found_links=len(attachments),
    )

    threading.Thread(
        target=_notify_downloads_async,
        args=(request_id, client_ip, username, [item.url for item in attachments]),
        name=f"cloudgrab-notify-{request_id[:8]}",
        daemon=True,
    ).start()

    job_id = str(uuid.uuid4())
    _update_job(
        job_id,
        status="queued",
        stage="queued",
        created=time.time(),
        ip=client_ip,
        user=username,
    )

    thread = threading.Thread(
        target=_run_job,
        args=(job_id, attachments, request_id, client_ip, username, start_time),
        name=f"cloudgrab-job-{job_id[:8]}",
        daemon=True,
    )
    _update_job(job_id, worker=thread)
    thread.start()

    return redirect(url_for("job_page", job_id=job_id))


def _get_owned_job(job_id: str) -> dict:
    """Jobs are visible only to the AD user who created them."""
    job = _get_job(job_id)
    if job is None or job.get("user") != get_current_user():
        abort(404, "Задача не найдена")
    return job


@app.get("/jobs/<job_id>")
def job_page(job_id: str):
    _get_owned_job(job_id)
    return render_template_string(
        JOB_TEMPLATE,
        job_id=job_id,
        csrf_token=_csrf_token(),
        current_user=get_current_user(),
    )


@app.get("/jobs/<job_id>/status")
def job_status(job_id: str):
    job = _get_owned_job(job_id)
    public_fields = {
        k: v
        for k, v in job.items()
        if k not in ("zip_path", "ip", "created", "updated", "user", "worker")
    }
    return jsonify(public_fields)


@app.get("/jobs/<job_id>/download")
def job_download(job_id: str):
    job = _get_owned_job(job_id)
    if job.get("status") == "error":
        abort(422, f"Задача завершилась с ошибкой: {job.get('error', 'неизвестная ошибка')}")
    if job.get("status") != "done" or not job.get("zip_path"):
        abort(409, "Архив ещё не готов")
    if not os.path.exists(job["zip_path"]):
        abort(410, "Архив больше недоступен")

    response = send_file(
        job["zip_path"],
        as_attachment=True,
        download_name=job.get("download_name", "cloudgrab.zip"),
        mimetype="application/zip",
    )
    response.headers["X-CloudGrab-Links"] = str(job.get("discovered", 0))
    response.headers["X-CloudGrab-Saved"] = str(job.get("saved", 0))
    response.headers["X-CloudGrab-Failed"] = str(job.get("failed", 0))
    return response


@app.post("/inspect")
def inspect():
    uploaded = request.files.get("file")
    links_text = (request.form.get("links") or "").strip()
    if not uploaded and not links_text:
        abort(400, "Загрузи HTML или вставь ссылки")

    attachments = []
    if uploaded and uploaded.filename:
        html_text = uploaded.read().decode("utf-8", errors="ignore")
        attachments.extend(extract_attachments(html_text))
    if links_text:
        attachments.extend(parse_urls_text(links_text))
    attachments = dedupe_attachments(attachments)

    log_event(
        "inspect",
        ip=get_client_ip(),
        found_links=len(attachments),
        pasted_links_size=len(links_text),
    )

    return {
        "links": len(attachments),
        "extensions": summarize_extensions(attachments),
        "sample": [{"name": item.name, "url": item.url} for item in attachments[:5]],
    }


# Run housekeeping both at startup and periodically, not only when somebody
# submits a new upload. Safe with the required single gunicorn worker.
_start_maintenance()


if __name__ == "__main__":
    # threaded=True: needed so status-polling requests are served while a
    # background thread is downloading/scanning files for another job.
    app.run(
        host="0.0.0.0",
        port=8000,
        debug=os.environ.get("CLOUDGRAB_DEBUG", "0").lower() in ("1", "true", "yes"),
        threaded=True,
    )
