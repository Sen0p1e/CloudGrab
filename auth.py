from __future__ import annotations

import math
import os
import re
import ssl
import threading
import time
import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

# ---------------------------------------------------------------------------
# Active Directory authentication.
#
# The service has no local accounts: every login is a direct LDAP bind with
# the user's own domain credentials. There is no service account, no group
# lookup, and no fallback local administrator.
#
# Accepted login spellings (domain is configured by CLOUDGRAB_AD_DOMAIN,
# example fallback "example.test"):
#
#     demo.user                -> demo.user@example.test
#     demo.user@example.test   -> demo.user@example.test
#     EXAMPLE\demo.user        -> demo.user@example.test
#
# Any other domain is rejected. The canonical username used in the session,
# logs and Zabbix is the plain local part ("demo.user").
#
# LDAP transport must be encrypted. Use ldaps:// (recommended) or ldap://
# with CLOUDGRAB_AD_STARTTLS=1. Plain LDAP without TLS is refused because it
# would send the domain password in clear text.
# ---------------------------------------------------------------------------

DEFAULT_DOMAIN = "example.test"
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_PASSWORD_LENGTH = 1024


class AuthConfigurationError(ValueError):
    """Raised when AD connection settings are invalid."""


@dataclass(frozen=True)
class NormalizedUser:
    username: str  # plain local part, e.g. "demo.user"
    upn: str  # e.g. "demo.user@example.test"


@dataclass(frozen=True)
class ADConfig:
    url: str
    domain: str = DEFAULT_DOMAIN
    ca_cert: str = ""
    starttls: bool = False
    timeout: float = 5.0
    tls_valid_names: tuple[str, ...] = ()

    @classmethod
    def from_env(cls) -> "ADConfig":
        def _float(name: str, default: float) -> float:
            try:
                value = float(os.environ.get(name, str(default)))
            except ValueError:
                return default
            return value if value > 0 else default

        return cls(
            url=(os.environ.get("CLOUDGRAB_AD_URL") or "").strip(),
            domain=_normalise_domain(
                os.environ.get("CLOUDGRAB_AD_DOMAIN") or DEFAULT_DOMAIN
            ),
            ca_cert=(os.environ.get("CLOUDGRAB_AD_CA_CERT") or "").strip(),
            starttls=os.environ.get("CLOUDGRAB_AD_STARTTLS", "0").lower()
            in ("1", "true", "yes", "on"),
            timeout=_float("CLOUDGRAB_AD_TIMEOUT", 5.0),
            tls_valid_names=tuple(
                name.strip()
                for name in os.environ.get("CLOUDGRAB_AD_TLS_VALID_NAMES", "").split(",")
                if name.strip()
            ),
        )


@dataclass(frozen=True)
class AuthResult:
    ok: bool
    username: str = ""
    upn: str = ""
    error: str = ""
    reason: str = ""  # machine-readable: invalid_credentials, unavailable, config, ...
    detail: str = ""  # internal detail for logs; never contains the password


@dataclass(frozen=True)
class BindOutcome:
    ok: bool
    reason: str = ""
    detail: str = ""


def _normalise_domain(domain: str) -> str:
    return (domain or "").strip().lower().strip(".")


def _domain_matches(candidate: str, configured: str) -> bool:
    candidate = _normalise_domain(candidate)
    configured = _normalise_domain(configured)
    if not candidate or not configured:
        return False
    if candidate == configured:
        return True
    # Short-name syntax: EXAMPLE\demo.user for the example.test domain.
    return candidate == configured.split(".", 1)[0]


def normalize_username(raw: str, domain: str = DEFAULT_DOMAIN) -> NormalizedUser:
    """
    Turn any accepted login spelling into (plain username, UPN).

    Raises ValueError with a user-facing Russian message for malformed or
    foreign-domain logins.
    """
    configured = _normalise_domain(domain) or DEFAULT_DOMAIN
    text = (raw or "").strip()
    if not text:
        raise ValueError("Введите доменный логин")
    if len(text) > 256:
        raise ValueError("Слишком длинный логин")

    if "\\" in text:
        if text.count("\\") != 1:
            raise ValueError("Недопустимый формат логина")
        candidate_domain, local = text.split("\\", 1)
        if not _domain_matches(candidate_domain, configured):
            raise ValueError(f"Допустим только домен {configured}")
        local = local.strip()
    elif "@" in text:
        if text.count("@") != 1:
            raise ValueError("Недопустимый формат логина")
        local, candidate_domain = text.rsplit("@", 1)
        if _normalise_domain(candidate_domain) != configured:
            raise ValueError(f"Допустим только домен {configured}")
        local = local.strip()
    else:
        local = text

    if not USERNAME_RE.fullmatch(local):
        raise ValueError(
            "Логин может содержать только латинские буквы, цифры, точку, "
            "дефис и подчёркивание"
        )

    username = local.lower()
    return NormalizedUser(username=username, upn=f"{username}@{configured}")


def _parse_ldap_url(url: str) -> tuple[str, int, bool, bool]:
    """Return (host, port, use_ssl, starttls_from_scheme)."""
    raw = (url or "").strip()
    if not raw:
        raise AuthConfigurationError("AD не настроен: задайте CLOUDGRAB_AD_URL")
    if "://" not in raw:
        raw = "ldaps://" + raw
    parsed = urllib.parse.urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("ldaps", "ldap"):
        raise AuthConfigurationError(
            "CLOUDGRAB_AD_URL должен начинаться с ldaps:// или ldap://"
        )
    host = parsed.hostname
    if not host:
        raise AuthConfigurationError("в CLOUDGRAB_AD_URL не указан хост")
    use_ssl = scheme == "ldaps"
    default_port = 636 if use_ssl else 389
    try:
        port = parsed.port or default_port
    except ValueError as exc:
        raise AuthConfigurationError(f"некорректный порт в CLOUDGRAB_AD_URL: {exc}")
    return host, port, use_ssl, scheme == "ldap"


def config_error(config: ADConfig | None = None) -> str:
    """Return a user-facing configuration problem, or an empty string."""
    config = config or ADConfig.from_env()
    try:
        _host, _port, use_ssl, ldap_scheme = _parse_ldap_url(config.url)
    except AuthConfigurationError as exc:
        return str(exc)

    if ldap_scheme and not use_ssl and not config.starttls:
        return (
            "AD настроен без шифрования: используйте ldaps:// или включите "
            "CLOUDGRAB_AD_STARTTLS=1"
        )
    if config.ca_cert:
        if not Path(config.ca_cert).is_file():
            return f"CA-сертификат AD не найден: {config.ca_cert}"
        # EnvironmentFile is read by systemd as root, but ldap3 opens the CA
        # later as the cloudgrab service user. root:root 0600 therefore fails.
        if not os.access(config.ca_cert, os.R_OK):
            return (
                "CA-сертификат AD не читается пользователем cloudgrab: "
                f"{config.ca_cert} (нужны root:cloudgrab 0640)"
            )
    return ""


def _looks_like_tls_problem(text: str) -> bool:
    text = (text or "").lower()
    return any(
        marker in text
        for marker in (
            "certificate",
            "hostname",
            "handshake",
            "starttls",
            "tls",
            "ssl",
        )
    )


def _classify_bind_failure(result: dict | None) -> str:
    result = result or {}
    description = str(result.get("description") or "").lower()
    message = str(result.get("message") or "").lower()
    combined = f"{description} {message}"

    if (
        "invalidcredentials" in description
        or "invalid credentials" in combined
        or "52e" in combined
    ):
        return "invalid_credentials"
    if (
        "confidentialityrequired" in combined
        or "strongerauthrequired" in combined
        or _looks_like_tls_problem(combined)
    ):
        return "tls"
    if (
        "unavailable" in combined
        or "serverdown" in combined
        or "connecterror" in combined
        or "timelimit" in combined
    ):
        return "unavailable"
    # Deliberately generic: do not reveal whether an account exists, is
    # disabled, or is locked out.
    return "invalid_credentials"


def ldap_bind(upn: str, password: str, config: ADConfig) -> BindOutcome:
    """Perform a direct LDAP bind. Imports ldap3 lazily so pure tests run without it."""
    try:
        host, port, use_ssl, ldap_scheme = _parse_ldap_url(config.url)
    except AuthConfigurationError as exc:
        return BindOutcome(False, "config", str(exc))

    if ldap_scheme and not use_ssl and not config.starttls:
        return BindOutcome(
            False,
            "config",
            "plain LDAP refused: use ldaps:// or CLOUDGRAB_AD_STARTTLS=1",
        )

    try:
        from ldap3 import NONE, SIMPLE, Connection, Server, Tls
        from ldap3.core.exceptions import LDAPException
    except ImportError as exc:
        return BindOutcome(False, "config", f"ldap3 не установлен: {exc}")

    tls_kwargs: dict[str, object] = {"validate": ssl.CERT_REQUIRED}
    if config.ca_cert:
        tls_kwargs["ca_certs_file"] = config.ca_cert
    if config.tls_valid_names:
        # Useful when connecting by IP while the DC certificate contains its
        # DNS name. This does not disable certificate or hostname validation.
        tls_kwargs["valid_names"] = list(config.tls_valid_names)

    connection = None
    try:
        tls = Tls(**tls_kwargs)
        server = Server(
            host,
            port=port,
            use_ssl=use_ssl,
            tls=tls,
            connect_timeout=max(1, int(math.ceil(config.timeout))),
            get_info=NONE,
        )
        connection = Connection(
            server,
            user=upn,
            password=password,
            authentication=SIMPLE,
            auto_bind=False,
            raise_exceptions=False,
            receive_timeout=max(1, int(math.ceil(config.timeout))),
            read_only=True,
        )
        # ldap3's synchronous Connection.open() returns None on success and
        # raises LDAPSocketOpenError on failure. Do not treat None as failure.
        connection.open()
        if config.starttls and not use_ssl:
            if not connection.start_tls():
                return BindOutcome(
                    False, "tls", f"StartTLS не удался: {connection.result}"
                )
        if connection.bind():
            return BindOutcome(True)
        return BindOutcome(
            False,
            _classify_bind_failure(connection.result),
            f"bind rejected: {connection.result}",
        )
    except (LDAPException, ssl.SSLError, OSError) as exc:
        detail = f"{type(exc).__name__}: {exc}"
        reason = "tls" if _looks_like_tls_problem(detail) else "unavailable"
        return BindOutcome(False, reason, detail)
    except Exception as exc:  # noqa: BLE001 - never leak a traceback to the UI
        detail = f"{type(exc).__name__}: {exc}"
        reason = "tls" if _looks_like_tls_problem(detail) else "unavailable"
        return BindOutcome(False, reason, detail)
    finally:
        if connection is not None:
            try:
                connection.unbind()
            except Exception:  # noqa: BLE001
                pass


def authenticate(
    raw_username: str,
    password: str,
    *,
    config: ADConfig | None = None,
    binder=ldap_bind,
) -> AuthResult:
    """
    Authenticate a user against AD.

    `binder` is injectable for tests: it must accept (upn, password, config)
    and return a BindOutcome.
    """
    config = config or ADConfig.from_env()

    configured_error = config_error(config)
    if configured_error:
        return AuthResult(
            ok=False,
            error=configured_error,
            reason="config",
            detail=configured_error,
        )

    if not password:
        return AuthResult(ok=False, error="Введите пароль", reason="empty_password")
    if len(password) > MAX_PASSWORD_LENGTH:
        return AuthResult(
            ok=False, error="Слишком длинный пароль", reason="invalid_password"
        )

    try:
        user = normalize_username(raw_username, config.domain)
    except ValueError as exc:
        return AuthResult(ok=False, error=str(exc), reason="invalid_username")

    try:
        outcome = binder(user.upn, password, config)
    except Exception as exc:  # noqa: BLE001 - binder must never crash the login page
        return AuthResult(
            ok=False,
            username=user.username,
            upn=user.upn,
            error="Не удалось проверить учётную запись в AD",
            reason="unavailable",
            detail=f"{type(exc).__name__}: {exc}",
        )

    if outcome.ok:
        return AuthResult(ok=True, username=user.username, upn=user.upn)

    if outcome.reason == "invalid_credentials":
        error = "Неверный логин или пароль"
    elif outcome.reason == "tls":
        error = "Не удалось установить защищённое соединение с AD"
    elif outcome.reason == "config":
        error = "AD настроен некорректно. Обратитесь к администратору"
    else:
        error = "AD недоступен. Попробуйте позже"

    return AuthResult(
        ok=False,
        username=user.username,
        upn=user.upn,
        error=error,
        reason=outcome.reason or "unavailable",
        detail=outcome.detail,
    )


@dataclass
class LoginRateLimiter:
    """
    Small in-memory limiter for failed logins.

    gunicorn runs with a single worker (`-w 1`), so process-local state is
    sufficient. A successful login clears the bucket for that key.
    """

    max_failures: int = 5
    window_seconds: float = 300.0
    lockout_seconds: float = 900.0
    clock: Callable[[], float] = time.monotonic
    _failures: dict[str, deque[float]] = field(default_factory=dict)
    _locked_until: dict[str, float] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def _prune(self, key: str, now: float) -> deque[float]:
        bucket = self._failures.setdefault(key, deque())
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return bucket

    def retry_after(self, key: str) -> int:
        now = self.clock()
        with self._lock:
            locked_until = self._locked_until.get(key, 0.0)
            if locked_until > now:
                return max(1, int(math.ceil(locked_until - now)))
            if locked_until:
                self._locked_until.pop(key, None)
            self._prune(key, now)
            return 0

    def record_failure(self, key: str) -> None:
        now = self.clock()
        with self._lock:
            bucket = self._prune(key, now)
            bucket.append(now)
            if len(bucket) >= self.max_failures:
                self._locked_until[key] = now + self.lockout_seconds
                self._failures.pop(key, None)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)
