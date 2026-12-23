from __future__ import annotations

import ipaddress
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

# Keep module import side effects (log directory) out of the source tree.
os.environ.setdefault("CLOUDGRAB_LOG_DIR", tempfile.mkdtemp(prefix="cloudgrab-test-logs-"))
os.environ.setdefault("CLOUDGRAB_SECRET_KEY", "test-secret-key")
os.environ.setdefault("CLOUDGRAB_AD_URL", "ldaps://dc.example.test:636")
os.environ.setdefault("CLOUDGRAB_AD_DOMAIN", "example.test")
os.environ.setdefault("CLOUDGRAB_COOKIE_SECURE", "0")

try:
    import flask  # noqa: F401

    import auth
    import webapp
except ImportError:  # Flask is only needed for the integration tests
    webapp = None
    auth = None


@unittest.skipUnless(webapp is not None, "Flask is not installed")
class WebappAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = webapp.app
        self.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
        webapp.JOBS.clear()
        webapp.LOGIN_LIMITER = auth.LoginRateLimiter(
            max_failures=3,
            window_seconds=300,
            lockout_seconds=900,
        )
        self.client = self.app.test_client()

    def _csrf(self, client=None, path: str = "/login") -> str:
        client = client or self.client
        response = client.get(path)
        body = response.get_data(as_text=True)
        match = re.search(r'name="csrf_token" value="([^"]+)"', body)
        self.assertIsNotNone(match, f"no CSRF token in {path}: {body[:300]}")
        return match.group(1)

    def _session_client(self, user: str, csrf: str = "test-csrf"):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess["user"] = user
            sess["csrf_token"] = csrf
        return client

    def test_unauthenticated_page_redirects_to_login(self) -> None:
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_unauthenticated_status_api_returns_401(self) -> None:
        response = self.client.get("/jobs/abc/status")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["error"], "auth_required")

    def test_login_page_has_csrf_and_domain_hint(self) -> None:
        response = self.client.get("/login")
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('name="csrf_token"', body)
        self.assertIn("example.test", body)

    def test_login_success_sets_session(self) -> None:
        token = self._csrf()
        result = auth.AuthResult(
            ok=True, username="demo.user", upn="demo.user@example.test"
        )
        with mock.patch.object(webapp.auth, "authenticate", return_value=result) as authenticate:
            response = self.client.post(
                "/login",
                data={
                    "csrf_token": token,
                    "username": "demo.user",
                    "password": "secret",
                },
            )

        self.assertEqual(response.status_code, 302)
        authenticate.assert_called_once()
        with self.client.session_transaction() as sess:
            self.assertEqual(sess["user"], "demo.user")
            self.assertEqual(sess["upn"], "demo.user@example.test")
            self.assertTrue(sess["csrf_token"])

        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn("demo.user", page.get_data(as_text=True))

    def test_login_failure_is_generic_and_password_is_not_logged(self) -> None:
        token = self._csrf()
        result = auth.AuthResult(
            ok=False,
            username="demo.user",
            upn="demo.user@example.test",
            error="Неверный логин или пароль",
            reason="invalid_credentials",
        )
        with mock.patch.object(webapp.auth, "authenticate", return_value=result):
            response = self.client.post(
                "/login",
                data={
                    "csrf_token": token,
                    "username": "demo.user",
                    "password": "super-secret-password",
                },
            )

        self.assertEqual(response.status_code, 401)
        self.assertIn("Неверный логин или пароль", response.get_data(as_text=True))
        log_text = (webapp.Path(webapp.LOG_DIR) / "access.log").read_text(encoding="utf-8")
        self.assertIn("login_failed", log_text)
        self.assertNotIn("super-secret-password", log_text)

    def test_login_without_csrf_is_rejected(self) -> None:
        response = self.client.post(
            "/login", data={"username": "demo.user", "password": "secret"}
        )
        self.assertEqual(response.status_code, 400)

    def test_rate_limit_blocks_after_repeated_failures(self) -> None:
        token = self._csrf()
        failure = auth.AuthResult(
            ok=False, error="Неверный логин или пароль", reason="invalid_credentials"
        )
        with mock.patch.object(webapp.auth, "authenticate", return_value=failure):
            for _ in range(3):
                response = self.client.post(
                    "/login",
                    data={
                        "csrf_token": token,
                        "username": "demo.user",
                        "password": "wrong",
                    },
                )
                self.assertEqual(response.status_code, 401)
            blocked = self.client.post(
                "/login",
                data={
                    "csrf_token": token,
                    "username": "demo.user",
                    "password": "wrong",
                },
            )
        self.assertEqual(blocked.status_code, 429)
        self.assertIn("Retry-After", blocked.headers)

    def test_logout_clears_session(self) -> None:
        client = self._session_client("demo.user", "csrf-1")
        response = client.post("/logout", data={"csrf_token": "csrf-1"})
        self.assertEqual(response.status_code, 302)
        with client.session_transaction() as sess:
            self.assertNotIn("user", sess)

    def test_upload_requires_csrf(self) -> None:
        client = self._session_client("demo.user", "csrf-1")
        response = client.post(
            "/upload", data={"links": "https://dropmefiles.com/Demo1"}
        )
        self.assertEqual(response.status_code, 400)

    def test_job_is_visible_only_to_owner(self) -> None:
        webapp._update_job(
            "job-1",
            status="done",
            stage="done",
            user="demo.user",
            created=time.time(),
            zip_path="/tmp/does-not-exist.zip",
            download_name="x.zip",
        )
        owner = self._session_client("demo.user")
        other = self._session_client("petrov")
        self.assertEqual(owner.get("/jobs/job-1/status").status_code, 200)
        self.assertEqual(other.get("/jobs/job-1/status").status_code, 404)
        self.assertEqual(other.get("/jobs/job-1").status_code, 404)

    def test_login_next_open_redirect_is_ignored(self) -> None:
        token = self._csrf()
        result = auth.AuthResult(
            ok=True, username="demo.user", upn="demo.user@example.test"
        )
        with mock.patch.object(webapp.auth, "authenticate", return_value=result):
            response = self.client.post(
                "/login",
                data={
                    "csrf_token": token,
                    "username": "demo.user",
                    "password": "secret",
                    "next": "//evil.example/",
                },
            )
        self.assertEqual(response.status_code, 302)
        self.assertNotIn("evil.example", response.headers["Location"])


@unittest.skipUnless(webapp is not None, "Flask is not installed")
class ReliabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        webapp.JOBS.clear()

    def test_finished_job_and_zip_are_swept(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "result.zip"
            zip_path.write_bytes(b"zip")
            webapp._update_job(
                "old",
                status="done",
                created=time.time() - 7200,
                updated=time.time() - 7200,
                zip_path=str(zip_path),
            )
            # _update_job maintains updated itself; make this job old after it.
            with webapp.JOBS_LOCK:
                webapp.JOBS["old"]["updated"] = time.time() - 7200
            webapp._sweep_old_jobs()
            self.assertNotIn("old", webapp.JOBS)
            self.assertFalse(zip_path.exists())

    def test_living_long_job_is_not_killed(self) -> None:
        worker = mock.Mock()
        worker.is_alive.return_value = True
        webapp._update_job("running", status="downloading", worker=worker)
        with webapp.JOBS_LOCK:
            webapp.JOBS["running"]["updated"] = time.time() - 100000
        webapp._sweep_old_jobs()
        self.assertEqual(webapp.JOBS["running"]["status"], "downloading")

    def test_dead_worker_job_becomes_error(self) -> None:
        worker = mock.Mock()
        worker.is_alive.return_value = False
        webapp._update_job("dead", status="downloading", worker=worker)
        with webapp.JOBS_LOCK:
            webapp.JOBS["dead"]["updated"] = time.time() - 100000
        webapp._sweep_old_jobs()
        self.assertEqual(webapp.JOBS["dead"]["status"], "error")

    def test_timestamps_are_always_utc(self) -> None:
        self.assertTrue(webapp.now_iso().endswith("Z"))

    def test_notification_helper_sends_batch(self) -> None:
        with mock.patch.object(webapp.notify, "notify_download_requests") as send:
            webapp._notify_downloads_async(
                "req", "198.51.100.50", "demo.user", ["https://example/1"]
            )
        send.assert_called_once_with(
            "198.51.100.50", "demo.user", ["https://example/1"]
        )


@unittest.skipUnless(webapp is not None, "Flask is not installed")
class ClientIpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.original_proxies = webapp.TRUSTED_PROXIES
        webapp.TRUSTED_PROXIES = webapp._parse_trusted_proxies(
            "127.0.0.1/32,::1/128"
        )

    def tearDown(self) -> None:
        webapp.TRUSTED_PROXIES = self.original_proxies

    def _client_ip(self, remote: str, headers: dict[str, str] | None = None) -> str:
        with webapp.app.test_request_context(
            "/",
            environ_overrides={"REMOTE_ADDR": remote},
            headers=headers or {},
        ):
            return webapp.get_client_ip()

    def test_untrusted_peer_cannot_spoof_headers(self) -> None:
        result = self._client_ip(
            "198.51.100.50",
            {
                "X-Real-IP": "203.0.113.4",
                "X-Forwarded-For": "198.51.100.8",
            },
        )
        self.assertEqual(result, "198.51.100.50")

    def test_trusted_proxy_x_real_ip(self) -> None:
        result = self._client_ip("127.0.0.1", {"X-Real-IP": "192.0.2.5"})
        self.assertEqual(result, "192.0.2.5")

    def test_trusted_proxy_uses_rightmost_forwarded_address(self) -> None:
        result = self._client_ip(
            "127.0.0.1",
            {"X-Forwarded-For": "203.0.113.4, 192.0.2.5"},
        )
        self.assertEqual(result, "192.0.2.5")

    def test_invalid_forwarded_values_fall_back_to_remote(self) -> None:
        result = self._client_ip(
            "127.0.0.1",
            {
                "X-Real-IP": "not-an-ip",
                "X-Forwarded-For": "also-not-an-ip",
            },
        )
        self.assertEqual(result, "127.0.0.1")

    def test_ipv6_loopback_proxy(self) -> None:
        result = self._client_ip("::1", {"X-Real-IP": "2001:db8::10"})
        self.assertEqual(result, "2001:db8::10")

    def test_invalid_trusted_proxy_entries_are_ignored(self) -> None:
        parsed = webapp._parse_trusted_proxies("bad, 10.0.0.0/8")
        self.assertEqual(
            parsed,
            (ipaddress.ip_network("10.0.0.0/8"),),
        )


if __name__ == "__main__":
    unittest.main()
