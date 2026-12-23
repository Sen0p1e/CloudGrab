from __future__ import annotations

import tempfile
import sys
import ssl
import types
import unittest
from pathlib import Path
from unittest import mock

import auth


class NormalizeUsernameTests(unittest.TestCase):
    def test_plain_login_is_primary_form(self) -> None:
        user = auth.normalize_username("demo.user", "example.test")
        self.assertEqual(user.username, "demo.user")
        self.assertEqual(user.upn, "demo.user@example.test")

    def test_upn_is_accepted(self) -> None:
        user = auth.normalize_username("demo.user@example.test", "example.test")
        self.assertEqual(user.username, "demo.user")
        self.assertEqual(user.upn, "demo.user@example.test")

    def test_netbios_short_domain_is_accepted(self) -> None:
        user = auth.normalize_username("EXAMPLE\\demo.user", "example.test")
        self.assertEqual(user.username, "demo.user")
        self.assertEqual(user.upn, "demo.user@example.test")

    def test_domain_case_is_ignored(self) -> None:
        user = auth.normalize_username("Demo.User@EXAMPLE.TEST", "example.test")
        self.assertEqual(user.username, "demo.user")
        self.assertEqual(user.upn, "demo.user@example.test")

    def test_other_domain_is_rejected(self) -> None:
        for value in ("demo.user@other.test", "OTHER\\demo.user"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "Допустим только домен"):
                    auth.normalize_username(value, "example.test")

    def test_empty_login_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "Введите доменный логин"):
            auth.normalize_username("   ", "example.test")

    def test_unsafe_characters_are_rejected(self) -> None:
        for value in ("iva nov", "../demo.user", "demo.user;rm", "demo.user/../x"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    auth.normalize_username(value, "example.test")


class ConfigTests(unittest.TestCase):
    def test_empty_url_is_config_error(self) -> None:
        config = auth.ADConfig(url="", domain="example.test")
        self.assertIn("CLOUDGRAB_AD_URL", auth.config_error(config))

    def test_plain_ldap_without_starttls_is_refused(self) -> None:
        config = auth.ADConfig(url="ldap://dc.example.test:389", domain="example.test")
        self.assertIn("ldaps://", auth.config_error(config))

    def test_plain_ldap_with_starttls_is_allowed(self) -> None:
        config = auth.ADConfig(
            url="ldap://dc.example.test:389",
            domain="example.test",
            starttls=True,
        )
        self.assertEqual(auth.config_error(config), "")

    def test_missing_ca_file_is_reported(self) -> None:
        config = auth.ADConfig(
            url="ldaps://dc.example.test:636",
            domain="example.test",
            ca_cert="/nonexistent/ca.crt",
        )
        self.assertIn("CA-сертификат", auth.config_error(config))

    def test_existing_ca_file_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ca = Path(tmp) / "ca.crt"
            ca.write_text("dummy", encoding="utf-8")
            config = auth.ADConfig(
                url="ldaps://dc.example.test:636",
                domain="example.test",
                ca_cert=str(ca),
            )
            self.assertEqual(auth.config_error(config), "")

    def test_unreadable_ca_file_is_configuration_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ca = Path(tmp) / "ca.crt"
            ca.write_text("dummy", encoding="utf-8")
            config = auth.ADConfig(
                url="ldaps://dc.example.test:636",
                domain="example.test",
                ca_cert=str(ca),
            )
            with mock.patch.object(auth.os, "access", return_value=False):
                message = auth.config_error(config)
        self.assertIn("не читается", message)
        self.assertIn("root:cloudgrab 0640", message)

    def test_tls_valid_names_are_loaded_from_env(self) -> None:
        with mock.patch.dict(
            "os.environ",
            {"CLOUDGRAB_AD_TLS_VALID_NAMES": "dc01.example.test, dc02.example.test"},
        ):
            config = auth.ADConfig.from_env()
        self.assertEqual(
            config.tls_valid_names,
            ("dc01.example.test", "dc02.example.test"),
        )

    def test_url_without_scheme_defaults_to_ldaps(self) -> None:
        host, port, use_ssl, ldap_scheme = auth._parse_ldap_url("dc.example.test")
        self.assertEqual((host, port, use_ssl, ldap_scheme), ("dc.example.test", 636, True, False))


class AuthenticateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = auth.ADConfig(
            url="ldaps://dc.example.test:636", domain="example.test"
        )

    def test_successful_bind_returns_canonical_user(self) -> None:
        calls = []

        def binder(upn, password, config):
            calls.append((upn, password, config))
            return auth.BindOutcome(True)

        result = auth.authenticate("EXAMPLE\\Demo.User", "secret", config=self.config, binder=binder)
        self.assertTrue(result.ok)
        self.assertEqual(result.username, "demo.user")
        self.assertEqual(result.upn, "demo.user@example.test")
        self.assertEqual(calls[0][0], "demo.user@example.test")
        self.assertNotIn("secret", repr(result))

    def test_invalid_credentials_are_generic(self) -> None:
        def binder(upn, password, config):
            return auth.BindOutcome(False, "invalid_credentials", "bind rejected")

        result = auth.authenticate("demo.user", "wrong", config=self.config, binder=binder)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "Неверный логин или пароль")
        self.assertEqual(result.reason, "invalid_credentials")

    def test_tls_failure_has_specific_message(self) -> None:
        def binder(upn, password, config):
            return auth.BindOutcome(
                False,
                "tls",
                "LDAPCertificateError: unable to verify the first certificate",
            )

        result = auth.authenticate("demo.user", "secret", config=self.config, binder=binder)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "tls")
        self.assertIn("защищённое соединение", result.error)

    def test_certificate_open_error_is_classified_as_tls(self) -> None:
        result = {
            "description": "connectError",
            "message": "certificate verify failed: unable to get local issuer certificate",
        }
        self.assertEqual(auth._classify_bind_failure(result), "tls")

    def test_connection_reset_is_classified_as_unavailable(self) -> None:
        result = {"description": "connectError", "message": "Connection reset by peer"}
        self.assertEqual(auth._classify_bind_failure(result), "unavailable")

    def test_unavailable_ad(self) -> None:
        def binder(upn, password, config):
            return auth.BindOutcome(False, "unavailable", "socket error")

        result = auth.authenticate("demo.user", "secret", config=self.config, binder=binder)
        self.assertFalse(result.ok)
        self.assertIn("недоступен", result.error)
        self.assertEqual(result.reason, "unavailable")

    def test_binder_exception_is_fail_closed(self) -> None:
        def binder(upn, password, config):
            raise RuntimeError("boom")

        result = auth.authenticate("demo.user", "secret", config=self.config, binder=binder)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "unavailable")

    def test_empty_password_is_rejected_before_bind(self) -> None:
        def binder(upn, password, config):
            raise AssertionError("binder must not be called")

        result = auth.authenticate("demo.user", "", config=self.config, binder=binder)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "empty_password")

    def test_invalid_username_is_rejected_before_bind(self) -> None:
        def binder(upn, password, config):
            raise AssertionError("binder must not be called")

        result = auth.authenticate("demo.user@other.test", "secret", config=self.config, binder=binder)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "invalid_username")

    def test_unconfigured_ad_is_fail_closed(self) -> None:
        config = auth.ADConfig(url="", domain="example.test")
        result = auth.authenticate("demo.user", "secret", config=config)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "config")


class LdapBindTests(unittest.TestCase):
    def test_open_returning_none_continues_to_bind(self) -> None:
        events = []

        class FakeConnection:
            def __init__(self, server, **kwargs):
                self.result = None

            def open(self):
                events.append("open")
                return None  # ldap3 sync strategy returns None on success

            def bind(self):
                events.append("bind")
                return True

            def unbind(self):
                events.append("unbind")

        ldap3 = types.ModuleType("ldap3")
        ldap3.NONE = object()
        ldap3.SIMPLE = object()
        ldap3.Tls = mock.Mock()
        ldap3.Server = mock.Mock()
        ldap3.Connection = FakeConnection
        core = types.ModuleType("ldap3.core")
        exceptions = types.ModuleType("ldap3.core.exceptions")
        exceptions.LDAPException = type("LDAPException", (Exception,), {})
        with mock.patch.dict(
            sys.modules,
            {"ldap3": ldap3, "ldap3.core": core, "ldap3.core.exceptions": exceptions},
        ):
            result = auth.ldap_bind(
                "demo.user@example.test", "secret",
                auth.ADConfig(url="ldaps://192.0.2.20:636"),
            )
        self.assertTrue(result.ok, result.detail)
        self.assertEqual(events, ["open", "bind", "unbind"])
        self.assertEqual(ldap3.Tls.call_args.kwargs["validate"], ssl.CERT_REQUIRED)


class LoginRateLimiterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = [1000.0]
        self.limiter = auth.LoginRateLimiter(
            max_failures=3,
            window_seconds=10,
            lockout_seconds=30,
            clock=lambda: self.now[0],
        )

    def test_lockout_after_max_failures(self) -> None:
        for _ in range(3):
            self.limiter.record_failure("192.0.2.30")
        self.assertGreater(self.limiter.retry_after("192.0.2.30"), 0)

    def test_lockout_expires(self) -> None:
        for _ in range(3):
            self.limiter.record_failure("192.0.2.30")
        self.now[0] += 31
        self.assertEqual(self.limiter.retry_after("192.0.2.30"), 0)

    def test_old_failures_fall_out_of_window(self) -> None:
        self.limiter.record_failure("192.0.2.30")
        self.now[0] += 11
        self.limiter.record_failure("192.0.2.30")
        self.limiter.record_failure("192.0.2.30")
        self.assertEqual(self.limiter.retry_after("192.0.2.30"), 0)

    def test_success_resets_bucket(self) -> None:
        for _ in range(2):
            self.limiter.record_failure("192.0.2.30")
        self.limiter.reset("192.0.2.30")
        self.limiter.record_failure("192.0.2.30")
        self.assertEqual(self.limiter.retry_after("192.0.2.30"), 0)

    def test_limiter_is_per_key(self) -> None:
        for _ in range(3):
            self.limiter.record_failure("192.0.2.30")
        self.assertGreater(self.limiter.retry_after("192.0.2.30"), 0)
        self.assertEqual(self.limiter.retry_after("192.0.2.31"), 0)


if __name__ == "__main__":
    unittest.main()
