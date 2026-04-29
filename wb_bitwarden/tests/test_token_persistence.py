# -*- coding: utf-8 -*-
"""Security-Tests fuer Token-Persistenz, TLS-Wrapper und Fernet-Key-Rotation.

* kein access_token-Persist in DB, RAM-Cache pro Worker
* _safe_request() erzwingt verify=True + Schema-Allowlist
* Fernet-Key bevorzugt aus ENV, MultiFernet erlaubt Rotation
* redact_secrets() entfernt Token/Bcrypt/Fernet/JSON-Secret-Patterns
"""
import os

from cryptography.fernet import Fernet, MultiFernet

from odoo.exceptions import UserError
from odoo.tests import TransactionCase, tagged

from ..models._redact import redact_secrets


@tagged('wb_bitwarden', 'security_regression')
class TestRedactSecrets(TransactionCase):
    """Pure unit-tests fuer den Secret-Redactor — kein Odoo-State noetig."""

    def test_fernet_token_redacted(self):
        text = 'before gAAAAABm123abcDEF456ghiJKLmnoPQRstuVWXyz789012345678901234567890==xx after'
        out = redact_secrets(text)
        self.assertIn('[REDACTED-FERNET]', out)
        self.assertNotIn('gAAAA', out)

    def test_bcrypt_hash_redacted(self):
        text = 'hash = $2b$12$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ12'
        out = redact_secrets(text)
        self.assertIn('[REDACTED-BCRYPT]', out)
        self.assertNotIn('$2b$12$abcdef', out)

    def test_json_access_token_redacted(self):
        text = '{"access_token": "eyJhbGciOiJIUzI1NiJ9.foo.bar", "expires_in": 3600}'
        out = redact_secrets(text)
        self.assertIn('[REDACTED]', out)
        self.assertNotIn('eyJhbGciOiJIUzI1NiJ9', out)

    def test_form_encoded_client_secret_redacted(self):
        text = 'client_id=organization.abc&client_secret=mysecret123XYZ&grant_type=client_credentials'
        out = redact_secrets(text)
        self.assertIn('client_secret=[REDACTED]', out)
        self.assertNotIn('mysecret123XYZ', out)
        # client_id (kein Secret) bleibt — wir wollen Endpoint-Debugging behalten
        self.assertIn('client_id=organization.abc', out)

    def test_none_safe(self):
        self.assertIsNone(redact_secrets(None))

    def test_non_string_passthrough(self):
        self.assertEqual(redact_secrets(123), 123)


@tagged('wb_bitwarden', 'security_regression')
class TestTokenCacheRamOnly(TransactionCase):
    """Token-Cache liegt in einem Klassen-Dict, NICHT in der DB."""

    def test_no_access_token_field_on_account(self):
        # Sanity: das Modell hat keine access_token-Felder mehr.
        Account = self.env['wb.bitwarden.account']
        self.assertNotIn('access_token', Account._fields)
        self.assertNotIn('access_token_expires_at', Account._fields)

    def test_token_cache_set_get_clear(self):
        Account = self.env['wb.bitwarden.account']
        acc = Account.sudo().create({
            'name': 'Token-Cache-Test',
            'organization_id': '11111111-1111-1111-1111-111111111111',
        })
        self.assertIsNone(acc._token_cache_get())
        acc._token_cache_set('TOKEN-XYZ', 9999999999)
        cached = acc._token_cache_get()
        self.assertEqual(cached, ('TOKEN-XYZ', 9999999999))
        acc._token_cache_clear()
        self.assertIsNone(acc._token_cache_get())


@tagged('wb_bitwarden', 'security_regression')
class TestSafeRequest(TransactionCase):
    """_safe_request() erzwingt verify=True und URL-Schema-Allowlist."""

    def test_blocked_scheme_file(self):
        Api = self.env['wb.bitwarden.api']
        with self.assertRaises(UserError):
            Api._safe_request('GET', 'file:///etc/passwd')

    def test_blocked_scheme_ftp(self):
        Api = self.env['wb.bitwarden.api']
        with self.assertRaises(UserError):
            Api._safe_request('GET', 'ftp://attacker.example.com/x')

    def test_blocked_no_scheme(self):
        Api = self.env['wb.bitwarden.api']
        with self.assertRaises(UserError):
            Api._safe_request('GET', 'no-scheme-just-a-host:80/path')

    def test_allowed_https_passthrough_to_requests(self):
        """https:// wird durchgelassen — verify=True wird erzwungen."""
        Api = self.env['wb.bitwarden.api']
        captured = {}

        def fake_request(method, url, **kwargs):
            captured['method'] = method
            captured['url'] = url
            captured['kwargs'] = kwargs

            class _Resp:
                status_code = 200
                text = '{}'

                def json(self):
                    return {}
            return _Resp()

        from unittest.mock import patch
        with patch('odoo.addons.wb_bitwarden.models.wb_bitwarden_api.requests.request',
                   side_effect=fake_request):
            Api._safe_request('GET', 'https://api.bitwarden.eu/public/test',
                              verify=False)  # Caller versucht zu untergraben
        self.assertEqual(captured['kwargs']['verify'], True,
                         "verify=True muss hart erzwungen werden, "
                         "auch wenn Caller 'verify=False' uebergibt")
        self.assertIn('timeout', captured['kwargs'])

    def test_allowed_http_with_warning(self):
        """http:// wird zugelassen (LAN-Vaultwarden), aber geloggt."""
        Api = self.env['wb.bitwarden.api']
        from unittest.mock import patch
        with patch('odoo.addons.wb_bitwarden.models.wb_bitwarden_api.requests.request',
                   return_value=type('R', (), {
                       'status_code': 200, 'text': '{}',
                       'json': lambda self: {},
                   })()):
            with self.assertLogs(
                    'odoo.addons.wb_bitwarden.models.wb_bitwarden_api',
                    level='WARNING') as captured:
                Api._safe_request('GET', 'http://vault.lan/api')
        self.assertTrue(any('HTTP-Call ohne TLS' in m for m in captured.output))


@tagged('wb_bitwarden', 'security_regression')
class TestFernetEnvFirst(TransactionCase):
    """Fernet-Master-Key wird bevorzugt aus ENV gelesen."""

    def test_get_fernet_returns_multifernet(self):
        Account = self.env['wb.bitwarden.account']
        f = Account._get_fernet()
        self.assertIsInstance(f, MultiFernet)

    def test_env_key_takes_precedence_over_db(self):
        Account = self.env['wb.bitwarden.account']
        # DB hat bereits einen Key (auto-generiert beim ersten Aufruf).
        env_key = Fernet.generate_key().decode('ascii')
        old = os.environ.get('WB_BITWARDEN_FERNET_KEY')
        os.environ['WB_BITWARDEN_FERNET_KEY'] = env_key
        try:
            ciphertext = Account._get_fernet().encrypt(b'hello')
            # Ein frisch gebauter Fernet aus ENV-Key entschluesselt.
            plain = Fernet(env_key.encode('ascii')).decrypt(ciphertext)
            self.assertEqual(plain, b'hello')
        finally:
            if old is None:
                os.environ.pop('WB_BITWARDEN_FERNET_KEY', None)
            else:
                os.environ['WB_BITWARDEN_FERNET_KEY'] = old

    def test_history_decrypt_with_legacy_key(self):
        """Roll-out-Szenario: alter Key in HISTORY, neuer in CURRENT —
        ein mit dem alten Key verschluesseltes Secret laesst sich noch lesen."""
        Account = self.env['wb.bitwarden.account']
        old_key = Fernet.generate_key().decode('ascii')
        new_key = Fernet.generate_key().decode('ascii')
        # Encryption mit altem Key (manuell, ohne Modul-Helper)
        ciphertext = Fernet(old_key.encode('ascii')).encrypt(b'legacy-secret')

        old_cur = os.environ.get('WB_BITWARDEN_FERNET_KEY')
        old_his = os.environ.get('WB_BITWARDEN_FERNET_KEY_HISTORY')
        os.environ['WB_BITWARDEN_FERNET_KEY'] = new_key
        os.environ['WB_BITWARDEN_FERNET_KEY_HISTORY'] = old_key
        try:
            f = Account._get_fernet()
            self.assertEqual(f.decrypt(ciphertext), b'legacy-secret',
                             "MultiFernet muss alten Key fuers Decrypt nutzen")
            # Encrypt landet auf dem neuen Key — auf dem alten alleine nicht entschluesselbar
            new_cipher = f.encrypt(b'new-secret')
            from cryptography.fernet import InvalidToken
            with self.assertRaises(InvalidToken):
                Fernet(old_key.encode('ascii')).decrypt(new_cipher)
        finally:
            if old_cur is None:
                os.environ.pop('WB_BITWARDEN_FERNET_KEY', None)
            else:
                os.environ['WB_BITWARDEN_FERNET_KEY'] = old_cur
            if old_his is None:
                os.environ.pop('WB_BITWARDEN_FERNET_KEY_HISTORY', None)
            else:
                os.environ['WB_BITWARDEN_FERNET_KEY_HISTORY'] = old_his
