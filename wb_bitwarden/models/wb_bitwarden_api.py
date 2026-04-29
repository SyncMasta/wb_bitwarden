# -*- coding: utf-8 -*-
"""HTTP-Wrapper für Bitwarden Public API.

AbstractModel - keine DB-Tabelle. Wird von wb.bitwarden.account konsumiert
und kümmert sich um:

* Identity-Token (OAuth2 client_credentials, gecached pro Worker-Prozess
  in WbBitwardenAccount._token_cache — NICHT in DB, nur In-Memory)
* Auto-Refresh wenn Token abgelaufen
* Einheitliches Logging via wb.bitwarden.event.log
* Transparentes Routing zwischen Cloud (.eu / .com) und Self-Hosted (Vaultwarden)

URL-Pattern:

* Cloud EU:   identity.bitwarden.eu/connect/token   |   api.bitwarden.eu/public/...
* Cloud US:   identity.bitwarden.com/connect/token  |   api.bitwarden.com/public/...
* Self-host:  {server_url}/identity/connect/token   |   {server_url}/api/public/...

Public-API erfordert Org-API-Key (client_id 'organization.<uuid>',
client_secret), wird in Bitwarden unter Settings → Organization → Settings
→ API Key generiert.
"""
import json
import logging
import time
from urllib.parse import urlparse

import requests

from odoo import _, api, models
from odoo.exceptions import UserError

_logger = logging.getLogger(__name__)


DEFAULT_TIMEOUT = (3, 12)             # (connect, read) statt naivem 15s blockend
TOKEN_SAFETY_MARGIN_S = 60            # erneuere Token 60 s vor Ablauf
ALLOWED_URL_SCHEMES = ('https', 'http')  # 'http' nur für Self-Hosted-LAN


class WbBitwardenApi(models.AbstractModel):
    _name = 'wb.bitwarden.api'
    _description = 'Bitwarden API HTTP Wrapper'

    # ---------------------------------------------------------------- URL-Bau

    @api.model
    def _identity_url(self, account):
        if account.server_kind == 'cloud_eu':
            return 'https://identity.bitwarden.eu/connect/token'
        if account.server_kind == 'cloud_us':
            return 'https://identity.bitwarden.com/connect/token'
        base = (account.server_url or '').rstrip('/')
        if not base:
            raise UserError(_(
                "Self-Hosted-Bitwarden ausgewählt, aber keine Server-URL "
                "gesetzt. Bitte unter Bitwarden → Konfiguration ergänzen."))
        return f'{base}/identity/connect/token'

    @api.model
    def _api_base(self, account):
        if account.server_kind == 'cloud_eu':
            return 'https://api.bitwarden.eu/public'
        if account.server_kind == 'cloud_us':
            return 'https://api.bitwarden.com/public'
        base = (account.server_url or '').rstrip('/')
        return f'{base}/api/public'

    @api.model
    def _web_vault_url(self, account):
        """Für 'In Bitwarden öffnen'-Buttons — die Vault-Web-UI."""
        if account.server_kind == 'cloud_eu':
            return 'https://vault.bitwarden.eu'
        if account.server_kind == 'cloud_us':
            return 'https://vault.bitwarden.com'
        return (account.server_url or '').rstrip('/')

    # ------------------------------------------------------ HTTP-Sicherheit

    @api.model
    def _safe_request(self, method, url, **kwargs):
        """Wrapper um ``requests.request`` mit TLS-/Schema-Härtung:

        * ``verify=True`` wird hart erzwungen (auch wenn Caller etwas anderes
          übergibt) — kein versehentliches Deaktivieren von TLS-Validation
          via Copy-Paste oder Test-Code in Production.
        * URL-Schema-Allowlist: nur ``https://`` oder ``http://``. Bei
          ``http://`` wird eine Warnung geloggt — sollte nur in Vaultwarden-
          LAN-Setups vorkommen.
        * Default-Timeout ``(3, 12)`` (connect, read) — Caller können
          überschreiben.

        Eine Host-Allowlist gegen RFC-1918/Loopback wird hier bewusst nicht
        durchgesetzt — die Validation passiert im Setup-Wizard, weil legitime
        Self-Hosted-Vaultwardens auf privaten IPs laufen können.
        """
        kwargs['verify'] = True   # not overridable
        kwargs.setdefault('timeout', DEFAULT_TIMEOUT)

        scheme = urlparse(url).scheme.lower()
        if scheme not in ALLOWED_URL_SCHEMES:
            raise UserError(_(
                "Bitwarden-Request mit unzulässigem Schema '%(scheme)s' "
                "blockiert (URL: %(url)s). Nur https:// (oder http:// für "
                "Self-Hosted-LAN) erlaubt."
            ) % {'scheme': scheme or '<leer>', 'url': url})
        if scheme == 'http':
            _logger.warning(
                "[wb_bitwarden] HTTP-Call ohne TLS — nur in Self-Hosted-LAN "
                "akzeptabel (URL: %s)", url,
            )

        return requests.request(method, url, **kwargs)

    # ------------------------------------------------------------ Token-Layer

    @api.model
    def _ensure_token(self, account):
        """Holt Access-Token (kann gecached sein), refresht wenn nötig.

        Cache liegt im Worker-Prozess (RAM, nicht DB) — bei Worker-Restart
        wird einmal pro Account neu geholt. Multi-Worker: jeder hat eigenen
        Cache, das ist OK (Token-Refresh ist idempotent).

        Returns: gültiger Bearer-Token-String.
        Raises: UserError mit klarer Meldung bei Auth-Fehler.
        """
        now = int(time.time())
        cached = account._token_cache_get()
        if cached:
            token, expires_at = cached
            if expires_at - TOKEN_SAFETY_MARGIN_S > now:
                return token

        return self._refresh_token(account)

    @api.model
    def _refresh_token(self, account):
        """Token-Refresh via OAuth2 client_credentials.

        client_id/secret kommen aus dem Account-Model (Fernet-decrypted).
        """
        url = self._identity_url(account)
        client_id, client_secret = account._get_decrypted_credentials()
        if not client_id or not client_secret:
            raise UserError(_(
                "Bitwarden API-Zugangsdaten unvollständig. Bitte Setup-"
                "Wizard erneut durchlaufen."))

        payload = {
            'grant_type': 'client_credentials',
            'client_id': client_id,
            'client_secret': client_secret,
            'scope': 'api.organization',
            'deviceType': 21,            # SDK
            'deviceIdentifier': account._get_device_identifier(),
            'deviceName': 'odoo-wb-bitwarden',
        }

        log = self.env['wb.bitwarden.event.log']
        start = time.monotonic()
        try:
            resp = self._safe_request(
                'POST', url, data=payload,
                headers={'Accept': 'application/json'},
            )
            duration = int((time.monotonic() - start) * 1000)
        except requests.RequestException as exc:
            _logger.warning("[wb_bitwarden] Token-Request fehlgeschlagen: %s", exc)
            log.log_event(
                account, 'token', url, method='POST',
                status_code=0, success=False,
                error_message=str(exc)[:500],
            )
            raise UserError(_(
                "Bitwarden-Server nicht erreichbar: %s\n\n"
                "Bitte Server-URL und Internetverbindung prüfen."
            ) % exc) from exc

        if resp.status_code != 200:
            excerpt = resp.text[:500] if resp.text else ''
            log.log_event(
                account, 'token', url, method='POST',
                status_code=resp.status_code, success=False,
                duration_ms=duration,
                response_excerpt=excerpt,
                error_message='HTTP %s' % resp.status_code,
            )
            self._raise_token_error(resp)

        data = resp.json() or {}
        token = data.get('access_token')
        expires_in = int(data.get('expires_in') or 3600)
        if not token:
            log.log_event(
                account, 'token', url, method='POST',
                status_code=resp.status_code, success=False,
                response_excerpt=resp.text[:500],
                error_message='no access_token in response',
            )
            raise UserError(_("Bitwarden-Antwort enthielt keinen access_token."))

        account._token_cache_set(token, int(time.time()) + expires_in)
        account.sudo().write({
            'state': 'connected',
            'last_error': False,
        })
        log.log_event(
            account, 'token', url, method='POST',
            status_code=200, success=True, duration_ms=duration,
            response_excerpt='access_token (length=%d) expires_in=%d'
                             % (len(token), expires_in),
        )
        return token

    @api.model
    def _raise_token_error(self, resp):
        """Bitwarden-spezifische Auth-Fehler in DE-User-Meldungen übersetzen."""
        try:
            payload = resp.json() or {}
        except ValueError:
            payload = {}
        err = (payload.get('error') or '').lower()
        desc = payload.get('error_description') or payload.get('ErrorModel', {})
        if isinstance(desc, dict):
            desc = desc.get('Message') or ''

        if resp.status_code == 400 and 'invalid_client' in err:
            raise UserError(_(
                "Bitwarden hat die API-Zugangsdaten abgelehnt (invalid_client).\n\n"
                "Häufige Ursachen:\n"
                "• client_id/client_secret falsch kopiert\n"
                "• API-Key wurde im Bitwarden-Portal regeneriert\n"
                "• Server-URL stimmt nicht mit Org überein"))
        if resp.status_code == 400 and 'invalid_grant' in err:
            raise UserError(_(
                "Bitwarden lehnt grant_type ab (invalid_grant). "
                "Server-URL und Bitwarden-Version prüfen."))
        if resp.status_code in (401, 403):
            raise UserError(_(
                "Keine Berechtigung gegen Bitwarden-API (HTTP %s).\n\n"
                "%s") % (resp.status_code, desc or ''))
        raise UserError(_(
            "Token-Anfrage fehlgeschlagen (HTTP %s).\n\n%s"
        ) % (resp.status_code, desc or resp.text[:300]))

    # ----------------------------------------------------------- Generic call

    @api.model
    def call(self, account, path, method='GET', params=None, json_payload=None,
             event_type='read', timeout=DEFAULT_TIMEOUT):
        """Generischer Bitwarden-Public-API-Call.

        :param account: wb.bitwarden.account record
        :param path: relative path z. B. '/collections' (führender Slash optional)
        :param method: GET / POST / PUT / DELETE
        :param params: dict für Query-String
        :param json_payload: dict für Request-Body
        :param event_type: für Event-Log
        :return: parsed JSON dict / list, oder {} bei leerem Body

        Raises UserError bei Netzwerk- oder HTTP-Fehler.
        """
        token = self._ensure_token(account)
        url = self._api_base(account) + ('/' + path.lstrip('/'))
        headers = {
            'Authorization': 'Bearer ' + token,
            'Accept': 'application/json',
            'User-Agent': 'odoo-wb-bitwarden/%s' % self._module_version(),
        }
        log = self.env['wb.bitwarden.event.log']
        start = time.monotonic()
        try:
            resp = self._safe_request(
                method, url,
                headers=headers,
                params=params,
                json=json_payload,
                timeout=timeout,
            )
            duration = int((time.monotonic() - start) * 1000)
        except requests.RequestException as exc:
            log.log_event(
                account, 'error', url, method=method,
                status_code=0, success=False,
                error_message=str(exc)[:500],
            )
            raise UserError(_(
                "Bitwarden-API nicht erreichbar (%s): %s"
            ) % (path, exc)) from exc

        excerpt = resp.text[:500] if resp.text else ''
        success = 200 <= resp.status_code < 300
        log.log_event(
            account, event_type if success else 'error',
            url, method=method,
            status_code=resp.status_code, success=success,
            duration_ms=duration,
            response_excerpt=excerpt,
            error_message=None if success else 'HTTP %s' % resp.status_code,
        )

        if resp.status_code == 401:
            # Token abgelaufen oder revoked — einmal refresh + retry
            account._token_cache_clear()
            token = self._refresh_token(account)
            headers['Authorization'] = 'Bearer ' + token
            resp = self._safe_request(
                method, url, headers=headers,
                params=params, json=json_payload, timeout=timeout,
            )

        if not (200 <= resp.status_code < 300):
            raise UserError(_(
                "Bitwarden-API-Fehler (HTTP %s) bei %s\n\n%s"
            ) % (resp.status_code, path, excerpt or '(leerer Body)'))

        if not resp.text:
            return {}
        try:
            return resp.json()
        except ValueError:
            return {'raw': resp.text}

    # ------------------------------------------------------- Convenience-API

    @api.model
    def list_collections(self, account):
        """GET /collections — gibt list[dict] zurück."""
        data = self.call(account, '/collections', event_type='list')
        return data.get('data') or data.get('Data') or []

    @api.model
    def list_members(self, account):
        """GET /members — gibt list[dict] zurück."""
        data = self.call(account, '/members', event_type='list')
        return data.get('data') or data.get('Data') or []

    @api.model
    def test_connection(self, account):
        """Prüft Konnektivität: Token holen + Collections-Endpoint anfragen.

        Returns: dict {'ok': bool, 'message': str, 'collection_count': int}
        Wirft UserError bei harten Fehlern (Auth, DNS).
        """
        self._refresh_token(account)
        collections = self.list_collections(account)
        return {
            'ok': True,
            'collection_count': len(collections),
            'message': _("Verbindung erfolgreich. %s Collection(s) gefunden.")
                       % len(collections),
        }

    # ------------------------------------------------------------ Module-Info

    @api.model
    def _module_version(self):
        module = self.env['ir.module.module'].sudo().search(
            [('name', '=', 'wb_bitwarden')], limit=1)
        return module.latest_version or '19.0.1.0.0'
