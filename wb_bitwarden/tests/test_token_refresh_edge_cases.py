# -*- coding: utf-8 -*-
"""Edge-Cases um den RAM-Token-Cache und 401-Retry.

* 401-Retry nutzt _safe_request (TLS-verify bleibt erzwungen)
* Cache leer nach _token_cache_clear
* Cache mit abgelaufenem Token loest Refresh aus
"""
import time
from unittest.mock import patch

from odoo.tests import TransactionCase, tagged


@tagged('wb_bitwarden', 'security_regression')
class TestTokenRefreshEdgeCases(TransactionCase):
    """Edge-Cases um den RAM-Token-Cache."""

    def _make_account(self):
        return self.env['wb.bitwarden.account'].sudo().create({
            'name': 'Token-Edge-Account',
            'organization_id': '44444444-4444-4444-4444-444444444444',
        })

    def test_expired_token_in_cache_triggers_refresh(self):
        """_ensure_token soll _refresh_token rufen, wenn cached.expires_at
        innerhalb der TOKEN_SAFETY_MARGIN_S liegt."""
        from odoo.addons.wb_bitwarden.models.wb_bitwarden_api import (
            TOKEN_SAFETY_MARGIN_S,
        )
        Api = self.env['wb.bitwarden.api']
        acc = self._make_account()
        # Cache mit Token, der in 30s ablaeuft (< Safety-Margin von 60s)
        about_to_expire = int(time.time()) + (TOKEN_SAFETY_MARGIN_S // 2)
        acc._token_cache_set('OLD-TOKEN', about_to_expire)

        refreshed = []

        def fake_refresh(self_, account):
            refreshed.append(account.id)
            return 'NEW-TOKEN'

        with patch.object(type(Api), '_refresh_token', fake_refresh):
            token = Api._ensure_token(acc)
        self.assertEqual(token, 'NEW-TOKEN')
        self.assertEqual(refreshed, [acc.id],
                         'Token nahe Ablauf muss Refresh ausloesen')

    def test_fresh_token_in_cache_skips_refresh(self):
        """_ensure_token soll cached zurueckgeben wenn weit vor Ablauf."""
        Api = self.env['wb.bitwarden.api']
        acc = self._make_account()
        far_future = int(time.time()) + 3600
        acc._token_cache_set('FRESH-TOKEN', far_future)

        with patch.object(type(Api), '_refresh_token',
                          side_effect=AssertionError(
                              'Refresh darf nicht aufgerufen werden')):
            token = Api._ensure_token(acc)
        self.assertEqual(token, 'FRESH-TOKEN')

    def test_cache_clear_forces_refresh_next_call(self):
        """Nach _token_cache_clear muss der naechste _ensure_token
        einen neuen Refresh ausloesen."""
        Api = self.env['wb.bitwarden.api']
        acc = self._make_account()
        acc._token_cache_set('TOKEN-X', int(time.time()) + 3600)
        acc._token_cache_clear()
        self.assertIsNone(acc._token_cache_get())

        with patch.object(type(Api), '_refresh_token',
                          autospec=True, return_value='NEW-NEW') as m:
            token = Api._ensure_token(acc)
        self.assertEqual(token, 'NEW-NEW')
        self.assertEqual(m.call_count, 1)

    def test_safe_request_used_in_call_path(self):
        """Source-Inspect: call() ruft _safe_request, nicht raw requests.
        Schuetzt davor dass die TLS-verify-Erzwingung versehentlich
        rueckgaengig gemacht wird."""
        import inspect
        from odoo.addons.wb_bitwarden.models import wb_bitwarden_api as mod
        src = inspect.getsource(mod.WbBitwardenApi.call)
        self.assertIn('self._safe_request', src,
                      'call() muss _safe_request nutzen, nicht raw '
                      'requests.* — sonst entweicht TLS-verify-Pflicht')
        self.assertNotIn('requests.request(',
                         src.replace('self._safe_request', ''),
                         'kein raw requests.request() mehr in call()')
