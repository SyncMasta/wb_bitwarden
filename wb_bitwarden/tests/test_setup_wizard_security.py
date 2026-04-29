# -*- coding: utf-8 -*-
"""Security-Tests fuer Setup-Wizard und Secret-Inverse.

* Setup-Wizard Rate-Limit + Audit-Log
* client_secret-Inverse nur mit explicit-context-Flag
"""
from datetime import timedelta

from odoo import fields
from odoo.exceptions import UserError
from odoo.tests import TransactionCase, tagged


WIZARD_LIMIT = 3


@tagged('wb_bitwarden', 'security_regression')
class TestSetupWizardRateLimit(TransactionCase):
    """Max 3 Wizard-Versuche pro 24h pro User."""

    def setUp(self):
        super().setUp()
        # Frische DB-State pro Test — alte wizard-Events räumen
        self.env['wb.bitwarden.event.log'].sudo().search([
            ('event_type', '=', 'wizard'),
            ('user_id', '=', self.env.user.id),
        ]).unlink()

    def _make_wizard(self):
        return self.env['wb.bitwarden.setup.wizard'].create({
            'name': 'Test',
            'server_kind': 'cloud_eu',
            'organization_id': '00000000-0000-0000-0000-aaaaaaaaaaaa',
            'client_id': 'organization.00000000-0000-0000-0000-aaaaaaaaaaaa',
            'client_secret': 'sec-12345',
        })

    def _emit_wizard_attempt(self, n=1):
        Log = self.env['wb.bitwarden.event.log'].sudo()
        for _ in range(n):
            Log.log_event(
                None, 'wizard', endpoint='setup_wizard',
                method='POST', status_code=0, success=False,
            )

    def test_rate_limit_blocks_after_three_attempts(self):
        self._emit_wizard_attempt(3)
        wiz = self._make_wizard()
        with self.assertRaises(UserError):
            wiz._enforce_wizard_rate_limit()

    def test_rate_limit_allows_under_three(self):
        self._emit_wizard_attempt(2)
        wiz = self._make_wizard()
        try:
            wiz._enforce_wizard_rate_limit()
        except UserError as exc:
            self.fail("Bei 2 Versuchen darf kein UserError fliegen, kam: %s" % exc)

    def test_rate_limit_old_attempts_dont_count(self):
        """Versuche aus letzten 25h zaehlen NICHT mehr (Window 24h)."""
        Log = self.env['wb.bitwarden.event.log'].sudo()
        # 5 alte Versuche → erst manuell back-daten
        rec_ids = []
        for _ in range(5):
            rec = Log.log_event(
                None, 'wizard', endpoint='setup_wizard',
                method='POST', status_code=0, success=False,
            )
            rec_ids.append(rec.id)
        old_ts = fields.Datetime.now() - timedelta(hours=25)
        self.env.cr.execute(
            "UPDATE wb_bitwarden_event_log SET create_date = %s WHERE id = ANY(%s)",
            (old_ts, rec_ids),
        )
        wiz = self._make_wizard()
        try:
            wiz._enforce_wizard_rate_limit()
        except UserError as exc:
            self.fail("Alte Versuche ausserhalb 24h-Window duerfen nicht "
                      "blockieren, kam aber: %s" % exc)


@tagged('wb_bitwarden', 'security_regression')
class TestSecretInverseContextFlag(TransactionCase):
    """_inverse_client_secret schreibt nur mit Context-Flag."""

    def _make_account(self):
        return self.env['wb.bitwarden.account'].sudo().create({
            'name': 'Inverse-Flag-Test',
            'organization_id': '11111111-1111-1111-1111-bbbbbbbbbbbb',
        })

    def test_inverse_no_op_without_flag(self):
        """Ohne wb_bitwarden_explicit_secret_change-Flag wird ein Inline-
        Edit verworfen — sicherer Default fuer Form-View-Edits."""
        Account = self.env['wb.bitwarden.account']
        acc = self._make_account()
        # Direkter Inverse-Aufruf ohne Flag — soll nichts schreiben
        acc.sudo().write({'client_secret_display': 'leakly-input-XYZ'})
        stored = Account._cred_get(acc.id, 'client_secret')
        self.assertIsNone(stored,
                          'ohne Flag: kein Persist, sonst falsch-positiv-Schreib')

    def test_inverse_writes_with_flag(self):
        Account = self.env['wb.bitwarden.account']
        acc = self._make_account()
        acc.with_context(
            wb_bitwarden_explicit_secret_change=True,
        ).sudo().write({'client_secret_display': 'real-secret-abc'})
        stored = Account._cred_get(acc.id, 'client_secret')
        self.assertEqual(stored, 'real-secret-abc')

    def test_inverse_clears_with_flag_and_empty(self):
        """Leerer String + Flag = explizites Loeschen, fuer Cred-Rotation."""
        Account = self.env['wb.bitwarden.account']
        acc = self._make_account()
        Account._cred_set(acc.id, 'client_secret', 'will-be-cleared')
        acc.with_context(
            wb_bitwarden_explicit_secret_change=True,
        ).sudo().write({'client_secret_display': ''})
        stored = Account._cred_get(acc.id, 'client_secret')
        self.assertIsNone(stored)
