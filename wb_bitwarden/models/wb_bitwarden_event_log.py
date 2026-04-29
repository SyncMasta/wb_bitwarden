# -*- coding: utf-8 -*-
"""Diagnose-Log für Bitwarden-API-Calls.

Jeder API-Call (Token-Refresh, Test-Connection, Collection-Liste, ...)
schreibt einen Eintrag mit Status, Endpoint, Excerpt der Response.
Hilft beim Debugging und ist für Pro-Compliance-Reports die Basis.
"""
import logging

from odoo import api, fields, models

from ._redact import redact_secrets

_logger = logging.getLogger(__name__)

MAX_EXCERPT_LEN = 2000


class WbBitwardenEventLog(models.Model):
    _name = 'wb.bitwarden.event.log'
    _description = 'Bitwarden API Event Log'
    _order = 'create_date desc, id desc'
    _rec_name = 'endpoint'

    account_id = fields.Many2one(
        'wb.bitwarden.account',
        string='Account',
        ondelete='cascade',
        index=True,
    )
    event_type = fields.Selection(
        [
            ('token', 'Token Request'),
            ('test', 'Test Connection'),
            ('list', 'List Resources'),
            ('read', 'Read Resource'),
            ('write', 'Write Resource'),
            ('error', 'Error'),
            ('wizard', 'Setup-Wizard-Versuch'),
            ('config_change', 'Credential-/Config-Change'),
        ],
        string='Type',
        default='read',
        required=True,
    )
    endpoint = fields.Char(string='Endpoint', required=True)
    http_method = fields.Char(string='HTTP Method', default='GET')
    status_code = fields.Integer(string='HTTP Status')
    success = fields.Boolean(string='Success', default=False)
    duration_ms = fields.Integer(string='Duration (ms)')
    response_excerpt = fields.Text(string='Response Excerpt')
    error_message = fields.Char(string='Error')
    user_id = fields.Many2one(
        'res.users', string='Triggered by', default=lambda self: self.env.user,
    )

    @api.model
    def log_event(self, account, event_type, endpoint, method='GET',
                  status_code=0, success=False, duration_ms=0,
                  response_excerpt=None, error_message=None):
        """Convenience-Methode für API-Wrapper. Nie raisen — Logging
        darf den Haupt-Flow niemals abbrechen.
        """
        try:
            # Secret-Pattern (Fernet, bcrypt, access_token, client_secret, ...)
            # vor dem Truncate redacten — sonst können Bitwarden-Fehler-
            # Responses Key-Fragmente in die DB tragen.
            excerpt = redact_secrets(response_excerpt or '')
            if len(excerpt) > MAX_EXCERPT_LEN:
                excerpt = excerpt[:MAX_EXCERPT_LEN] + '...[truncated]'
            return self.sudo().create({
                'account_id': account.id if account else False,
                'event_type': event_type,
                'endpoint': endpoint,
                'http_method': method,
                'status_code': status_code,
                'success': success,
                'duration_ms': duration_ms,
                'response_excerpt': excerpt,
                'error_message': redact_secrets((error_message or ''))[:500],
            })
        except Exception as exc:
            _logger.exception("[wb_bitwarden] Event-Log-Schreibfehler: %s", exc)
            return self.browse()

    @api.autovacuum
    def _gc_old_logs(self):
        """Löscht Log-Einträge älter als 90 Tage. Cron-Pattern.
        """
        cutoff = fields.Datetime.subtract(fields.Datetime.now(), days=90)
        old = self.sudo().search([('create_date', '<', cutoff)])
        if old:
            _logger.info("[wb_bitwarden] GC: %s alte Log-Einträge entfernt", len(old))
            old.unlink()
