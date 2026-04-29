# -*- coding: utf-8 -*-
"""5-Schritt Setup-Wizard für Bitwarden-Account.

Steps:
  1. welcome   — Begrüßung, Mietmodell-Hinweis, "Hast du schon API-Key?"
  2. server    — Server-Kind auswählen (Cloud EU/US/Self-Hosted) + URL
  3. credentials — organization_id + client_id + client_secret
  4. test      — Test-Connection mit Spinner-Feedback (state=tested)
  5. done      — Erfolgsseite + Link zu Settings/Partner-Tab

Nutzt TransientModel — Daten verschwinden nach Wizard-Schließen, außer
sie wurden im Erfolgs-Step persistiert (siehe action_persist).

Sicherheits-Hardening:
* Rate-Limit pro User: max 3 Test-Connection-Versuche pro 24h. Schutz
  gegen versehentlichen UI-Hammer und kompromittierte Sessions die
  rasch Credentials probieren.
* Audit-Log: jeder Versuch (erfolgreich oder nicht) als
  ``wb.bitwarden.event.log`` event_type='wizard'. Bei erfolgreichem
  Persist zusätzlich event_type='config_change' + ``account.message_post``
  ins Chatter — beantwortbar wer wann Credentials geändert hat.
"""
import logging
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import UserError, ValidationError

_logger = logging.getLogger(__name__)

MAX_WIZARD_ATTEMPTS_PER_DAY = 3
WIZARD_RATE_LIMIT_WINDOW_HOURS = 24


class WbBitwardenSetupWizard(models.TransientModel):
    _name = 'wb.bitwarden.setup.wizard'
    _description = 'Bitwarden Setup Wizard'

    # Step-Tracking
    step = fields.Selection(
        [
            ('welcome', '1. Willkommen'),
            ('server', '2. Server'),
            ('credentials', '3. API-Zugangsdaten'),
            ('test', '4. Verbindung prüfen'),
            ('done', '5. Fertig'),
        ],
        default='welcome', required=True, readonly=True,
    )

    account_id = fields.Many2one(
        'wb.bitwarden.account', string='Vorhandener Account',
        help="Falls gesetzt, wird der vorhandene Account aktualisiert. "
             "Sonst wird in Step 4 ein neuer angelegt.",
    )
    company_id = fields.Many2one(
        'res.company', string='Company', required=True,
        default=lambda self: self.env.company,
    )

    # Step 2 — Server
    server_kind = fields.Selection(
        [
            ('cloud_eu', 'Bitwarden Cloud (EU) — vault.bitwarden.eu'),
            ('cloud_us', 'Bitwarden Cloud (US) — vault.bitwarden.com'),
            ('selfhosted', 'Self-Hosted (Vaultwarden ≥ 1.30)'),
        ],
        string='Server', default='cloud_eu', required=True,
    )
    server_url = fields.Char(
        string='Self-Hosted URL',
        help="Nur bei Self-Hosted ausfüllen, z. B. https://vault.firma.de",
    )

    # Step 3 — Credentials
    name = fields.Char(string='Anzeigename', default='Bitwarden')
    organization_id = fields.Char(string='Organization ID')
    client_id = fields.Char(string='Client ID')
    client_secret = fields.Char(string='Client Secret')

    # Step 4 — Test-Result
    test_result_message = fields.Text(string='Ergebnis', readonly=True)
    test_collection_count = fields.Integer(string='Collections gefunden', readonly=True)

    # ------------------------------------------------------- Defaults / Init

    @api.model
    def default_get(self, fields_list):
        defaults = super().default_get(fields_list)
        account_id = defaults.get('account_id') or self.env.context.get('default_account_id')
        if account_id:
            account = self.env['wb.bitwarden.account'].browse(account_id)
            if account.exists():
                defaults.update({
                    'account_id': account.id,
                    'company_id': account.company_id.id,
                    'server_kind': account.server_kind,
                    'server_url': account.server_url,
                    'name': account.name,
                    'organization_id': account.organization_id,
                    'client_id': self.env['wb.bitwarden.account']._cred_get(
                        account.id, 'client_id') or '',
                    # client_secret bleibt leer — User soll bewusst neu eingeben
                })
        return defaults

    # ------------------------------------------------------------- Step-Flow

    def _go_to(self, step):
        self.ensure_one()
        self.step = step
        return {
            'type': 'ir.actions.act_window',
            'res_model': self._name,
            'res_id': self.id,
            'view_mode': 'form',
            'target': 'new',
            'context': self.env.context,
        }

    def action_next(self):
        """Universal-Next-Button — entscheidet anhand step was passiert."""
        self.ensure_one()
        if self.step == 'welcome':
            return self._go_to('server')
        if self.step == 'server':
            self._validate_server()
            return self._go_to('credentials')
        if self.step == 'credentials':
            self._validate_credentials()
            return self._go_to('test')
        if self.step == 'test':
            return self.action_run_test()
        if self.step == 'done':
            return self.action_close()
        raise UserError(_("Unbekannter Setup-Schritt: %s") % self.step)

    def action_back(self):
        self.ensure_one()
        order = ['welcome', 'server', 'credentials', 'test', 'done']
        idx = max(order.index(self.step) - 1, 0)
        return self._go_to(order[idx])

    def action_close(self):
        return {'type': 'ir.actions.act_window_close'}

    # ------------------------------------------------------------ Validation

    def _validate_server(self):
        if self.server_kind == 'selfhosted':
            url = (self.server_url or '').strip()
            if not url:
                raise ValidationError(_(
                    "Bei Self-Hosted muss eine Server-URL angegeben werden."))
            if not (url.startswith('http://') or url.startswith('https://')):
                raise ValidationError(_(
                    "Server-URL muss mit http:// oder https:// beginnen."))

    def _validate_credentials(self):
        missing = []
        if not (self.organization_id or '').strip():
            missing.append('Organization ID')
        if not (self.client_id or '').strip():
            missing.append('Client ID')
        if not (self.client_secret or '').strip() and not self.account_id:
            missing.append('Client Secret')
        if missing:
            raise ValidationError(_(
                "Bitte folgende Felder ausfüllen: %s"
            ) % ', '.join(missing))

    # ----------------------------------------------------------- Test + Save

    def action_run_test(self):
        """Persistiert Account + Credentials, ruft test_connection.

        Rate-Limit + Audit-Log: Vor jedem Run wird gezählt wieviele
        Wizard-Versuche der aktuelle User in den letzten 24h hatte; ab 3
        wird mit UserError abgewiesen. Nach erfolgreichem Save wird der
        Credential-Change im Chatter und Event-Log dokumentiert.
        """
        self.ensure_one()
        self._enforce_wizard_rate_limit()

        existing_account = self.account_id
        existing_credentials_hash = self._snapshot_credential_hash(existing_account)

        account = self._upsert_account()
        Log = self.env['wb.bitwarden.event.log'].sudo()

        try:
            result = self.env['wb.bitwarden.api'].test_connection(account)
        except UserError as exc:
            account.sudo().write({
                'state': 'error',
                'last_error': str(exc),
                'last_test_date': fields.Datetime.now(),
            })
            self.test_result_message = _("Fehlgeschlagen:\n\n%s") % exc
            Log.log_event(
                account, 'wizard', endpoint='setup_wizard',
                method='POST', status_code=0, success=False,
                error_message=str(exc)[:500],
            )
            return self._go_to('test')

        self.test_result_message = result.get('message') or _("Erfolgreich.")
        self.test_collection_count = result.get('collection_count') or 0
        account.sudo().write({
            'state': 'connected',
            'last_test_date': fields.Datetime.now(),
            'last_collection_count': self.test_collection_count,
            'last_error': False,
        })
        self.account_id = account.id

        Log.log_event(
            account, 'wizard', endpoint='setup_wizard',
            method='POST', status_code=200, success=True,
        )

        new_credentials_hash = self._snapshot_credential_hash(account)
        if new_credentials_hash != existing_credentials_hash:
            self._audit_credential_change(account)
        return self._go_to('done')

    # ---------------------------------------------------------- Audit / Limit

    def _enforce_wizard_rate_limit(self):
        """Wirft UserError wenn der User in den letzten 24h schon
        ``MAX_WIZARD_ATTEMPTS_PER_DAY`` Versuche hatte. Erfolgreich oder
        nicht — beide zählen, sonst kann ein Angreifer durch erfolgreiche
        Credential-Sets den Counter resetten.
        """
        cutoff = fields.Datetime.now() - timedelta(
            hours=WIZARD_RATE_LIMIT_WINDOW_HOURS)
        recent = self.env['wb.bitwarden.event.log'].sudo().search_count([
            ('event_type', '=', 'wizard'),
            ('user_id', '=', self.env.user.id),
            ('create_date', '>=', cutoff),
        ])
        if recent >= MAX_WIZARD_ATTEMPTS_PER_DAY:
            raise UserError(_(
                "Setup-Wizard wurde in den letzten 24h schon %(n)d-mal "
                "ausgeführt — Limit: %(max)d/Tag. Bitte warten oder "
                "support@wissen-beratung.de kontaktieren."
            ) % {'n': recent, 'max': MAX_WIZARD_ATTEMPTS_PER_DAY})

    @staticmethod
    def _snapshot_credential_hash(account):
        """Berechnet einen kurzen Hash des aktuellen Credential-Stands —
        damit ``action_run_test`` sieht, ob Credentials sich diesmal wirklich
        geändert haben (Test-Connection ohne Cred-Change ist kein Audit-Event).
        """
        if not account or not account.id:
            return ('', '')
        Account = account.env['wb.bitwarden.account']
        return (
            (Account._cred_get(account.id, 'client_id') or '')[:32],
            (Account._cred_get(account.id, 'client_secret') or '')[:8],
        )

    def _audit_credential_change(self, account):
        """Schreibt config_change-Event + Chatter-Eintrag auf den Account."""
        Log = self.env['wb.bitwarden.event.log'].sudo()
        Log.log_event(
            account, 'config_change', endpoint='setup_wizard',
            method='UPDATE', status_code=200, success=True,
            response_excerpt='credentials updated via setup wizard',
        )
        account.sudo().message_post(
            body=_(
                "Bitwarden-Credentials wurden über den Setup-Wizard "
                "geändert (User: %(user)s)."
            ) % {'user': self.env.user.display_name},
            subtype_xmlid='mail.mt_note',
        )

    def _upsert_account(self):
        """Legt neuen Account an oder aktualisiert vorhandenen.

        Returns: persistierten wb.bitwarden.account Record.
        """
        Account = self.env['wb.bitwarden.account'].sudo()
        vals = {
            'name': (self.name or 'Bitwarden').strip(),
            'company_id': self.company_id.id,
            'server_kind': self.server_kind,
            'server_url': (self.server_url or '').strip() or False,
            'organization_id': (self.organization_id or '').strip(),
        }
        if self.account_id:
            self.account_id.write(vals)
            account = self.account_id
        else:
            existing = Account.search([
                ('company_id', '=', self.company_id.id),
                ('organization_id', '=', vals['organization_id']),
            ], limit=1)
            account = existing or Account.create(vals)
            if existing:
                existing.write(vals)

        # Credentials separat (verschlüsselt)
        cid = (self.client_id or '').strip()
        if cid:
            account._cred_set(account.id, 'client_id', cid)
        csec = (self.client_secret or '').strip()
        if csec:
            account._cred_set(account.id, 'client_secret', csec)
        return account

    def action_open_account(self):
        """Springt vom Done-Step zur Account-Form."""
        self.ensure_one()
        if not self.account_id:
            return self.action_close()
        return {
            'type': 'ir.actions.act_window',
            'name': _('Bitwarden Account'),
            'res_model': 'wb.bitwarden.account',
            'res_id': self.account_id.id,
            'view_mode': 'form',
            'target': 'current',
        }
