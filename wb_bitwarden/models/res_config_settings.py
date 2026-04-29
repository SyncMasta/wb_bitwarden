# -*- coding: utf-8 -*-
"""Settings-Panel für Bitwarden-Konfiguration.

Zeigt:
* Aktueller Account-Status (Connected/Draft/Error)
* Buttons: Setup-Wizard öffnen, Test-Connection, Event-Log
* Mietmodell-Banner ("Bitwarden noch nicht? → vertrieb@wissen-beratung.de")
"""
from odoo import _, api, fields, models


class ResConfigSettings(models.TransientModel):
    _inherit = 'res.config.settings'

    wb_bitwarden_account_id = fields.Many2one(
        'wb.bitwarden.account', string='Bitwarden Account',
        compute='_compute_wb_bitwarden_account', store=False,
    )
    wb_bitwarden_state = fields.Selection(
        related='wb_bitwarden_account_id.state', readonly=True,
    )
    wb_bitwarden_server_kind = fields.Selection(
        related='wb_bitwarden_account_id.server_kind', readonly=True,
    )
    wb_bitwarden_organization_id = fields.Char(
        related='wb_bitwarden_account_id.organization_id', readonly=True,
    )
    wb_bitwarden_last_test_date = fields.Datetime(
        related='wb_bitwarden_account_id.last_test_date', readonly=True,
    )
    wb_bitwarden_last_collection_count = fields.Integer(
        related='wb_bitwarden_account_id.last_collection_count', readonly=True,
    )
    wb_bitwarden_has_account = fields.Boolean(
        compute='_compute_wb_bitwarden_account',
    )

    @api.depends('company_id')
    def _compute_wb_bitwarden_account(self):
        for rec in self:
            account = self.env['wb.bitwarden.account'].sudo().get_default_account(
                rec.company_id or self.env.company,
            )
            rec.wb_bitwarden_account_id = account.id if account else False
            rec.wb_bitwarden_has_account = bool(account)

    def action_wb_bitwarden_open_setup(self):
        """Öffnet Setup-Wizard. Wenn noch kein Account: leeren Wizard,
        sonst Wizard für vorhandenen Account.
        """
        self.ensure_one()
        ctx = {}
        if self.wb_bitwarden_account_id:
            ctx['default_account_id'] = self.wb_bitwarden_account_id.id
        return {
            'type': 'ir.actions.act_window',
            'name': _('Bitwarden Setup-Wizard'),
            'res_model': 'wb.bitwarden.setup.wizard',
            'view_mode': 'form',
            'target': 'new',
            'context': ctx,
        }

    def action_wb_bitwarden_test(self):
        self.ensure_one()
        if not self.wb_bitwarden_account_id:
            return self.action_wb_bitwarden_open_setup()
        return self.wb_bitwarden_account_id.action_test_connection()

    def action_wb_bitwarden_open_log(self):
        self.ensure_one()
        return {
            'type': 'ir.actions.act_window',
            'name': _('Bitwarden Event Log'),
            'res_model': 'wb.bitwarden.event.log',
            'view_mode': 'list,form',
            'domain': [
                ('account_id.company_id', '=',
                 (self.company_id or self.env.company).id),
            ],
        }

    def action_wb_bitwarden_request_rental(self):
        """Mietmodell-CTA — öffnet Mail an Vertrieb."""
        self.ensure_one()
        company = (self.company_id or self.env.company).name or ''
        subject = 'Bitwarden Mietmodell — Anfrage'
        body = (
            'Guten Tag WISSEN BERATUNG,%0D%0A%0D%0A'
            'wir interessieren uns für das Bitwarden-Mietmodell '
            'inkl. DSGVO-Hosting und jährlichem Audit-Walkthrough.%0D%0A%0D%0A'
            'Firma: ' + company + '%0D%0A'
            'Anzahl Mitarbeiter: ___%0D%0A'
            'Gewünschter Start: ___%0D%0A%0D%0A'
            'Bitte um Rückruf / Angebot.%0D%0A'
        )
        url = 'mailto:vertrieb@wissen-beratung.de?subject=%s&body=%s' % (
            subject.replace(' ', '%20'),
            body,
        )
        return {
            'type': 'ir.actions.act_url',
            'url': url,
            'target': 'new',
        }
