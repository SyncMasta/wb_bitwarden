# -*- coding: utf-8 -*-
"""res.partner-Erweiterung: manueller Vault-Link und Suchen-in-Bitwarden-Button.

Free-Funktionalität: rein referenziell, keine API-Roundtrips beim Öffnen
der Partner-Form. Pro-Modul wird `_load_partner_items()` ergänzen, das
live aus Bitwarden lädt.
"""
import urllib.parse

from odoo import _, fields, models
from odoo.exceptions import UserError


class ResPartner(models.Model):
    _inherit = 'res.partner'

    wb_bitwarden_url = fields.Char(
        string='Bitwarden Vault-Link',
        help="Direkter URL-Link zu einem Bitwarden-Item oder einer Collection. "
             "Wird mit dem Button 'In Bitwarden öffnen' aufgerufen.",
    )
    wb_bitwarden_collection_hint = fields.Char(
        string='Bitwarden Collection',
        help="Optionaler Name der zugehörigen Bitwarden-Collection — nur "
             "informativ, wird beim Suchen vorgeschlagen.",
    )

    def action_open_in_bitwarden(self):
        """Öffnet den Vault-Link, falls vorhanden — sonst die Bitwarden-
        Web-Suche mit dem Partner-Namen als Query.
        """
        self.ensure_one()
        account = self.env['wb.bitwarden.account'].sudo().get_default_account(
            self.company_id or self.env.company,
        )
        if not account:
            raise UserError(_(
                "Es ist noch kein Bitwarden-Account konfiguriert.\n\n"
                "Bitte unter Einstellungen → Bitwarden den Setup-Wizard ausführen."))

        if self.wb_bitwarden_url:
            url = self.wb_bitwarden_url
        else:
            base = self.env['wb.bitwarden.api']._web_vault_url(account)
            search_term = self.wb_bitwarden_collection_hint or self.name or ''
            # Bitwarden Web-Vault Deep-Link mit Search-Query:
            # /#/vault?search=<term>
            url = '%s/#/vault?search=%s' % (
                base.rstrip('/'),
                urllib.parse.quote(search_term),
            )

        return {
            'type': 'ir.actions.act_url',
            'url': url,
            'target': 'new',
        }
