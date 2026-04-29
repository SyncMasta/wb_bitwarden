# -*- coding: utf-8 -*-
"""Bitwarden-Account: Verbindungsobjekt zu einer Bitwarden-Organisation.

Ein Record pro res.company. Free-Modul unterstützt einen Account pro
Company; in Pro wird das auf Cross-Company-Sharing erweitert.

Sensible Werte (client_secret) werden Fernet-verschlüsselt in der DB
abgelegt. Der Fernet-Key liegt in ir.config_parameter unter
'wb_bitwarden.fernet_key' und wird beim ersten Zugriff automatisch
generiert. ACL-Schutz: nur group_wb_bitwarden_admin darf lesen/schreiben.

Naming-Konvention für credentials in ir.config_parameter:
    wb_bitwarden.cred.<account_id>.client_id
    wb_bitwarden.cred.<account_id>.client_secret
"""
import logging
import os
import uuid

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from odoo import _, api, fields, models
from odoo.exceptions import UserError, ValidationError

_logger = logging.getLogger(__name__)

FERNET_KEY_PARAM = 'wb_bitwarden.fernet_key'
FERNET_KEY_ENV = 'WB_BITWARDEN_FERNET_KEY'
FERNET_KEY_HISTORY_ENV = 'WB_BITWARDEN_FERNET_KEY_HISTORY'
DEVICE_ID_PARAM = 'wb_bitwarden.device_identifier'
CRED_PREFIX = 'wb_bitwarden.cred'


class WbBitwardenAccount(models.Model):
    _name = 'wb.bitwarden.account'
    _description = 'Bitwarden Organization Account'
    _inherit = ['mail.thread', 'mail.activity.mixin']
    _order = 'company_id, name'
    _rec_name = 'name'

    name = fields.Char(
        string='Name', required=True, default='Bitwarden',
        help="Anzeigename — z. B. 'Bitwarden Hauptorganisation'.",
    )
    company_id = fields.Many2one(
        'res.company', string='Company',
        required=True, default=lambda self: self.env.company,
        index=True,
    )
    server_kind = fields.Selection(
        [
            ('cloud_eu', 'Bitwarden Cloud (EU)'),
            ('cloud_us', 'Bitwarden Cloud (US)'),
            ('selfhosted', 'Self-Hosted (Vaultwarden)'),
        ],
        string='Server', required=True, default='cloud_eu', tracking=True,
    )
    server_url = fields.Char(
        string='Self-Hosted URL', tracking=True,
        help="Nur bei Self-Hosted: Basis-URL Ihrer Vaultwarden-Instanz, "
             "z. B. https://vault.firma.de — ohne /api oder /identity.",
    )
    organization_id = fields.Char(
        string='Organization ID', required=True, tracking=True,
        help="UUID der Bitwarden-Organisation. Sichtbar im Web-Vault unter "
             "Settings → Organization → URL oder Settings.",
    )
    client_id_display = fields.Char(
        string='Client ID', compute='_compute_credential_display',
        inverse='_inverse_client_id', store=False,
        help="OAuth2 client_id, beginnt mit 'organization.'.",
    )
    client_secret_display = fields.Char(
        string='Client Secret', compute='_compute_credential_display',
        inverse='_inverse_client_secret', store=False,
        help="OAuth2 client_secret. Wird Fernet-verschlüsselt gespeichert.",
    )
    has_credentials = fields.Boolean(
        string='Credentials gesetzt', compute='_compute_has_credentials',
    )
    state = fields.Selection(
        [
            ('draft', 'Draft'),
            ('connected', 'Connected'),
            ('error', 'Error'),
        ],
        string='State', default='draft', tracking=True, readonly=True,
    )
    last_error = fields.Char(string='Last Error', readonly=True)
    last_test_date = fields.Datetime(string='Last Test', readonly=True)
    last_collection_count = fields.Integer(
        string='Letzter Collection-Count', readonly=True,
    )

    # OAuth2-Access-Token wird NICHT in der DB persistiert.
    # Class-level RAM-Cache pro Worker-Prozess: account_id -> (token, expires_epoch).
    # Bei Worker-Restart: Cache leer, jeder Worker holt initial selbst — gewollt
    # (idempotent, kein DB-Leak, schnelles Token-Revoke durch Worker-Restart möglich).
    _token_cache: dict = {}

    event_log_ids = fields.One2many(
        'wb.bitwarden.event.log', 'account_id', string='Event Log',
    )
    event_log_count = fields.Integer(
        string='Log-Einträge', compute='_compute_event_log_count',
    )

    active = fields.Boolean(default=True)

    _sql_constraints = [
        ('uniq_company',
         'UNIQUE(company_id, organization_id)',
         'Pro Company darf jede Bitwarden-Organisation nur einmal verbunden sein.'),
    ]

    # ----------------------------------------------------------- Constraints

    @api.constrains('server_kind', 'server_url')
    def _check_self_hosted_url(self):
        for rec in self:
            if rec.server_kind == 'selfhosted' and not (rec.server_url or '').strip():
                raise ValidationError(_(
                    "Bei Self-Hosted (Vaultwarden) muss eine Server-URL "
                    "angegeben werden."))
            if rec.server_kind == 'selfhosted' and rec.server_url:
                url = rec.server_url.strip()
                if not (url.startswith('http://') or url.startswith('https://')):
                    raise ValidationError(_(
                        "Server-URL muss mit http:// oder https:// beginnen."))

    # ------------------------------------------------------------- Computed

    def _compute_event_log_count(self):
        Log = self.env['wb.bitwarden.event.log']
        for rec in self:
            rec.event_log_count = Log.search_count(
                [('account_id', '=', rec.id)]) if rec.id else 0

    def _compute_has_credentials(self):
        for rec in self:
            cid = self._cred_get(rec.id, 'client_id') if rec.id else None
            csec = self._cred_get(rec.id, 'client_secret') if rec.id else None
            rec.has_credentials = bool(cid and csec)

    def _compute_credential_display(self):
        """Liest Credentials aus ir.config_parameter; client_secret wird
        immer als Maske angezeigt, client_id im Klartext (nicht geheim).
        """
        for rec in self:
            if not rec.id:
                rec.client_id_display = False
                rec.client_secret_display = False
                continue
            rec.client_id_display = self._cred_get(rec.id, 'client_id') or False
            secret = self._cred_get(rec.id, 'client_secret')
            rec.client_secret_display = '••••••••••' if secret else False

    def _inverse_client_id(self):
        for rec in self:
            value = (rec.client_id_display or '').strip()
            self._cred_set(rec.id, 'client_id', value or None)

    def _inverse_client_secret(self):
        """Secret nur schreiben, wenn der Caller das explizit per Context-Flag
        gewollt hat (Setup-Wizard). Ein früherer Bullet-Detection-Pfad
        (``set(value) == {'•'}``) war unicode-unsicher
        — z.B. ``\\u2022\\u2022\\u2022`` (anderer Bullet-Char) oder ``'•••'``
        als versehentlicher User-Input wurde falsch erkannt.

        Heißt: ein direktes Inline-Edit von ``client_secret_display`` im
        Form-View ist No-Op. User müssen den Setup-Wizard durchlaufen
        (der setzt ``wb_bitwarden_explicit_secret_change=True``).

        Sonderfall: leerer String + Flag → ``_cred_set(None)`` löscht den
        Secret-Eintrag. Wird vom Wizard genutzt um Credentials zu
        rotieren ohne Account-Delete.
        """
        if not self.env.context.get('wb_bitwarden_explicit_secret_change'):
            return
        for rec in self:
            value = (rec.client_secret_display or '').strip()
            self._cred_set(rec.id, 'client_secret', value or None)

    # ------------------------------------------------ Credential-Verwaltung

    @api.model
    def _get_fernet(self):
        """Liefert ein ``MultiFernet`` — encryptet immer mit dem aktuellen
        (ersten) Key, decryptet mit jedem Key der Kette. Damit ist nahtlose
        Key-Rotation möglich.

        Auflösungs-Reihenfolge:

        1. ``WB_BITWARDEN_FERNET_KEY`` (ENV)              → aktueller Key
        2. ``WB_BITWARDEN_FERNET_KEY_HISTORY`` (ENV, CSV) → alte Keys
        3. ``ir.config_parameter`` ``wb_bitwarden.fernet_key`` → Legacy-/Dev-Key

        Wenn ENV gesetzt ist, gilt der DB-Key als Legacy (nur fürs
        Decrypten). Nach erfolgreichem Migrate alle Credentials neu
        speichern und den DB-Key löschen.

        Wenn weder ENV noch DB-Key vorhanden: einmalig in DB generieren
        (Dev-Setup-Komfort). Production sollte ENV nutzen.
        """
        keys = []
        env_current = (os.environ.get(FERNET_KEY_ENV) or '').strip()
        if env_current:
            keys.append(env_current.encode('ascii'))

        env_history = (os.environ.get(FERNET_KEY_HISTORY_ENV) or '').strip()
        if env_history:
            for raw in env_history.split(','):
                raw = raw.strip()
                if raw:
                    keys.append(raw.encode('ascii'))

        Param = self.env['ir.config_parameter'].sudo()
        db_key = Param.get_param(FERNET_KEY_PARAM)
        if db_key:
            keys.append(db_key.encode('ascii'))
        elif not keys:
            new_key = Fernet.generate_key()
            Param.set_param(FERNET_KEY_PARAM, new_key.decode('ascii'))
            _logger.info(
                "[wb_bitwarden] Fernet-Key in ir.config_parameter generiert. "
                "Empfehlung Production: %s als ENV setzen und DB-Key danach "
                "via Setup-Wizard löschen.", FERNET_KEY_ENV,
            )
            keys.append(new_key)

        return MultiFernet([Fernet(k) for k in keys])

    @api.model
    def _cred_get(self, account_id, field_name):
        """Holt + entschlüsselt Credential aus ir.config_parameter.

        :param account_id: int (echte Record-ID) oder NewId-Objekt
            (transient während create/onchange). Nur int wird verarbeitet.
        :param field_name: 'client_id' | 'client_secret'
        """
        if not isinstance(account_id, int) or not account_id:
            return None
        param = '%s.%s.%s' % (CRED_PREFIX, account_id, field_name)
        encrypted = self.env['ir.config_parameter'].sudo().get_param(param)
        if not encrypted:
            return None
        try:
            fernet = self._get_fernet()
            return fernet.decrypt(encrypted.encode('ascii')).decode('utf-8')
        except (InvalidToken, ValueError) as exc:
            _logger.error(
                "[wb_bitwarden] Credential-Decrypt fehlgeschlagen für %s: %s",
                param, exc)
            return None

    @api.model
    def _cred_set(self, account_id, field_name, value):
        """Verschlüsselt + persistiert Credential. value=None löscht.

        Auf NewId-Records (noch nicht gespeicherte Drafts) wird nichts
        geschrieben — das Inverse-Method des Display-Felds wird beim
        echten create() erneut aufgerufen, dann mit gültiger int-ID.
        """
        if not isinstance(account_id, int) or not account_id:
            return
        param = '%s.%s.%s' % (CRED_PREFIX, account_id, field_name)
        Param = self.env['ir.config_parameter'].sudo()
        if value is None:
            existing = Param.search([('key', '=', param)], limit=1)
            if existing:
                existing.unlink()
            return
        fernet = self._get_fernet()
        encrypted = fernet.encrypt(value.encode('utf-8')).decode('ascii')
        Param.set_param(param, encrypted)

    def _get_decrypted_credentials(self):
        """Wird von wb.bitwarden.api genutzt. Returns (client_id, client_secret)."""
        self.ensure_one()
        return (
            self._cred_get(self.id, 'client_id'),
            self._cred_get(self.id, 'client_secret'),
        )

    def set_credentials(self, client_id, client_secret):
        """Setzt beide Credentials atomisch — wird vom Setup-Wizard genutzt."""
        self.ensure_one()
        self._cred_set(self.id, 'client_id', client_id)
        self._cred_set(self.id, 'client_secret', client_secret)

    # --------------------------------------------------- Device-Identifier

    @api.model
    def _get_device_identifier(self):
        """Stabile UUID pro Odoo-DB für Bitwarden-Device-Tracking."""
        Param = self.env['ir.config_parameter'].sudo()
        ident = Param.get_param(DEVICE_ID_PARAM)
        if not ident:
            ident = str(uuid.uuid4())
            Param.set_param(DEVICE_ID_PARAM, ident)
        return ident

    # ------------------------------------------------------------- Actions

    def action_test_connection(self):
        """Button 'Test-Connection' im Account-Form.

        Ruft wb.bitwarden.api.test_connection auf und zeigt Ergebnis als
        Notification an.
        """
        self.ensure_one()
        try:
            result = self.env['wb.bitwarden.api'].test_connection(self)
        except UserError:
            self.sudo().write({
                'state': 'error',
                'last_test_date': fields.Datetime.now(),
            })
            raise
        self.sudo().write({
            'state': 'connected',
            'last_test_date': fields.Datetime.now(),
            'last_collection_count': result.get('collection_count') or 0,
            'last_error': False,
        })
        return {
            'type': 'ir.actions.client',
            'tag': 'display_notification',
            'params': {
                'type': 'success',
                'title': _('Verbindung OK'),
                'message': result.get('message') or _('Verbindung erfolgreich.'),
                'sticky': False,
            },
        }

    def action_open_event_log(self):
        self.ensure_one()
        return {
            'type': 'ir.actions.act_window',
            'name': _('Bitwarden Event Log'),
            'res_model': 'wb.bitwarden.event.log',
            'view_mode': 'list,form',
            'domain': [('account_id', '=', self.id)],
            'context': {'default_account_id': self.id},
        }

    def action_open_setup_wizard(self):
        self.ensure_one()
        return {
            'type': 'ir.actions.act_window',
            'name': _('Bitwarden Setup'),
            'res_model': 'wb.bitwarden.setup.wizard',
            'view_mode': 'form',
            'target': 'new',
            'context': {'default_account_id': self.id},
        }

    def action_open_web_vault(self):
        """Öffnet die Bitwarden-Web-Oberfläche in neuem Tab."""
        self.ensure_one()
        return {
            'type': 'ir.actions.act_url',
            'url': self.env['wb.bitwarden.api']._web_vault_url(self),
            'target': 'new',
        }

    # --------------------------------------------------------- ORM-Overrides

    def unlink(self):
        """Beim Löschen Credentials mit aufräumen."""
        for rec in self:
            self._cred_set(rec.id, 'client_id', None)
            self._cred_set(rec.id, 'client_secret', None)
        return super().unlink()

    # ---------------------------------------------------------- Token-Cache

    def _token_cache_get(self):
        """Liefert (token, expires_epoch) oder None — pro Worker-Prozess gehalten."""
        self.ensure_one()
        return type(self)._token_cache.get(self.id)

    def _token_cache_set(self, token, expires_epoch):
        """Schreibt (token, expires_epoch) in den Worker-Cache. Kein DB-Write."""
        self.ensure_one()
        type(self)._token_cache[self.id] = (token, int(expires_epoch))

    def _token_cache_clear(self):
        """Entfernt den Worker-Cache-Eintrag (z. B. nach 401-Retry oder Revoke)."""
        for rec in self:
            type(rec)._token_cache.pop(rec.id, None)

    # -------------------------------------------------------- Default-Account

    @api.model
    def get_default_account(self, company=None):
        """Liefert den Account für die übergebene Company (oder aktive Company).

        Genutzt vom Settings-Panel und vom Setup-Wizard. Returns leeren
        Recordset wenn noch nichts konfiguriert.
        """
        company = company or self.env.company
        return self.search(
            [('company_id', '=', company.id), ('active', '=', True)],
            limit=1,
        )
