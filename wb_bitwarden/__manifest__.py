# -*- coding: utf-8 -*-
{
    'name': 'Bitwarden for Odoo (Free)',
    'version': '19.0.2.0.0',
    'category': 'Productivity/Security',
    'summary': 'Bitwarden Passwort-Manager mit Odoo verknüpfen — '
               'Vault-Links auf Kontakten, Setup-Wizard, Event-Log',
    'description': """
Bitwarden for Odoo — Free Edition
===================================

Verbindet eine Bitwarden-Organisation (Cloud oder Vaultwarden self-hosted)
mit Odoo. Free-Edition mit Setup-Wizard, manuellen Vault-Links auf
Kontakten und Diagnose-Log.

Features (Free)
---------------
* 5-Schritt Setup-Wizard mit Test-Connection
* Cloud (vault.bitwarden.eu / .com) und Vaultwarden self-hosted
* Fernet-verschlüsselte Speicherung des Bitwarden API client_secret
* OAuth2 Token-Refresh-Logik (kein Klartext-Token in DB)
* Vault-Link-Feld auf res.partner ("In Bitwarden öffnen")
* Read-Only Liste der Bitwarden-Collections der Organisation
* Diagnose-Log (letzte API-Calls inkl. Status, Endpoint, Fehler)

Pro-Edition
-----------
Die Pro-Edition (wb_bitwarden_pro) erweitert dieses Modul um automatisches
Mitarbeiter-Provisioning, Off-Boarding-Cron, Bitwarden Send aus Odoo,
Compliance-Reports, Cross-Company-Sharing, Bitwarden Secrets Manager
Integration und Bitwarden-Plan-Detection. Pro: 34,95 €/Monat pro Tenant.

Bitwarden im Mietmodell über WISSEN BERATUNG
---------------------------------------------
Sie haben noch keine Bitwarden-Organisation? WISSEN BERATUNG bietet
Bitwarden im monatlichen Mietmodell an — inklusive DSGVO-konformem
Hosting, deutschem Hotline-Support und einmal jährlich Audit-Walkthrough
zum Compliance-Nachweis. Ab 4,99 €/User/Monat.

Anfrage: vertrieb@wissen-beratung.de

Voraussetzungen
---------------
* Odoo 19 (Community oder Enterprise)
* Bitwarden-Organisation (Cloud oder Vaultwarden ≥ 1.30)
* Bitwarden Organization API-Key (Settings → Organization → Settings → API Key)

Support
-------
WISSEN BERATUNG · Tobias Wissen
https://www.wissen-beratung.de
support@wissen-beratung.de
""",
    'author': 'WISSEN BERATUNG (Tobias Wissen)',
    'maintainer': 'Tobias Wissen',
    'website': 'https://www.wissen-beratung.de',
    'support': 'support@wissen-beratung.de',
    'license': 'LGPL-3',
    'price': 0.0,
    'currency': 'EUR',
    'depends': [
        'base',
        'mail',
        'contacts',
    ],
    'external_dependencies': {
        'python': ['cryptography'],
    },
    'data': [
        'security/wb_bitwarden_security.xml',
        'security/ir.model.access.csv',
        'data/wb_bitwarden_data.xml',
        'data/wb_bitwarden_admin_assignment.xml',
        'wizards/wb_bitwarden_setup_wizard_views.xml',
        'views/wb_bitwarden_account_views.xml',
        'views/wb_bitwarden_event_log_views.xml',
        'views/res_partner_views.xml',
        'views/res_config_settings_views.xml',
        'views/menu.xml',
    ],
    'images': [
        'static/description/banner.png',
    ],
    'installable': True,
    'application': True,
    'auto_install': False,
}
