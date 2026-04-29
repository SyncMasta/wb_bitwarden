# Bitwarden for Odoo — Free Edition

[![License: LGPL-3.0](https://img.shields.io/badge/license-LGPL--3-blue.svg)](https://www.gnu.org/licenses/lgpl-3.0.html)
[![Odoo](https://img.shields.io/badge/Odoo-19.0-714B67.svg)](https://www.odoo.com/)

Verbindet eine Bitwarden-Organisation (Cloud oder Vaultwarden self-hosted)
mit Odoo 19. Free-Edition mit Setup-Wizard, manuellen Vault-Links auf
Kontakten und Diagnose-Log.

## Features

- 5-Schritt Setup-Wizard mit Test-Connection
- Bitwarden Cloud (`vault.bitwarden.eu` / `.com`) und Vaultwarden self-hosted
- Fernet-verschlüsselte Speicherung des `client_secret`
- OAuth2 Token-Refresh-Logik (RAM-only, kein DB-Persist)
- Vault-Link-Feld auf `res.partner` mit Direkt-Button
- Diagnose-Log aller API-Calls inkl. Status, Endpoint, Response-Excerpt
- Multi-Company-fähig (eine Organisation pro Company)

## Installation

```bash
# in dein custom_addons-Verzeichnis
git clone https://github.com/<dein-account>/wb_bitwarden.git custom_addons/wb_bitwarden

# Python-Dependencies
pip install cryptography requests
```

In Odoo: **Apps → Aktualisieren → Bitwarden for Odoo (Free)** installieren,
dann **Einstellungen → Bitwarden → Setup-Wizard** öffnen.

## Tests

```bash
odoo-bin -d <db> -i wb_bitwarden --test-tags wb_bitwarden,security_regression --stop-after-init
```

## Pro-Edition

Für Auto-Provisioning (`hr.employee` → Bitwarden-Member), Off-Boarding-Cron,
Bitwarden Send aus Odoo, Compliance-PDF-Reports, Cross-Company-Sharing,
Bitwarden Plan-Detection und Secrets-Manager-Integration:

→ [WISSEN BERATUNG — Bitwarden für Odoo Pro](https://www.wissen-beratung.de)

## Bitwarden im Mietmodell

Sie haben noch keine Bitwarden-Organisation? WISSEN BERATUNG bietet
Bitwarden im monatlichen Mietmodell an — inklusive DSGVO-konformem Hosting,
deutschem Hotline-Support und einmal jährlich Audit-Walkthrough für Ihre
Compliance-Nachweise. Anfrage: vertrieb@wissen-beratung.de

## Lizenz

LGPL-3.0 — siehe [`COPYING.LESSER`](COPYING.LESSER) und [`COPYING`](COPYING).

Bitwarden® ist ein eingetragenes Warenzeichen von Bitwarden Inc. Vaultwarden
ist ein unabhängiger Server-Re-Implementation-Fork. Dieses Modul steht in
keiner offiziellen Geschäftsbeziehung zu Bitwarden Inc.
