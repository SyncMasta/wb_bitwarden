================================
Bitwarden for Odoo — Free Edition
================================

.. image:: https://img.shields.io/badge/license-LGPL--3-blue.svg
    :target: https://www.gnu.org/licenses/lgpl-3.0.html

Verbindet eine Bitwarden-Organisation (Cloud oder Vaultwarden self-hosted)
mit Odoo. Mit Setup-Wizard, manuellen Vault-Links auf Kontakten und
Diagnose-Log.

Was dieses Modul tut
====================

* **Setup-Wizard** in 5 Schritten zur Anbindung Ihrer Bitwarden-Organisation
* **Cloud + Self-Hosted:** vault.bitwarden.eu, vault.bitwarden.com oder
  Vaultwarden ab Version 1.30
* **Sichere Speicherung:** Bitwarden client_secret wird Fernet-verschlüsselt
  in ``ir.config_parameter`` abgelegt — nie im Klartext in DB-Tabellen
* **Vault-Links auf res.partner:** Pro Kontakt ein optionales URL-Feld zur
  zugehörigen Bitwarden-Collection oder zum Vault-Eintrag, mit
  Direkt-Button "In Bitwarden öffnen"
* **Diagnose-Log:** Jeder API-Call (Token, Test-Connection,
  Collection-Liste) wird mit Status und Excerpt protokolliert

Was dieses Modul NICHT tut (siehe Pro-Edition)
==============================================

* Auto-Provisioning von Mitarbeitern → Bitwarden-Org
* Off-Boarding-Cron
* Bitwarden Send aus Odoo (verschlüsselte One-Time-Links an Kunden)
* Compliance-PDF-Reports
* Cross-Company-Sharing zwischen Mandanten
* Bitwarden Secrets Manager Integration
* Bitwarden-Plan-Erkennung mit Feature-Gates

Installation
============

1. Modul-Verzeichnis ``wb_bitwarden`` nach ``custom_addons/`` kopieren
2. Python-Dependencies sicherstellen: ``cryptography``, ``requests``
3. In Odoo: Apps → Aktualisieren → ``Bitwarden for Odoo (Free)`` installieren
4. Einstellungen → Bitwarden → Setup-Wizard öffnen

Bitwarden API-Key beschaffen
============================

In Bitwarden Web-Vault:

1. Anmelden als Organization Owner
2. Settings → Organization → Settings → API Key
3. Master-Passwort bestätigen
4. ``client_id`` und ``client_secret`` notieren — werden im Setup-Wizard benötigt
5. Organization ID kopieren (sichtbar in URL oder unter Settings)

Bitwarden über WISSEN BERATUNG mieten
======================================

Sie haben noch keine Bitwarden-Organisation? WISSEN BERATUNG bietet
Bitwarden im monatlichen Mietmodell an:

* Lizenz-Beschaffung übernommen
* DSGVO-konformes Hosting in Frankfurt
* Deutsche Hotline (Mo–Fr 9–17 Uhr)
* Einmal jährlich Audit-Walkthrough (60–90 min Remote-Termin) zur Prüfung
  von User-Inventar, MFA, Off-Boarding-Hygiene und Compliance —
  Ergebnis als unterzeichnetes PDF für DSGVO Art. 32 / ISO 27001

Anfrage: vertrieb@wissen-beratung.de

Pro-Edition
===========

Die Pro-Edition ``wb_bitwarden_pro`` (34,95 €/Monat pro Tenant) erweitert
dieses Free-Modul um automatisierte Workflows, Compliance-Reports und
Cross-Company-Funktionen. Siehe ``wb_bitwarden_pro/README.rst``.

Support
=======

WISSEN BERATUNG · Tobias Wissen

* Web: https://www.wissen-beratung.de
* Mail: support@wissen-beratung.de
