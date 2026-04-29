# -*- coding: utf-8 -*-
"""Pre-Migration auf 19.0.1.1.0 — Token-Felder droppen, Orphan-Credentials cleanen.

* ``access_token`` und ``access_token_expires_at`` werden nicht mehr in der
  DB persistiert. Ein RAM-Cache pro Worker ersetzt sie. Spalten droppen,
  damit der DB-Stand das Modell sauber spiegelt und keine Token-Reste in
  Backups landen.

* Verwaiste Credential-Records (``wb_bitwarden.cred.<id>.*``) für
  Account-IDs, die nicht mehr existieren, werden aufgeräumt. Auch wenn
  ``unlink()`` heute mit-aufräumt, kann älterer Cascade-Delete Reste
  hinterlassen haben — einmal alle aufräumen.
"""
import logging

_logger = logging.getLogger(__name__)


def migrate(cr, version):
    # Token-Spalten droppen — kein DB-Persist mehr für Access-Tokens
    cr.execute("""
        ALTER TABLE wb_bitwarden_account
            DROP COLUMN IF EXISTS access_token,
            DROP COLUMN IF EXISTS access_token_expires_at
    """)
    _logger.info(
        "[wb_bitwarden] access_token-Spalten von wb_bitwarden_account "
        "entfernt — Token wird pro Worker im RAM gehalten."
    )

    # Verwaiste Credentials aufräumen
    cr.execute("""
        DELETE FROM ir_config_parameter
        WHERE key LIKE 'wb_bitwarden.cred.%%.%%'
        AND substring(key FROM 'wb_bitwarden\\.cred\\.([0-9]+)\\.')::int
            NOT IN (SELECT id FROM wb_bitwarden_account)
        RETURNING key
    """)
    orphans = [row[0] for row in cr.fetchall()]
    if orphans:
        _logger.warning(
            "[wb_bitwarden] %d verwaiste Credential-Eintrag(e) "
            "aufgeräumt: %s", len(orphans), orphans,
        )
    else:
        _logger.info("[wb_bitwarden] keine verwaisten Credentials gefunden.")
