# -*- coding: utf-8 -*-
"""Sanitizer für Log-/Event-Excerpts.

Bitwarden-Fehler-Responses können API-Key-Fragmente enthalten — z.B.
``invalid_client: <client_id>...`` oder JSON mit ``"access_token": "..."``.
Wenn solche Bytes ungefiltert in ``wb.bitwarden.event.log.response_excerpt``
landen, sind sie in DB-Backups und Compliance-Exporten lesbar.

Diese Modul wird beim Logging vor dem Truncate aufgerufen und ersetzt
Token-/Secret-/Bcrypt-/Fernet-Patterns durch ``[REDACTED-...]``-Marker.
"""
import re

# Reihenfolge: längere/spezifischere Patterns zuerst,
# damit sie nicht durch kürzere ersetzt werden.
_PATTERNS = [
    # Fernet-Tokens: gAAAA... base64url, 50+ Zeichen
    (re.compile(r'gAAAA[A-Za-z0-9_=-]{30,}'),
     '[REDACTED-FERNET]'),

    # bcrypt-Hashes: $2a$/$2b$/$2y$<cost>$<22-char-salt><31-char-hash>
    (re.compile(r'\$2[aby]\$\d{2}\$[A-Za-z0-9./]{53}'),
     '[REDACTED-BCRYPT]'),

    # JSON-Felder mit Secret-Charakter
    (re.compile(
        r'(["\'])(access_token|refresh_token|client_secret|secret|api_key|'
        r'password|master_key|service_user_password|api[_-]?token)'
        r'(["\'])\s*:\s*(["\'])([^"\']*)\4',
        re.IGNORECASE),
     r'\1\2\3: \4[REDACTED]\4'),

    # form-encoded: client_secret=...&...
    (re.compile(
        r'(client_secret|access_token|refresh_token|password|api[_-]?key)='
        r'[^&\s]+',
        re.IGNORECASE),
     r'\1=[REDACTED]'),
]


def redact_secrets(text):
    """Ersetzt bekannte Secret-Patterns durch Redact-Marker.

    Robust gegen None und Nicht-Strings (returnt unverändert was nicht-str ist).
    Performance: O(n) pro Pattern, vier Patterns → praktisch O(n).
    """
    if not text or not isinstance(text, str):
        return text
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text
