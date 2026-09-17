"""Secret redaction for config text, log lines and audit details.

## Coverage, and what it does NOT cover

This is a best-effort pattern scrubber over text whose grammar we do not fully
control. It recognises:

  * nginx directives whose *name* implies a secret (``proxy_pass`` userinfo,
    ``*_password``, ``*_secret``, ``*_key`` except file paths, ``auth_basic_user_file``
    contents are never read at all)
  * ``Authorization: Bearer|Basic <blob>`` and ``proxy_set_header`` carrying one
  * credentials embedded in a URL (``scheme://user:pass@host``)
  * query parameters named in the inventory's ``sensitive_query_params``
    (defaults: token, access_token, api_key, apikey, key, password, passwd,
    secret, signature, sig, sessionid, session_id, auth)
  * ``Set-Cookie`` / ``Cookie`` values
  * long high-entropy blobs that look like JWTs or PEM bodies
  * dict keys containing token/password/secret/api_key/credential/authorization

It does NOT and cannot cover:

  * a secret in a value with no naming signal at all — an nginx ``set $x "hunter2";``,
    a bare secret in a custom log field, a password inside a free-text error
    message from an upstream application
  * a secret split across lines, base64-wrapped inside another structure, or
    encoded in a non-obvious custom format
  * secrets in binary or non-UTF-8 output

Every result that passed through here carries ``redacted: true`` so a caller
knows scrubbing ran; it must NOT be read as "this output is certified clean".
Private key material is not redacted — it is never read: ``ssl_certificate_key``
paths are reported as paths and the read operations refuse them outright
(see ``app/services/ops.py``).
"""

from __future__ import annotations

import re

REDACTED = "***REDACTED***"

DEFAULT_SENSITIVE_QUERY_PARAMS = (
    "token", "access_token", "refresh_token", "id_token", "api_key", "apikey",
    "key", "password", "passwd", "pwd", "secret", "client_secret", "signature",
    "sig", "sessionid", "session_id", "auth", "authorization",
)

_SENSITIVE_KEY_SUBSTRINGS = (
    "token", "password", "passwd", "secret", "api_key", "apikey", "credential",
    "authorization", "auth_header", "private_key", "passphrase",
)

# Order matters: the URL-credential rule must run before the generic
# query-parameter rule so a userinfo blob is not left behind.
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # scheme://user:password@host  ->  scheme://user:***@host
    (re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"), rf"\1\2:{REDACTED}@"),
    # Authorization / Proxy-Authorization headers, in config or in a log line.
    (re.compile(r"(?i)\b((?:proxy-)?authorization\s*[:=]\s*)(?:bearer|basic|digest|token)?\s*\S+"),
     rf"\1{REDACTED}"),
    # Cookie jars.
    (re.compile(r"(?i)\b((?:set-)?cookie\s*[:=]\s*)[^\r\n;]+"), rf"\1{REDACTED}"),
    # nginx directives that carry a secret as their argument.
    (re.compile(
        r"(?im)^(\s*\w*(?:password|secret|passphrase|_token|auth_token)\w*\s+)(?!#)\S+?(\s*;)"),
     rf"\1{REDACTED}\2"),
    # proxy_set_header X-Api-Key <value>;  (header name implies the secret)
    (re.compile(
        r"(?im)^(\s*(?:proxy_set_header|add_header|grpc_set_header|fastcgi_param)\s+\S*"
        r"(?:auth|token|key|secret|password)\S*\s+)(?!#)[^;\r\n]+"),
     rf"\1{REDACTED}"),
    # JWTs anywhere.
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), REDACTED),
    # PEM bodies. A private key should never get this far; if one does, it dies here.
    (re.compile(r"(?s)(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?(-----END [A-Z ]*PRIVATE KEY-----)"),
     rf"\1{REDACTED}\2"),
]


def _query_param_pattern(names: tuple[str, ...]) -> re.Pattern[str]:
    alternation = "|".join(re.escape(n) for n in names)
    return re.compile(rf"(?i)([?&;]\s*(?:{alternation})=)[^&\s\"'\]}}]+")


_DEFAULT_QUERY_PATTERN = _query_param_pattern(DEFAULT_SENSITIVE_QUERY_PARAMS)


def redact_text(
    text: str, sensitive_query_params: tuple[str, ...] | None = None
) -> tuple[str, bool]:
    """Scrub *text*. Returns (scrubbed, changed).

    ``changed`` is what sets ``redacted: true`` on an envelope.
    """
    if not text:
        return text, False
    original = text
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    query_pattern = (
        _query_param_pattern(tuple(sensitive_query_params))
        if sensitive_query_params
        else _DEFAULT_QUERY_PATTERN
    )
    text = query_pattern.sub(rf"\1{REDACTED}", text)
    return text, text != original


def is_sensitive_key(key: str) -> bool:
    lower = str(key).lower()
    return any(sub in lower for sub in _SENSITIVE_KEY_SUBSTRINGS)


def redact_structure(
    value, sensitive_query_params: tuple[str, ...] | None = None, _changed: list | None = None
):
    """Recursively scrub a JSON-shaped structure. Returns the scrubbed value."""
    if isinstance(value, dict):
        out = {}
        for key, val in value.items():
            if is_sensitive_key(key):
                out[key] = REDACTED
                if _changed is not None:
                    _changed.append(True)
            else:
                out[key] = redact_structure(val, sensitive_query_params, _changed)
        return out
    if isinstance(value, list):
        return [redact_structure(v, sensitive_query_params, _changed) for v in value]
    if isinstance(value, str):
        scrubbed, changed = redact_text(value, sensitive_query_params)
        if changed and _changed is not None:
            _changed.append(True)
        return scrubbed
    return value


def redact_structure_tracked(
    value, sensitive_query_params: tuple[str, ...] | None = None
) -> tuple[object, bool]:
    changed: list = []
    out = redact_structure(value, sensitive_query_params, changed)
    return out, bool(changed)
