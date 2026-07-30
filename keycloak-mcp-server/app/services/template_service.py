"""Render the team's Terraform client template.

The template is NOT owned by this server — it lives in the Terraform repo at
``KEYCLOAK_TF_CLIENT_TEMPLATE`` and is versioned with everything else. This
module only discovers its ``{{ placeholders }}`` and substitutes them, so the
template can change shape without a code change here.

ponytail: plain regex substitution, no Jinja dependency. The template is a .tf
file with named holes; loops/conditionals belong in Terraform, not in a
templating layer we would then have to review for injection.
"""

from __future__ import annotations

import re

# {{ name }} / {{name}}
PLACEHOLDER_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")

# Values are substituted into HCL source, so they must not be able to close a
# string and inject expressions. Keep the accepted alphabet narrow and boring.
_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9 _.,:/@+*?=&#%!()\[\]{}~^$'-]*$")


class TemplateError(ValueError):
    """Template missing, malformed, or given unusable values."""


def placeholders(template: str) -> list[str]:
    """Return the unique placeholder names in *template*, in first-seen order."""
    seen: dict[str, None] = {}
    for match in PLACEHOLDER_RE.finditer(template):
        seen.setdefault(match.group(1), None)
    return list(seen)


def validate_value(name: str, value: str) -> str:
    """Reject values that could break out of an HCL string literal."""
    if not isinstance(value, str):
        value = str(value)
    if "\n" in value or "\r" in value:
        raise TemplateError(f"Value for {name!r} must not contain newlines")
    if '"' in value or "\\" in value or "${" in value:
        raise TemplateError(
            f"Value for {name!r} must not contain quotes, backslashes or '${{' "
            "(it is substituted into Terraform source)"
        )
    if not _SAFE_VALUE_RE.match(value):
        raise TemplateError(f"Value for {name!r} contains characters that are not allowed")
    return value


def render(template: str, values: dict[str, str]) -> str:
    """Substitute *values* into *template*.

    Raises:
        TemplateError: if any placeholder is unfilled or any extra value is
            supplied (a typo'd key silently doing nothing is how a client ends
            up in production with a default redirect URI).
    """
    required = placeholders(template)
    if not required:
        raise TemplateError("Template contains no {{ placeholders }} — wrong file?")

    missing = [p for p in required if p not in values]
    if missing:
        raise TemplateError(f"Missing values for: {', '.join(sorted(missing))}")
    extra = [k for k in values if k not in required]
    if extra:
        raise TemplateError(
            f"Unknown values not present in the template: {', '.join(sorted(extra))}. "
            f"Template expects: {', '.join(required)}"
        )

    clean = {k: validate_value(k, v) for k, v in values.items()}
    return PLACEHOLDER_RE.sub(lambda m: clean[m.group(1)], template)
