"""Template rendering: the code path that writes Terraform to a PR."""

import pytest

from app.services.template_service import TemplateError, placeholders, render
from app.tools.terraform import RESOURCE_NAME_RE, RESOURCE_TYPE_RE

TEMPLATE = '''resource "keycloak_openid_client" "{{ client_name }}" {
  realm_id      = "{{ realm }}"
  client_id     = "{{ client_name }}"
  valid_redirect_uris = ["{{ redirect_uri }}"]
}
'''


def test_placeholders_unique_in_order():
    assert placeholders(TEMPLATE) == ["client_name", "realm", "redirect_uri"]


def test_render_substitutes_every_occurrence():
    out = render(TEMPLATE, {"client_name": "payments-api", "realm": "corp",
                            "redirect_uri": "https://app.example.com/cb"})
    assert "{{" not in out
    assert out.count("payments-api") == 2
    assert 'realm_id      = "corp"' in out


@pytest.mark.parametrize("values", [
    {"client_name": "a", "realm": "corp"},                                    # missing
    {"client_name": "a", "realm": "corp", "redirect_uri": "x", "typo": "y"},  # extra
])
def test_render_rejects_wrong_value_sets(values):
    with pytest.raises(TemplateError):
        render(TEMPLATE, values)


@pytest.mark.parametrize("bad", [
    'x" \n  admin = "true',        # newline + quote breakout
    '${file("/etc/passwd")}',      # HCL interpolation
    'a\\"b',                       # backslash escape
])
def test_render_rejects_hcl_injection(bad):
    with pytest.raises(TemplateError):
        render(TEMPLATE, {"client_name": "a", "realm": "corp", "redirect_uri": bad})


@pytest.mark.parametrize("name,ok", [
    ("payments-api", True), ("a1", True),
    ("../../etc/passwd", False), ("Payments", False), ("a", False), ("x/y", False),
])
def test_resource_name_pattern(name, ok):
    assert bool(RESOURCE_NAME_RE.match(name)) is ok


@pytest.mark.parametrize("rtype,ok", [
    ("client", True), ("client_scope", True),
    ("../etc", False), ("Client", False), ("2fa", False),
])
def test_resource_type_pattern(rtype, ok):
    assert bool(RESOURCE_TYPE_RE.match(rtype)) is ok
