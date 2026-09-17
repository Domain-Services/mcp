"""Parsing supported and unsupported NGINX configuration."""

from __future__ import annotations

from app.services import nginx_parse

DUMP = """nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
# configuration file /etc/nginx/nginx.conf:
user www-data;
http {
    upstream app_backend {
        least_conn;
        server 10.0.2.10:8080 max_fails=3;
        server 10.0.2.11:8080 backup;
        keepalive 16;
    }
    server {
        listen 80;
        listen [::]:443 ssl http2;
        server_name shop.example.com www.shop.example.com;
        ssl_certificate /etc/nginx/ssl/shop.pem;
        ssl_certificate_key /etc/nginx/ssl/shop.key;
        location / {
            proxy_pass http://app_backend;
        }
        location /static/ {
            root /var/www;
        }
        location /legacy {
            proxy_pass http://10.0.3.5:9000/v1;
        }
        location /dynamic {
            proxy_pass http://$upstream_host;
        }
        location = /health {
            return 200 "ok";
        }
    }
}

# configuration file /etc/nginx/conf.d/api.conf:
server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_certificate /etc/nginx/ssl/api.pem;
    location / {
        proxy_pass https://api_backend;
    }
}
"""


def parsed():
    return nginx_parse.parse_dump(DUMP)


def test_dump_splits_into_source_files():
    config = parsed()
    assert set(config.files) == {"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/api.conf"}


def test_includes_need_no_handling_nginx_already_expanded_them():
    """Both files appear as separate sources; no `include` directive survives."""
    config = parsed()
    assert not any(d.name == "include" for d in config.directives)


def test_upstream_extraction():
    upstreams = nginx_parse.extract_upstreams(parsed())
    assert len(upstreams) == 1
    app = upstreams[0]
    assert app["name"] == "app_backend"
    assert app["balancing"] == "least_conn"
    assert app["keepalive"] == "16"
    assert [s["address"] for s in app["servers"]] == ["10.0.2.10:8080", "10.0.2.11:8080"]
    assert app["servers"][1]["backup"] is True
    assert app["source"]["file"] == "/etc/nginx/nginx.conf"


def test_upstream_member_server_is_not_a_virtual_host():
    hosts = nginx_parse.extract_virtual_hosts(parsed())
    assert len(hosts) == 2
    assert all("shop" in " ".join(h["server_names"]) or "api" in " ".join(h["server_names"])
               for h in hosts)


def test_virtual_host_fields():
    shop = nginx_parse.extract_virtual_hosts(parsed())[0]
    assert shop["server_names"] == ["shop.example.com", "www.shop.example.com"]
    ports = sorted(entry["port"] for entry in shop["listen"] if entry["port"])
    assert ports == [80, 443]
    assert any(entry["ssl"] and entry["http2"] for entry in shop["listen"])
    assert shop["tls_certificates"][0]["path"] == "/etc/nginx/ssl/shop.pem"
    assert shop["source"]["line"] > 0


def test_private_key_is_reported_but_flagged_unread():
    shop = nginx_parse.extract_virtual_hosts(parsed())[0]
    assert shop["tls_key_references"][0]["path"] == "/etc/nginx/ssl/shop.key"
    assert shop["tls_key_references"][0]["read"] is False


def test_proxy_target_naming_an_upstream_block():
    shop = nginx_parse.extract_virtual_hosts(parsed())[0]
    root = next(loc for loc in shop["locations"] if loc["match"] == "/")
    target = root["proxy_targets"][0]
    assert target["resolution"] == "upstream_block"
    assert target["upstream"] == "app_backend"


def test_literal_proxy_target():
    shop = nginx_parse.extract_virtual_hosts(parsed())[0]
    legacy = next(loc for loc in shop["locations"] if loc["match"] == "/legacy")
    target = legacy["proxy_targets"][0]
    assert target["resolution"] == "literal"
    assert target["host"] == "10.0.3.5" and target["port"] == 9000


def test_variable_proxy_target_is_never_resolved():
    """A per-request destination must not be reported as a definite one."""
    shop = nginx_parse.extract_virtual_hosts(parsed())[0]
    dynamic = next(loc for loc in shop["locations"] if loc["match"] == "/dynamic")
    target = dynamic["proxy_targets"][0]
    assert target["resolution"] == "undetermined"
    assert "$upstream_host" in target["raw"]
    assert "variable" in target["reason"]
    assert "host" not in target


def test_proxy_pass_to_undeclared_name_is_literal_not_invented():
    api = nginx_parse.extract_virtual_hosts(parsed())[1]
    target = api["locations"][0]["proxy_targets"][0]
    assert target["resolution"] == "literal"
    assert target["host"] == "api_backend"


def test_location_modifiers_and_returns():
    shop = nginx_parse.extract_virtual_hosts(parsed())[0]
    health = next(loc for loc in shop["locations"] if loc["match"] == "= /health")
    assert health["returns"] == ['200 ok']


def test_certificate_paths_deduplicated_with_ids():
    certs = nginx_parse.certificate_paths(parsed())
    assert {c["path"] for c in certs} == {"/etc/nginx/ssl/shop.pem", "/etc/nginx/ssl/api.pem"}
    assert len({c["cert_id"] for c in certs}) == 2


def test_quoted_and_commented_syntax():
    config = nginx_parse.parse_dump(
        "# configuration file /etc/nginx/x.conf:\n"
        'server { # trailing comment\n'
        '  server_name "quoted.example.com";\n'
        "  add_header X-Note 'a ; b { c }';\n"
        "}\n"
    )
    assert not config.parse_errors
    host = nginx_parse.extract_virtual_hosts(config)[0]
    assert host["server_names"] == ["quoted.example.com"]


def test_unclosed_block_is_reported_not_swallowed():
    config = nginx_parse.parse_dump(
        "# configuration file /etc/nginx/bad.conf:\nserver {\n  listen 80;\n"
    )
    assert config.parse_errors
    assert not config.complete
    assert any("unclosed" in e for e in config.parse_errors)


def test_stray_closing_brace_is_reported():
    config = nginx_parse.parse_dump("# configuration file /etc/nginx/bad.conf:\n}\n")
    assert any("unmatched" in e for e in config.parse_errors)


def test_missing_semicolon_is_reported():
    config = nginx_parse.parse_dump(
        "# configuration file /etc/nginx/bad.conf:\nserver {\n  listen 80\n}\n"
    )
    assert any("terminating ';'" in e for e in config.parse_errors)


def test_dump_without_file_markers_warns():
    config = nginx_parse.parse_dump("server { listen 80; }")
    assert any("markers" in e for e in config.parse_errors)


def test_slice_by_vhost_id():
    config = parsed()
    shop = nginx_parse.extract_virtual_hosts(config)[0]
    text, notes = nginx_parse.slice_config(config, vhost_id=shop["vhost_id"], file=None)
    assert "shop.example.com" in text
    assert "api.example.com" not in text
    assert notes


def test_slice_by_unknown_vhost_id_says_so():
    text, notes = nginx_parse.slice_config(parsed(), vhost_id="vhost-999", file=None)
    assert text == ""
    assert any("not found" in n for n in notes)


def test_slice_by_file_rejects_a_path_not_in_the_dump():
    text, notes = nginx_parse.slice_config(parsed(), vhost_id=None, file="/etc/shadow")
    assert text == ""
    assert any("not one of the files" in n for n in notes)


def test_slice_by_known_file():
    text, _ = nginx_parse.slice_config(parsed(), vhost_id=None,
                                       file="/etc/nginx/conf.d/api.conf")
    assert "api.example.com" in text
