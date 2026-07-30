"""Tests for search mtime cache (Fix 10) and Bitbucket service fixes (Fix 2, 3)."""

from __future__ import annotations

from pathlib import Path

from app import config
from app.services.bitbucket_service import BitbucketService, PRLookupResult, pr_web_url

# ---------------------------------------------------------------------------
# Search mtime cache (Fix 10) — now uses YAML policy files
# ---------------------------------------------------------------------------

def _make_yaml(path: Path, setting_name: str = "TestSetting") -> None:
    """Write a minimal valid YAML policy file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"""\
collection_name: "Test Collection"
ou: "Workstations"
settings:
  - uid: "{{uid-1}}"
    name: {setting_name}
    description: "Test setting"
    bypass_errors: false
    properties:
      action: U
      hive: HKEY_LOCAL_MACHINE
      key: "SOFTWARE\\\\Test"
      value_name: TestValue
      value_type: REG_DWORD
      value: "1"
""",
        encoding="utf-8",
    )


def test_search_cache_avoids_redundant_parse(tmp_path, monkeypatch):
    """Second call to gpo_search_settings on an unchanged file should use the cache."""
    from app.tools import settings as settings_mod

    # Clear the module-level cache before the test
    settings_mod._search_cache.clear()

    # Set up a policies/ subdirectory (yaml_service.policies_path convention)
    policies_dir = tmp_path / "policies"
    yaml_file = policies_dir / "policy.yaml"
    _make_yaml(yaml_file, "TestSetting")

    monkeypatch.setattr(config.settings, "repo_path", tmp_path)

    from app.services.yaml_service import yaml_service
    parse_calls = []
    original_parse = yaml_service.parse_file

    def counting_parse(path):
        parse_calls.append(str(path))
        return original_parse(path)

    monkeypatch.setattr(yaml_service, "parse_file", counting_parse)

    class FakeMCP:
        def __init__(self):
            self.tools = {}

        def tool(self):
            def decorator(func):
                self.tools[func.__name__] = func
                return func
            return decorator

    mcp = FakeMCP()
    settings_mod.register_setting_tools(mcp)

    # First search — should parse the file
    mcp.tools["gpo_search_settings"]("TestSetting")
    first_call_count = len(parse_calls)
    assert first_call_count >= 1, "File should have been parsed on first call"

    # Second search — file unchanged, should read from cache
    mcp.tools["gpo_search_settings"]("TestSetting")
    second_call_count = len(parse_calls)
    assert second_call_count == first_call_count, (
        f"File should NOT be reparsed if mtime unchanged (calls: {parse_calls})"
    )

    settings_mod._search_cache.clear()


def test_search_cache_invalidates_on_file_change(tmp_path, monkeypatch):
    """Cache entry should be bypassed when the file's mtime changes."""
    from app.tools import settings as settings_mod

    settings_mod._search_cache.clear()

    policies_dir = tmp_path / "policies"
    yaml_file = policies_dir / "policy.yaml"
    _make_yaml(yaml_file, "OriginalSetting")

    monkeypatch.setattr(config.settings, "repo_path", tmp_path)

    from app.services.yaml_service import yaml_service
    parse_calls = []
    original_parse = yaml_service.parse_file

    def counting_parse(path):
        parse_calls.append(str(path))
        return original_parse(path)

    monkeypatch.setattr(yaml_service, "parse_file", counting_parse)

    class FakeMCP:
        def __init__(self):
            self.tools = {}

        def tool(self):
            def decorator(func):
                self.tools[func.__name__] = func
                return func
            return decorator

    mcp = FakeMCP()
    settings_mod.register_setting_tools(mcp)

    # First parse
    mcp.tools["gpo_search_settings"]("OriginalSetting")
    assert len(parse_calls) == 1

    # Simulate file modification by changing mtime in cache to an old value
    if yaml_file in settings_mod._search_cache:
        old_mtime, old_data = settings_mod._search_cache[yaml_file]
        settings_mod._search_cache[yaml_file] = (old_mtime - 1.0, old_data)

    # Second parse — cache entry is stale, should re-parse
    mcp.tools["gpo_search_settings"]("OriginalSetting")
    assert len(parse_calls) == 2, "File should be re-parsed when mtime differs"

    settings_mod._search_cache.clear()


def _make_yaml_multi(path: Path, count: int, setting_name: str = "TestSetting") -> None:
    """Write a YAML policy file with *count* settings all matching setting_name."""
    path.parent.mkdir(parents=True, exist_ok=True)
    entries = "\n".join(
        f"""  - uid: "{{uid-{i}}}"
    name: {setting_name}{i}
    description: "Test setting {i}"
    bypass_errors: false
    properties:
      action: U
      hive: HKEY_LOCAL_MACHINE
      key: "SOFTWARE\\\\Test"
      value_name: TestValue
      value_type: REG_DWORD
      value: "1\""""
        for i in range(count)
    )
    path.write_text(
        f"""\
collection_name: "Test Collection"
ou: "Workstations"
settings:
{entries}
""",
        encoding="utf-8",
    )


def test_gpo_search_settings_reports_truncation(tmp_path, monkeypatch):
    """Regression: gpo_search_settings used to cap at max_results with no way
    for the caller to tell a capped result from a genuinely complete one. A
    capped response must now say so and report the pre-cap total."""
    from app.tools import settings as settings_mod

    settings_mod._search_cache.clear()

    policies_dir = tmp_path / "policies"
    yaml_file = policies_dir / "policy.yaml"
    _make_yaml_multi(yaml_file, count=5, setting_name="TestSetting")

    monkeypatch.setattr(config.settings, "repo_path", tmp_path)

    class FakeMCP:
        def __init__(self):
            self.tools = {}

        def tool(self):
            def decorator(func):
                self.tools[func.__name__] = func
                return func
            return decorator

    mcp = FakeMCP()
    settings_mod.register_setting_tools(mcp)

    capped = mcp.tools["gpo_search_settings"]("TestSetting", max_results=2)
    assert "Found 2 of 5" in capped
    assert "Truncated" in capped

    complete = mcp.tools["gpo_search_settings"]("TestSetting", max_results=5)
    assert "Found 5 settings" in complete
    assert "Truncated" not in complete

    settings_mod._search_cache.clear()


# ---------------------------------------------------------------------------
# Bitbucket Server / Data Center service
# ---------------------------------------------------------------------------

def _configure_server(monkeypatch):
    """Point config at an on-prem Bitbucket Server/DC instance."""
    monkeypatch.setattr(config.settings, "bitbucket_base_url", "https://bitbucket.example.com")
    monkeypatch.setattr(config.settings, "bitbucket_project_key", "GPO")
    monkeypatch.setattr(config.settings, "bitbucket_repo_slug", "gpo")
    monkeypatch.setattr(config.settings, "bitbucket_token", "tok")


def test_bitbucket_reviewers_sent_as_user_name(monkeypatch):
    """Server/DC identifies reviewers by account name under {"user": {"name": ...}}."""
    _configure_server(monkeypatch)

    captured_payloads = []

    def fake_request_json(url, method, payload=None):
        captured_payloads.append(payload)
        return True, {"id": 1, "links": {"self": [{"href": "http://pr/1"}]}}

    svc = BitbucketService()
    monkeypatch.setattr(svc, "_request_json", fake_request_json)

    svc.create_pull_request(
        title="test",
        source_branch="feature/x",
        target_branch="main",
        reviewer_usernames=["alice", "bob"],
    )

    assert len(captured_payloads) == 1
    reviewers = captured_payloads[0]["reviewers"]
    assert reviewers == [{"user": {"name": "alice"}}, {"user": {"name": "bob"}}]


def test_bitbucket_create_pr_uses_fromref_toref(monkeypatch):
    """Server/DC create PR uses fromRef/toRef with fully-qualified refs and repo coords."""
    _configure_server(monkeypatch)

    captured = {}

    def fake_request_json(url, method, payload=None):
        captured["url"] = url
        captured["method"] = method
        captured["payload"] = payload
        return True, {"id": 7, "links": {"self": [{"href": "http://pr/7"}]}}

    svc = BitbucketService()
    monkeypatch.setattr(svc, "_request_json", fake_request_json)

    svc.create_pull_request(title="t", source_branch="feature/x", target_branch="main")

    assert captured["method"] == "POST"
    assert captured["url"] == (
        "https://bitbucket.example.com/rest/api/1.0/projects/GPO/repos/gpo/pull-requests"
    )
    payload = captured["payload"]
    assert payload["fromRef"]["id"] == "refs/heads/feature/x"
    assert payload["toRef"]["id"] == "refs/heads/main"
    assert payload["fromRef"]["repository"] == {"slug": "gpo", "project": {"key": "GPO"}}
    # Server/DC has no close_source_branch on create.
    assert "close_source_branch" not in payload


def test_pr_web_url_extracts_self_link():
    """pr_web_url should read the Server/DC links.self[0].href shape."""
    pr = {"id": 5, "links": {"self": [{"href": "https://bitbucket.example.com/pr/5"}]}}
    assert pr_web_url(pr) == "https://bitbucket.example.com/pr/5"
    # Cloud-shaped or empty input must not raise.
    assert pr_web_url({"links": {"html": {"href": "x"}}}) == ""
    assert pr_web_url({}) == ""


# ---------------------------------------------------------------------------
# Bitbucket Server/DC find-open-PR query + target filtering
# ---------------------------------------------------------------------------

def test_bitbucket_find_pr_url_encodes_branch_names(monkeypatch):
    """find_open_pull_request() should URL-encode the source ref in the query string."""
    _configure_server(monkeypatch)

    captured_urls = []

    def fake_request_json(url, method, payload=None):
        captured_urls.append(url)
        return True, {"values": []}

    svc = BitbucketService()
    monkeypatch.setattr(svc, "_request_json", fake_request_json)

    # Branch with slash and space (tricky chars for URL)
    svc.find_open_pull_request(
        source_branch='feature/my branch "quoted"',
        target_branch="main",
    )

    assert len(captured_urls) == 1
    url = captured_urls[0]
    query = url.split("?", 1)[1]
    # Raw space and unescaped quote must NOT appear in the query string
    assert " " not in query
    assert '"' not in query
    # Server/DC query params
    assert "state=OPEN" in query
    assert "direction=OUTGOING" in query
    assert "at=" in query


def test_bitbucket_find_pr_matches_source_and_target(monkeypatch):
    """A PR whose fromRef AND toRef match should be returned as FOUND."""
    _configure_server(monkeypatch)

    def fake_request_json(url, method, payload=None):
        return True, {
            "values": [
                {
                    "id": 42,
                    "fromRef": {"id": "refs/heads/feature/x"},
                    "toRef": {"id": "refs/heads/main"},
                    "links": {"self": [{"href": "http://pr/42"}]},
                }
            ]
        }

    svc = BitbucketService()
    monkeypatch.setattr(svc, "_request_json", fake_request_json)

    result, pr = svc.find_open_pull_request(source_branch="feature/x", target_branch="main")
    assert result == PRLookupResult.FOUND
    assert pr["id"] == 42


def test_bitbucket_find_pr_ignores_mismatched_target(monkeypatch):
    """A PR with the right source but a different target must NOT be treated as a duplicate."""
    _configure_server(monkeypatch)

    def fake_request_json(url, method, payload=None):
        return True, {
            "values": [
                {
                    "id": 43,
                    "fromRef": {"id": "refs/heads/feature/x"},
                    "toRef": {"id": "refs/heads/develop"},
                }
            ]
        }

    svc = BitbucketService()
    monkeypatch.setattr(svc, "_request_json", fake_request_json)

    result, pr = svc.find_open_pull_request(source_branch="feature/x", target_branch="main")
    assert result == PRLookupResult.NOT_FOUND
    assert pr == {}


def test_bitbucket_find_pr_lookup_failure_is_tristate(monkeypatch):
    """A failed API call must return LOOKUP_FAILED, never NOT_FOUND."""
    _configure_server(monkeypatch)

    def fake_request_json(url, method, payload=None):
        return False, {"error": "HTTP 503"}

    svc = BitbucketService()
    monkeypatch.setattr(svc, "_request_json", fake_request_json)

    result, detail = svc.find_open_pull_request(source_branch="feature/x", target_branch="main")
    assert result == PRLookupResult.LOOKUP_FAILED
    assert "error" in detail
