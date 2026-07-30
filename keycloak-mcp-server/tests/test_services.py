"""Git and Bitbucket services: masking, guardrails, and PR duplicate detection."""

import subprocess

import pytest

from app import config
from app.services.bitbucket_service import BitbucketService, PRLookupResult, pr_web_url
from app.services.git_service import GitService


# ------------------------------------------------------------------ bitbucket
@pytest.fixture
def bb(monkeypatch):
    for key, value in (("bitbucket_base_url", "https://bb.test"),
                       ("bitbucket_project_key", "IAM"),
                       ("bitbucket_repo_slug", "kc"), ("bitbucket_token", "t")):
        monkeypatch.setattr(config.settings, key, value)
    return BitbucketService()


def test_is_configured_requires_every_field(bb, monkeypatch):
    assert bb.is_configured
    monkeypatch.setattr(config.settings, "bitbucket_token", None)
    assert not bb.is_configured


def test_refs_are_fully_qualified(bb):
    assert bb._ref("main") == "refs/heads/main"
    assert bb._ref("refs/heads/main") == "refs/heads/main"


def test_unconfigured_service_refuses_rather_than_guessing(monkeypatch):
    monkeypatch.setattr(config.settings, "bitbucket_base_url", None)
    ok, resp = BitbucketService().create_pull_request("t", "a", "b")
    assert not ok and "not configured" in resp["error"]

    state, resp = BitbucketService().find_open_pull_request("a", "b")
    assert state is PRLookupResult.LOOKUP_FAILED


def test_lookup_distinguishes_no_match_from_failure(bb, monkeypatch):
    monkeypatch.setattr(bb, "_request_json", lambda *a, **k: (True, {"values": []}))
    assert bb.find_open_pull_request("x", "main")[0] is PRLookupResult.NOT_FOUND

    monkeypatch.setattr(bb, "_request_json", lambda *a, **k: (False, {"error": "boom"}))
    state, resp = bb.find_open_pull_request("x", "main")
    assert state is PRLookupResult.LOOKUP_FAILED and resp["error"] == "boom"


def test_lookup_matches_both_refs(bb, monkeypatch):
    pr = {"fromRef": {"id": "refs/heads/x"}, "toRef": {"id": "refs/heads/main"}}
    other = {"fromRef": {"id": "refs/heads/x"}, "toRef": {"id": "refs/heads/dev"}}
    monkeypatch.setattr(bb, "_request_json", lambda *a, **k: (True, {"values": [other, pr]}))
    state, found = bb.find_open_pull_request("x", "main")
    assert state is PRLookupResult.FOUND and found is pr


def test_pr_web_url_survives_a_sparse_response():
    assert pr_web_url({"links": {"self": [{"href": "https://bb/pr/1"}]}}) == "https://bb/pr/1"
    assert isinstance(pr_web_url({}), str)


# ------------------------------------------------------------------------ git
@pytest.fixture
def repo(mock_settings, temp_repo):
    """A real git repo — these guardrails are only meaningful against real git."""
    subprocess.run(["git", "init", "-q", str(temp_repo)], check=True)
    for k, v in (("user.email", "t@test"), ("user.name", "t")):
        subprocess.run(["git", "-C", str(temp_repo), "config", k, v], check=True)
    (temp_repo / "seed.txt").write_text("seed")
    subprocess.run(["git", "-C", str(temp_repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(temp_repo), "commit", "-qm", "seed"], check=True)
    subprocess.run(["git", "-C", str(temp_repo), "branch", "-M", "main"], check=True)
    return GitService()


@pytest.mark.parametrize("name,ok", [
    ("keycloak/client/x", True), ("main", True),
    ("", False), ("bad name", False), ("a~b", False), ("a^b", False),
    ("a:b", False), ("x.lock", False), ("-lead", False),
])
def test_branch_name_validation(name, ok):
    assert GitService._is_valid_branch_name(name) is ok


def test_tokens_are_masked_out_of_command_output(mock_settings, monkeypatch):
    monkeypatch.setattr(config.settings, "git_token", "ghp_supersecret")
    svc = GitService()
    assert "ghp_supersecret" not in svc._mask_text("fatal: auth for ghp_supersecret failed")
    assert "ghp_supersecret" not in svc._mask_arg("https://ghp_supersecret@bb/x.git")


def test_stage_paths_refuses_to_escape_the_repo(repo):
    ok, msg = repo.stage_paths(["../outside.tf"])
    assert not ok and "outside the repo" in msg
    ok, msg = repo.stage_paths(["/etc/passwd"])
    assert not ok and "outside the repo" in msg
    assert repo.stage_paths([]) == (False, "No paths to stage")


def test_stage_paths_stages_only_what_it_was_given(repo, temp_repo):
    (temp_repo / "wanted.tf").write_text("x")
    (temp_repo / "unwanted.tf").write_text("y")
    assert repo.stage_paths(["wanted.tf"])[0]
    staged = repo.run_command(["diff", "--cached", "--name-only"])[1]
    assert "wanted.tf" in staged and "unwanted.tf" not in staged


def test_commit_message_is_validated(repo):
    assert repo.commit("")[1] == "Commit message cannot be empty"
    assert "too long" in repo.commit("x" * 1001)[1]


def test_protected_branches_block_direct_commits(repo):
    ok, msg = repo.ensure_not_protected_branch()
    assert not ok and "protected branch 'main'" in msg


def test_branch_creation_refuses_duplicates(repo):
    assert repo.create_branch("feature/x")[0]
    assert repo.get_current_branch()[1].strip() == "feature/x"
    ok, msg = repo.create_branch("feature/x")
    assert not ok and "already exists" in msg


def test_expected_failure_probes_do_not_log_as_errors(repo, caplog):
    """_content_on_branch probes for absent files; that is not an incident."""
    import logging
    with caplog.at_level(logging.ERROR):
        ok, _ = repo.run_command(["show", "main:missing.tf"], expect_failure=True)
    assert not ok
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


def test_remove_paths_refuses_to_escape_the_repo(repo):
    ok, msg = repo.remove_paths(["../outside.tf"])
    assert not ok and "outside the repo" in msg
    ok, msg = repo.remove_paths(["/etc/passwd"])
    assert not ok and "outside the repo" in msg
    assert repo.remove_paths([]) == (False, "No paths to remove")


def test_remove_paths_stages_the_deletion(repo, temp_repo):
    (temp_repo / "gone.tf").write_text("x")
    repo.stage_paths(["gone.tf"])
    repo.commit("add")
    assert repo.remove_paths(["gone.tf"])[0]
    assert not (temp_repo / "gone.tf").exists()
    staged = repo.run_command(["diff", "--cached", "--name-status"])[1]
    assert staged.startswith("D") and "gone.tf" in staged


def test_concurrent_git_commands_are_serialised(repo, monkeypatch):
    """Two threads sharing the one working tree must never run git at once."""
    import threading
    import time

    real_run = subprocess.run
    concurrent, peak = [], []

    def tracked_run(*args, **kwargs):
        concurrent.append(1)
        peak.append(len(concurrent))
        time.sleep(0.05)
        try:
            return real_run(*args, **kwargs)
        finally:
            concurrent.pop()

    monkeypatch.setattr(subprocess, "run", tracked_run)
    threads = [threading.Thread(target=repo.get_status) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert max(peak) == 1, peak
