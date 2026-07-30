"""Bitbucket Server / Data Center (on-prem) pull request integration service.

Targets the Bitbucket Server/DC REST API v1.0
(``{base_url}/rest/api/1.0/projects/{projectKey}/repos/{repoSlug}/...``).

Note: this is the *on-prem* API and is NOT compatible with Bitbucket Cloud
(``api.bitbucket.org/2.0``). The two differ in URL layout, PR payload shape
(``fromRef``/``toRef`` vs ``source``/``destination``), reviewer format
(``{"user": {"name": ...}}`` vs ``account_id``/``username``), and the link
shape returned for a created PR (``links.self[0].href``).
"""

from __future__ import annotations

import base64
import json
import logging
from enum import Enum
from urllib import error, request
from urllib.parse import urlencode

from app import config

logger = logging.getLogger(__name__)


class PRLookupResult(str, Enum):
    """Tri-state result for duplicate PR lookup."""
    FOUND = "found"
    NOT_FOUND = "not_found"
    LOOKUP_FAILED = "lookup_failed"


def pr_web_url(pr: dict) -> str:
    """Extract the browser-facing URL from a Server/DC PR object.

    Server/DC returns ``{"links": {"self": [{"href": ...}]}}`` (a list),
    unlike Cloud's ``links.html.href``. Returns ``""`` when absent.
    """
    if not isinstance(pr, dict):
        return ""
    self_links = pr.get("links", {}).get("self", [])
    if isinstance(self_links, list) and self_links:
        return self_links[0].get("href", "") or ""
    return ""


class BitbucketService:
    """Create pull requests through the Bitbucket Server / Data Center REST API."""

    # Config values are read as @property so test patches to config.settings are
    # reflected without needing to instantiate a fresh service object.

    @property
    def base_url(self) -> str:
        # Trailing slash stripped so URL joins are predictable.
        return (config.settings.bitbucket_base_url or "").rstrip("/")

    @property
    def project_key(self) -> str:
        return config.settings.bitbucket_project_key or ""

    @property
    def repo_slug(self) -> str:
        return config.settings.bitbucket_repo_slug or ""

    @property
    def token(self) -> str:
        return config.settings.bitbucket_token or ""

    @property
    def is_configured(self) -> bool:
        return bool(self.base_url and self.project_key and self.repo_slug and self.token)

    def _pr_api_base(self) -> str:
        return (
            f"{self.base_url}/rest/api/1.0/projects/{self.project_key}"
            f"/repos/{self.repo_slug}/pull-requests"
        )

    def _headers(self) -> dict[str, str]:
        # Supports either an HTTP access token / PAT (sent as Bearer) or
        # "user:app_password" style credentials in BITBUCKET_TOKEN (sent as Basic).
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if not self.token:
            return headers

        if ":" in self.token:
            auth_bytes = base64.b64encode(self.token.encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {auth_bytes}"
        else:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _request_json(self, url: str, method: str, payload: dict | None = None) -> tuple[bool, dict]:
        """Execute a Bitbucket API request and parse JSON response."""
        req = request.Request(
            url,
            data=json.dumps(payload).encode("utf-8") if payload is not None else None,
            method=method,
        )

        for key, value in self._headers().items():
            req.add_header(key, value)

        try:
            with request.urlopen(req, timeout=30) as resp:
                body = resp.read().decode("utf-8")
                return True, json.loads(body) if body else {}
        except error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            logger.error("Bitbucket API request failed (%s): %s", exc.code, detail)
            return False, {"error": f"HTTP {exc.code}", "detail": detail}
        except Exception as exc:
            logger.error("Bitbucket API request error: %s", exc)
            return False, {"error": str(exc)}

    @staticmethod
    def _ref(branch: str) -> str:
        """Normalise a branch name to a fully-qualified ref id for the Server API."""
        return branch if branch.startswith("refs/") else f"refs/heads/{branch}"

    def find_open_pull_request(
        self, source_branch: str, target_branch: str
    ) -> tuple[PRLookupResult, dict]:
        """Find an existing open PR for source->target branch pair.

        Returns a tri-state result:
          - ``(PRLookupResult.FOUND, pr_object)`` — a matching open PR exists.
          - ``(PRLookupResult.NOT_FOUND, {})`` — lookup succeeded, no match.
          - ``(PRLookupResult.LOOKUP_FAILED, {"error": ...})`` — API call failed;
            callers **must not** assume "no duplicate exists".
        """
        if not self.is_configured:
            return PRLookupResult.LOOKUP_FAILED, {"error": "Bitbucket integration not configured"}

        # Server/DC filters outgoing PRs by the source ref via `at` + `direction`.
        # The target branch is not directly filterable, so we match toRef client-side.
        source_ref = self._ref(source_branch)
        target_ref = self._ref(target_branch)
        query = urlencode(
            {"state": "OPEN", "direction": "OUTGOING", "at": source_ref, "limit": "100"}
        )
        url = f"{self._pr_api_base()}?{query}"
        success, response = self._request_json(url, method="GET")
        if not success:
            return PRLookupResult.LOOKUP_FAILED, response

        values = response.get("values", []) if isinstance(response, dict) else []
        for pr in values:
            from_id = pr.get("fromRef", {}).get("id", "")
            to_id = pr.get("toRef", {}).get("id", "")
            if from_id == source_ref and to_id == target_ref:
                return PRLookupResult.FOUND, pr
        return PRLookupResult.NOT_FOUND, {}

    def create_pull_request(
        self,
        title: str,
        source_branch: str,
        target_branch: str,
        description: str = "",
        reviewer_usernames: list[str] | None = None,
    ) -> tuple[bool, dict]:
        """Create a pull request in Bitbucket Server / Data Center."""
        if not self.is_configured:
            return False, {
                "error": (
                    "Bitbucket integration not configured. Set BITBUCKET_BASE_URL, "
                    "BITBUCKET_PROJECT_KEY, BITBUCKET_REPO_SLUG, and BITBUCKET_TOKEN."
                )
            }

        repo_ref = {"slug": self.repo_slug, "project": {"key": self.project_key}}
        payload: dict = {
            "title": title,
            "description": description,
            "fromRef": {"id": self._ref(source_branch), "repository": repo_ref},
            "toRef": {"id": self._ref(target_branch), "repository": repo_ref},
        }

        if reviewer_usernames:
            # Server/DC identifies reviewers by their account *name* (username).
            payload["reviewers"] = [
                {"user": {"name": u}} for u in reviewer_usernames if u
            ]
        return self._request_json(self._pr_api_base(), method="POST", payload=payload)


bitbucket_service = BitbucketService()
