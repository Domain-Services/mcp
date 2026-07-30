"""The write path: propose any Keycloak change as a Terraform PR.

RHBK is owned by Terraform, so nothing here touches the Admin API. Every
mutation — a new client, a changed client scope, a rotated certificate, an IdP —
renders the team's template for that resource type into
``<resource_type>s/<name>.tf``, branches, commits and opens a Bitbucket PR.

Resource types are whatever templates exist in the repo; adding
``templates/identity_provider.tf.tmpl`` makes ``identity_provider`` proposable
with no code change here.
"""

from __future__ import annotations

import difflib
import logging
import re

from fastmcp import Context
from mcp.types import ToolAnnotations

from app import config
from app.core import AuditAction, AuditStatus, audit_event, notify
from app.core.envelope import PLAIN_RESULT
from app.services.bitbucket_service import PRLookupResult, bitbucket_service, pr_web_url
from app.services.git_service import git_service
from app.services.keycloak_client import KeycloakError, client
from app.services.template_service import TemplateError, placeholders, render

logger = logging.getLogger(__name__)

# Filenames, branch segments and HCL resource labels derive from this.
RESOURCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")
RESOURCE_TYPE_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")

TEMPLATE_SUFFIX = ".tf.tmpl"


def _ok(data):
    return {"success": True, "data": data}


def _err(message):
    return {"success": False, "error": str(message)}


def _templates_dir():
    return config.settings.repo_path / config.settings.tf_templates_dir


def _resource_dir(resource_type: str) -> str:
    """Repo-relative directory holding rendered files for a resource type."""
    return config.settings.tf_dir_pattern.format(resource_type=resource_type)


def available_types() -> list[str]:
    d = _templates_dir()
    if not d.is_dir():
        return []
    return sorted(p.name[: -len(TEMPLATE_SUFFIX)] for p in d.glob(f"*{TEMPLATE_SUFFIX}"))


def _read_template(resource_type: str) -> str:
    if not RESOURCE_TYPE_RE.match(resource_type or ""):
        raise TemplateError("resource_type must be lowercase letters, digits and underscores")
    path = _templates_dir() / f"{resource_type}{TEMPLATE_SUFFIX}"
    if not path.is_file():
        known = available_types()
        raise TemplateError(
            f"No template for resource_type={resource_type!r}. "
            + (f"Available: {', '.join(known)}" if known else
               f"No templates found in {config.settings.tf_templates_dir}/ — "
               "run sync_terraform_repo first.")
        )
    return path.read_text(encoding="utf-8")


def _prepare(resource_type: str, name: str, values: dict):
    """Validate inputs and render. Returns (rendered, rel_path, abs_path)."""
    # Resource type first: "no such template" is more useful than a complaint
    # about the name when the caller got the type wrong.
    template = _read_template(resource_type)
    if not RESOURCE_NAME_RE.match(name or ""):
        raise TemplateError("name must be lowercase alphanumeric with . _ - (2-63 chars)")
    rendered = render(template, values)
    rel = f"{_resource_dir(resource_type)}/{name}.tf"
    return rendered, rel, config.settings.repo_path / rel


def _content_on_branch(rel_path: str, branch: str) -> str | None:
    """Current content of *rel_path* on *branch*, or None if it does not exist.

    Create-vs-update must be judged against the PR's target branch, not the
    working tree: right after a previous proposal the working tree is back on
    main and the new file only exists on its own branch.
    """
    for ref in (f"origin/{branch}", branch):
        ok, out = git_service.run_command(["show", f"{ref}:{rel_path}"], expect_failure=True)
        if ok:
            return out if out.endswith("\n") else out + "\n"
    return None


# Local or read-only: rendering a template and reading the checkout change
# nothing outside this pod.
_TF_READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                           idempotentHint=True, openWorldHint=False)
# These reach a git remote and Bitbucket, which is an open world by any
# reasonable reading, even though the blast radius is a reviewable PR.
_TF_REMOTE = ToolAnnotations(readOnlyHint=False, destructiveHint=False,
                             idempotentHint=False, openWorldHint=True)
# propose_deletion is not destructive *here* — but the PR it opens destroys the
# resource on merge, and a host deciding whether to confirm should know that.
_TF_REMOTE_DESTRUCTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                                         idempotentHint=False, openWorldHint=True)


def register_terraform_tools(mcp):
    """Register repo sync, template introspection, drift and the PR write tool."""

    @mcp.tool(annotations=_TF_REMOTE, tags={"terraform", "git"}, output_schema=PLAIN_RESULT)
    async def sync_terraform_repo(ctx: Context = None) -> dict:
        """Clone or pull the Keycloak Terraform repository.

        Call this before any template, drift or PR operation so the local
        checkout matches the remote.
        """
        await notify(ctx, "Syncing Terraform repository", repo=config.settings.repo_url)
        success, message = git_service.clone_or_pull()
        if not success:
            await notify(ctx, "Terraform repository sync failed", level="error", detail=message)
            return _err(message)
        types = available_types()
        await notify(ctx, f"Repository in sync; {len(types)} resource types available",
                     resource_types=types)
        return _ok({"message": message, "resource_types": types})

    @mcp.tool(annotations=_TF_READ, tags={"read", "terraform"}, output_schema=PLAIN_RESULT)
    def list_resource_templates() -> dict:
        """List the Keycloak resource types that can be proposed as Terraform.

        One entry per template in the repo — e.g. client, client_scope,
        protocol_mapper, identity_provider, realm_role, group, certificate.
        """
        types = available_types()
        if not types:
            return _err(
                f"No templates in {config.settings.tf_templates_dir}/. "
                "Run sync_terraform_repo, or check KEYCLOAK_TF_TEMPLATES_DIR."
            )
        out = []
        for t in types:
            try:
                out.append({"resource_type": t, "variables": placeholders(_read_template(t)),
                            "target_dir": _resource_dir(t)})
            except TemplateError as exc:
                out.append({"resource_type": t, "error": str(exc)})
        return _ok(out)

    @mcp.tool(annotations=_TF_READ, tags={"read", "terraform"}, output_schema=PLAIN_RESULT)
    def describe_resource_template(resource_type: str) -> dict:
        """Show one resource template and the variables it requires.

        Args:
            resource_type: e.g. "client" — from `list_resource_templates`.
        """
        try:
            template = _read_template(resource_type)
        except TemplateError as exc:
            return _err(exc)
        return _ok({
            "resource_type": resource_type,
            "path": f"{config.settings.tf_templates_dir}/{resource_type}{TEMPLATE_SUFFIX}",
            "variables": placeholders(template),
            "target_dir": _resource_dir(resource_type),
            "template": template,
        })

    @mcp.tool(annotations=_TF_READ, tags={"read", "terraform"}, output_schema=PLAIN_RESULT)
    def render_resource_tf(resource_type: str, name: str, values: dict) -> dict:
        """Render a resource template without touching Git. Preview only.

        Args:
            resource_type: e.g. "client" — from `list_resource_templates`.
            name: Resource name; becomes the Terraform filename.
            values: One entry per variable from `describe_resource_template`.
        """
        try:
            rendered, rel, abs_path = _prepare(resource_type, name, values)
        except TemplateError as exc:
            return _err(exc)
        current = _content_on_branch(rel, config.settings.default_target_branch)
        data = {"path": rel, "content": rendered, "exists": current is not None}
        if current is not None:
            data["diff"] = "".join(difflib.unified_diff(
                current.splitlines(keepends=True), rendered.splitlines(keepends=True),
                fromfile=f"a/{rel}", tofile=f"b/{rel}"))
        return _ok(data)

    @mcp.tool(annotations=_TF_READ, tags={"read", "terraform", "keycloak"}, output_schema=PLAIN_RESULT)
    def list_untracked_clients(realm: str) -> dict:
        """Compare live RHBK clients against the Terraform files in the repo.

        Clients present in RHBK with no matching `.tf` were created outside
        GitOps and will be reverted or orphaned by the next apply. Terraform
        files with no live client have not been applied yet.

        Args:
            realm: Realm name.
        """
        clients_dir = config.settings.repo_path / _resource_dir("client")
        if not clients_dir.is_dir():
            return _err(f"{_resource_dir('client')}/ not found. Run sync_terraform_repo first.")
        try:
            live = client.get(f"{realm}/clients", {"briefRepresentation": "true"}) or []
        except KeycloakError as exc:
            return _err(exc)

        # ponytail: filename == clientId is the convention; if yours differs,
        # swap this for a grep of the client_id argument inside each .tf.
        tracked = {p.stem for p in clients_dir.glob("*.tf")}
        live_ids = {c.get("clientId") for c in live if c.get("clientId")}
        builtin = {"account", "account-console", "admin-cli", "broker",
                   "realm-management", "security-admin-console"}
        return _ok({
            "realm": realm,
            "untracked_in_git": sorted(live_ids - tracked - builtin),
            "not_yet_applied": sorted(tracked - live_ids),
            "tracked": len(live_ids & tracked),
        })

    @mcp.tool(annotations=_TF_REMOTE, tags={"terraform", "pull-request"}, output_schema=PLAIN_RESULT)
    async def propose_change(
        resource_type: str,
        name: str,
        values: dict,
        realm: str = "",
        justification: str = "",
        allow_update: bool = False,
        target_branch: str = "",
        reviewers: list[str] | None = None,
        dry_run: bool = True,
        ctx: Context = None,
    ) -> dict:
        """Open a pull request adding or changing a Keycloak resource via Terraform.

        Renders the template for *resource_type*, writes the file on a new
        branch and opens a Bitbucket PR. Nothing is applied to RHBK — merge plus
        the pipeline does that.

        Args:
            resource_type: e.g. "client" — from `list_resource_templates`.
            name: Resource name; also the filename and branch suffix.
            values: One entry per variable from `describe_resource_template`.
            realm: Realm the resource belongs to, for the PR description.
            justification: Why the change is needed, for the PR description.
            allow_update: Required to overwrite an existing file. Without it an
                existing resource is refused, so a "create" cannot silently
                rewrite live configuration.
            target_branch: PR target; defaults to KEYCLOAK_DEFAULT_TARGET_BRANCH.
            reviewers: Bitbucket usernames to add as reviewers.
            dry_run: When True (default) return the rendered file, the diff and
                the plan without creating a branch, commit or PR.
        """
        target = (target_branch or config.settings.default_target_branch).strip()
        if target not in config.settings.allowed_pr_target_branches:
            return _err(
                f"Target branch {target!r} is not allowed. Allowed: "
                f"{', '.join(config.settings.allowed_pr_target_branches)}"
            )

        try:
            rendered, rel_path, abs_path = _prepare(resource_type, name, values)
        except TemplateError as exc:
            await notify(ctx, "Template rendering failed", level="error",
                         resource_type=resource_type, name=name, detail=str(exc))
            return _err(exc)

        branch = f"{config.settings.branch_prefix}/{resource_type}/{name}"
        # Judge create/update/amend against the target branch first, then against
        # an existing proposal branch — re-proposing while a PR is still open is
        # an amendment, not a fresh create.
        on_target = _content_on_branch(rel_path, target)
        current = on_target if on_target is not None else _content_on_branch(rel_path, branch)
        mode = "update" if on_target is not None else ("amend" if current is not None else "create")
        updating = current is not None
        # "Nothing to do" outranks "you need a flag to do it".
        if updating and current == rendered:
            return _err(f"{rel_path} already matches the rendered template — nothing to change.")
        if updating and not allow_update:
            where = target if on_target is not None else f"the open proposal branch {branch}"
            return _err(
                f"{rel_path} already exists on {where}. Pass allow_update=true to change it, "
                "after reviewing the current contents."
            )

        verb = "Update" if updating else "Add"
        title = f"{verb} Keycloak {resource_type.replace('_', ' ')} {name}"
        plan = {"resource_type": resource_type, "name": name, "mode": mode,
                "branch": branch, "target_branch": target, "path": rel_path,
                "content": rendered, "title": title}
        if updating:
            plan["diff"] = "".join(difflib.unified_diff(
                current.splitlines(keepends=True), rendered.splitlines(keepends=True),
                fromfile=f"a/{rel_path}", tofile=f"b/{rel_path}"))

        if dry_run:
            await notify(ctx, f"Dry run: would {mode} {resource_type} '{name}' on {branch}",
                         mode=mode, path=rel_path, target_branch=target)
            audit_event(AuditAction.SUBMIT_CHANGE_REQUEST, AuditStatus.SUCCESS,
                        {"tool": "propose_change", "resource_type": resource_type,
                         "name": name, "dry_run": True})
            return _ok({"dry_run": True, **plan})

        # Fail before branching if the PR could not be opened anyway.
        if not bitbucket_service.is_configured:
            return _err(
                "Bitbucket integration not configured. Set BITBUCKET_BASE_URL, "
                "BITBUCKET_PROJECT_KEY, BITBUCKET_REPO_SLUG and BITBUCKET_TOKEN."
            )

        await notify(ctx, f"Checking for an existing pull request for {branch}", level="debug")
        lookup, existing = bitbucket_service.find_open_pull_request(branch, target)
        if lookup is PRLookupResult.FOUND:
            audit_event(AuditAction.CREATE_PULL_REQUEST, AuditStatus.DUPLICATE,
                        {"resource_type": resource_type, "name": name, "branch": branch})
            await notify(ctx, "An open pull request already exists; reusing it",
                         level="notice", branch=branch, url=pr_web_url(existing))
            return _ok({"duplicate": True, "pull_request_url": pr_web_url(existing), **plan})
        if lookup is PRLookupResult.LOOKUP_FAILED:
            # Never assume "no duplicate exists" when the lookup itself broke.
            return _err(f"Could not check for an existing PR: {existing.get('error')}")

        await notify(ctx, "Syncing repository before branching", level="debug")
        ok, out = git_service.clone_or_pull()
        if not ok:
            await notify(ctx, "Repository sync failed", level="error", detail=out)
            return _err(f"Repository sync failed: {out}")

        ok, out = git_service.create_branch(branch, fetch_before_check=True)
        if not ok:
            await notify(ctx, "Branch creation failed", level="error", branch=branch, detail=out)
            return _err(f"Branch creation failed: {out}")
        await notify(ctx, f"Created branch {branch}", level="notice", branch=branch)

        try:
            abs_path.parent.mkdir(parents=True, exist_ok=True)
            abs_path.write_text(rendered, encoding="utf-8")

            ok, out = git_service.stage_paths([rel_path])
            if not ok:
                await notify(ctx, "Staging failed", level="error", path=rel_path, detail=out)
                return _err(f"Staging failed: {out}")

            ok, out = git_service.commit(f"{title}\n\n{justification}".strip())
            if not ok:
                await notify(ctx, "Commit failed", level="error", detail=out)
                return _err(f"Commit failed: {out}")
            await notify(ctx, f"Committed {rel_path}", level="notice", path=rel_path)

            ok, out = git_service.push_branch(branch)
            if not ok:
                await notify(ctx, "Push failed", level="error", branch=branch, detail=out)
                return _err(f"Push failed: {out}")
            await notify(ctx, f"Pushed {branch} to origin", level="notice", branch=branch)
        finally:
            # Leave the checkout clean so the next call starts from the target.
            git_service.run_command(["checkout", "--", "."])
            git_service.checkout_branch(target)

        description = "\n".join(filter(None, [
            f"{verb}s Keycloak {resource_type} `{name}`" + (f" in realm `{realm}`." if realm else "."),
            f"\n**Justification:** {justification}" if justification else "",
            f"\nGenerated by keycloak-mcp-server from "
            f"`{config.settings.tf_templates_dir}/{resource_type}{TEMPLATE_SUFFIX}`. "
            "Review the rendered Terraform and the plan output before merge.",
        ]))
        ok, pr = bitbucket_service.create_pull_request(
            title=title, source_branch=branch, target_branch=target,
            description=description, reviewer_usernames=reviewers,
        )
        audit_event(
            AuditAction.CREATE_PULL_REQUEST,
            AuditStatus.SUCCESS if ok else AuditStatus.ERROR,
            {"resource_type": resource_type, "name": name, "realm": realm,
             "branch": branch, "target": target, "mode": plan["mode"]},
        )
        if not ok:
            # The branch is on the remote but unreviewed: say so loudly.
            await notify(ctx, f"Branch {branch} was pushed but the pull request could not be "
                              "created — open it manually or re-run", level="critical",
                         branch=branch, detail=str(pr.get("error", pr)))
            return _err(f"Branch {branch} was pushed but PR creation failed: {pr.get('error', pr)}")
        await notify(ctx, f"Pull request opened: {pr_web_url(pr)}",
                     level="notice", url=pr_web_url(pr), mode=mode)
        return _ok({"pull_request_url": pr_web_url(pr), **plan})

    @mcp.tool(annotations=_TF_REMOTE_DESTRUCTIVE, tags={"terraform", "pull-request", "destructive"}, output_schema=PLAIN_RESULT)
    async def propose_deletion(
        resource_type: str,
        name: str,
        confirm: str,
        realm: str = "",
        justification: str = "",
        target_branch: str = "",
        reviewers: list[str] | None = None,
        dry_run: bool = True,
        ctx: Context = None,
    ) -> dict:
        """Open a pull request removing a Keycloak resource's Terraform file.

        Destructive: merging this PR makes the next apply DESTROY the live
        resource. Nothing is deleted from RHBK here — the pipeline does that on
        merge — but the PR is the point of no return, so it needs `confirm`.

        Args:
            resource_type: e.g. "client" — from `list_resource_templates`.
            name: Resource name; the file removed is <target_dir>/<name>.tf.
            confirm: Must exactly equal *name*. Guards against a deletion issued
                by mistake or by a misread instruction.
            realm: Realm the resource belongs to, for the PR description.
            justification: Why it is being removed, for the PR description.
            target_branch: PR target; defaults to KEYCLOAK_DEFAULT_TARGET_BRANCH.
            reviewers: Bitbucket usernames to add as reviewers.
            dry_run: When True (default) report what would be removed and touch
                nothing.
        """
        if not RESOURCE_TYPE_RE.match(resource_type or ""):
            return _err("resource_type must be lowercase letters, digits and underscores")
        if not RESOURCE_NAME_RE.match(name or ""):
            return _err("name must be lowercase alphanumeric with . _ - (2-63 chars)")

        target = (target_branch or config.settings.default_target_branch).strip()
        if target not in config.settings.allowed_pr_target_branches:
            return _err(
                f"Target branch {target!r} is not allowed. Allowed: "
                f"{', '.join(config.settings.allowed_pr_target_branches)}"
            )

        rel_path = f"{_resource_dir(resource_type)}/{name}.tf"
        current = _content_on_branch(rel_path, target)
        if current is None:
            return _err(f"{rel_path} does not exist on {target} — nothing to remove.")

        # Confirmation is checked after we know the file exists, so a typo in the
        # name is reported as "not found" rather than "confirm mismatch".
        if confirm != name:
            audit_event(AuditAction.SUBMIT_CHANGE_REQUEST, AuditStatus.BLOCKED,
                        {"tool": "propose_deletion", "resource_type": resource_type,
                         "name": name, "outcome": "confirm_mismatch"})
            await notify(ctx, "Deletion blocked: confirm did not match", level="warning",
                         resource_type=resource_type, name=name)
            return _err(
                f"Destructive operation requires confirm == {name!r} "
                f"(got {confirm!r}). Nothing was changed."
            )

        branch = f"{config.settings.branch_prefix}/{resource_type}/remove-{name}"
        title = f"Remove Keycloak {resource_type.replace('_', ' ')} {name}"
        plan = {"resource_type": resource_type, "name": name, "mode": "delete",
                "branch": branch, "target_branch": target, "path": rel_path,
                "removed_content": current, "title": title}

        if dry_run:
            await notify(ctx, f"Dry run: would remove {rel_path} on {branch}",
                         path=rel_path, target_branch=target)
            audit_event(AuditAction.SUBMIT_CHANGE_REQUEST, AuditStatus.SUCCESS,
                        {"tool": "propose_deletion", "resource_type": resource_type,
                         "name": name, "dry_run": True})
            return _ok({"dry_run": True, **plan})

        if not bitbucket_service.is_configured:
            return _err(
                "Bitbucket integration not configured. Set BITBUCKET_BASE_URL, "
                "BITBUCKET_PROJECT_KEY, BITBUCKET_REPO_SLUG and BITBUCKET_TOKEN."
            )

        lookup, existing = bitbucket_service.find_open_pull_request(branch, target)
        if lookup is PRLookupResult.FOUND:
            await notify(ctx, "A removal pull request is already open; reusing it",
                         level="notice", branch=branch, url=pr_web_url(existing))
            return _ok({"duplicate": True, "pull_request_url": pr_web_url(existing), **plan})
        if lookup is PRLookupResult.LOOKUP_FAILED:
            return _err(f"Could not check for an existing PR: {existing.get('error')}")

        ok, out = git_service.clone_or_pull()
        if not ok:
            return _err(f"Repository sync failed: {out}")
        ok, out = git_service.create_branch(branch, fetch_before_check=True)
        if not ok:
            return _err(f"Branch creation failed: {out}")

        try:
            ok, out = git_service.remove_paths([rel_path])
            if not ok:
                await notify(ctx, "Removal failed", level="error", path=rel_path, detail=out)
                return _err(f"Removal failed: {out}")
            ok, out = git_service.commit(f"{title}\n\n{justification}".strip())
            if not ok:
                return _err(f"Commit failed: {out}")
            ok, out = git_service.push_branch(branch)
            if not ok:
                await notify(ctx, "Push failed", level="error", branch=branch, detail=out)
                return _err(f"Push failed: {out}")
        finally:
            git_service.run_command(["checkout", "--", "."])
            git_service.checkout_branch(target)

        description = "\n".join(filter(None, [
            f"**Removes** Keycloak {resource_type} `{name}`"
            + (f" from realm `{realm}`." if realm else "."),
            f"\n**Justification:** {justification}" if justification else "",
            "\n:warning: Merging this destroys the live resource on the next apply. "
            "Check `terraform plan` before approving.",
        ]))
        ok, pr = bitbucket_service.create_pull_request(
            title=title, source_branch=branch, target_branch=target,
            description=description, reviewer_usernames=reviewers,
        )
        audit_event(AuditAction.CREATE_PULL_REQUEST,
                    AuditStatus.SUCCESS if ok else AuditStatus.ERROR,
                    {"resource_type": resource_type, "name": name, "realm": realm,
                     "branch": branch, "target": target, "mode": "delete"})
        if not ok:
            await notify(ctx, f"Branch {branch} was pushed but the pull request could not "
                              "be created", level="critical", branch=branch)
            return _err(f"Branch {branch} was pushed but PR creation failed: {pr.get('error', pr)}")
        await notify(ctx, f"Removal pull request opened: {pr_web_url(pr)}",
                     level="notice", url=pr_web_url(pr))
        return _ok({"pull_request_url": pr_web_url(pr), **plan})
