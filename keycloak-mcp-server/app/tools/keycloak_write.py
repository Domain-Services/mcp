"""Direct Admin API write tools, one per operation, all behind the write gate.

Read `app/core/write_gate.py` first: nothing here is registered with the MCP
server unless the operator opened the namespace's gate, every tool plans rather
than acts by default, and destructive tools demand the target's own identifier
back.

These exist for two situations: a Keycloak that is not under GitOps, and the
operations Terraform genuinely cannot express (session revocation, credential
reset, brute-force unlock). For anything Terraform owns, `propose_change` is
still the supported route — a direct write there is reverted by the next apply.
"""

from __future__ import annotations

import logging

from fastmcp import Context

from app.core import notify
from app.core.write_gate import write_tool
from app.services.keycloak_client import KeycloakError, client

logger = logging.getLogger(__name__)


def _ok(data):
    return {"success": True, "data": data}


def _err(exc):
    return {"success": False, "error": str(exc)}


def _plan(method: str, path: str, body=None) -> dict:
    """What a dry run reports: the exact request that would be sent."""
    return {"success": True, "data": {
        "dry_run": True, "method": method, "path": path, "body": body}}


async def _run(ctx, method: str, path: str, body=None, dry_run: bool = True,
               summary: str = "") -> dict:
    """Shared body: plan when dry_run, otherwise execute, notify and report."""
    if dry_run:
        return _plan(method, path, body)
    await notify(ctx, summary or f"{method} {path}", level="notice", path=path)
    try:
        result = client.request(method, path, body)
    except KeycloakError as exc:
        await notify(ctx, f"{method} {path} failed", level="error", detail=str(exc))
        return _err(exc)
    return _ok({"dry_run": False, "method": method, "path": path, "result": result})


def register_write_tools(mcp):
    """Register every write tool whose namespace gate is open."""

    # ------------------------------------------------------------------ realm
    @write_tool(mcp, "realm")
    async def create_realm(realm: str, display_name: str = "", enabled: bool = True,
                           dry_run: bool = True, confirm: bool = False,
                           ctx: Context = None) -> dict:
        """Create a realm.

        Args:
            realm: Realm name (also its id).
            display_name: Human-readable name.
            enabled: Whether the realm is enabled on creation.
            dry_run: Plan only (default). Set false with confirm=true to execute.
            confirm: Must be true to actually create.
        """
        body = {"realm": realm, "displayName": display_name or realm, "enabled": enabled}
        return await _run(ctx, "POST", "/admin/realms", body, dry_run,
                          f"Creating realm {realm}")

    @write_tool(mcp, "realm")
    async def update_realm(realm: str, settings: dict, dry_run: bool = True,
                           confirm: bool = False, ctx: Context = None) -> dict:
        """Update a realm's settings.

        Args:
            realm: Realm name.
            settings: Partial realm representation, e.g.
                {"accessTokenLifespan": 300, "ssoSessionIdleTimeout": 1800}.
            dry_run: Plan only (default).
            confirm: Must be true to actually update.
        """
        return await _run(ctx, "PUT", f"/admin/realms/{realm}", {**settings, "realm": realm},
                          dry_run, f"Updating realm {realm}")

    @write_tool(mcp, "realm", destructive_target="realm")
    async def delete_realm(realm: str, dry_run: bool = True, confirm: bool = False,
                           confirm_target: str = "", ctx: Context = None) -> dict:
        """Delete a realm and everything in it. Irreversible.

        Args:
            realm: Realm name.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *realm*.
        """
        return await _run(ctx, "DELETE", f"/admin/realms/{realm}", None, dry_run,
                          f"DELETING realm {realm}")

    @write_tool(mcp, "realm")
    async def export_realm(realm: str, export_clients: bool = True,
                           export_groups_and_roles: bool = True, dry_run: bool = True,
                           confirm: bool = False, ctx: Context = None) -> dict:
        """Export a realm's configuration as JSON (partial export).

        A POST because Keycloak models it as an action, but it only reads. Note
        that Keycloak never exports secrets, so the result is not a restorable
        backup of credentials.

        Args:
            realm: Realm name.
            export_clients: Include clients in the export.
            export_groups_and_roles: Include groups and roles.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        path = (f"/admin/realms/{realm}/partial-export"
                f"?exportClients={str(export_clients).lower()}"
                f"&exportGroupsAndRoles={str(export_groups_and_roles).lower()}")
        return await _run(ctx, "POST", path, None, dry_run, f"Exporting realm {realm}")

    @write_tool(mcp, "realm")
    async def import_realm(realm_representation: dict, dry_run: bool = True,
                           confirm: bool = False, ctx: Context = None) -> dict:
        """Create a realm from a full realm representation (import).

        Args:
            realm_representation: A realm JSON document, e.g. one produced by
                `export_realm`. Must contain at least "realm".
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        name = (realm_representation or {}).get("realm")
        if not name:
            return _err(ValueError('realm_representation must contain a "realm" key'))
        return await _run(ctx, "POST", "/admin/realms", realm_representation, dry_run,
                          f"Importing realm {name}")

    # ------------------------------------------------------------------- user
    @write_tool(mcp, "user")
    async def create_user(realm: str, username: str, email: str = "", first_name: str = "",
                          last_name: str = "", enabled: bool = True, dry_run: bool = True,
                          confirm: bool = False, ctx: Context = None) -> dict:
        """Create a user.

        Args:
            realm: Realm name.
            username: Username (unique per realm).
            email: Email address.
            first_name: Given name.
            last_name: Family name.
            enabled: Whether the account is enabled.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        body = {"username": username, "email": email, "firstName": first_name,
                "lastName": last_name, "enabled": enabled}
        return await _run(ctx, "POST", f"/admin/realms/{realm}/users", body, dry_run,
                          f"Creating user {username} in {realm}")

    @write_tool(mcp, "user")
    async def update_user(realm: str, user_id: str, attributes: dict, dry_run: bool = True,
                          confirm: bool = False, ctx: Context = None) -> dict:
        """Update a user's attributes.

        Args:
            realm: Realm name.
            user_id: Internal user id (from find_user).
            attributes: Partial user representation, e.g. {"email": "a@b.c"}.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "PUT", f"/admin/realms/{realm}/users/{user_id}", attributes,
                          dry_run, f"Updating user {user_id}")

    @write_tool(mcp, "user")
    async def set_user_enabled(realm: str, user_id: str, enabled: bool,
                               dry_run: bool = True, confirm: bool = False,
                               ctx: Context = None) -> dict:
        """Enable or disable a user. The usual first move in an incident.

        Args:
            realm: Realm name.
            user_id: Internal user id.
            enabled: True to enable, False to disable.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "PUT", f"/admin/realms/{realm}/users/{user_id}",
                          {"enabled": enabled}, dry_run,
                          f"{'Enabling' if enabled else 'DISABLING'} user {user_id}")

    @write_tool(mcp, "user", destructive_target="user_id")
    async def delete_user(realm: str, user_id: str, dry_run: bool = True,
                          confirm: bool = False, confirm_target: str = "",
                          ctx: Context = None) -> dict:
        """Delete a user. Irreversible.

        Args:
            realm: Realm name.
            user_id: Internal user id.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *user_id*.
        """
        return await _run(ctx, "DELETE", f"/admin/realms/{realm}/users/{user_id}", None,
                          dry_run, f"DELETING user {user_id}")

    @write_tool(mcp, "user", destructive_target="user_id")
    async def reset_user_password(realm: str, user_id: str, password: str,
                                  temporary: bool = True, dry_run: bool = True,
                                  confirm: bool = False, confirm_target: str = "",
                                  ctx: Context = None) -> dict:
        """Set a user's password.

        The password is never logged, never audited and never echoed back: a
        dry run reports the request with the value masked.

        Args:
            realm: Realm name.
            user_id: Internal user id.
            password: New password.
            temporary: Require the user to change it at next login (default true).
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *user_id*.
        """
        body = {"type": "password", "value": password, "temporary": temporary}
        if dry_run:
            return _plan("PUT", f"/admin/realms/{realm}/users/{user_id}/reset-password",
                         {**body, "value": "***"})
        await notify(ctx, f"Resetting password for user {user_id}", level="notice")
        try:
            client.request("PUT", f"/admin/realms/{realm}/users/{user_id}/reset-password", body)
        except KeycloakError as exc:
            return _err(exc)
        return _ok({"dry_run": False, "user_id": user_id, "temporary": temporary})

    @write_tool(mcp, "user")
    async def add_user_realm_roles(realm: str, user_id: str, roles: list[dict],
                                   dry_run: bool = True, confirm: bool = False,
                                   ctx: Context = None) -> dict:
        """Grant realm roles to a user.

        Args:
            realm: Realm name.
            user_id: Internal user id.
            roles: Role representations, each needing at least id and name, e.g.
                [{"id": "...", "name": "corp-admin"}].
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "POST", f"/admin/realms/{realm}/users/{user_id}/role-mappings/realm",
                          roles, dry_run, f"Granting {len(roles)} realm role(s) to {user_id}")

    @write_tool(mcp, "user", destructive_target="user_id")
    async def remove_user_realm_roles(realm: str, user_id: str, roles: list[dict],
                                      dry_run: bool = True, confirm: bool = False,
                                      confirm_target: str = "", ctx: Context = None) -> dict:
        """Revoke realm roles from a user.

        Args:
            realm: Realm name.
            user_id: Internal user id.
            roles: Role representations to remove.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *user_id*.
        """
        return await _run(ctx, "DELETE", f"/admin/realms/{realm}/users/{user_id}/role-mappings/realm",
                          roles, dry_run, f"Revoking realm role(s) from {user_id}")

    @write_tool(mcp, "user")
    async def add_user_to_group(realm: str, user_id: str, group_id: str,
                                dry_run: bool = True, confirm: bool = False,
                                ctx: Context = None) -> dict:
        """Add a user to a group.

        Args:
            realm: Realm name.
            user_id: Internal user id.
            group_id: Group id.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "PUT", f"/admin/realms/{realm}/users/{user_id}/groups/{group_id}",
                          None, dry_run, f"Adding {user_id} to group {group_id}")

    @write_tool(mcp, "user", destructive_target="user_id")
    async def remove_user_from_group(realm: str, user_id: str, group_id: str,
                                     dry_run: bool = True, confirm: bool = False,
                                     confirm_target: str = "", ctx: Context = None) -> dict:
        """Remove a user from a group.

        Args:
            realm: Realm name.
            user_id: Internal user id.
            group_id: Group id.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *user_id*.
        """
        return await _run(ctx, "DELETE", f"/admin/realms/{realm}/users/{user_id}/groups/{group_id}",
                          None, dry_run, f"Removing {user_id} from group {group_id}")

    # ------------------------------------------------------------------ group
    @write_tool(mcp, "group")
    async def create_group(realm: str, name: str, dry_run: bool = True,
                           confirm: bool = False, ctx: Context = None) -> dict:
        """Create a top-level group.

        Args:
            realm: Realm name.
            name: Group name.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "POST", f"/admin/realms/{realm}/groups", {"name": name},
                          dry_run, f"Creating group {name}")

    @write_tool(mcp, "group")
    async def create_subgroup(realm: str, parent_group_id: str, name: str,
                              dry_run: bool = True, confirm: bool = False,
                              ctx: Context = None) -> dict:
        """Create a child group under an existing group.

        Args:
            realm: Realm name.
            parent_group_id: Parent group id.
            name: Child group name.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "POST", f"/admin/realms/{realm}/groups/{parent_group_id}/children",
                          {"name": name}, dry_run, f"Creating subgroup {name}")

    @write_tool(mcp, "group", destructive_target="group_id")
    async def delete_group(realm: str, group_id: str, dry_run: bool = True,
                           confirm: bool = False, confirm_target: str = "",
                           ctx: Context = None) -> dict:
        """Delete a group and its subgroups. Memberships go with it.

        Args:
            realm: Realm name.
            group_id: Group id.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *group_id*.
        """
        return await _run(ctx, "DELETE", f"/admin/realms/{realm}/groups/{group_id}", None,
                          dry_run, f"DELETING group {group_id}")

    @write_tool(mcp, "group")
    async def add_group_realm_roles(realm: str, group_id: str, roles: list[dict],
                                    dry_run: bool = True, confirm: bool = False,
                                    ctx: Context = None) -> dict:
        """Grant realm roles to every member of a group.

        Args:
            realm: Realm name.
            group_id: Group id.
            roles: Role representations, each needing at least id and name.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "POST", f"/admin/realms/{realm}/groups/{group_id}/role-mappings/realm",
                          roles, dry_run, f"Granting realm role(s) to group {group_id}")

    # ----------------------------------------------------------------- client
    @write_tool(mcp, "client")
    async def create_client(realm: str, client_id: str, name: str = "",
                            public_client: bool = False, redirect_uris: list[str] | None = None,
                            service_accounts_enabled: bool = False, dry_run: bool = True,
                            confirm: bool = False, ctx: Context = None) -> dict:
        """Create an OIDC client.

        Args:
            realm: Realm name.
            client_id: The clientId.
            name: Display name.
            public_client: True for a public (no-secret) client.
            redirect_uris: Valid redirect URIs.
            service_accounts_enabled: Enable the service account.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        body = {"clientId": client_id, "name": name or client_id, "enabled": True,
                "protocol": "openid-connect", "publicClient": public_client,
                "redirectUris": redirect_uris or [],
                "serviceAccountsEnabled": service_accounts_enabled}
        return await _run(ctx, "POST", f"/admin/realms/{realm}/clients", body, dry_run,
                          f"Creating client {client_id}")

    @write_tool(mcp, "client")
    async def update_client(realm: str, client_uuid: str, settings: dict,
                            dry_run: bool = True, confirm: bool = False,
                            ctx: Context = None) -> dict:
        """Update a client's configuration.

        Args:
            realm: Realm name.
            client_uuid: Internal client UUID (from resolve_client_uuid).
            settings: Partial client representation.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "PUT", f"/admin/realms/{realm}/clients/{client_uuid}", settings,
                          dry_run, f"Updating client {client_uuid}")

    @write_tool(mcp, "client", destructive_target="client_uuid")
    async def delete_client(realm: str, client_uuid: str, dry_run: bool = True,
                            confirm: bool = False, confirm_target: str = "",
                            ctx: Context = None) -> dict:
        """Delete a client. Every token issued for it stops being accepted.

        Args:
            realm: Realm name.
            client_uuid: Internal client UUID.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *client_uuid*.
        """
        return await _run(ctx, "DELETE", f"/admin/realms/{realm}/clients/{client_uuid}", None,
                          dry_run, f"DELETING client {client_uuid}")

    @write_tool(mcp, "client", destructive_target="client_uuid")
    async def regenerate_client_secret(realm: str, client_uuid: str, dry_run: bool = True,
                                       confirm: bool = False, confirm_target: str = "",
                                       ctx: Context = None) -> dict:
        """Rotate a client's secret. Everything using the old secret breaks at once.

        The new secret is NOT returned — read it deliberately via
        `keycloak_read` with KEYCLOAK_ALLOW_SECRET_READS on, or from the console.

        Args:
            realm: Realm name.
            client_uuid: Internal client UUID.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *client_uuid*.
        """
        path = f"/admin/realms/{realm}/clients/{client_uuid}/client-secret"
        if dry_run:
            return _plan("POST", path, None)
        await notify(ctx, f"Rotating secret for client {client_uuid}", level="notice")
        try:
            client.request("POST", path, None)
        except KeycloakError as exc:
            return _err(exc)
        return _ok({"dry_run": False, "client_uuid": client_uuid, "secret": "not returned"})

    @write_tool(mcp, "client")
    async def add_client_protocol_mapper(realm: str, client_uuid: str, mapper: dict,
                                         dry_run: bool = True, confirm: bool = False,
                                         ctx: Context = None) -> dict:
        """Add a protocol mapper to a client.

        Args:
            realm: Realm name.
            client_uuid: Internal client UUID.
            mapper: Mapper representation, e.g. {"name": "aud", "protocol":
                "openid-connect", "protocolMapper": "oidc-audience-mapper",
                "config": {...}}.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "POST",
                          f"/admin/realms/{realm}/clients/{client_uuid}/protocol-mappers/models",
                          mapper, dry_run, f"Adding mapper to client {client_uuid}")

    @write_tool(mcp, "client")
    async def add_client_default_scope(realm: str, client_uuid: str, scope_id: str,
                                       dry_run: bool = True, confirm: bool = False,
                                       ctx: Context = None) -> dict:
        """Attach a client scope as a default scope of a client.

        Args:
            realm: Realm name.
            client_uuid: Internal client UUID.
            scope_id: Client scope id.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "PUT",
                          f"/admin/realms/{realm}/clients/{client_uuid}/default-client-scopes/{scope_id}",
                          None, dry_run, f"Adding default scope to {client_uuid}")

    # ------------------------------------------------------------------- role
    @write_tool(mcp, "role")
    async def create_realm_role(realm: str, name: str, description: str = "",
                                dry_run: bool = True, confirm: bool = False,
                                ctx: Context = None) -> dict:
        """Create a realm role.

        Args:
            realm: Realm name.
            name: Role name.
            description: Role description.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "POST", f"/admin/realms/{realm}/roles",
                          {"name": name, "description": description}, dry_run,
                          f"Creating realm role {name}")

    @write_tool(mcp, "role")
    async def create_client_role(realm: str, client_uuid: str, name: str,
                                 description: str = "", dry_run: bool = True,
                                 confirm: bool = False, ctx: Context = None) -> dict:
        """Create a role on a client.

        Args:
            realm: Realm name.
            client_uuid: Internal client UUID.
            name: Role name.
            description: Role description.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "POST", f"/admin/realms/{realm}/clients/{client_uuid}/roles",
                          {"name": name, "description": description}, dry_run,
                          f"Creating client role {name}")

    @write_tool(mcp, "role", destructive_target="name")
    async def delete_realm_role(realm: str, name: str, dry_run: bool = True,
                                confirm: bool = False, confirm_target: str = "",
                                ctx: Context = None) -> dict:
        """Delete a realm role. It is removed from every user and group holding it.

        Args:
            realm: Realm name.
            name: Role name.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *name*.
        """
        return await _run(ctx, "DELETE", f"/admin/realms/{realm}/roles/{name}", None,
                          dry_run, f"DELETING realm role {name}")

    @write_tool(mcp, "role")
    async def add_realm_role_composites(realm: str, name: str, composites: list[dict],
                                        dry_run: bool = True, confirm: bool = False,
                                        ctx: Context = None) -> dict:
        """Make a realm role composite by adding child roles to it.

        Args:
            realm: Realm name.
            name: The composite role's name.
            composites: Role representations to add as children.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "POST", f"/admin/realms/{realm}/roles/{name}/composites",
                          composites, dry_run, f"Adding composites to role {name}")

    # -------------------------------------------------------------------- idp
    @write_tool(mcp, "idp")
    async def create_identity_provider(realm: str, alias: str, provider_id: str,
                                       config_values: dict, display_name: str = "",
                                       dry_run: bool = True, confirm: bool = False,
                                       ctx: Context = None) -> dict:
        """Create an identity provider.

        Args:
            realm: Realm name.
            alias: IdP alias.
            provider_id: Provider type, e.g. "oidc" or "saml".
            config_values: Provider config, e.g. {"clientId": ..., "clientSecret":
                ..., "authorizationUrl": ..., "tokenUrl": ...}.
            display_name: Display name.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        body = {"alias": alias, "providerId": provider_id, "enabled": True,
                "displayName": display_name or alias, "config": config_values}
        return await _run(ctx, "POST", f"/admin/realms/{realm}/identity-provider/instances",
                          body, dry_run, f"Creating identity provider {alias}")

    @write_tool(mcp, "idp")
    async def update_identity_provider(realm: str, alias: str, settings: dict,
                                       dry_run: bool = True, confirm: bool = False,
                                       ctx: Context = None) -> dict:
        """Update an identity provider.

        Args:
            realm: Realm name.
            alias: IdP alias.
            settings: Partial IdP representation.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "PUT",
                          f"/admin/realms/{realm}/identity-provider/instances/{alias}",
                          {**settings, "alias": alias}, dry_run,
                          f"Updating identity provider {alias}")

    @write_tool(mcp, "idp", destructive_target="alias")
    async def delete_identity_provider(realm: str, alias: str, dry_run: bool = True,
                                       confirm: bool = False, confirm_target: str = "",
                                       ctx: Context = None) -> dict:
        """Delete an identity provider. Federated users lose their link to it.

        Args:
            realm: Realm name.
            alias: IdP alias.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *alias*.
        """
        return await _run(ctx, "DELETE",
                          f"/admin/realms/{realm}/identity-provider/instances/{alias}", None,
                          dry_run, f"DELETING identity provider {alias}")

    @write_tool(mcp, "idp")
    async def add_identity_provider_mapper(realm: str, alias: str, mapper: dict,
                                           dry_run: bool = True, confirm: bool = False,
                                           ctx: Context = None) -> dict:
        """Add a mapper to an identity provider.

        Args:
            realm: Realm name.
            alias: IdP alias.
            mapper: Mapper representation.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "POST",
                          f"/admin/realms/{realm}/identity-provider/instances/{alias}/mappers",
                          {**mapper, "identityProviderAlias": alias}, dry_run,
                          f"Adding mapper to identity provider {alias}")

    # ------------------------------------------------------------------- auth
    @write_tool(mcp, "auth")
    async def create_authentication_flow(realm: str, alias: str, description: str = "",
                                         dry_run: bool = True, confirm: bool = False,
                                         ctx: Context = None) -> dict:
        """Create a top-level authentication flow.

        Args:
            realm: Realm name.
            alias: Flow alias.
            description: Flow description.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        body = {"alias": alias, "description": description, "providerId": "basic-flow",
                "topLevel": True, "builtIn": False}
        return await _run(ctx, "POST", f"/admin/realms/{realm}/authentication/flows", body,
                          dry_run, f"Creating authentication flow {alias}")

    @write_tool(mcp, "auth", destructive_target="flow_id")
    async def delete_authentication_flow(realm: str, flow_id: str, dry_run: bool = True,
                                         confirm: bool = False, confirm_target: str = "",
                                         ctx: Context = None) -> dict:
        """Delete an authentication flow. A bound flow cannot be deleted.

        Args:
            realm: Realm name.
            flow_id: Flow id.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *flow_id*.
        """
        return await _run(ctx, "DELETE", f"/admin/realms/{realm}/authentication/flows/{flow_id}",
                          None, dry_run, f"DELETING authentication flow {flow_id}")

    @write_tool(mcp, "auth")
    async def update_required_action(realm: str, alias: str, enabled: bool = True,
                                     default_action: bool = False, priority: int = 10,
                                     dry_run: bool = True, confirm: bool = False,
                                     ctx: Context = None) -> dict:
        """Enable, disable, or re-prioritise a required action.

        Args:
            realm: Realm name.
            alias: Required action alias, e.g. "CONFIGURE_TOTP".
            enabled: Whether the action is enabled.
            default_action: Whether it applies to new users by default.
            priority: Ordering priority.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        body = {"alias": alias, "name": alias, "enabled": enabled,
                "defaultAction": default_action, "priority": priority}
        return await _run(ctx, "PUT",
                          f"/admin/realms/{realm}/authentication/required-actions/{alias}",
                          body, dry_run, f"Updating required action {alias}")

    # ---------------------------------------------------------------- session
    @write_tool(mcp, "session", destructive_target="user_id")
    async def logout_user_sessions(realm: str, user_id: str, dry_run: bool = True,
                                   confirm: bool = False, confirm_target: str = "",
                                   ctx: Context = None) -> dict:
        """Log a user out of every session. Terraform cannot express this.

        Args:
            realm: Realm name.
            user_id: Internal user id.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *user_id*.
        """
        return await _run(ctx, "POST", f"/admin/realms/{realm}/users/{user_id}/logout", None,
                          dry_run, f"Logging out all sessions for user {user_id}")

    @write_tool(mcp, "session", destructive_target="session_id")
    async def delete_user_session(realm: str, session_id: str, dry_run: bool = True,
                                  confirm: bool = False, confirm_target: str = "",
                                  ctx: Context = None) -> dict:
        """Revoke one specific session.

        Args:
            realm: Realm name.
            session_id: Session id (from list_user_sessions).
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *session_id*.
        """
        return await _run(ctx, "DELETE", f"/admin/realms/{realm}/sessions/{session_id}", None,
                          dry_run, f"Revoking session {session_id}")

    @write_tool(mcp, "session", destructive_target="realm")
    async def logout_all_realm_sessions(realm: str, dry_run: bool = True,
                                        confirm: bool = False, confirm_target: str = "",
                                        ctx: Context = None) -> dict:
        """Log out every user in the realm. Blast radius is the whole realm.

        Args:
            realm: Realm name.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *realm*.
        """
        return await _run(ctx, "POST", f"/admin/realms/{realm}/logout-all", None, dry_run,
                          f"LOGGING OUT every session in realm {realm}")

    @write_tool(mcp, "session", destructive_target="user_id")
    async def clear_user_brute_force(realm: str, user_id: str, dry_run: bool = True,
                                     confirm: bool = False, confirm_target: str = "",
                                     ctx: Context = None) -> dict:
        """Unlock a user locked out by brute-force detection.

        Args:
            realm: Realm name.
            user_id: Internal user id.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *user_id*.
        """
        return await _run(ctx, "DELETE",
                          f"/admin/realms/{realm}/attack-detection/brute-force/users/{user_id}",
                          None, dry_run, f"Clearing brute-force lock on {user_id}")

    # ------------------------------------------------------------------ authz
    @write_tool(mcp, "authz")
    async def create_authz_resource(realm: str, client_uuid: str, name: str,
                                    uris: list[str] | None = None, dry_run: bool = True,
                                    confirm: bool = False, ctx: Context = None) -> dict:
        """Create an authorization resource on a resource server.

        Args:
            realm: Realm name.
            client_uuid: Resource server (client) UUID with authorization enabled.
            name: Resource name.
            uris: Protected URIs.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        return await _run(ctx, "POST",
                          f"/admin/realms/{realm}/clients/{client_uuid}/authz/resource-server/resource",
                          {"name": name, "uris": uris or []}, dry_run,
                          f"Creating authz resource {name}")

    @write_tool(mcp, "authz")
    async def create_authz_permission(realm: str, client_uuid: str, name: str,
                                      resources: list[str], policies: list[str],
                                      dry_run: bool = True, confirm: bool = False,
                                      ctx: Context = None) -> dict:
        """Create a resource-based permission.

        Args:
            realm: Realm name.
            client_uuid: Resource server (client) UUID.
            name: Permission name.
            resources: Resource ids the permission covers.
            policies: Policy ids that must pass.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
        """
        body = {"name": name, "type": "resource", "resources": resources,
                "policies": policies, "decisionStrategy": "UNANIMOUS"}
        return await _run(ctx, "POST",
                          f"/admin/realms/{realm}/clients/{client_uuid}/authz/resource-server/permission/resource",
                          body, dry_run, f"Creating authz permission {name}")

    @write_tool(mcp, "authz", destructive_target="resource_id")
    async def delete_authz_resource(realm: str, client_uuid: str, resource_id: str,
                                    dry_run: bool = True, confirm: bool = False,
                                    confirm_target: str = "", ctx: Context = None) -> dict:
        """Delete an authorization resource.

        Args:
            realm: Realm name.
            client_uuid: Resource server (client) UUID.
            resource_id: Resource id.
            dry_run: Plan only (default).
            confirm: Must be true to execute.
            confirm_target: Must equal *resource_id*.
        """
        return await _run(ctx, "DELETE",
                          f"/admin/realms/{realm}/clients/{client_uuid}/authz/resource-server/resource/{resource_id}",
                          None, dry_run, f"DELETING authz resource {resource_id}")
