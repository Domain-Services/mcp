"""collect_diagnostic_snapshot — one bounded pass over a host.

Every check here is a call to the *same* function object the individual tool
exposes (via ``app.tools.registry``), so the snapshot cannot drift away from
their policy, redaction, error mapping or audit behaviour. There is no second
implementation to keep in sync.
"""

from __future__ import annotations

import concurrent.futures
import logging
import time

from app import config
from app.core.envelope import envelope, err
from app.core.errors import ErrorCode
from app.inventory import ServerEntry
from app.tools.base import guarded
from app.tools.registry import call, expose

logger = logging.getLogger(__name__)


def register_snapshot_tools(mcp) -> None:
    @mcp.tool
    @expose("collect_diagnostic_snapshot")
    @guarded("collect_diagnostic_snapshot")
    def collect_diagnostic_snapshot(
        server: ServerEntry,
        include_upstreams: list[str] | None = None,
        include_certificates: bool = True,
        log_sample_lines: int = 500,
    ) -> dict:
        """Collect one bounded diagnostic pass over a host.

        Runs, and returns under its own key: `get_nginx_info`,
        `get_nginx_status`, `test_nginx_config`, `list_virtual_hosts`,
        `summarize_errors`, the configured certificates' metadata, and — only
        for upstream ids you name — `check_upstream_connectivity`.

        Each section is the individual tool's own result, produced by calling
        that tool's implementation, so the same policy checks, redaction and
        audit lines apply.

        Partial results are the normal outcome, not a failure: a section whose
        check fails carries its own typed error and the rest still return.
        `data.sections_failed` lists what did not complete. The whole snapshot
        is bounded by a total deadline and a concurrency limit
        (NGINX_MCP_SNAPSHOT_TIMEOUT / _CONCURRENCY); sections still running when
        the deadline passes are reported as `Timeout` rather than waited on.

        Upstream probes are opt-in here for the same reason they are elsewhere:
        they send traffic to a third system. Naming an upstream id still
        requires it to be approved in the inventory.

        Args:
            server_id: A target from `list_servers`.
            include_upstreams: Approved upstream ids to probe. Empty by default.
            include_certificates: Include configured certificate metadata.
            log_sample_lines: Lines to sample per log source.
        """
        deadline = time.monotonic() + config.settings.snapshot_timeout
        sections: dict[str, dict] = {}
        failed: list[str] = []
        errors: list[dict] = []

        # A fixed order, cheapest and most load-bearing first: if the deadline
        # bites, what survives is what an investigation starts from.
        plan: list[tuple[str, str, dict]] = [
            ("nginx_info", "get_nginx_info", {}),
            ("status", "get_nginx_status", {}),
            ("config_test", "test_nginx_config", {}),
            ("virtual_hosts", "list_virtual_hosts", {"limit": 50}),
            ("error_summary", "summarize_errors", {"max_lines": log_sample_lines}),
        ]
        if include_certificates:
            plan.append(("certificates", "inspect_tls_certificate", {}))
        for upstream_id in include_upstreams or []:
            plan.append(
                (f"upstream:{upstream_id}", "check_upstream_connectivity",
                 {"upstream_id": upstream_id}),
            )

        workers = min(config.settings.snapshot_concurrency, len(plan)) or 1
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(call, tool, server_id=server.id, **kwargs): (key, tool)
                for key, tool, kwargs in plan
            }
            for future in concurrent.futures.as_completed(futures):
                key, tool = futures[future]
                remaining = deadline - time.monotonic()
                try:
                    result = future.result(timeout=max(0.1, remaining))
                except concurrent.futures.TimeoutError:
                    failed.append(key)
                    errors.append(
                        err(ErrorCode.TIMEOUT,
                            f"{tool} did not finish within the snapshot deadline "
                            f"({config.settings.snapshot_timeout}s)", server.id)
                    )
                    sections[key] = {"operation": tool, "errors": [
                        {"code": ErrorCode.TIMEOUT.value, "message": "snapshot deadline"}]}
                    continue
                except Exception as exc:
                    # The tool layer converts its own failures into envelopes, so
                    # reaching here means the executor itself failed.
                    logger.exception("snapshot section %s crashed", key)
                    failed.append(key)
                    errors.append(err(ErrorCode.COULD_NOT_DETERMINE,
                                      f"{tool} failed: {type(exc).__name__}", server.id))
                    continue
                sections[key] = result
                if result.get("errors") and result.get("data") is None:
                    failed.append(key)
                    errors.extend(result["errors"])

        observations = []
        for key in ("status", "config_test", "error_summary"):
            section = sections.get(key)
            if section and section.get("observations"):
                observations.extend(f"{key}: {line}" for line in section["observations"])

        return envelope(
            {
                "sections": sections,
                "sections_completed": [k for k in sections if k not in failed],
                "sections_failed": failed,
                "upstreams_probed": include_upstreams or [],
            },
            server_id=server.id,
            operation="collect_diagnostic_snapshot",
            params={
                "include_upstreams": include_upstreams or [],
                "include_certificates": include_certificates,
                "log_sample_lines": log_sample_lines,
            },
            total=len(plan),
            observations=observations,
            errors=errors,
            redacted=any(section.get("redacted") for section in sections.values()),
            limitations=[
                "Each section carries its own limitations — read them there. They are not "
                "repeated here and they still apply.",
                "The sections are independent observations collected within one window, "
                "not a causal chain. This snapshot does not establish a root cause; it is "
                "the evidence an investigation starts from.",
            ],
        )
