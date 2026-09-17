"""Registry of tool implementations, so the snapshot reuses them rather than
re-implementing them.

`collect_diagnostic_snapshot` must apply exactly the policy, redaction, audit
and error mapping of the individual tools. The reliable way to guarantee that is
to call the same function objects, not a parallel copy of their logic — a second
implementation is where "the snapshot skipped the upstream approval check"
comes from.

Each tool registers its *guarded* implementation here before FastMCP wraps it,
so a call through this registry is byte-for-byte the same execution path a
direct MCP call takes, including its audit line.
"""

from __future__ import annotations

from collections.abc import Callable

IMPL: dict[str, Callable] = {}


def expose(name: str):
    def decorator(fn):
        IMPL[name] = fn
        return fn

    return decorator


def call(name: str, **kwargs) -> dict:
    fn = IMPL.get(name)
    if fn is None:  # registration bug, not a client error
        raise KeyError(f"Tool {name!r} is not registered")
    return fn(**kwargs)
