"""Live-domain remoting layer (PSRP) shared by all namespaces."""

from .errors import ErrorCode, RemotingError, classify_ps_error
from .executor import (
    allow_cmdlets,
    as_list,
    envelope,
    fan_out,
    list_domain_controllers,
    paginate,
    register_script,
    run_cmdlet,
    run_command,
    run_script,
)
from .gate import (
    NAMESPACES,
    WRITE_CATALOG,
    plan_or_run,
    register_gate_tools,
    write_tool,
    writes_enabled,
)

__all__ = [
    "ErrorCode",
    "NAMESPACES",
    "RemotingError",
    "WRITE_CATALOG",
    "allow_cmdlets",
    "as_list",
    "classify_ps_error",
    "envelope",
    "fan_out",
    "list_domain_controllers",
    "paginate",
    "plan_or_run",
    "register_gate_tools",
    "register_script",
    "run_cmdlet",
    "run_command",
    "run_script",
    "write_tool",
    "writes_enabled",
]
