"""Error taxonomy for live-domain remoting operations."""

from __future__ import annotations

import re
from enum import Enum


class ErrorCode(str, Enum):
    NOT_FOUND = "NotFound"
    ACCESS_DENIED = "AccessDenied"
    TIMEOUT = "Timeout"
    REMOTING_FAILURE = "RemotingFailure"
    UNSUPPORTED = "Unsupported"


class RemotingError(Exception):
    """Remoting failure carrying a taxonomy code and the target server."""

    def __init__(self, code: ErrorCode, message: str, server: str | None = None):
        super().__init__(message)
        self.code = code
        self.server = server

    def to_dict(self) -> dict:
        return {
            "server": self.server,
            "code": self.code.value,
            "message": str(self),
        }


_NOT_FOUND_MARKERS = (
    "objectnotfound", "does not exist", "cannot find", "notfound",
    # DFS/CIM phrasing, seen live: Get-DfsnRoot on a missing path emits
    # "The requested object could not be found." -- which none of the markers
    # above match, so a plain missing object was classified RemotingFailure.
    "could not be found",
    # DNS phrasing, seen live: "The zone x was not found on server LAB-DC1."
    "was not found",
    # Our OWN registered scripts throw "GPO not found: <id>" / "Target not
    # found: <dn>". None of the markers above match that wording, so a guard
    # added specifically to report a missing object was classifying as
    # RemotingFailure. Kept last and deliberately broad -- any phrasing ending
    # in "not found" is a missing object.
    "not found",
)
# Deliberately NOT matched: DHCP's "Failed to get scope information for scope X
# on DHCP server Y." It is emitted for a missing scope, but the wording is
# generic enough that a permission or service failure could produce it too.
# Mapping it to NotFound would state, with false confidence, that a scope does
# not exist when the real problem might be access. Left as RemotingFailure.
_ACCESS_DENIED_MARKERS = (
    "access is denied", "accessdenied", "unauthorized", "permissiondenied",
    # Kerberos double-hop, seen live: a PSRP session on lab-DFS1 authenticated
    # with NTLM cannot present a credential for the onward CIM query to the
    # domain, and every domain-wide DFS read fails with this. It is an
    # authentication problem, not a transport fault -- calling it
    # RemotingFailure sends an operator looking at the network instead of at
    # delegation.
    "access to a cim resource was not available",
)
_TIMEOUT_MARKERS = ("timed out", "timeout", "operation has exceeded")

# A cmdlet the target host doesn't have. Checked BEFORE the NotFound markers,
# because PowerShell's CommandNotFoundException matches "notfound" and used to be
# reported as NotFound — indistinguishable from "that DFS group doesn't exist",
# which sends an operator hunting the wrong thing. Observed for real: a lab DC
# with the DFSR role running but RSAT-DFS-Mgmt-Con not installed, so every
# dfsr_* tool failed as NotFound.
_MISSING_CMDLET_MARKERS = ("is not recognized as the name of a cmdlet", "commandnotfoundexception")
_CMDLET_IN_MESSAGE = re.compile(r"term '([A-Za-z]+-[A-Za-z0-9]+)'")

# Cmdlet noun prefix -> the Windows feature that supplies it, so the error says
# what to install instead of just what failed.
_FEATURE_HINTS = (
    ("Dfsr", "RSAT-DFS-Mgmt-Con"),
    ("Dfsn", "RSAT-DFS-Mgmt-Con"),
    ("Dfs", "RSAT-DFS-Mgmt-Con"),
    ("Dhcp", "RSAT-DHCP"),
    ("Dns", "RSAT-DNS-Server"),
    ("GP", "GPMC"),
    ("AD", "RSAT-AD-PowerShell"),
)


def _missing_cmdlet_error(message: str, server: str | None) -> RemotingError:
    match = _CMDLET_IN_MESSAGE.search(message)
    cmdlet = match.group(1) if match else "the requested cmdlet"
    noun = cmdlet.split("-", 1)[1] if "-" in cmdlet else cmdlet
    feature = next((f for p, f in _FEATURE_HINTS if noun.startswith(p)), None)
    hint = f" Install the feature that provides it ({feature})." if feature else ""
    return RemotingError(
        ErrorCode.UNSUPPORTED,
        f"{cmdlet} is not available on {server or 'the target host'}.{hint} "
        f"This is a missing PowerShell module on the target, not a missing object. "
        f"Original error: {message}",
        server=server,
    )


def classify_ps_error(message: str, server: str | None = None) -> RemotingError:
    """Map a PowerShell/transport error message onto the taxonomy."""
    lower = message.lower()
    if any(m in lower for m in _MISSING_CMDLET_MARKERS):
        return _missing_cmdlet_error(message, server)
    if any(m in lower for m in _NOT_FOUND_MARKERS):
        code = ErrorCode.NOT_FOUND
    elif any(m in lower for m in _ACCESS_DENIED_MARKERS):
        code = ErrorCode.ACCESS_DENIED
    elif any(m in lower for m in _TIMEOUT_MARKERS):
        code = ErrorCode.TIMEOUT
    else:
        code = ErrorCode.REMOTING_FAILURE
    return RemotingError(code, message, server=server)
