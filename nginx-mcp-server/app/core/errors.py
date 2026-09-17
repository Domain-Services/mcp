"""Typed error taxonomy.

The distinctions here are the point: an agent troubleshooting a 502 has to be
able to tell "nginx has no access log at that path" (NotFound) from "the
diagnostic account may not read it" (AccessDenied) from "I parsed the config
but a variable made the upstream undecidable" (CouldNotDetermine). Collapsing
those into one generic failure is what makes an agent invent an answer.
"""

from __future__ import annotations

from enum import Enum


class ErrorCode(str, Enum):
    NOT_FOUND = "NotFound"
    ACCESS_DENIED = "AccessDenied"
    UNSUPPORTED = "Unsupported"
    TIMEOUT = "Timeout"
    POLICY_REJECTED = "PolicyRejected"
    PARSING_INCOMPLETE = "ParsingIncomplete"
    COULD_NOT_DETERMINE = "CouldNotDetermine"
    HOST_KEY_MISMATCH = "HostKeyMismatch"
    CONNECTION_FAILURE = "ConnectionFailure"
    INVALID_INPUT = "InvalidInput"


class NginxMcpError(Exception):
    """Failure carrying a taxonomy code and the server it happened on."""

    def __init__(self, code: ErrorCode, message: str, server_id: str | None = None):
        super().__init__(message)
        self.code = code
        self.server_id = server_id

    def to_dict(self) -> dict:
        return {
            "server_id": self.server_id,
            "code": self.code.value,
            "message": str(self),
        }


class PolicyError(NginxMcpError):
    """An operation the policy refuses. Never retried, never softened."""

    def __init__(self, message: str, server_id: str | None = None):
        super().__init__(ErrorCode.POLICY_REJECTED, message, server_id)
