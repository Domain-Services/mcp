"""The result of one remote command.

Its own module so that everything above the transport — the operation table, the
tool layer, the parsers — can be imported and tested without paramiko present.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class CommandResult:
    exit_status: int
    stdout: str
    stderr: str
    truncated: bool
    duration_ms: int

    @property
    def ok(self) -> bool:
        return self.exit_status == 0
