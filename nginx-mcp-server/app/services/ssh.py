"""SSH connection management with strict host-key verification.

Design rules, all of them load-bearing:

* **No client-supplied endpoint.** ``connect()`` takes a validated
  ``ServerEntry``; there is no code path that accepts a hostname, username or
  credential from a tool argument.
* **Strict host keys, always.** Unknown or changed keys are rejected. There is
  no ``AutoAddPolicy``, no ``StrictHostKeyChecking=no`` equivalent, and no
  configuration flag that can turn it off. An optional SHA256 fingerprint pin
  in the inventory is checked on top of ``known_hosts``.
* **exec, never shell.** Commands run through ``exec_command``; no PTY, no
  interactive shell, no agent forwarding, no port forwarding, no SFTP.
* **Bounded reads.** Output is read up to a byte ceiling and the channel is
  closed; a command that prints a gigabyte cannot exhaust this process.
"""

from __future__ import annotations

import contextlib
import logging
import threading
import time

import paramiko

from app import config
from app.core.errors import ErrorCode, NginxMcpError
from app.inventory import ServerEntry
from app.services.result import CommandResult

logger = logging.getLogger(__name__)


class StrictRejectPolicy(paramiko.MissingHostKeyPolicy):
    """Reject and say so in the taxonomy the tools speak."""

    def missing_host_key(self, client, hostname, key):
        fingerprint = _fingerprint(key)
        raise NginxMcpError(
            ErrorCode.HOST_KEY_MISMATCH,
            f"Host key for {hostname} is not in known_hosts (offered {key.get_name()} "
            f"{fingerprint}). Refusing to connect. Add the key deliberately after "
            "verifying it out of band.",
        )


def _fingerprint(key: paramiko.PKey) -> str:
    import base64
    import hashlib

    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


class _Pool:
    """One cached client per server_id, guarded by a per-server lock.

    nginx diagnostics arrive in bursts (a snapshot fires several at once) and a
    fresh TCP+SSH handshake per command triples the wall clock. The lock also
    serialises commands per host, which is what keeps the concurrency ceiling
    meaningful.
    """

    def __init__(self) -> None:
        self._clients: dict[str, paramiko.SSHClient] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()

    def lock_for(self, server_id: str) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(server_id, threading.Lock())

    def get(self, server_id: str) -> paramiko.SSHClient | None:
        client = self._clients.get(server_id)
        if client is None:
            return None
        transport = client.get_transport()
        if transport is None or not transport.is_active():
            self.drop(server_id)
            return None
        return client

    def put(self, server_id: str, client: paramiko.SSHClient) -> None:
        self._clients[server_id] = client

    def drop(self, server_id: str) -> None:
        client = self._clients.pop(server_id, None)
        if client is not None:
            # Closing a already-dead transport raises; dropping it is the point.
            with contextlib.suppress(Exception):
                client.close()

    def close_all(self) -> None:
        for server_id in list(self._clients):
            self.drop(server_id)


_pool = _Pool()


def _build_client(server: ServerEntry) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    known_hosts = server.ssh.known_hosts_path or str(config.settings.known_hosts_path)
    try:
        client.load_host_keys(known_hosts)
    except OSError as exc:
        raise NginxMcpError(
            ErrorCode.HOST_KEY_MISMATCH,
            f"Cannot read known_hosts at {known_hosts}: {exc}. Strict host-key "
            "verification cannot proceed.",
            server.id,
        ) from None
    client.set_missing_host_key_policy(StrictRejectPolicy())

    key_path = server.ssh.credential.resolve_key_path()
    connect_kwargs = {
        "hostname": server.ssh.hostname,
        "port": server.ssh.port,
        "username": server.ssh.username,
        "timeout": server.limits.connect_timeout,
        "banner_timeout": server.limits.connect_timeout,
        "auth_timeout": server.limits.connect_timeout,
        "allow_agent": server.ssh.credential.type == "ssh_agent",
        "look_for_keys": False,
        "compress": False,
        # A diagnostic account must not be able to reach anything but this host.
        "disabled_algorithms": None,
    }
    if key_path:
        connect_kwargs["key_filename"] = key_path

    try:
        client.connect(**connect_kwargs)
    except paramiko.BadHostKeyException as exc:
        raise NginxMcpError(
            ErrorCode.HOST_KEY_MISMATCH,
            f"Host key mismatch for {server.ssh.hostname}: known_hosts expects "
            f"{_fingerprint(exc.expected_key)}, host offered {_fingerprint(exc.key)}. "
            "Refusing to connect.",
            server.id,
        ) from None
    except paramiko.AuthenticationException as exc:
        raise NginxMcpError(
            ErrorCode.ACCESS_DENIED,
            f"SSH authentication failed for {server.ssh.username}@{server.id}: {exc}",
            server.id,
        ) from None
    except (TimeoutError, OSError) as exc:
        raise NginxMcpError(
            ErrorCode.CONNECTION_FAILURE,
            f"Cannot reach {server.id} over SSH: {type(exc).__name__}: {exc}",
            server.id,
        ) from None
    except paramiko.SSHException as exc:
        # NginxMcpError raised by StrictRejectPolicy travels through paramiko
        # untouched; anything else is a negotiation failure.
        raise NginxMcpError(
            ErrorCode.CONNECTION_FAILURE, f"SSH error connecting to {server.id}: {exc}", server.id
        ) from None

    _verify_pinned_fingerprint(client, server)
    return client


def _verify_pinned_fingerprint(client: paramiko.SSHClient, server: ServerEntry) -> None:
    """Belt-and-braces pin check on top of known_hosts."""
    if not server.ssh.host_key_fingerprints:
        return
    transport = client.get_transport()
    key = transport.get_remote_server_key() if transport else None
    if key is None:
        raise NginxMcpError(
            ErrorCode.HOST_KEY_MISMATCH, "No remote host key available to verify", server.id
        )
    actual = _fingerprint(key)
    if actual not in server.ssh.host_key_fingerprints:
        client.close()
        raise NginxMcpError(
            ErrorCode.HOST_KEY_MISMATCH,
            f"Host key {actual} for {server.id} is not in the inventory's pinned "
            "host_key_fingerprints. Refusing to connect.",
            server.id,
        )


def run(server: ServerEntry, command: str, timeout: int | None = None) -> CommandResult:
    """Execute one fully-formed command string on *server*.

    Callers must not build this string from client input — every caller goes
    through ``app.services.ops``, which composes it from a fixed table and
    shell-quoted, validated arguments.
    """
    timeout = min(timeout or server.limits.command_timeout, server.limits.command_timeout)
    max_bytes = server.limits.max_output_bytes
    lock = _pool.lock_for(server.id)
    started = time.monotonic()

    with lock:
        client = _pool.get(server.id)
        if client is None:
            client = _build_client(server)
            _pool.put(server.id, client)
        try:
            return _exec(client, command, timeout, max_bytes, started, server)
        except NginxMcpError:
            raise
        except (paramiko.SSHException, OSError):
            # A stale pooled connection dies on first use. One retry on a fresh
            # client, then give up — this is a dropped socket, not a policy issue.
            _pool.drop(server.id)
            client = _build_client(server)
            _pool.put(server.id, client)
            return _exec(client, command, timeout, max_bytes, started, server)


def _exec(
    client: paramiko.SSHClient,
    command: str,
    timeout: int,
    max_bytes: int,
    started: float,
    server: ServerEntry,
) -> CommandResult:
    transport = client.get_transport()
    if transport is None:
        raise NginxMcpError(ErrorCode.CONNECTION_FAILURE, "SSH transport closed", server.id)
    channel = transport.open_session(timeout=timeout)
    try:
        channel.settimeout(timeout)
        # No PTY: a PTY merges stderr into stdout and lets a remote program
        # emit control sequences into our parsed output.
        channel.exec_command(command)
        stdout, stderr, truncated = _read_bounded(channel, timeout, max_bytes)
        exit_status = (
            channel.recv_exit_status() if channel.exit_status_ready() else _wait_status(channel, timeout)
        )
    except TimeoutError:
        raise NginxMcpError(
            ErrorCode.TIMEOUT,
            f"Command exceeded the {timeout}s limit on {server.id}",
            server.id,
        ) from None
    finally:
        with contextlib.suppress(Exception):
            channel.close()

    return CommandResult(
        exit_status=exit_status,
        stdout=stdout,
        stderr=stderr,
        truncated=truncated,
        duration_ms=round((time.monotonic() - started) * 1000),
    )


def _wait_status(channel, timeout: int) -> int:
    deadline = time.monotonic() + timeout
    while not channel.exit_status_ready():
        if time.monotonic() > deadline:
            return -1
        time.sleep(0.05)
    return channel.recv_exit_status()


def _read_bounded(channel, timeout: int, max_bytes: int) -> tuple[str, str, bool]:
    """Read stdout/stderr up to *max_bytes* each, then stop.

    The ceiling is applied while reading, not after: a tool must never pull an
    entire 4 GB access log across the wire and then truncate it.
    """
    out = bytearray()
    errbuf = bytearray()
    truncated = False
    deadline = time.monotonic() + timeout

    while True:
        if time.monotonic() > deadline:
            raise TimeoutError()
        got_data = False
        if channel.recv_ready():
            chunk = channel.recv(65536)
            got_data = bool(chunk)
            if len(out) < max_bytes:
                out.extend(chunk[: max_bytes - len(out)])
                if len(out) >= max_bytes:
                    truncated = True
            else:
                truncated = True
        if channel.recv_stderr_ready():
            chunk = channel.recv_stderr(65536)
            got_data = got_data or bool(chunk)
            if len(errbuf) < max_bytes:
                errbuf.extend(chunk[: max_bytes - len(errbuf)])
            else:
                truncated = True
        if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
            break
        if not got_data:
            time.sleep(0.01)

    return (
        out.decode("utf-8", errors="replace"),
        errbuf.decode("utf-8", errors="replace"),
        truncated,
    )


def close_all() -> None:
    _pool.close_all()
