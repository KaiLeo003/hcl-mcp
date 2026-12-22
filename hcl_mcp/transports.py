r"""Low-level console and network transports for H3C Cloud Lab devices.

Supports:
1. Windows Named Pipe (VirtualBox / HCL 5.x serial console: `\\.\pipe\topo1-device1`)
2. Pure-Python RFC 854 Telnet & raw TCP console (Python 3.14 compatible)
3. SSH via Paramiko (with legacy H3C Comware V7 algorithm compatibility)
"""

from __future__ import annotations

import abc
import importlib.util
import select
import socket
import time
from typing import Any

from .logging_utils import get_logger

logger = get_logger(__name__)

try:
    import pywintypes
    import win32file
    import win32pipe

    HAS_PYWIN32 = True
except ImportError:
    HAS_PYWIN32 = False

HAS_PARAMIKO = importlib.util.find_spec("paramiko") is not None
_paramiko_mod: Any = None


def _load_paramiko() -> Any:
    """Import paramiko lazily on first SSH use to avoid ~10 MB idle RAM overhead."""
    global _paramiko_mod, HAS_PARAMIKO
    if _paramiko_mod is not None:
        return _paramiko_mod
    try:
        import paramiko as _pm

        _paramiko_mod = _pm
        HAS_PARAMIKO = True
        return _pm
    except Exception as exc:
        HAS_PARAMIKO = False
        raise TransportError(
            f"paramiko is required for SSH connections and could not be imported ({exc}). "
            "Install it with: pip install paramiko "
            "(or connect using Named Pipe / Telnet transport)."
        ) from exc


# Telnet RFC 854 constants
IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240
OPT_ECHO = 1
OPT_SGA = 3
OPT_TTYPE = 24
OPT_NAWS = 31


class TransportError(RuntimeError):
    """Raised when a device transport fails to connect or communicate."""


class PipeBusyError(TransportError):
    """Raised when a VirtualBox named pipe is currently occupied (e.g. by HCL CLI tab)."""


class BaseTransport(abc.ABC):
    """Common byte-stream interface for CLI transports."""

    transport_name: str = "base"

    @abc.abstractmethod
    def connect(self) -> None:
        ...

    @abc.abstractmethod
    def read_available(self, max_bytes: int = 8192) -> bytes:
        """Non-blocking read of currently buffered bytes; returns b'' if none."""
        ...

    @abc.abstractmethod
    def write(self, data: bytes) -> None:
        ...

    @abc.abstractmethod
    def close(self) -> None:
        ...

    @abc.abstractmethod
    def is_connected(self) -> bool:
        ...

    def wait_readable(self, timeout: float = 0.03) -> bool:
        """Wait up to `timeout` seconds for incoming data (returns True if data may be ready)."""
        if timeout > 0:
            time.sleep(min(timeout, 0.02))
        return True


class NamedPipeTransport(BaseTransport):
    """Windows Named Pipe transport for HCL/VirtualBox virtual serial consoles."""

    transport_name = "pipe"

    def __init__(self, pipe_path: str, timeout: float = 5.0) -> None:
        self.pipe_path = pipe_path
        self.timeout = timeout
        self._handle: Any = None

    def connect(self) -> None:
        if not HAS_PYWIN32:
            raise TransportError(
                "pywin32 is required for Windows Named Pipe connections. "
                "Install it with: pip install pywin32"
            )
        if self._handle is not None:
            return
        deadline = time.monotonic() + self.timeout
        last_err: Exception | None = None
        while time.monotonic() <= deadline:
            try:
                self._handle = win32file.CreateFile(
                    self.pipe_path,
                    win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0,
                    None,
                    win32file.OPEN_EXISTING,
                    0,
                    None,
                )
                return
            except pywintypes.error as exc:
                last_err = exc
                winerr = exc.winerror
                if winerr == 231:  # ERROR_PIPE_BUSY
                    time.sleep(0.15)
                    continue
                if winerr == 2:  # ERROR_FILE_NOT_FOUND
                    raise TransportError(
                        f"Named pipe '{self.pipe_path}' does not exist. "
                        "Ensure the device is started in H3C Cloud Lab."
                    ) from exc
                raise TransportError(
                    f"Failed to open named pipe '{self.pipe_path}': {exc}"
                ) from exc

        raise PipeBusyError(
            f"Named pipe '{self.pipe_path}' is currently busy (WinError 231). "
            "VirtualBox serial pipes only allow one client at a time — "
            "please close this device's CLI terminal tab in H3C Cloud Lab "
            "(or connect via Telnet/SSH over a Host-Only adapter) and retry."
        ) from last_err

    def read_available(self, max_bytes: int = 8192) -> bytes:
        if self._handle is None:
            raise TransportError("Named pipe is not connected.")
        try:
            _, avail, _ = win32pipe.PeekNamedPipe(self._handle, 0)
            if avail <= 0:
                return b""
            to_read = min(avail, max_bytes)
            _, data = win32file.ReadFile(self._handle, to_read)
            return bytes(data)
        except pywintypes.error as exc:
            if exc.winerror in (109, 232, 233):  # Broken / closing pipe
                self.close()
                raise TransportError(
                    f"Named pipe '{self.pipe_path}' was closed by the VM."
                ) from exc
            raise TransportError(f"Pipe read error: {exc}") from exc

    def write(self, data: bytes) -> None:
        if self._handle is None:
            raise TransportError("Named pipe is not connected.")
        if not data:
            return
        try:
            view = memoryview(data)
            written = 0
            total = len(data)
            while written < total:
                _, n = win32file.WriteFile(self._handle, view[written:])
                if n <= 0:
                    raise TransportError(
                        f"Named pipe '{self.pipe_path}' write stalled."
                    )
                written += n
        except pywintypes.error as exc:
            if exc.winerror in (109, 232, 233):
                self.close()
                raise TransportError(
                    f"Named pipe '{self.pipe_path}' was closed by the VM."
                ) from exc
            raise TransportError(f"Pipe write error: {exc}") from exc

    def wait_readable(self, timeout: float = 0.03) -> bool:
        if self._handle is None:
            return False
        try:
            _, avail, _ = win32pipe.PeekNamedPipe(self._handle, 0)
            if avail > 0:
                return True
        except pywintypes.error:
            return True
        if timeout > 0:
            time.sleep(min(timeout, 0.015))
        return False

    def close(self) -> None:
        if self._handle is not None:
            try:
                win32file.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None

    def is_connected(self) -> bool:
        return self._handle is not None


class TelnetTransport(BaseTransport):
    """Pure-Python RFC 854 Telnet & raw TCP transport."""

    def __init__(
        self,
        host: str,
        port: int = 23,
        timeout: float = 8.0,
        raw_tcp: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.raw_tcp = raw_tcp
        self.transport_name = "tcp" if raw_tcp else "telnet"
        self._sock: socket.socket | None = None
        self._iac_state = 0
        self._iac_cmd = 0

    def connect(self) -> None:
        if self._sock is not None:
            return
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            sock.setblocking(False)
            self._sock = sock
        except OSError as exc:
            raise TransportError(
                f"Failed to connect to {self.host}:{self.port} ({self.transport_name}): {exc}"
            ) from exc

    def _sendall_nonblocking(self, data: bytes, timeout: float = 5.0) -> None:
        """Reliably write all bytes to a non-blocking socket without failing on BlockingIOError."""
        if self._sock is None:
            raise TransportError("Socket is not connected.")
        if not data:
            return
        view = memoryview(data)
        sent = 0
        total = len(data)
        deadline = time.monotonic() + max(timeout, 0.1)
        while sent < total:
            try:
                n = self._sock.send(view[sent:])
                if n <= 0:
                    raise OSError("Socket connection broken during send.")
                sent += n
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise OSError("Timed out waiting for socket send buffer.")
                _, writable, _ = select.select([], [self._sock], [], min(remaining, 0.2))
                if not writable:
                    continue

    def _filter_telnet(self, raw: bytes) -> bytes:
        # Fast path: >99% of Comware output contains no IAC (0xFF) bytes
        if self.raw_tcp or (self._iac_state == 0 and IAC not in raw):
            return raw
        out = bytearray()
        reply = bytearray()
        i = 0
        n = len(raw)
        while i < n:
            b = raw[i]
            if self._iac_state == 0:
                if b == IAC:
                    self._iac_state = 1
                else:
                    out.append(b)
            elif self._iac_state == 1:
                if b == IAC:
                    out.append(IAC)
                    self._iac_state = 0
                elif b in (DO, DONT, WILL, WONT):
                    self._iac_cmd = b
                    self._iac_state = 2
                elif b == SB:
                    self._iac_state = 3
                else:
                    self._iac_state = 0
            elif self._iac_state == 2:
                opt = b
                if self._iac_cmd == DO:
                    if opt in (OPT_SGA, OPT_NAWS):
                        reply.extend((IAC, WILL, opt))
                        if opt == OPT_NAWS:
                            # Advertise wide terminal (200x50) to minimize wrapping
                            reply.extend((IAC, SB, OPT_NAWS, 0, 200, 0, 50, IAC, SE))
                    else:
                        reply.extend((IAC, WONT, opt))
                elif self._iac_cmd == WILL:
                    if opt in (OPT_ECHO, OPT_SGA):
                        reply.extend((IAC, DO, opt))
                    else:
                        reply.extend((IAC, DONT, opt))
                self._iac_state = 0
            elif self._iac_state == 3:
                if b == IAC:
                    self._iac_state = 4
            elif self._iac_state == 4:
                if b == SE:
                    self._iac_state = 0
                else:
                    self._iac_state = 3
            i += 1

        if reply and self._sock is not None:
            try:
                self._sendall_nonblocking(bytes(reply), timeout=2.0)
            except OSError:
                pass
        return bytes(out)

    def read_available(self, max_bytes: int = 8192) -> bytes:
        if self._sock is None:
            raise TransportError("Socket is not connected.")
        try:
            data = self._sock.recv(max_bytes)
            if data == b"":
                self.close()
                raise TransportError(
                    f"Connection closed by remote host {self.host}:{self.port}."
                )
            return self._filter_telnet(data)
        except BlockingIOError:
            return b""
        except OSError as exc:
            self.close()
            raise TransportError(f"Socket read error: {exc}") from exc

    def write(self, data: bytes) -> None:
        if self._sock is None:
            raise TransportError("Socket is not connected.")
        try:
            if not self.raw_tcp and b"\xff" in data:
                # Escape 0xFF as IAC IAC
                data = data.replace(b"\xff", b"\xff\xff")
            self._sendall_nonblocking(data, timeout=max(self.timeout, 5.0))
        except OSError as exc:
            self.close()
            raise TransportError(f"Socket write error: {exc}") from exc

    def wait_readable(self, timeout: float = 0.03) -> bool:
        if self._sock is None:
            return False
        try:
            readable, _, _ = select.select([self._sock], [], [], max(timeout, 0.0))
            return bool(readable)
        except OSError:
            return True

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def is_connected(self) -> bool:
        return self._sock is not None


class SshTransport(BaseTransport):
    """SSH interactive shell transport via Paramiko (with legacy H3C Comware fallback)."""

    transport_name = "ssh"
    _ALGO_ERR_KEYWORDS = (
        "incompatible ssh peer",
        "no acceptable",
        "unable to agree",
        "key exchange",
        "host key",
        "no matching",
    )

    def __init__(
        self,
        host: str,
        port: int = 22,
        username: str = "admin",
        password: str = "",
        timeout: float = 10.0,
        legacy_algorithms: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.timeout = timeout
        self.legacy_algorithms = legacy_algorithms
        self._client: Any = None
        self._channel: Any = None

    @staticmethod
    def _paramiko_supports_legacy_sha1(paramiko: Any) -> bool:
        t_cls = getattr(paramiko, "Transport", None)
        if t_cls is None:
            return False
        kex_info = getattr(t_cls, "_kex_info", {})
        key_info = getattr(t_cls, "_key_info", {})
        return ("diffie-hellman-group14-sha1" in kex_info) or ("ssh-rsa" in key_info)

    def _connect_once(self, paramiko: Any, allow_legacy: bool) -> tuple[Any, Any]:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        kwargs: dict[str, Any] = {
            "hostname": self.host,
            "port": self.port,
            "username": self.username,
            "password": self.password,
            "timeout": self.timeout,
            "look_for_keys": False,
            "allow_agent": False,
        }
        if allow_legacy:
            # Re-enable older algorithms on Paramiko 3.x / 4.x (e.g. ssh-rsa / sha1 KEX)
            kwargs["disabled_algorithms"] = {
                "pubkeys": [],
                "keys": [],
                "kex": [],
                "ciphers": [],
            }
        try:
            client.connect(**kwargs)
            channel = client.invoke_shell(term="vt100", width=200, height=50)
            channel.settimeout(0.0)
            return client, channel
        except Exception:
            client.close()
            raise

    def connect(self) -> None:
        if self._channel is not None:
            return
        paramiko = _load_paramiko()
        try:
            client, channel = self._connect_once(paramiko, allow_legacy=self.legacy_algorithms)
            self._client = client
            self._channel = channel
            return
        except Exception as exc:
            msg_low = str(exc).lower()
            is_algo_err = any(kw in msg_low for kw in self._ALGO_ERR_KEYWORDS)
            if is_algo_err and not self.legacy_algorithms:
                if self._paramiko_supports_legacy_sha1(paramiko):
                    logger.info(
                        "SSH algorithm negotiation failed for %s:%s; retrying with legacy algorithms enabled.",
                        self.host,
                        self.port,
                    )
                    try:
                        client, channel = self._connect_once(paramiko, allow_legacy=True)
                        self._client = client
                        self._channel = channel
                        return
                    except Exception as retry_exc:
                        exc = retry_exc
                else:
                    ver = getattr(paramiko, "__version__", "unknown")
                    raise TransportError(
                        f"SSH algorithm negotiation to {self.username}@{self.host}:{self.port} failed ({exc}). "
                        f"Installed paramiko {ver} removed legacy SHA-1 / ssh-rsa algorithms used by older H3C Comware images. "
                        "Either enable SHA-256 SSH algorithms on Comware, install 'paramiko<4', "
                        "or connect via HCL local Telnet relay / Named Pipe."
                    ) from exc
            raise TransportError(
                f"SSH connection to {self.username}@{self.host}:{self.port} failed: {exc}"
            ) from exc

    def read_available(self, max_bytes: int = 8192) -> bytes:
        if self._channel is None:
            raise TransportError("SSH channel is not connected.")
        if self._channel.closed:
            self.close()
            raise TransportError("SSH session closed by remote host.")
        if not self._channel.recv_ready():
            return b""
        try:
            return bytes(self._channel.recv(max_bytes))
        except Exception as exc:
            self.close()
            raise TransportError(f"SSH read error: {exc}") from exc

    def write(self, data: bytes) -> None:
        if self._channel is None:
            raise TransportError("SSH channel is not connected.")
        try:
            self._channel.sendall(data)
        except Exception as exc:
            self.close()
            raise TransportError(f"SSH write error: {exc}") from exc

    def close(self) -> None:
        if self._channel is not None:
            try:
                self._channel.close()
            except Exception:
                pass
            self._channel = None
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    def is_connected(self) -> bool:
        return self._channel is not None and not self._channel.closed

    def wait_readable(self, timeout: float = 0.03) -> bool:
        if self._channel is None:
            return False
        if self._channel.closed or self._channel.recv_ready():
            return True
        if timeout > 0:
            time.sleep(min(timeout, 0.015))
        return bool(self._channel and (self._channel.closed or self._channel.recv_ready()))


def available_transports() -> dict[str, bool]:
    return {
        "pipe": HAS_PYWIN32,
        "telnet": True,
        "tcp": True,
        "ssh": HAS_PARAMIKO,
    }
