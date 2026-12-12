"""H3C Comware V7/V9 & HCL VPCS CLI session driver and session pool."""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .discovery import DiscoveredDevice, discover_vms
from .transports import (
    BaseTransport,
    NamedPipeTransport,
    SshTransport,
    TelnetTransport,
    TransportError,
)


ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
MORE_PROMPT_RE = re.compile(r"-{2,}\s*More\s*-{2,}|--\s*More\s*--", re.IGNORECASE)

# Comware prompts: <H3C>, [H3C], [H3C-GigabitEthernet0/0], [~H3C]
COMWARE_USER_PROMPT_RE = re.compile(r"<([A-Za-z0-9_.\-/]{1,64})>\s*$")
COMWARE_SYS_PROMPT_RE = re.compile(r"\[(~?[A-Za-z0-9_.\-/]{1,64})\]\s*$")
# HCL VPCS / PC prompt: VPCS>, PC1>, PC_7>, or shell prompt
VPCS_PROMPT_RE = re.compile(r"(?:VPCS(?:\[\d+\])?|PC[A-Za-z0-9_\-]*)\s*>\s*$")
GENERIC_SHELL_PROMPT_RE = re.compile(r"(?:^|\n)[\w@.\-:~/]+[$#>]\s*$")

PRESS_ENTER_RE = re.compile(r"Press\s+ENTER\s+to\s+get\s+started", re.IGNORECASE)
AUTO_CONFIG_RE = re.compile(
    r"Automatic\s+configuration\s+is\s+running|press\s+CTRL_C\s+or\s+CTRL_D\s+to\s+break",
    re.IGNORECASE,
)
USERNAME_PROMPT_RE = re.compile(r"(?:Username|Login)\s*:\s*$", re.IGNORECASE)
PASSWORD_PROMPT_RE = re.compile(r"Password\s*:\s*$", re.IGNORECASE)
CONFIRM_PROMPT_RE = re.compile(
    r"(?:\[Y/N\]|\(Y/N\)|\[y/n\]|Continue\?|Are you sure\?)\s*:?\s*$",
    re.IGNORECASE,
)
FILENAME_PROMPT_RE = re.compile(
    r"Please input the file name.*?:\s*$",
    re.IGNORECASE,
)

COMWARE_ERROR_RE = re.compile(
    r"(?:^\s*%\s+(?:Unrecognized|Wrong|Incomplete|Ambiguous|Too many|Invalid|Error|Failed).*$|"
    r"^\s*Error\s*:.*$)",
    re.IGNORECASE | re.MULTILINE,
)

COMWARE_PING_STATS_RE = re.compile(
    r"(\d+)\s+packet\(s\)\s+transmitted,\s+(\d+)\s+packet\(s\)\s+received,\s+([\d.]+)%\s+packet\s+loss",
    re.IGNORECASE,
)
COMWARE_RTT_RE = re.compile(
    r"round-trip\s+min/avg/max(?:/std-dev)?\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)",
    re.IGNORECASE,
)
VPCS_PING_OK_RE = re.compile(r"bytes from .+?time=([\d.]+)\s*ms", re.IGNORECASE)
VPCS_PING_TIMEOUT_RE = re.compile(r"icmp_seq=\d+\s+timeout|not reachable", re.IGNORECASE)


def clean_cli_text(raw: str) -> str:
    """Strip ANSI escape codes, NUL padding, carriage returns, and Comware More artifacts."""
    text = raw.replace("\x00", "")
    text = ANSI_ESCAPE_RE.sub("", text)
    # Process simple backspace sequences (\x08)
    if "\x08" in text:
        chars: list[str] = []
        for ch in text:
            if ch == "\x08":
                if chars and chars[-1] != "\n":
                    chars.pop()
            else:
                chars.append(ch)
        text = "".join(chars)
    text = re.sub(r"\r+\n", "\n", text).replace("\r", "\n")
    text = MORE_PROMPT_RE.sub("", text)
    return text


COMWARE_SYSLOG_RE = re.compile(
    r"^%(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})"
)


def detect_prompt(text: str) -> tuple[str | None, str, str]:
    """Return (prompt_str, device_type, view) from trailing CLI output.

    Ignores trailing asynchronous Comware console syslog lines (e.g. `%Dec  9 ... PING/6/PING_STATISTICS`)
    that Comware prints right after returning the prompt.
    """
    tail = text.rstrip(" ")
    if not tail:
        return None, "unknown", "unknown"
    lines = [ln.strip() for ln in tail.splitlines() if ln.strip()]
    if not lines:
        return None, "unknown", "unknown"

    # Skip trailing asynchronous Comware info-center log lines
    while lines and COMWARE_SYSLOG_RE.match(lines[-1]):
        lines.pop()
    if not lines:
        return None, "unknown", "unknown"

    last_line = lines[-1]
    if COMWARE_USER_PROMPT_RE.search(last_line):
        return last_line, "comware", "user"
    if COMWARE_SYS_PROMPT_RE.search(last_line):
        return last_line, "comware", "system"
    if VPCS_PROMPT_RE.search(last_line):
        return last_line, "vpcs", "user"
    return None, "unknown", "unknown"


def extract_sysname(prompt: str | None) -> str | None:
    """Extract Comware sysname from `<R1>` or `[R1-GigabitEthernet0/0]`."""
    if not prompt:
        return None
    m1 = COMWARE_USER_PROMPT_RE.search(prompt.strip())
    if m1:
        return m1.group(1)
    m2 = COMWARE_SYS_PROMPT_RE.search(prompt.strip())
    if m2:
        inner = m2.group(1).lstrip("~")
        return inner.split("-", 1)[0]
    return None


def _strip_echo_and_prompt(output: str, command: str) -> str:
    lines = output.splitlines()
    # Drop leading empty lines and echoed command line
    cmd_stripped = command.strip()
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and cmd_stripped:
        first = lines[0].strip()
        if first == cmd_stripped or first.endswith(cmd_stripped):
            lines.pop(0)
    # Drop trailing empty lines and trailing prompt line(s)
    while lines:
        if not lines[-1].strip():
            lines.pop()
            continue
        p, _, _ = detect_prompt(lines[-1])
        if p is not None:
            lines.pop()
            continue
        break
    return "\n".join(lines)


def parse_ping_output(raw_output: str, target: str) -> dict[str, Any]:
    """Parse Comware or VPCS ping output into structured metrics."""
    m = COMWARE_PING_STATS_RE.search(raw_output)
    if m:
        tx = int(m.group(1))
        rx = int(m.group(2))
        loss = float(m.group(3))
        rtt_match = COMWARE_RTT_RE.search(raw_output)
        rtt = None
        if rtt_match:
            rtt = {
                "min_ms": float(rtt_match.group(1)),
                "avg_ms": float(rtt_match.group(2)),
                "max_ms": float(rtt_match.group(3)),
            }
        return {
            "target": target,
            "reachable": rx > 0,
            "transmitted": tx,
            "received": rx,
            "packet_loss_pct": loss,
            "rtt": rtt,
            "raw_output": raw_output,
        }

    # Try VPCS style
    times = [float(x) for x in VPCS_PING_OK_RE.findall(raw_output)]
    timeouts = len(VPCS_PING_TIMEOUT_RE.findall(raw_output))
    total = len(times) + timeouts
    if total > 0:
        loss = round((timeouts / total) * 100.0, 1)
        rtt = None
        if times:
            rtt = {
                "min_ms": round(min(times), 3),
                "avg_ms": round(sum(times) / len(times), 3),
                "max_ms": round(max(times), 3),
            }
        return {
            "target": target,
            "reachable": len(times) > 0,
            "transmitted": total,
            "received": len(times),
            "packet_loss_pct": loss,
            "rtt": rtt,
            "raw_output": raw_output,
        }

    return {
        "target": target,
        "reachable": False,
        "transmitted": None,
        "received": None,
        "packet_loss_pct": None,
        "rtt": None,
        "raw_output": raw_output,
    }


@dataclass
class CommandResult:
    command: str
    output: str
    prompt: str | None
    view: str
    ok: bool = True
    errors: list[str] = field(default_factory=list)
    needs_confirmation: bool = False
    timed_out: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "ok": self.ok,
            "view": self.view,
            "prompt": self.prompt,
            "errors": self.errors,
            "needs_confirmation": self.needs_confirmation,
            "timed_out": self.timed_out,
            "output": self.output,
        }


class CLISession:
    """Interactive CLI session over any BaseTransport for Comware / VPCS devices."""

    def __init__(
        self,
        alias: str,
        transport: BaseTransport,
        target_desc: str,
        username: str = "",
        password: str = "",
    ) -> None:
        self.alias = alias
        self.transport = transport
        self.target_desc = target_desc
        self.username = username
        self.password = password
        self.device_type: str = "unknown"
        self.view: str = "unknown"
        self.prompt: str | None = None
        self.paging_disabled: bool = False
        self.connected_at: float = 0.0
        self.last_used_at: float = 0.0
        self._lock = threading.RLock()

    def connect(self, timeout: float = 10.0, disable_paging: bool = True) -> dict[str, Any]:
        with self._lock:
            self.transport.connect()
            self.connected_at = time.monotonic()
            self.last_used_at = self.connected_at

            # Read any initial banner
            buf = self._drain(0.25)
            cleaned = clean_cli_text(buf)
            prompt, dtype, view = detect_prompt(cleaned)

            if prompt is None:
                self.transport.write(b"\r\n")
                cleaned, prompt, dtype, view = self._wait_for_login_or_prompt(
                    initial=cleaned,
                    timeout=timeout,
                )

            self.prompt = prompt
            self.device_type = dtype
            self.view = view

            # Disable pagination on Comware user/system view so display outputs don't pause
            if disable_paging and self.device_type == "comware":
                self._disable_paging_best_effort()

            return {
                "alias": self.alias,
                "transport": self.transport.transport_name,
                "target": self.target_desc,
                "device_type": self.device_type,
                "view": self.view,
                "prompt": self.prompt,
                "paging_disabled": self.paging_disabled,
                "banner": cleaned[-1500:] if cleaned else "",
            }

    def _drain(self, duration: float = 0.2) -> str:
        end = time.monotonic() + duration
        chunks: list[bytes] = []
        while time.monotonic() < end:
            data = self.transport.read_available()
            if data:
                chunks.append(data)
            else:
                time.sleep(0.03)
        return b"".join(chunks).decode("utf-8", errors="replace")

    def _wait_for_login_or_prompt(
        self, initial: str, timeout: float
    ) -> tuple[str, str | None, str, str]:
        buf = initial
        deadline = time.monotonic() + timeout
        sent_enter_retry = False
        sent_user = False
        sent_pass = False
        start = time.monotonic()

        while time.monotonic() < deadline:
            data = self.transport.read_available()
            if data:
                buf += data.decode("utf-8", errors="replace")
                cleaned = clean_cli_text(buf)
                prompt, dtype, view = detect_prompt(cleaned)
                if prompt is not None:
                    return cleaned, prompt, dtype, view

                tail = cleaned[-240:]
                if AUTO_CONFIG_RE.search(tail):
                    self.transport.write(b"\x03\r\n")
                    buf = ""
                    time.sleep(0.5)
                    continue
                if PRESS_ENTER_RE.search(tail):
                    self.transport.write(b"\r\n")
                    buf = ""
                    time.sleep(0.2)
                    continue
                if USERNAME_PROMPT_RE.search(tail) and self.username and not sent_user:
                    self.transport.write((self.username + "\r\n").encode("utf-8"))
                    sent_user = True
                    buf = ""
                    time.sleep(0.2)
                    continue
                if PASSWORD_PROMPT_RE.search(tail) and self.password and not sent_pass:
                    self.transport.write((self.password + "\r\n").encode("utf-8"))
                    sent_pass = True
                    buf = ""
                    time.sleep(0.2)
                    continue
            else:
                if not sent_enter_retry and (time.monotonic() - start) > 1.5:
                    self.transport.write(b"\r\n")
                    sent_enter_retry = True
                time.sleep(0.05)

        cleaned = clean_cli_text(buf)
        prompt, dtype, view = detect_prompt(cleaned)
        return cleaned, prompt, dtype, view

    def _disable_paging_best_effort(self) -> None:
        # Comware V7/V9 supports `screen-length disable` in user view (and often system view)
        res = self.send_command("screen-length disable", timeout=5.0)
        if res.ok and not res.errors:
            self.paging_disabled = True
            return
        # Older Comware V5 fallback
        if self.view == "user":
            res2 = self.send_command("screen-length 0 temporary", timeout=5.0)
            if res2.ok and not res2.errors:
                self.paging_disabled = True

    def send_command(
        self,
        command: str,
        timeout: float = 15.0,
        confirm: bool = False,
        max_pages: int = 80,
    ) -> CommandResult:
        with self._lock:
            if not self.transport.is_connected():
                raise TransportError(f"Session '{self.alias}' is disconnected.")
            self.last_used_at = time.monotonic()

            # Flush any stale asynchronous log/syslog noise before sending command
            _ = self._drain(0.06)

            payload = (command + "\r\n").encode("utf-8")
            self.transport.write(payload)

            raw_buf = ""
            deadline = time.monotonic() + timeout
            last_data_at = time.monotonic()
            pages = 0
            needs_confirm = False
            timed_out = False
            prompt: str | None = None
            dtype = self.device_type
            view = self.view

            while time.monotonic() < deadline:
                chunk = self.transport.read_available()
                if chunk:
                    raw_buf += chunk.decode("utf-8", errors="replace")
                    last_data_at = time.monotonic()
                    cleaned = clean_cli_text(raw_buf)
                    tail = cleaned[-250:]

                    # Handle ---- More ---- pagination
                    if MORE_PROMPT_RE.search(tail):
                        pages += 1
                        if pages <= max_pages:
                            self.transport.write(b" ")
                            # Remove the matched More marker so we don't double-trigger
                            raw_buf = MORE_PROMPT_RE.sub("", raw_buf)
                            time.sleep(0.05)
                            continue
                        else:
                            # Abort paging with 'q'
                            self.transport.write(b"q")
                            time.sleep(0.1)
                            continue

                    # Handle confirmation prompts [Y/N]
                    if CONFIRM_PROMPT_RE.search(tail):
                        if confirm:
                            self.transport.write(b"Y\r\n")
                            raw_buf += "\n"
                            time.sleep(0.15)
                            continue
                        else:
                            needs_confirm = True
                            break

                    # Handle save filename prompt
                    if FILENAME_PROMPT_RE.search(tail):
                        if confirm:
                            self.transport.write(b"\r\n")
                            raw_buf += "\n"
                            time.sleep(0.15)
                            continue
                        else:
                            needs_confirm = True
                            break

                    # Check for returned CLI prompt (must appear after a newline following command echo)
                    if "\n" in cleaned and (
                        time.monotonic() - self.last_used_at > 0.08
                    ):
                        p, dt, vw = detect_prompt(cleaned)
                        if p is not None:
                            # Wait a tiny quiet window to ensure prompt isn't mid-output
                            quiet_chunk = self._drain(0.05)
                            if quiet_chunk:
                                raw_buf += quiet_chunk
                                continue
                            prompt, dtype, view = p, dt, vw
                            break
                else:
                    # If silent for >0.25s and we already have a prompt at tail, finish
                    if raw_buf and (time.monotonic() - last_data_at) > 0.25:
                        cleaned = clean_cli_text(raw_buf)
                        p, dt, vw = detect_prompt(cleaned)
                        if p is not None:
                            prompt, dtype, view = p, dt, vw
                            break
                    time.sleep(0.03)
            else:
                timed_out = True

            cleaned = clean_cli_text(raw_buf)
            if prompt is not None:
                self.prompt = prompt
                if dtype != "unknown":
                    self.device_type = dtype
                if view != "unknown":
                    self.view = view

            body = _strip_echo_and_prompt(cleaned, command)
            errors = [m.group(0).strip() for m in COMWARE_ERROR_RE.finditer(body)]
            ok = (not timed_out) and (not errors) and (not needs_confirm)
            self.last_used_at = time.monotonic()

            return CommandResult(
                command=command,
                output=body,
                prompt=self.prompt,
                view=self.view,
                ok=ok,
                errors=errors,
                needs_confirmation=needs_confirm,
                timed_out=timed_out,
            )

    def ensure_user_view(self) -> None:
        if self.device_type == "comware" and self.view != "user":
            self.send_command("return", timeout=5.0)

    def ensure_system_view(self) -> CommandResult | None:
        if self.device_type == "comware" and self.view != "system":
            return self.send_command("system-view", timeout=5.0)
        return None

    def send_break(self, kind: str = "ctrl_c", timeout: float = 4.0) -> dict[str, Any]:
        """Send an interrupt signal (Ctrl+C / Ctrl+Z / Enter) to recover a stuck CLI session."""
        with self._lock:
            if not self.transport.is_connected():
                raise TransportError(f"Session '{self.alias}' is disconnected.")
            seq_map = {
                "ctrl_c": b"\x03\r\n",
                "ctrl_z": b"\x1a\r\n",
                "ctrl_d": b"\x04\r\n",
                "enter": b"\r\n",
            }
            payload = seq_map.get(kind.strip().lower(), b"\x03\r\n")
            self.transport.write(payload)
            cleaned, prompt, dtype, view = self._wait_for_login_or_prompt(
                initial="", timeout=timeout
            )
            if prompt is not None:
                self.prompt = prompt
                if dtype != "unknown":
                    self.device_type = dtype
                if view != "unknown":
                    self.view = view
            self.last_used_at = time.monotonic()
            return {
                "alias": self.alias,
                "signal": kind,
                "prompt": self.prompt,
                "view": self.view,
                "output": cleaned[-500:],
            }

    def close(self) -> None:
        with self._lock:
            self.transport.close()

    def is_connected(self) -> bool:
        return self.transport.is_connected()

    def info(self) -> dict[str, Any]:
        now = time.monotonic()
        return {
            "alias": self.alias,
            "transport": self.transport.transport_name,
            "target": self.target_desc,
            "connected": self.is_connected(),
            "device_type": self.device_type,
            "view": self.view,
            "prompt": self.prompt,
            "idle_seconds": round(max(0.0, now - self.last_used_at), 1),
        }


PIPE_PREFIX = "\\\\.\\pipe\\"


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class SessionManager:
    """Manages active HCL device sessions with auto-resolution & idle pipe cleanup."""

    def __init__(self, idle_timeout_seconds: float = 300.0) -> None:
        self._sessions: dict[str, CLISession] = {}
        self._sysname_to_device: dict[str, str] = {}
        self._lock = threading.RLock()
        self.idle_timeout_seconds = idle_timeout_seconds

    def cleanup_idle(self) -> list[str]:
        """Release idle sessions (especially Named Pipes) past idle_timeout_seconds."""
        closed: list[str] = []
        now = time.monotonic()
        with self._lock:
            for key, sess in list(self._sessions.items()):
                if not sess.is_connected() or (
                    self.idle_timeout_seconds > 0
                    and (now - sess.last_used_at) > self.idle_timeout_seconds
                ):
                    sess.close()
                    del self._sessions[key]
                    closed.append(key)
        return closed

    def list_sessions(self) -> list[dict[str, Any]]:
        self.cleanup_idle()
        with self._lock:
            seen: set[int] = set()
            result: list[dict[str, Any]] = []
            for s in self._sessions.values():
                if id(s) not in seen:
                    seen.add(id(s))
                    info = s.info()
                    sysname = extract_sysname(s.prompt)
                    if sysname:
                        info["sysname"] = sysname
                    result.append(info)
            return result

    def known_aliases(self) -> dict[str, str]:
        with self._lock:
            return dict(self._sysname_to_device)

    def get_session(self, device: str) -> CLISession | None:
        self.cleanup_idle()
        key = device.strip().lower()
        with self._lock:
            sess = self._sessions.get(key)
            if sess and sess.is_connected():
                return sess
            return None

    def _resolve_device(
        self,
        device: str,
        transport: str,
        port: int | None,
        username: str,
        password: str,
        timeout: float,
    ) -> tuple[str, BaseTransport, str]:
        dev_str = device.strip()
        mode = transport.strip().lower()

        # Explicit Windows Named Pipe path
        if dev_str.lower().startswith(PIPE_PREFIX) or mode == "pipe":
            pipe_path = dev_str
            if not pipe_path.lower().startswith(PIPE_PREFIX):
                matched = self._find_vm_by_name(dev_str)
                if matched and matched.console.transport == "pipe":
                    pipe_path = matched.console.target
                    alias = matched.device_name
                else:
                    pipe_path = PIPE_PREFIX + dev_str
                    alias = dev_str
            else:
                alias = dev_str.rsplit("\\", 1)[-1]
            return alias, NamedPipeTransport(pipe_path, timeout=timeout), pipe_path

        # Explicit SSH
        if mode == "ssh":
            host, p = self._split_host_port(dev_str, port or 22)
            return (
                dev_str,
                SshTransport(host, p, username=username, password=password, timeout=timeout),
                f"ssh://{host}:{p}",
            )

        # Explicit Telnet or raw TCP
        if mode in ("telnet", "tcp"):
            host, p = self._split_host_port(dev_str, port or 23)
            raw = mode == "tcp"
            return (
                dev_str,
                TelnetTransport(host, p, timeout=timeout, raw_tcp=raw),
                f"{mode}://{host}:{p}",
            )

        # AUTO mode:
        # 1) Check host:port syntax or IP address
        if ":" in dev_str and not dev_str.startswith("\\\\"):
            host, p = self._split_host_port(dev_str, port or 23)
            if _looks_like_ip(host) or host.lower() == "localhost":
                return (
                    dev_str,
                    TelnetTransport(host, p, timeout=timeout, raw_tcp=False),
                    f"telnet://{host}:{p}",
                )
        if _looks_like_ip(dev_str):
            if username and port == 22:
                return (
                    dev_str,
                    SshTransport(dev_str, 22, username=username, password=password, timeout=timeout),
                    f"ssh://{dev_str}:22",
                )
            p = port or 23
            return (
                dev_str,
                TelnetTransport(dev_str, p, timeout=timeout, raw_tcp=False),
                f"telnet://{dev_str}:{p}",
            )

        # 2) Look up running VirtualBox / HCL VM by friendly name, cached sysname alias, VM name, or UUID
        lookup_name = self._sysname_to_device.get(dev_str.lower(), dev_str)
        matched = self._find_vm_by_name(lookup_name)
        if matched is not None:
            ep = matched.console
            if ep.transport == "telnet":
                host, p = self._split_host_port(ep.target, 30001)
                return (
                    matched.device_name,
                    TelnetTransport(host, p, timeout=timeout, raw_tcp=False),
                    f"telnet://{host}:{p}",
                )
            if ep.transport == "pipe":
                return (
                    matched.device_name,
                    NamedPipeTransport(ep.target, timeout=timeout),
                    ep.target,
                )
            if ep.transport == "tcp":
                host, p = self._split_host_port(ep.target, 2000)
                return (
                    matched.device_name,
                    TelnetTransport(host, p, timeout=timeout, raw_tcp=True),
                    f"tcp://{host}:{p}",
                )
            raise TransportError(
                f"VM '{matched.device_name}' ({matched.vm_name}) is running, "
                "but has no active serial console pipe/TCP port configured."
            )

        raise TransportError(
            f"Could not resolve device '{device}'. No running HCL/VirtualBox VM matched "
            "and it is not a Named Pipe or IP address. Run hcl_discover_devices first."
        )

    @staticmethod
    def _split_host_port(spec: str, default_port: int) -> tuple[str, int]:
        if ":" in spec:
            h, p = spec.rsplit(":", 1)
            try:
                return h.strip(), int(p.strip())
            except ValueError:
                pass
        return spec.strip(), default_port

    @staticmethod
    def _find_vm_by_name(query: str) -> DiscoveredDevice | None:
        q = query.strip().lower()
        try:
            vms = discover_vms(include_stopped=False)
        except Exception:
            return None
        for vm in vms:
            if q in (
                vm.device_name.lower(),
                vm.vm_name.lower(),
                vm.uuid.lower(),
                vm.console.target.lower(),
            ):
                return vm
        # Substring fallback if unique
        partial = [
            vm
            for vm in vms
            if q in vm.device_name.lower() or q in vm.vm_name.lower()
        ]
        if len(partial) == 1:
            return partial[0]
        return None

    def connect(
        self,
        device: str,
        transport: str = "auto",
        port: int | None = None,
        username: str = "",
        password: str = "",
        timeout: float = 10.0,
        disable_paging: bool = True,
    ) -> dict[str, Any]:
        self.cleanup_idle()
        key = device.strip().lower()
        with self._lock:
            existing = self._sessions.get(key)
            if existing and existing.is_connected():
                info = existing.info()
                info["reused"] = True
                return info

        alias, tr, target_desc = self._resolve_device(
            device=device,
            transport=transport,
            port=port,
            username=username,
            password=password,
            timeout=timeout,
        )

        # Also check if already connected under resolved alias
        alias_key = alias.lower()
        with self._lock:
            existing = self._sessions.get(alias_key)
            if existing and existing.is_connected():
                info = existing.info()
                info["reused"] = True
                return info

        session = CLISession(
            alias=alias,
            transport=tr,
            target_desc=target_desc,
            username=username,
            password=password,
        )
        info = session.connect(timeout=timeout, disable_paging=disable_paging)
        sysname = extract_sysname(session.prompt)
        with self._lock:
            self._sessions[alias_key] = session
            if key != alias_key:
                self._sessions[key] = session
            if sysname:
                self._sysname_to_device[sysname.lower()] = alias
                self._sessions[sysname.lower()] = session
                info["sysname"] = sysname
        info["reused"] = False
        return info

    def get_or_connect(
        self,
        device: str,
        transport: str = "auto",
        port: int | None = None,
        username: str = "",
        password: str = "",
        timeout: float = 10.0,
    ) -> CLISession:
        sess = self.get_session(device)
        if sess is not None:
            return sess
        self.connect(
            device=device,
            transport=transport,
            port=port,
            username=username,
            password=password,
            timeout=timeout,
        )
        sess = self.get_session(device)
        if sess is None:
            raise TransportError(f"Failed to establish session for '{device}'.")
        return sess

    def disconnect(self, device: str | None = None, disconnect_all: bool = False) -> list[str]:
        closed: list[str] = []
        with self._lock:
            if disconnect_all or not device:
                seen_ids: set[int] = set()
                for key, sess in list(self._sessions.items()):
                    if id(sess) not in seen_ids:
                        sess.close()
                        seen_ids.add(id(sess))
                        closed.append(sess.alias)
                self._sessions.clear()
                return closed

            key = device.strip().lower()
            target_sess = self._sessions.get(key)
            if target_sess is None:
                # Try matching by alias
                for sess in self._sessions.values():
                    if sess.alias.lower() == key:
                        target_sess = sess
                        break
            if target_sess is not None:
                target_sess.close()
                closed.append(target_sess.alias)
                for k in [k for k, v in self._sessions.items() if v is target_sess]:
                    del self._sessions[k]
        return closed
