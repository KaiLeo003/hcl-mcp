"""H3C Comware V7/V9 & HCL VPCS CLI session driver and session pool."""

from __future__ import annotations

import codecs
import ipaddress
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .discovery import DiscoveredDevice, discover_vms, invalidate_vm_cache
from .logging_utils import get_logger
from .transports import (
    BaseTransport,
    NamedPipeTransport,
    SshTransport,
    TelnetTransport,
    TransportError,
)

logger = get_logger(__name__)

DEFAULT_MAX_OUTPUT_CHARS = 2_000_000
_TAIL_WINDOW_CHARS = 2048
_TAIL_COMPACT_THRESHOLD = 4096


ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
MORE_PROMPT_RE = re.compile(r"-{2,}\s*More\s*-{2,}|--\s*More\s*--", re.IGNORECASE)

# Comware prompts anchored to full line to avoid false matches on data lines ending with [Up] / [Full] / <none>
COMWARE_USER_PROMPT_RE = re.compile(r"^\s*<([A-Za-z0-9_.\-/]{1,64})>\s*$")
COMWARE_SYS_PROMPT_RE = re.compile(r"^\s*\[(~?[A-Za-z0-9_.\-/]{1,64})\]\s*$")
# HCL VPCS / PC prompt: VPCS>, PC1>, PC_7>
VPCS_PROMPT_RE = re.compile(r"^\s*(?:VPCS(?:\[\d+\])?|PC[A-Za-z0-9_\-]*)\s*>\s*$")

# Known Comware V7/V9 subview suffixes appended after `<sysname>-` in `[sysname-<subview>]`
COMWARE_SUBVIEW_SUFFIX_RE = re.compile(
    r"-(?:"
    r"GigabitEthernet|Ten-GigabitEthernet|FortyGigE|HundredGigE|Twenty-FiveGigE|"
    r"M-GigabitEthernet|Ethernet|Bridge-Aggregation|Route-Aggregation|"
    r"LoopBack|NULL|Serial|Tunnel|Vlan-interface|Dialer|Virtual-Template|"
    r"Aux|line-|vty|console|ui-|ospf|ospfv3|bgp|isis|rip|ripng|mpls|ldp|"
    r"acl|vlan|wlan|pki|ike|ipsec|local-user|isp|domain|radius|hwtacacs|"
    r"policy|traffic|qos|dhcp|nat|security-zone|object-group|l2vpn|vsi|evpn|"
    r"m-lag|irf|stp|lldp|snmp|ssh|telnet|crypto|track|nqa|bfd|vrrp|probe|"
    r"job|scheduler|user-role|rb|vpn-instance|address-group|server-group|"
    r"zone-pair|session|netconf|telemetry|smartmc|grpc|sflow|netstream|"
    r"mirroring-group|service-template|ap|ft|ft-group"
    r").*$",
    re.IGNORECASE,
)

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
    r"(?:"
    r"^\s*%\s+(?:Unrecognized|Wrong|Incomplete|Ambiguous|Too many|Invalid|Error|Failed).*$|"
    r"^\s*Error\s*:.*$|"
    r"^\s*The\s+(?:IP\s+address|specified|interface|VLAN|VPN|ACL|route|address|configuration|"
    r"user|name|group|instance|tunnel|policy|rule|port)\b.*?"
    r"(?:conflicts?|does not exist|doesn't exist|already exists|is invalid|cannot|failed|"
    r"not found|in use|occupied|out of range).*$|"
    r"^\s*VLAN\s+\d+\s+does\s+not\s+exist\.?\s*$|"
    r"^\s*(?:Operation|Configuration|Command|Execution)\s+failed\b.*$|"
    r"^\s*Permission\s+denied\.?\s*$|"
    r"^\s*Cannot\s+(?:create|delete|add|remove|modify|configure|bind|unbind|apply|set|"
    r"change|enable|disable|assign)\b.*$|"
    r"^\s*Conflict\s+with\b.*$"
    r")",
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


def clean_cli_text(raw: str, strip_more: bool = True) -> str:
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
    if strip_more:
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
    if COMWARE_USER_PROMPT_RE.match(last_line):
        return last_line, "comware", "user"
    if COMWARE_SYS_PROMPT_RE.match(last_line):
        return last_line, "comware", "system"
    if VPCS_PROMPT_RE.match(last_line):
        return last_line, "vpcs", "user"
    return None, "unknown", "unknown"


def extract_sysname(prompt: str | None, known_sysname: str | None = None) -> str | None:
    """Extract Comware sysname safely, preserving hyphenated names like `MSR36-20_1` or `BJ-Core-R1`."""
    if not prompt:
        return None
    stripped = prompt.strip()
    m1 = COMWARE_USER_PROMPT_RE.match(stripped)
    if m1:
        return m1.group(1)
    m2 = COMWARE_SYS_PROMPT_RE.match(stripped)
    if m2:
        inner = m2.group(1).lstrip("~")
        if known_sysname:
            if inner == known_sysname or inner.startswith(known_sysname + "-"):
                return known_sysname
        stripped_sub = COMWARE_SUBVIEW_SUFFIX_RE.sub("", inner)
        if stripped_sub:
            return stripped_sub
        return inner
    return None


def is_comware_subview(prompt: str | None, known_sysname: str | None = None) -> bool:
    """Return True if a Comware system-view prompt is inside a subview (e.g. `[R1-GigabitEthernet0/0]`)."""
    if not prompt:
        return False
    m2 = COMWARE_SYS_PROMPT_RE.match(prompt.strip())
    if not m2:
        return False
    inner = m2.group(1).lstrip("~")
    if known_sysname:
        if inner == known_sysname:
            return False
        if inner.startswith(known_sysname + "-"):
            return True
    return bool(COMWARE_SUBVIEW_SUFFIX_RE.search(inner))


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
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "command": self.command,
            "ok": self.ok,
            "view": self.view,
            "prompt": self.prompt,
            "errors": self.errors,
            "needs_confirmation": self.needs_confirmation,
            "timed_out": self.timed_out,
            "output": self.output,
        }
        if self.truncated:
            d["truncated"] = True
        return d


class CLISession:
    """Interactive CLI session over any BaseTransport for Comware / VPCS devices."""

    def __init__(
        self,
        alias: str,
        transport: BaseTransport,
        target_desc: str,
        username: str = "",
        password: str = "",
        vm_uuid: str | None = None,
    ) -> None:
        self.alias = alias
        self.transport = transport
        self.target_desc = target_desc
        self.username = username
        self.password = password
        self.vm_uuid = vm_uuid
        self.device_type: str = "unknown"
        self.view: str = "unknown"
        self.prompt: str | None = None
        self.known_sysname: str | None = None
        self.paging_disabled: bool = False
        self.connected_at: float = 0.0
        self.last_used_at: float = 0.0
        self._lock = threading.RLock()

    def _update_prompt_state(self, prompt: str | None, dtype: str, view: str) -> None:
        if prompt is None:
            return
        self.prompt = prompt
        if dtype != "unknown":
            self.device_type = dtype
        if view != "unknown":
            self.view = view
        m_user = COMWARE_USER_PROMPT_RE.match(prompt.strip())
        if m_user:
            self.known_sysname = m_user.group(1)
        elif view == "system":
            m_sys = COMWARE_SYS_PROMPT_RE.match(prompt.strip())
            if m_sys:
                inner = m_sys.group(1).lstrip("~")
                if not is_comware_subview(prompt, self.known_sysname):
                    self.known_sysname = inner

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

            self._update_prompt_state(prompt, dtype, view)
            if prompt is None:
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

    def _drain_bytes(self, duration: float = 0.2) -> bytes:
        end = time.monotonic() + duration
        chunks: list[bytes] = []
        while True:
            data = self.transport.read_available()
            if data:
                chunks.append(data)
                if time.monotonic() >= end:
                    break
            else:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    break
                self.transport.wait_readable(min(remaining, 0.02))
        return b"".join(chunks)

    def _drain(self, duration: float = 0.2) -> str:
        return self._drain_bytes(duration).decode("utf-8", errors="replace")

    def _drain_stale(self) -> None:
        """Quickly flush any buffered asynchronous syslog without an unconditional long sleep."""
        saw_data = False
        for _ in range(32):
            data = self.transport.read_available()
            if data:
                saw_data = True
            else:
                break
        if saw_data:
            # Give a tiny grace window if an async syslog burst was mid-flight
            self.transport.wait_readable(0.015)
            for _ in range(16):
                if not self.transport.read_available():
                    break

    def _wait_for_login_or_prompt(
        self, initial: str, timeout: float
    ) -> tuple[str, str | None, str, str]:
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        chunks: list[str] = [initial] if initial else []
        tail_buf = initial[-_TAIL_WINDOW_CHARS:] if initial else ""
        deadline = time.monotonic() + timeout
        sent_enter_retry = False
        sent_user = False
        sent_pass = False
        start = time.monotonic()

        while time.monotonic() < deadline:
            data = self.transport.read_available()
            if data:
                piece = decoder.decode(data, final=False)
                if not piece:
                    continue
                chunks.append(piece)
                tail_buf += piece
                if len(tail_buf) > _TAIL_COMPACT_THRESHOLD:
                    tail_buf = tail_buf[-_TAIL_WINDOW_CHARS:]
                cleaned_tail = clean_cli_text(tail_buf)
                prompt, dtype, view = detect_prompt(cleaned_tail)
                if prompt is not None:
                    flushed = decoder.decode(b"", final=True)
                    if flushed:
                        chunks.append(flushed)
                    return clean_cli_text("".join(chunks)), prompt, dtype, view

                tail = cleaned_tail[-240:]
                if AUTO_CONFIG_RE.search(tail):
                    self.transport.write(b"\x03\r\n")
                    chunks.clear()
                    tail_buf = ""
                    time.sleep(0.5)
                    continue
                if PRESS_ENTER_RE.search(tail):
                    self.transport.write(b"\r\n")
                    chunks.clear()
                    tail_buf = ""
                    time.sleep(0.2)
                    continue
                if USERNAME_PROMPT_RE.search(tail) and self.username and not sent_user:
                    self.transport.write((self.username + "\r\n").encode("utf-8"))
                    sent_user = True
                    chunks.clear()
                    tail_buf = ""
                    time.sleep(0.2)
                    continue
                if PASSWORD_PROMPT_RE.search(tail) and self.password and not sent_pass:
                    self.transport.write((self.password + "\r\n").encode("utf-8"))
                    sent_pass = True
                    chunks.clear()
                    tail_buf = ""
                    time.sleep(0.2)
                    continue
            else:
                now = time.monotonic()
                if not sent_enter_retry and (now - start) > 1.5:
                    self.transport.write(b"\r\n")
                    sent_enter_retry = True
                remaining = deadline - now
                if remaining > 0:
                    self.transport.wait_readable(min(remaining, 0.03))

        flushed = decoder.decode(b"", final=True)
        if flushed:
            chunks.append(flushed)
        cleaned = clean_cli_text("".join(chunks))
        prompt, dtype, view = detect_prompt(cleaned[-_TAIL_WINDOW_CHARS:])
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
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
    ) -> CommandResult:
        with self._lock:
            if not self.transport.is_connected():
                raise TransportError(f"Session '{self.alias}' is disconnected.")
            self.last_used_at = time.monotonic()

            # Flush any stale asynchronous log/syslog noise before sending command
            self._drain_stale()

            payload = (command + "\r\n").encode("utf-8")
            self.transport.write(payload)

            decoder = codecs.getincrementaldecoder("utf-8")("replace")
            chunks: list[str] = []
            total_chars = 0
            truncated = False
            tail_buf = ""
            has_newline = False
            idle_checked = False

            deadline = time.monotonic() + timeout
            last_data_at = time.monotonic()
            pages = 0
            needs_confirm = False
            timed_out = False
            prompt: str | None = None
            dtype = self.device_type
            view = self.view

            def _append_text(piece: str) -> None:
                nonlocal total_chars, truncated, tail_buf, has_newline
                if not piece:
                    return
                if "\n" in piece or "\r" in piece:
                    has_newline = True
                if max_output_chars and max_output_chars > 0:
                    if not truncated:
                        remain = max_output_chars - total_chars
                        if len(piece) <= remain:
                            chunks.append(piece)
                            total_chars += len(piece)
                        else:
                            if remain > 0:
                                chunks.append(piece[:remain])
                                total_chars += remain
                            truncated = True
                else:
                    chunks.append(piece)
                    total_chars += len(piece)

                tail_buf += piece
                if len(tail_buf) > _TAIL_COMPACT_THRESHOLD:
                    tail_buf = tail_buf[-_TAIL_WINDOW_CHARS:]

            while time.monotonic() < deadline:
                chunk = self.transport.read_available()
                if chunk:
                    piece = decoder.decode(chunk, final=False)
                    if not piece:
                        continue
                    _append_text(piece)
                    last_data_at = time.monotonic()
                    self.last_used_at = last_data_at
                    idle_checked = False

                    cleaned_tail = clean_cli_text(tail_buf, strip_more=False)
                    tail = cleaned_tail[-250:]

                    # Handle ---- More ---- pagination
                    if MORE_PROMPT_RE.search(tail):
                        pages += 1
                        if pages <= max_pages:
                            self.transport.write(b" ")
                            tail_buf = MORE_PROMPT_RE.sub("", tail_buf)
                            time.sleep(0.04)
                            continue
                        else:
                            # Abort paging with 'q'
                            self.transport.write(b"q")
                            tail_buf = MORE_PROMPT_RE.sub("", tail_buf)
                            time.sleep(0.08)
                            continue

                    # Handle confirmation prompts [Y/N]
                    if CONFIRM_PROMPT_RE.search(tail):
                        if confirm:
                            self.transport.write(b"Y\r\n")
                            _append_text("\n")
                            time.sleep(0.12)
                            continue
                        else:
                            needs_confirm = True
                            break

                    # Handle save filename prompt
                    if FILENAME_PROMPT_RE.search(tail):
                        if confirm:
                            self.transport.write(b"\r\n")
                            _append_text("\n")
                            time.sleep(0.12)
                            continue
                        else:
                            needs_confirm = True
                            break

                    # Check for returned CLI prompt (must appear after a newline following command echo)
                    if has_newline:
                        p, dt, vw = detect_prompt(cleaned_tail)
                        if p is not None:
                            # Conservative quiet confirmation window to ensure prompt isn't mid-output
                            quiet_bytes = self._drain_bytes(0.035)
                            if quiet_bytes:
                                quiet_piece = decoder.decode(quiet_bytes, final=False)
                                _append_text(quiet_piece)
                                last_data_at = time.monotonic()
                                continue
                            prompt, dtype, view = p, dt, vw
                            break
                else:
                    now = time.monotonic()
                    # If silent for >0.25s and we haven't checked since last data, check once
                    if tail_buf and not idle_checked and (now - last_data_at) > 0.25:
                        idle_checked = True
                        cleaned_tail = clean_cli_text(tail_buf)
                        p, dt, vw = detect_prompt(cleaned_tail)
                        if p is not None:
                            prompt, dtype, view = p, dt, vw
                            break
                    remaining = deadline - now
                    if remaining > 0:
                        self.transport.wait_readable(min(remaining, 0.03))
            else:
                timed_out = True

            flushed = decoder.decode(b"", final=True)
            if flushed:
                _append_text(flushed)

            cleaned = clean_cli_text("".join(chunks))
            self._update_prompt_state(prompt, dtype, view)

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
                truncated=truncated,
            )

    def read_debug_stream(
        self,
        duration: float,
        max_chars: int = 512_000,
    ) -> tuple[str, bool]:
        """Thread-safely collect streaming console debugging output with a hard memory cap."""
        with self._lock:
            if not self.transport.is_connected():
                raise TransportError(f"Session '{self.alias}' is disconnected.")
            decoder = codecs.getincrementaldecoder("utf-8")("replace")
            chunks: list[str] = []
            total = 0
            truncated = False
            deadline = time.monotonic() + max(0.0, duration)

            while time.monotonic() < deadline:
                data = self.transport.read_available()
                if data:
                    self.last_used_at = time.monotonic()
                    piece = decoder.decode(data, final=False)
                    if not piece:
                        continue
                    if max_chars > 0:
                        if not truncated:
                            remain = max_chars - total
                            if len(piece) <= remain:
                                chunks.append(piece)
                                total += len(piece)
                            else:
                                if remain > 0:
                                    chunks.append(piece[:remain])
                                    total += remain
                                truncated = True
                    else:
                        chunks.append(piece)
                        total += len(piece)
                else:
                    remaining = deadline - time.monotonic()
                    if remaining > 0:
                        self.transport.wait_readable(min(remaining, 0.04))

            flushed = decoder.decode(b"", final=True)
            if flushed and (not max_chars or total < max_chars):
                chunks.append(flushed)
            self.last_used_at = time.monotonic()
            return "".join(chunks), truncated

    def abort_debugging(self, timeout: float = 6.0) -> bool:
        """Stop Comware console debugging reliably even under heavy packet-flood output."""
        with self._lock:
            if not self.transport.is_connected():
                return False
            try:
                # Immediately write undo commands without waiting for a quiet console window
                self.transport.write(b"\r\nundo debugging all\r\nundo terminal debugging\r\n")
                self._drain(0.25)
                r1 = self.send_command("undo debugging all", timeout=timeout)
                r2 = self.send_command("undo terminal debugging", timeout=timeout)
                return r1.ok and r2.ok
            except Exception:
                return False

    def ensure_user_view(self) -> None:
        if self.device_type == "comware" and self.view != "user":
            self.send_command("return", timeout=5.0)

    def ensure_system_view(self, top_level: bool = True) -> CommandResult | None:
        if self.device_type != "comware":
            return None
        if self.view != "system":
            return self.send_command("system-view", timeout=5.0)
        if top_level and is_comware_subview(self.prompt, self.known_sysname):
            logger.debug(
                "Session '%s' is in subview %s; returning to top-level system-view.",
                self.alias,
                self.prompt,
            )
            self.send_command("return", timeout=5.0)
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
            self._update_prompt_state(prompt, dtype, view)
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
    """Manages active HCL device sessions with auto-resolution & safe idle cleanup."""

    def __init__(self, idle_timeout_seconds: float = 300.0) -> None:
        self._sessions: dict[str, CLISession] = {}
        self._sysname_to_device: dict[str, str] = {}
        self._sysname_vm_uuid: dict[str, str] = {}
        self._lock = threading.RLock()
        self.idle_timeout_seconds = idle_timeout_seconds
        self._reaper_stop = threading.Event()
        self._reaper_thread: threading.Thread | None = None

    def _ensure_reaper_started(self) -> None:
        if self.idle_timeout_seconds <= 0:
            return
        with self._lock:
            if self._reaper_thread is not None and self._reaper_thread.is_alive():
                return
            self._reaper_stop.clear()
            interval = min(60.0, max(10.0, self.idle_timeout_seconds / 3.0))

            def _loop() -> None:
                while not self._reaper_stop.wait(interval):
                    try:
                        if self._sessions:
                            closed_keys = self.cleanup_idle()
                            if closed_keys:
                                logger.debug("Idle reaper released sessions: %s", closed_keys)
                    except Exception as exc:
                        logger.debug("Idle reaper error: %s", exc)

            t = threading.Thread(
                target=_loop,
                name="hcl-mcp-idle-reaper",
                daemon=True,
            )
            t.start()
            self._reaper_thread = t

    def shutdown(self) -> None:
        """Stop the idle reaper and close all active sessions."""
        self._reaper_stop.set()
        self.disconnect(disconnect_all=True)

    def cleanup_idle(self) -> list[str]:
        """Release idle sessions (especially Named Pipes) past idle_timeout_seconds.

        Skips any session currently holding its command lock so long-running commands
        or debug captures are never interrupted mid-flight.
        """
        closed: list[str] = []
        now = time.monotonic()
        with self._lock:
            dead_sessions: set[int] = set()
            checked: set[int] = set()
            for sess in list(self._sessions.values()):
                sid = id(sess)
                if sid in checked:
                    continue
                checked.add(sid)
                is_dead = not sess.is_connected()
                is_expired = (
                    self.idle_timeout_seconds > 0
                    and (now - sess.last_used_at) > self.idle_timeout_seconds
                )
                if not (is_dead or is_expired):
                    continue
                # Never interrupt an active command / debug capture
                if not is_dead and not sess._lock.acquire(blocking=False):
                    continue
                try:
                    if not is_dead:
                        # Re-check under session lock in case a command just finished
                        if (time.monotonic() - sess.last_used_at) <= self.idle_timeout_seconds:
                            continue
                    sess.close()
                    dead_sessions.add(sid)
                finally:
                    if not is_dead:
                        sess._lock.release()

            if dead_sessions:
                for key in [k for k, v in self._sessions.items() if id(v) in dead_sessions]:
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
                    sysname = extract_sysname(s.prompt, s.known_sysname)
                    if sysname:
                        info["sysname"] = sysname
                    result.append(info)
            return result

    def known_aliases(self) -> dict[str, str]:
        with self._lock:
            return dict(self._sysname_to_device)

    def update_session_sysname(self, sess: CLISession) -> None:
        """Refresh sysname alias mapping if a session's prompt changed (e.g. after `sysname`)."""
        sysname = extract_sysname(sess.prompt, sess.known_sysname)
        if not sysname:
            return
        sys_key = sysname.lower()
        with self._lock:
            self._sysname_to_device[sys_key] = sess.alias
            if sess.vm_uuid:
                self._sysname_vm_uuid[sys_key] = sess.vm_uuid
            if sess.is_connected():
                self._sessions[sys_key] = sess

    def get_session(self, device: str) -> CLISession | None:
        self.cleanup_idle()
        key = device.strip().lower()
        with self._lock:
            sess = self._sessions.get(key)
            if sess and sess.is_connected():
                return sess
            return None

    def _transport_from_vm(
        self,
        matched: DiscoveredDevice,
        timeout: float,
    ) -> tuple[str, BaseTransport, str, str]:
        ep = matched.console
        if ep.transport == "telnet":
            host, p = self._split_host_port(ep.target, 30001)
            return (
                matched.device_name,
                TelnetTransport(host, p, timeout=timeout, raw_tcp=False),
                f"telnet://{host}:{p}",
                matched.uuid,
            )
        if ep.transport == "pipe":
            return (
                matched.device_name,
                NamedPipeTransport(ep.target, timeout=timeout),
                ep.target,
                matched.uuid,
            )
        if ep.transport == "tcp":
            host, p = self._split_host_port(ep.target, 2000)
            return (
                matched.device_name,
                TelnetTransport(host, p, timeout=timeout, raw_tcp=True),
                f"tcp://{host}:{p}",
                matched.uuid,
            )
        raise TransportError(
            f"VM '{matched.device_name}' ({matched.vm_name}) is running, "
            "but has no active serial console pipe/TCP port configured."
        )

    def _resolve_device(
        self,
        device: str,
        transport: str,
        port: int | None,
        username: str,
        password: str,
        timeout: float,
        pre_resolved_vm: DiscoveredDevice | None = None,
    ) -> tuple[str, BaseTransport, str, str | None]:
        dev_str = device.strip()
        mode = transport.strip().lower()

        # Explicit Windows Named Pipe path
        if dev_str.lower().startswith(PIPE_PREFIX) or mode == "pipe":
            pipe_path = dev_str
            vm_uuid: str | None = None
            if not pipe_path.lower().startswith(PIPE_PREFIX):
                matched = pre_resolved_vm or self._find_vm_by_name(dev_str)
                if matched and matched.console.transport == "pipe":
                    pipe_path = matched.console.target
                    alias = matched.device_name
                    vm_uuid = matched.uuid
                else:
                    pipe_path = PIPE_PREFIX + dev_str
                    alias = dev_str
            else:
                alias = dev_str.rsplit("\\", 1)[-1]
            return alias, NamedPipeTransport(pipe_path, timeout=timeout), pipe_path, vm_uuid

        # Explicit SSH
        if mode == "ssh":
            host, p = self._split_host_port(dev_str, port or 22)
            return (
                dev_str,
                SshTransport(host, p, username=username, password=password, timeout=timeout),
                f"ssh://{host}:{p}",
                None,
            )

        # Explicit Telnet or raw TCP
        if mode in ("telnet", "tcp"):
            host, p = self._split_host_port(dev_str, port or 23)
            raw = mode == "tcp"
            return (
                dev_str,
                TelnetTransport(host, p, timeout=timeout, raw_tcp=raw),
                f"{mode}://{host}:{p}",
                None,
            )

        # AUTO mode:
        # 1) Fast path if caller already resolved the running VM (avoids redundant discover_vms)
        if pre_resolved_vm is not None:
            return self._transport_from_vm(pre_resolved_vm, timeout=timeout)

        # 2) Check host:port syntax or IP address
        if ":" in dev_str and not dev_str.startswith("\\\\"):
            host, p = self._split_host_port(dev_str, port or 23)
            if _looks_like_ip(host) or host.lower() == "localhost":
                return (
                    dev_str,
                    TelnetTransport(host, p, timeout=timeout, raw_tcp=False),
                    f"telnet://{host}:{p}",
                    None,
                )
        if _looks_like_ip(dev_str):
            if username and port == 22:
                return (
                    dev_str,
                    SshTransport(dev_str, 22, username=username, password=password, timeout=timeout),
                    f"ssh://{dev_str}:22",
                    None,
                )
            p = port or 23
            return (
                dev_str,
                TelnetTransport(dev_str, p, timeout=timeout, raw_tcp=False),
                f"telnet://{dev_str}:{p}",
                None,
            )

        # 3) Look up running VirtualBox / HCL VM by friendly name, validated sysname alias, VM name, or UUID
        dev_low = dev_str.lower()
        with self._lock:
            cached_alias = self._sysname_to_device.get(dev_low)
            cached_uuid = self._sysname_vm_uuid.get(dev_low)

        matched: DiscoveredDevice | None = None
        if cached_alias:
            if cached_uuid:
                # Verify the VM bound to this sysname is still running (prevents stale routing after topology switch)
                matched = self._find_vm_by_name(cached_uuid)
                if matched is None:
                    with self._lock:
                        self._sysname_to_device.pop(dev_low, None)
                        self._sysname_vm_uuid.pop(dev_low, None)
            else:
                matched = self._find_vm_by_name(cached_alias)

        if matched is None:
            matched = self._find_vm_by_name(dev_str)

        if matched is not None:
            return self._transport_from_vm(matched, timeout=timeout)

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
        pre_resolved_vm: DiscoveredDevice | None = None,
    ) -> dict[str, Any]:
        self.cleanup_idle()
        key = device.strip().lower()
        with self._lock:
            existing = self._sessions.get(key)
            if existing and existing.is_connected():
                info = existing.info()
                info["reused"] = True
                return info

        alias, tr, target_desc, vm_uuid = self._resolve_device(
            device=device,
            transport=transport,
            port=port,
            username=username,
            password=password,
            timeout=timeout,
            pre_resolved_vm=pre_resolved_vm,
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
            vm_uuid=vm_uuid,
        )
        try:
            info = session.connect(timeout=timeout, disable_paging=disable_paging)
        except Exception:
            session.close()
            if vm_uuid:
                invalidate_vm_cache()
            raise

        sysname = extract_sysname(session.prompt, session.known_sysname)
        with self._lock:
            # Double-check under lock to prevent leaking a duplicate session on concurrent connect()
            raced = self._sessions.get(alias_key) or self._sessions.get(key)
            if raced is not None and raced.is_connected():
                session.close()
                raced_info = raced.info()
                raced_info["reused"] = True
                return raced_info

            self._sessions[alias_key] = session
            if key != alias_key:
                self._sessions[key] = session
            if sysname:
                sys_low = sysname.lower()
                self._sysname_to_device[sys_low] = alias
                if vm_uuid:
                    self._sysname_vm_uuid[sys_low] = vm_uuid
                self._sessions[sys_low] = session
                info["sysname"] = sysname
        self._ensure_reaper_started()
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
        pre_resolved_vm: DiscoveredDevice | None = None,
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
            pre_resolved_vm=pre_resolved_vm,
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
