"""Offline unit & regression tests for h3c-hcl-mcp."""

from __future__ import annotations

import asyncio
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from hcl_mcp import capture, comware, discovery, logging_utils, server, topology_builder, transports


class FakeTransport(transports.BaseTransport):
    """Deterministic in-memory transport for testing CLISession without live VMs."""

    transport_name = "fake"

    def __init__(self, script: list[bytes] | None = None, delay_before_reply: float = 0.0) -> None:
        self._queue: list[bytes] = list(script or [])
        self._delay = delay_before_reply
        self._connected = False
        self._written: list[bytes] = []
        self._ready_to_emit = False
        self.closed_count = 0

    def connect(self) -> None:
        self._connected = True

    def read_available(self, max_bytes: int = 8192) -> bytes:
        if not self._connected:
            raise transports.TransportError("disconnected")
        if not self._ready_to_emit or not self._queue:
            return b""
        return self._queue.pop(0)

    def write(self, data: bytes) -> None:
        if not self._connected:
            raise transports.TransportError("disconnected")
        self._written.append(data)
        self._ready_to_emit = True
        if self._delay > 0:
            time.sleep(self._delay)

    def wait_readable(self, timeout: float = 0.03) -> bool:
        if self._ready_to_emit and self._queue:
            return True
        if timeout > 0:
            time.sleep(min(timeout, 0.005))
        return bool(self._ready_to_emit and self._queue)

    def close(self) -> None:
        if self._connected:
            self.closed_count += 1
        self._connected = False

    def is_connected(self) -> bool:
        return self._connected


class TestTransports(unittest.TestCase):
    def test_paramiko_not_eagerly_imported_in_fresh_process(self) -> None:
        code = (
            "import sys; import hcl_mcp.server; "
            "assert 'paramiko' not in sys.modules, 'paramiko should be lazy'; "
            "assert 'cryptography' not in sys.modules, 'cryptography should be lazy'; "
            "print('OK')"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.stdout.strip(), "OK")

    def test_telnet_filter_fast_path_and_fragmented_iac(self) -> None:
        tr = transports.TelnetTransport("127.0.0.1", 23, raw_tcp=False)
        sent_replies: list[bytes] = []

        class _MockSock:
            def send(self, mv: memoryview) -> int:
                sent_replies.append(bytes(mv))
                return len(mv)

        tr._sock = _MockSock()  # type: ignore[assignment]

        # Pure ASCII fast path
        plain = b"display ip interface brief\r\n<H3C>"
        self.assertEqual(tr._filter_telnet(plain), plain)
        self.assertEqual(sent_replies, [])

        # Fragmented IAC DO NAWS + IAC WILL ECHO + escaped 0xFF 0xFF + subnegotiation
        c1 = b"Hel" + bytes([transports.IAC, transports.DO])
        c2 = bytes([transports.OPT_NAWS, transports.IAC, transports.WILL, transports.OPT_ECHO]) + b"lo"
        c3 = bytes([transports.IAC, transports.IAC, transports.IAC, transports.SB, 24, 1, transports.IAC, transports.SE]) + b"!"
        out = tr._filter_telnet(c1) + tr._filter_telnet(c2) + tr._filter_telnet(c3)
        self.assertEqual(out, b"Hello\xff!")
        joined_reply = b"".join(sent_replies)
        self.assertIn(bytes([transports.IAC, transports.WILL, transports.OPT_NAWS]), joined_reply)
        self.assertIn(bytes([transports.IAC, transports.DO, transports.OPT_ECHO]), joined_reply)

    def test_telnet_nonblocking_write_retries_blocking_io(self) -> None:
        tr = transports.TelnetTransport("127.0.0.1", 23, raw_tcp=True)
        calls = {"n": 0}
        received = bytearray()

        class _FlakySock:
            def send(self, mv: memoryview) -> int:
                calls["n"] += 1
                if calls["n"] == 1:
                    raise BlockingIOError()
                chunk = bytes(mv[:3])
                received.extend(chunk)
                return len(chunk)

            def close(self) -> None:
                pass

        tr._sock = _FlakySock()  # type: ignore[assignment]
        with mock.patch("hcl_mcp.transports.select.select", return_value=([], [tr._sock], [])):
            tr.write(b"abcdef")
        self.assertEqual(bytes(received), b"abcdef")
        self.assertTrue(tr.is_connected())

    def test_ssh_legacy_algorithm_retry_and_paramiko5_guidance(self) -> None:
        # Case A: Paramiko with legacy SHA-1 support retries once with disabled_algorithms={}
        connect_calls: list[dict] = []

        class _FakeChannel:
            closed = False
            def settimeout(self, t: float) -> None: pass
            def close(self) -> None: self.closed = True

        class _FakeClient:
            def set_missing_host_key_policy(self, p) -> None: pass
            def connect(self, **kw) -> None:
                connect_calls.append(kw)
                if "disabled_algorithms" not in kw:
                    raise RuntimeError("Incompatible ssh peer (no acceptable host key)")
            def invoke_shell(self, **kw):
                return _FakeChannel()
            def close(self) -> None: pass

        fake_pm_legacy = mock.MagicMock()
        fake_pm_legacy.SSHClient.side_effect = _FakeClient
        fake_pm_legacy.Transport._kex_info = {"diffie-hellman-group14-sha1": object()}
        fake_pm_legacy.Transport._key_info = {"ssh-rsa": object()}

        tr1 = transports.SshTransport("10.0.0.1", 22, "admin", "pass")
        with mock.patch("hcl_mcp.transports._load_paramiko", return_value=fake_pm_legacy):
            tr1.connect()
        self.assertTrue(tr1.is_connected())
        self.assertEqual(len(connect_calls), 2)
        self.assertIn("disabled_algorithms", connect_calls[1])
        tr1.close()

        # Case B: Paramiko 5.x (no sha1 / ssh-rsa) raises clear actionable guidance
        fake_pm5 = mock.MagicMock()
        fake_pm5.__version__ = "5.1.0"
        fake_pm5.SSHClient.side_effect = _FakeClient
        fake_pm5.Transport._kex_info = {"curve25519-sha256@libssh.org": object()}
        fake_pm5.Transport._key_info = {"ssh-ed25519": object()}

        tr2 = transports.SshTransport("10.0.0.1", 22, "admin", "pass")
        with mock.patch("hcl_mcp.transports._load_paramiko", return_value=fake_pm5):
            with self.assertRaisesRegex(transports.TransportError, "paramiko<4"):
                tr2.connect()


class TestComware(unittest.TestCase):
    def test_clean_cli_text_and_detect_prompt_with_syslog(self) -> None:
        raw = "\x1b[32mhello\x1b[0mX\x08!\r\n---- More ----\r\n<R1>\r\n%Dec 21 12:00:00:123 2026 R1 PING/6/PING_STATISTICS: done\r\n"
        cleaned = comware.clean_cli_text(raw)
        self.assertIn("hello!", cleaned)
        self.assertNotIn("More", cleaned)
        prompt, dtype, view = comware.detect_prompt(cleaned)
        self.assertEqual((prompt, dtype, view), ("<R1>", "comware", "user"))

    def test_send_command_incremental_utf8_split_across_chunks(self) -> None:
        chinese = "核心路由器-接口描述".encode("utf-8")
        # Split deliberately inside multi-byte UTF-8 sequence
        part1 = b"display test\r\n" + chinese[:4]
        part2 = chinese[4:10]
        part3 = chinese[10:] + b"\r\n<R1>"
        tr = FakeTransport([part1, part2, part3])
        tr.connect()
        sess = comware.CLISession("R1", tr, "fake")
        res = sess.send_command("display test", timeout=5.0)
        self.assertTrue(res.ok)
        self.assertEqual(res.output.strip(), "核心路由器-接口描述")
        self.assertNotIn("\ufffd", res.output)

    def test_send_command_pagination_and_confirmation(self) -> None:
        class _InteractiveTransport(FakeTransport):
            def write(self, data: bytes) -> None:
                super().write(data)
                if data == b"display all\r\n":
                    self._queue.append(b"display all\r\nline1\r\n---- More ----")
                elif data == b" ":
                    self._queue.append(b"\r\nline2\r\nContinue? [Y/N]:")
                elif data == b"Y\r\n":
                    self._queue.append(b"\r\ndone\r\n<R1>")

        tr = _InteractiveTransport()
        tr.connect()
        sess = comware.CLISession("R1", tr, "fake")
        res = sess.send_command("display all", timeout=5.0, confirm=True)
        self.assertTrue(res.ok)
        self.assertIn("line1", res.output)
        self.assertIn("line2", res.output)
        self.assertIn("done", res.output)
        self.assertEqual(res.prompt, "<R1>")

    def test_send_command_output_truncation_keeps_prompt_sync(self) -> None:
        payload = b"display big\r\n" + (b"0123456789\r\n" * 200) + b"<R1>"
        chunks = [payload[i : i + 64] for i in range(0, len(payload), 64)]
        tr = FakeTransport(chunks)
        tr.connect()
        sess = comware.CLISession("R1", tr, "fake")
        res = sess.send_command("display big", timeout=5.0, max_output_chars=256)
        self.assertTrue(res.ok)
        self.assertTrue(res.truncated)
        self.assertFalse(res.timed_out)
        self.assertEqual(res.prompt, "<R1>")
        self.assertLessEqual(len(res.output), 256)
        self.assertTrue(res.to_dict().get("truncated"))

    def test_session_manager_concurrent_connect_closes_raced_duplicate(self) -> None:
        mgr = comware.SessionManager(idle_timeout_seconds=0)
        created_transports: list[FakeTransport] = []
        barrier = threading.Barrier(2)

        def _fake_resolve(*args, **kwargs):
            tr = FakeTransport([b"\r\n<R1>"])
            tr._ready_to_emit = True
            created_transports.append(tr)
            barrier.wait(timeout=3.0)
            return "MSR36-20_1", tr, "fake://1", "uuid-1"

        with mock.patch.object(mgr, "_resolve_device", side_effect=_fake_resolve):
            results: list[dict] = []
            errs: list[Exception] = []

            def _worker() -> None:
                try:
                    results.append(mgr.connect("MSR36-20_1", disable_paging=False))
                except Exception as exc:
                    errs.append(exc)

            t1 = threading.Thread(target=_worker)
            t2 = threading.Thread(target=_worker)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)

        self.assertEqual(errs, [])
        self.assertEqual(len(results), 2)
        self.assertEqual(len(created_transports), 2)
        # Exactly one transport must remain connected and the raced duplicate must be closed
        connected_count = sum(1 for t in created_transports if t.is_connected())
        closed_count = sum(t.closed_count for t in created_transports)
        self.assertEqual(connected_count, 1)
        self.assertEqual(closed_count, 1)
        mgr.shutdown()

    def test_sysname_alias_invalidates_after_topology_switch(self) -> None:
        mgr = comware.SessionManager(idle_timeout_seconds=0)
        mgr._sysname_to_device["r1"] = "MSR36-20_1"
        mgr._sysname_vm_uuid["r1"] = "uuid-old-topo"

        new_vm = discovery.DiscoveredDevice(
            vm_name="topo2-device1",
            uuid="uuid-new-topo",
            state="running",
            device_name="MSR36-20_1",
            console=discovery.ConsoleEndpoint("telnet", "127.0.0.1:30001"),
        )
        with mock.patch("hcl_mcp.comware.discover_vms", return_value=[new_vm]):
            # Because uuid-old-topo is no longer running, resolving "R1" must NOT route to topo2's MSR36-20_1
            with self.assertRaises(transports.TransportError):
                mgr._resolve_device("R1", "auto", None, "", "", 5.0)
        self.assertNotIn("r1", mgr.known_aliases())

    def test_idle_cleanup_skips_session_currently_executing_command(self) -> None:
        mgr = comware.SessionManager(idle_timeout_seconds=1.0)
        tr = FakeTransport()
        tr.connect()
        sess = comware.CLISession("R1", tr, "fake")
        sess.last_used_at = time.monotonic() - 10.0  # Expired
        mgr._sessions["r1"] = sess

        # Simulate another thread currently holding sess._lock
        locked_evt = threading.Event()
        release_evt = threading.Event()

        def _holder() -> None:
            with sess._lock:
                locked_evt.set()
                release_evt.wait(timeout=3.0)

        t = threading.Thread(target=_holder)
        t.start()
        locked_evt.wait(timeout=2.0)
        try:
            closed_while_busy = mgr.cleanup_idle()
            self.assertEqual(closed_while_busy, [])
            self.assertTrue(sess.is_connected())
        finally:
            release_evt.set()
            t.join(timeout=3.0)

        # Once command finishes and lock is released, expired session is cleaned up
        closed_after = mgr.cleanup_idle()
        self.assertEqual(closed_after, ["r1"])
        self.assertFalse(sess.is_connected())

    def test_debug_stream_cap_and_abort_debugging(self) -> None:
        class _FloodTransport(FakeTransport):
            def read_available(self, max_bytes: int = 8192) -> bytes:
                if not self._connected:
                    raise transports.TransportError("disconnected")
                if self._queue:
                    return self._queue.pop(0)
                return b""

        tr = _FloodTransport([b"DEBUG_LINE\r\n" * 50, b"DEBUG_LINE\r\n" * 50])
        tr.connect()
        sess = comware.CLISession("R1", tr, "fake")
        text, truncated = sess.read_debug_stream(duration=0.05, max_chars=120)
        self.assertTrue(truncated)
        self.assertLessEqual(len(text), 120)

        # abort_debugging writes immediate undo command bytes
        tr._queue = [b"undo debugging all\r\n<R1>", b"undo terminal debugging\r\n<R1>"]
        sess.abort_debugging(timeout=1.0)
        self.assertTrue(any(b"undo debugging all" in w for w in tr._written))

    def test_prompt_anchoring_does_not_false_match_data_lines(self) -> None:
        for line in (
            "GigabitEthernet0/0           UP    UP    10.0.0.1/24  [Up]",
            "1.1.1.1    1    Full/DR   35   10.0.0.2   GE0/0   [Full]",
            "NextHop: <none>",
            "VRF name: [public]",
        ):
            prompt, dtype, view = comware.detect_prompt(line)
            self.assertIsNone(prompt, f"Should not match data line as prompt: {line}")
            self.assertEqual((dtype, view), ("unknown", "unknown"))

    def test_extract_sysname_preserves_hyphens_and_detects_subviews(self) -> None:
        self.assertEqual(comware.extract_sysname("<MSR36-20_1>"), "MSR36-20_1")
        self.assertEqual(comware.extract_sysname("[MSR36-20_1]"), "MSR36-20_1")
        self.assertEqual(
            comware.extract_sysname("[MSR36-20_1-GigabitEthernet0/0]"),
            "MSR36-20_1",
        )
        self.assertEqual(
            comware.extract_sysname("[BJ-Core-R1-ospf-1]"),
            "BJ-Core-R1",
        )
        self.assertEqual(
            comware.extract_sysname("[~BJ-Core-R1-Vlan-interface10]", known_sysname="BJ-Core-R1"),
            "BJ-Core-R1",
        )
        self.assertFalse(comware.is_comware_subview("[MSR36-20_1]", known_sysname="MSR36-20_1"))
        self.assertTrue(
            comware.is_comware_subview("[MSR36-20_1-GigabitEthernet0/0]", known_sysname="MSR36-20_1")
        )

    def test_ensure_system_view_exits_leftover_subview(self) -> None:
        class _ViewTransport(FakeTransport):
            def write(self, data: bytes) -> None:
                super().write(data)
                if data == b"return\r\n":
                    self._queue.append(b"return\r\n<MSR36-20_1>")
                elif data == b"system-view\r\n":
                    self._queue.append(b"system-view\r\n[MSR36-20_1]")

        tr = _ViewTransport()
        tr.connect()
        sess = comware.CLISession("MSR36-20_1", tr, "fake")
        sess.device_type = "comware"
        sess.view = "system"
        sess.known_sysname = "MSR36-20_1"
        sess.prompt = "[MSR36-20_1-GigabitEthernet0/0]"

        sess.ensure_system_view(top_level=True)
        self.assertEqual(sess.prompt, "[MSR36-20_1]")
        self.assertEqual(tr._written, [b"return\r\n", b"system-view\r\n"])

    def test_comware_business_errors_detected_without_false_positives(self) -> None:
        real_errors = [
            "The IP address conflicts with another interface.",
            "VLAN 100 does not exist.",
            "Operation failed.",
            "Permission denied.",
            "Cannot create the specified interface.",
            "Conflict with existing static route.",
            "% Unrecognized command found at '^' position.",
        ]
        for msg in real_errors:
            self.assertIsNotNone(comware.COMWARE_ERROR_RE.search(msg), f"Missed error: {msg}")

        normal_outputs = [
            "0 input errors, 0 runts, 0 giants",
            "0 output errors, 0 collisions",
            "Total errors: 0",
            "Interface GigabitEthernet0/0 current state: UP",
        ]
        for ok_line in normal_outputs:
            self.assertIsNone(comware.COMWARE_ERROR_RE.search(ok_line), f"False positive: {ok_line}")


class TestCapture(unittest.TestCase):
    @staticmethod
    def _build_eth_ipv4_icmp(src_ip: bytes, dst_ip: bytes) -> bytes:
        return (
            b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
            + b"\x45\x00\x00\x24\x00\x01\x00\x00\x40\x01\x00\x00"
            + src_ip
            + dst_ip
            + b"\x08\x00\x00\x00\x00\x01\x00\x02"
            + b"ABCD1234"
        )

    @staticmethod
    def _build_hcl_keepalive() -> bytes:
        return b"\xff\xff\xff\xff\xff\xff\x00\x11\x22\x33\x44\x55\xb0\x03" + b"\x00" * 16

    @staticmethod
    def _build_hcl_ppp_ipv4_ospf() -> bytes:
        ospf = b"\x02\x01\x00\x18\x01\x01\x01\x01\x00\x00\x00\x00" + b"\x00" * 12
        ip = (
            b"\x45\x00"
            + struct.pack("!H", 20 + len(ospf))
            + b"\x00\x01\x00\x00\x01\x59\x00\x00"
            + b"\x0a\x00\x00\x01\xe0\x00\x00\x05"
            + ospf
        )
        return (
            b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xb0\x04"
            + b"\x00\x00\xff\x03\x00\x21"
            + ip
        )

    def test_parse_pcap_streaming_nanosecond_and_fast_classify_consistency(self) -> None:
        icmp = self._build_eth_ipv4_icmp(b"\x0a\x01\x01\x01", b"\x0a\x01\x01\x02")
        ka = self._build_hcl_keepalive()
        ospf = self._build_hcl_ppp_ipv4_ospf()

        with tempfile.TemporaryDirectory() as td:
            # Nanosecond little-endian PCAP
            p_ns = Path(td) / "ns.pcap"
            with p_ns.open("wb") as f:
                f.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
                # t=100.000000000s, t=100.500000000s, t=101.250000000s
                for sec, nsec, pkt in (
                    (100, 0, icmp),
                    (100, 200_000_000, ka),
                    (100, 500_000_000, ospf),
                    (101, 250_000_000, icmp),
                    (101, 750_000_000, ospf),
                ):
                    f.write(struct.pack("<IIII", sec, nsec, len(pkt), len(pkt)))
                    f.write(pkt)

            full = capture.parse_pcap_file(p_ns, max_packets=50)
            capped = capture.parse_pcap_file(p_ns, max_packets=2)

            self.assertEqual(full["total_raw_packets"], 5)
            self.assertEqual(full["matched_packets"], 4)  # 1 keepalive excluded
            self.assertEqual(full["packets"][1]["rel_time_s"], 0.5)
            self.assertEqual(full["packets"][2]["rel_time_s"], 1.25)
            self.assertEqual(full["protocol_summary"], {"ICMP": 2, "OSPF": 2})
            # Fast classifier after max_packets must produce identical summary & count
            self.assertEqual(capped["matched_packets"], full["matched_packets"])
            self.assertEqual(capped["protocol_summary"], full["protocol_summary"])
            self.assertEqual(len(capped["packets"]), 2)
            self.assertTrue(capped["truncated"])

    def test_parse_pcap_rejects_pcapng_and_bad_magic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_ng = Path(td) / "sample.pcapng"
            p_ng.write_bytes(struct.pack("<I", 0x0A0D0D0A) + b"\x00" * 32)
            with self.assertRaisesRegex(ValueError, "PCAPNG"):
                capture.parse_pcap_file(p_ng)

            p_bad = Path(td) / "bad.pcap"
            p_bad.write_bytes(b"NOT_A_PCAP_FILE_AT_ALL_1234567890")
            with self.assertRaisesRegex(ValueError, "Unrecognized"):
                capture.parse_pcap_file(p_bad)

    def test_decode_ipv4_rejects_invalid_ihl(self) -> None:
        bad_ip = b"\x40" + b"\x00" * 23  # version=4, ihl=0
        dec = capture._decode_ipv4(bad_ip)
        self.assertEqual(dec["protocol"], "IPv4-Malformed")

    def test_make_capture_filename_has_millisecond_precision(self) -> None:
        p = capture.make_capture_filename("R1", "GE_0/0", Path("."))
        # Format: YYYYMMDD_HHMMSS_mmm_R1_GE_0-0.pcap
        parts = p.stem.split("_")
        self.assertEqual(len(parts[2]), 3)
        self.assertTrue(parts[2].isdigit())

    def test_prune_old_captures_keeps_newest_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            files = []
            for i in range(5):
                f = d / f"cap_{i}.pcap"
                f.write_bytes(b"x")
                os.utime(f, (1700000000 + i * 10, 1700000000 + i * 10))
                files.append(f)
            removed = capture.prune_old_captures(d, max_files=2)
            self.assertEqual(len(removed), 3)
            remaining = sorted(p.name for p in d.glob("*.pcap"))
            self.assertEqual(remaining, ["cap_3.pcap", "cap_4.pcap"])


class TestTopologyBuilder(unittest.TestCase):
    def test_stream_update_preserves_untouched_binary_and_single_atomic_base_append(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_hcl = Path(td) / "lab.hcl"
            res = topology_builder.build_hcl_topology(
                project_name="LabTest",
                devices=[
                    {"name": "R1", "model": "MSR36-20"},
                    {"name": "R2", "model": "MSR36-20"},
                ],
                links=[["R1:g0/0", "R2:g0/0"]],
                configs={"R1": "sysname R1\ninterface g0/0\n ip address 10.0.0.1 24"},
                output_dir=str(out_hcl),
            )
            self.assertTrue(res["ok"])

            # Inject a large untouched binary member to ensure streaming rewrite preserves it byte-for-byte
            binary_blob = bytes(range(256)) * 1024  # 256 KB
            with zipfile.ZipFile(out_hcl, "a") as zf:
                zf.writestr("ConfigDisk/fake.bin", binary_blob)

            upd = topology_builder.update_hcl_topology(
                hcl_path=str(out_hcl),
                base_configs={"R1": "sysname R1\ninterface g0/0\n ip address 10.0.0.1 24"},
                configs={"R1": "ospf 1\n area 0\n  network 10.0.0.0 0.0.0.255"},
                config_mode="append",
            )
            self.assertTrue(upd["ok"])
            with zipfile.ZipFile(out_hcl, "r") as zf:
                self.assertEqual(zf.read("ConfigDisk/fake.bin"), binary_blob)
                r1_cfg = zf.read("DeviceConfig/R1.cfg").decode("utf-8")
                self.assertIn("ip address 10.0.0.1 24", r1_cfg)
                self.assertIn("ospf 1", r1_cfg)
                self.assertTrue(r1_cfg.strip().endswith("return"))

    def test_concurrent_update_hcl_no_lost_updates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_hcl = Path(td) / "concurrent.hcl"
            devs = [{"name": f"R{i}", "model": "MSR36-20"} for i in range(1, 7)]
            links = [[f"R{i}", f"R{i+1}"] for i in range(1, 6)]
            topology_builder.build_hcl_topology(
                project_name="ConcurrentLab",
                devices=devs,
                links=links,
                output_dir=str(out_hcl),
            )

            errs: list[Exception] = []

            def _update(idx: int) -> None:
                try:
                    topology_builder.update_hcl_topology(
                        hcl_path=str(out_hcl),
                        configs={f"R{idx}": f"sysname R{idx}\ninterface LoopBack0\n ip address 1.1.1.{idx} 32"},
                        config_mode="replace",
                    )
                except Exception as exc:
                    errs.append(exc)

            threads = [threading.Thread(target=_update, args=(i,)) for i in range(1, 7)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            self.assertEqual(errs, [])
            with zipfile.ZipFile(out_hcl, "r") as zf:
                for i in range(1, 7):
                    cfg = zf.read(f"DeviceConfig/R{i}.cfg").decode("utf-8")
                    self.assertIn(f"1.1.1.{i} 32", cfg)

    def test_make_bridge_mac_valid_above_255(self) -> None:
        mac = topology_builder._make_bridge_mac("biglab", 300)
        parts = mac.split("-")
        self.assertEqual(len(parts), 6)
        self.assertTrue(all(len(p) == 2 for p in parts))

    def test_remove_links_and_rewire_and_remove_devices_in_place(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_hcl = Path(td) / "lifecycle.hcl"
            topology_builder.build_hcl_topology(
                project_name="LifecycleLab",
                devices=[
                    {"name": "R1", "model": "MSR36-20"},
                    {"name": "R2", "model": "MSR36-20"},
                    {"name": "R3", "model": "MSR36-20"},
                ],
                links=[
                    ["R1:GE_0/0", "R2:GE_0/0"],
                    ["R2:GE_0/1", "R3:GE_0/0"],
                ],
                output_dir=str(out_hcl),
            )

            # 1) Remove R1<->R2 link and immediately reuse R1:GE_0/0 to connect to R3:GE_0/1 in ONE call
            upd1 = topology_builder.update_hcl_topology(
                hcl_path=str(out_hcl),
                remove_links=[["R1:g0/0", "R2:g0/0"]],
                add_links=[["R1:g0/0", "R3:g0/1"]],
            )
            self.assertEqual(len(upd1["removed_links"]), 1)
            self.assertEqual(len(upd1["added_links"]), 1)
            topo1 = discovery.parse_hcl_project(str(out_hcl))
            self.assertEqual(len(topo1.links), 2)
            r1 = next(d for d in topo1.devices if d.name == "R1")
            self.assertEqual(r1.links.get("GE_0/0"), "R3 GE_0/1")

            # 2) Remove device R2 completely: cleans .net block, peer links on R3, project.json, and R2.cfg
            upd2 = topology_builder.update_hcl_topology(
                hcl_path=str(out_hcl),
                remove_devices=["R2"],
            )
            self.assertEqual(upd2["removed_devices"], ["R2"])
            self.assertEqual(upd2["device_count"], 2)
            self.assertEqual(upd2["link_count"], 1)
            with zipfile.ZipFile(out_hcl, "r") as zf:
                names = zf.namelist()
                self.assertNotIn("DeviceConfig/R2.cfg", names)
                pj = zf.read("project.json").decode("utf-8")
                self.assertNotIn('"R2"', pj)
            topo2 = discovery.parse_hcl_project(str(out_hcl))
            self.assertEqual([d.name for d in topo2.devices], ["R1", "R3"])
            r3 = next(d for d in topo2.devices if d.name == "R3")
            self.assertNotIn("GE_0/0", r3.links)
            self.assertEqual(r3.links.get("GE_0/1"), "R1 GE_0/0")

    def test_diff_config_texts_unified_diff(self) -> None:
        left = "#\n sysname R1\n#\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 24\n#\nreturn\n"
        right = "#\n sysname R1\n#\ninterface GigabitEthernet0/0\n ip address 10.0.0.2 24\n#\nospf 1\n#\nreturn\n"
        diff = topology_builder.diff_config_texts(left, right, "saved.cfg", "live.cfg")
        self.assertTrue(diff["has_diff"])
        self.assertEqual(diff["removed_lines"], 1)
        self.assertEqual(diff["added_lines"], 3)
        self.assertIn("- ip address 10.0.0.1 24", diff["unified_diff"])
        self.assertIn("+ ip address 10.0.0.2 24", diff["unified_diff"])


class TestDiscovery(unittest.TestCase):
    def test_win32_process_lookup_fast_and_format(self) -> None:
        t0 = time.perf_counter()
        procs = discovery.get_running_hcl_processes()
        dt_ms = (time.perf_counter() - t0) * 1000
        self.assertIsInstance(procs, list)
        self.assertLess(dt_ms, 500.0)
        for item in procs:
            self.assertIn("ProcessName", item)
            self.assertIn("Id", item)
            self.assertFalse(str(item["ProcessName"]).lower().endswith(".exe"))

    def test_discover_vms_ttl_cache_and_serial_retry(self) -> None:
        discovery.invalidate_vm_cache()
        calls: list[list[str]] = []
        flaky_once = {"done": False}

        def _fake_vbox(args: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
            calls.append(list(args))
            if args == ["list", "runningvms"]:
                return 0, '"topo1-device1" {11111111-1111-1111-1111-111111111111}\n"topo1-device2" {22222222-2222-2222-2222-222222222222}\n', ""
            if args[0] == "showvminfo":
                uid = args[1]
                if uid.startswith("2222") and not flaky_once["done"]:
                    flaky_once["done"] = True
                    return 1, "", "VBoxSVC busy"
                return 0, f'VMState="running"\nuartmode1="server,\\\\.\\pipe\\topo1-device{uid[0]}"\n', ""
            return 1, "", "unexpected"

        with (
            mock.patch("hcl_mcp.discovery._run_vboxmanage", side_effect=_fake_vbox),
            mock.patch("hcl_mcp.discovery.detect_active_topo_paths", return_value={}),
            mock.patch("hcl_mcp.discovery.detect_hcl_telnet_ports", return_value={}),
        ):
            v1 = discovery.discover_vms(include_stopped=False)
            self.assertEqual(len(v1), 2)
            # Second VM recovered via serial retry
            self.assertEqual(v1[1].console.transport, "pipe")
            count_after_first = len(calls)

            # Cached second call must not spawn any VBoxManage subprocess
            v2 = discovery.discover_vms(include_stopped=False)
            self.assertEqual(len(v2), 2)
            self.assertEqual(len(calls), count_after_first)

            # force_refresh bypasses cache
            v3 = discovery.discover_vms(include_stopped=False, force_refresh=True)
            self.assertEqual(len(v3), 2)
            self.assertGreater(len(calls), count_after_first)
        discovery.invalidate_vm_cache()

    def test_list_hcl_projects_caches_zip_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hcl_file = Path(td) / "demo.hcl"
            topology_builder.build_hcl_topology(
                project_name="CachedDemo",
                devices=[{"name": "R1", "model": "MSR36-20"}],
                links=[],
                output_dir=str(hcl_file),
            )
            with mock.patch("hcl_mcp.discovery.find_hcl_projects_dir", return_value=Path(td)):
                first = discovery.list_hcl_projects()
                self.assertEqual(len(first), 1)
                self.assertEqual(first[0]["name"], "CachedDemo")
                # Second call with unchanged mtime/size must not open the zip again
                with mock.patch("hcl_mcp.discovery.zipfile.ZipFile", side_effect=AssertionError("should be cached")):
                    second = discovery.list_hcl_projects()
                self.assertEqual(second[0]["name"], "CachedDemo")

    def test_is_hcl_vm_distinguishes_hcl_vs_personal_vm(self) -> None:
        hcl_vm = discovery.DiscoveredDevice(
            vm_name="topo1-device1",
            uuid="u1",
            state="running",
            device_name="R1",
            device_id=1,
            topo_name="topo1",
            console=discovery.ConsoleEndpoint("telnet", "127.0.0.1:30001", "hcl_telnet_relay,30001"),
        )
        personal_vm = discovery.DiscoveredDevice(
            vm_name="Ubuntu-24.04-Desktop",
            uuid="u2",
            state="running",
            device_name="Ubuntu-24.04-Desktop",
            console=discovery.ConsoleEndpoint("none", ""),
        )
        self.assertTrue(discovery.is_hcl_vm(hcl_vm))
        self.assertFalse(discovery.is_hcl_vm(personal_vm))


class TestServerAndCli(unittest.TestCase):
    def test_batch_exec_calls_discover_vms_only_once_for_8_devices(self) -> None:
        vms = [
            discovery.DiscoveredDevice(
                vm_name=f"topo1-device{i}",
                uuid=f"00000000-0000-0000-0000-00000000000{i}",
                state="running",
                device_name=f"R{i}",
                console=discovery.ConsoleEndpoint("telnet", f"127.0.0.1:{30000 + i}"),
            )
            for i in range(1, 9)
        ]
        discover_calls = {"n": 0}
        passed_vms: list[discovery.DiscoveredDevice | None] = []

        def _fake_discover(**kwargs):
            discover_calls["n"] += 1
            return list(vms)

        def _fake_get_or_connect(device, **kwargs):
            passed_vms.append(kwargs.get("pre_resolved_vm"))
            tr = FakeTransport([b"display version\r\nH3C Comware\r\n<" + device.encode() + b">"])
            tr.connect()
            return comware.CLISession(device, tr, "fake")

        with (
            mock.patch("hcl_mcp.server.discover_vms", side_effect=_fake_discover),
            mock.patch.object(server._sessions, "get_or_connect", side_effect=_fake_get_or_connect),
            mock.patch.object(server._sessions, "disconnect"),
        ):
            res = server._hcl_batch_exec_sync(commands=["display version"], devices=None)

        self.assertTrue(res["ok"])
        self.assertEqual(res["device_count"], 8)
        self.assertEqual(discover_calls["n"], 1)
        self.assertEqual(len(passed_vms), 8)
        self.assertTrue(all(v is not None for v in passed_vms))

    def test_async_tool_does_not_block_event_loop(self) -> None:
        ticks = {"n": 0}

        def _slow_status():
            time.sleep(0.18)
            return {"ok": True}

        async def _run() -> dict:
            async def _ticker() -> None:
                for _ in range(5):
                    await asyncio.sleep(0.025)
                    ticks["n"] += 1

            t = asyncio.create_task(_ticker())
            res = await server.hcl_status()
            await t
            return res

        with mock.patch("hcl_mcp.server.get_hcl_status", side_effect=_slow_status):
            out = asyncio.run(_run())
        self.assertEqual(out, {"ok": True})
        self.assertGreaterEqual(ticks["n"], 4)

    def test_cli_newline_injection_rejected(self) -> None:
        with self.assertRaises(ValueError):
            server._hcl_ping_test_sync("R1", ["10.0.0.1\nreset saved-configuration"])
        with self.assertRaises(ValueError):
            server._hcl_get_config_sync("R1", section="ospf\r\nreboot")
        with self.assertRaises(ValueError):
            server._hcl_debug_capture_sync("R1", debug_commands="ip icmp\nquit")

    def test_configure_refuses_to_sync_truncated_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hcl_file = Path(td) / "safe.hcl"
            topology_builder.build_hcl_topology(
                project_name="SafeLab",
                devices=[{"name": "R1", "model": "MSR36-20"}],
                links=[],
                configs={"R1": "sysname R1\n# ORIGINAL_SAFE_CONFIG"},
                output_dir=str(hcl_file),
            )

            mock_sess = mock.MagicMock()
            mock_sess.alias = "R1"
            mock_sess.device_type = "comware"
            mock_sess.view = "user"
            mock_sess.prompt = "<R1>"

            def _send(cmd: str, **kwargs) -> comware.CommandResult:
                if cmd == "display current-configuration":
                    return comware.CommandResult(
                        command=cmd,
                        output="truncated partial cfg",
                        prompt="<R1>",
                        view="user",
                        ok=True,
                        truncated=True,
                    )
                return comware.CommandResult(command=cmd, output="", prompt="<R1>", view="user", ok=True)

            mock_sess.send_command.side_effect = _send

            with mock.patch.object(server._sessions, "get_or_connect", return_value=mock_sess):
                res = server._hcl_configure_sync(
                    device="R1",
                    commands=["interface LoopBack0"],
                    save=False,
                    sync_to_hcl=True,
                    hcl_path=str(hcl_file),
                )

            self.assertFalse(res["hcl_sync"]["synced"])
            self.assertIn("truncated", res["hcl_sync"]["error"].lower())
            # Verify original .hcl config was NOT corrupted
            with zipfile.ZipFile(hcl_file, "r") as zf:
                self.assertIn("ORIGINAL_SAFE_CONFIG", zf.read("DeviceConfig/R1.cfg").decode("utf-8"))

    def test_cli_version_does_not_import_mcp_or_paramiko(self) -> None:
        code = (
            "import sys; from hcl_mcp import cli; "
            "assert 'mcp' not in sys.modules; "
            "assert 'paramiko' not in sys.modules; "
            "print('CLEAN')"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.stdout.strip(), "CLEAN")

    def test_hcl_diff_config_offline_two_archives(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / "v1.hcl"
            b = Path(td) / "v2.hcl"
            topology_builder.build_hcl_topology(
                project_name="DiffV1",
                devices=[{"name": "R1", "model": "MSR36-20"}],
                links=[],
                configs={"R1": "sysname R1\ninterface g0/0\n ip address 10.0.0.1 24"},
                output_dir=str(a),
            )
            topology_builder.build_hcl_topology(
                project_name="DiffV2",
                devices=[{"name": "R1", "model": "MSR36-20"}],
                links=[],
                configs={"R1": "sysname R1\ninterface g0/0\n ip address 10.0.0.9 24"},
                output_dir=str(b),
            )
            diff = server._hcl_diff_config_sync(
                device="R1",
                hcl_path=str(a),
                compare_hcl_path=str(b),
            )
            self.assertTrue(diff["has_diff"])
            self.assertIn("- ip address 10.0.0.1 24", diff["unified_diff"])
            self.assertIn("+ ip address 10.0.0.9 24", diff["unified_diff"])

    def test_vm_control_hcl_only_scope_blocks_personal_vm(self) -> None:
        personal = discovery.DiscoveredDevice(
            vm_name="Win11-Work",
            uuid="u-win11",
            state="running",
            device_name="Win11-Work",
            console=discovery.ConsoleEndpoint("none", ""),
        )
        with (
            mock.patch.dict(os.environ, {"HCL_MCP_VM_SCOPE": "hcl_only"}),
            mock.patch("hcl_mcp.server.discover_vms", return_value=[personal]),
        ):
            with self.assertRaises(PermissionError):
                server._hcl_vm_control_sync("Win11-Work", "poweroff")

    def test_backup_dir_pruning_only_removes_oldest_timestamped_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ("20261201_100000", "20261202_100000", "20261203_100000", "20261204_100000", "manual_keep"):
                (root / name).mkdir()
            removed = server._prune_old_backup_dirs(root, retain=2)
            self.assertEqual(len(removed), 2)
            remaining = sorted(p.name for p in root.iterdir())
            self.assertEqual(remaining, ["20261203_100000", "20261204_100000", "manual_keep"])

    def test_bearer_auth_asgi_middleware(self) -> None:
        inner_called = {"n": 0}

        async def _inner(scope, receive, send):
            inner_called["n"] += 1
            if scope["type"] == "http":
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"ok"})

        app = server._BearerAuthASGIApp(_inner, api_key="secret123")

        async def _call(scope):
            events: list[dict] = []
            async def _receive():
                return {"type": "http.request", "body": b""}
            async def _send(ev):
                events.append(ev)
            await app(scope, _receive, _send)
            return events

        # 1) Missing header -> 401
        ev1 = asyncio.run(_call({"type": "http", "headers": []}))
        self.assertEqual(ev1[0]["status"], 401)
        self.assertEqual(inner_called["n"], 0)

        # 2) Wrong token -> 401
        ev2 = asyncio.run(_call({"type": "http", "headers": [(b"authorization", b"Bearer wrong")]}))
        self.assertEqual(ev2[0]["status"], 401)
        self.assertEqual(inner_called["n"], 0)

        # 3) Valid token -> 200
        ev3 = asyncio.run(_call({"type": "http", "headers": [(b"authorization", b"Bearer secret123")]}))
        self.assertEqual(ev3[0]["status"], 200)
        self.assertEqual(inner_called["n"], 1)

        # 4) Lifespan scope passes through untouched
        asyncio.run(_call({"type": "lifespan"}))
        self.assertEqual(inner_called["n"], 2)

    def test_tool_profile_core_removes_optional_tools(self) -> None:
        from mcp.server.fastmcp import FastMCP

        tmp = FastMCP("test-profile")
        for name in (
            "hcl_status",
            "hcl_exec",
            "hcl_configure",
            "hcl_capture_packets",
            "hcl_vm_control",
            "hcl_diff_config",
        ):
            def _make(n: str):
                async def _fn() -> str:
                    return n
                _fn.__name__ = n
                return _fn
            tmp.tool()(_make(name))

        removed = server.apply_tool_profile("core", target_mcp=tmp)
        self.assertEqual(set(removed), {"hcl_capture_packets", "hcl_vm_control", "hcl_diff_config"})
        remaining = {t.name for t in asyncio.run(tmp.list_tools())}
        self.assertEqual(remaining, {"hcl_status", "hcl_exec", "hcl_configure"})

    def test_logging_writes_only_to_stderr(self) -> None:
        code = (
            "import os; os.environ['HCL_MCP_LOG_LEVEL']='INFO'; "
            "from hcl_mcp.logging_utils import get_logger; "
            "get_logger('test').info('hello_stderr_only')"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.stdout, "")
        self.assertIn("hello_stderr_only", proc.stderr)


if __name__ == "__main__":
    unittest.main()
