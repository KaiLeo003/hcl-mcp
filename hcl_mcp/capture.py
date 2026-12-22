"""Live packet capture (VirtualBox nictrace) & pure-Python PCAP decoder for H3C Cloud Lab.

Supports standard Ethernet frames (IPv4, IPv6, ARP, 802.1Q VLAN, STP, LLDP) AND
HCL 5.x Simware Serial/PPP encapsulation (EtherType 0xB004 -> PPP LCP/IPCP/IPv4/OSPF/GRE/ICMP).
"""

from __future__ import annotations

import socket
import struct
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from .discovery import (
    DiscoveredDevice,
    _parse_machinereadable,
    _run_vboxmanage,
    detect_active_topo_paths,
    discover_vms,
    find_hcl_projects_dir,
    parse_hcl_project,
)
from .logging_utils import get_logger
from .topology_builder import DEVICE_CATALOG, normalize_hcl_port, resolve_device_template

logger = get_logger(__name__)


OSPF_TYPES = {
    1: "Hello",
    2: "DBD",
    3: "LSR",
    4: "LSU",
    5: "LSAck",
}

ICMP_TYPES = {
    0: "Echo-Reply",
    3: "Dest-Unreachable",
    5: "Redirect",
    8: "Echo-Request",
    11: "Time-Exceeded",
}

PPP_PROTOS = {
    0x0021: "IPv4",
    0x0057: "IPv6",
    0xC021: "PPP-LCP",
    0x8021: "PPP-IPCP",
    0xC023: "PPP-PAP",
    0xC223: "PPP-CHAP",
}

UDP_WELL_KNOWN = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    161: "SNMP",
    500: "IKE",
    520: "RIP",
    4500: "IKE-NAT-T",
    4789: "VXLAN",
}

TCP_WELL_KNOWN = {
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    179: "BGP",
    443: "HTTPS",
    830: "NETCONF",
}


def _fmt_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw[:6])


def _fmt_ip(raw: bytes) -> str:
    return socket.inet_ntoa(raw[:4])


def _decode_ipv4(ip_bytes: bytes, depth: int = 0) -> dict[str, Any]:
    if len(ip_bytes) < 20:
        return {"protocol": "IPv4-Truncated", "summary": f"len={len(ip_bytes)}"}
    ver_ihl = ip_bytes[0]
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or ihl > len(ip_bytes):
        return {
            "protocol": "IPv4-Malformed",
            "summary": f"invalid ihl={ihl} len={len(ip_bytes)}",
        }
    total_len = struct.unpack("!H", ip_bytes[2:4])[0]
    ttl = ip_bytes[8]
    proto = ip_bytes[9]
    src = _fmt_ip(ip_bytes[12:16])
    dst = _fmt_ip(ip_bytes[16:20])
    end_idx = total_len if ihl <= total_len <= len(ip_bytes) else len(ip_bytes)
    payload = ip_bytes[ihl:end_idx]

    info: dict[str, Any] = {
        "src": src,
        "dst": dst,
        "ttl": ttl,
        "ip_proto": proto,
    }

    if proto == 1 and len(payload) >= 4:  # ICMP
        itype, icode = payload[0], payload[1]
        tname = ICMP_TYPES.get(itype, f"Type-{itype}")
        extra = ""
        if itype in (0, 8) and len(payload) >= 8:
            ident, seq = struct.unpack("!HH", payload[4:8])
            extra = f" id={ident} seq={seq}"
        elif icode:
            extra = f" code={icode}"
        info["protocol"] = "ICMP"
        info["summary"] = f"ICMP {tname}{extra} ({src} -> {dst}, ttl={ttl})"
        return info

    if proto == 89 and len(payload) >= 24:  # OSPF
        ver = payload[0]
        otype = payload[1]
        rid = _fmt_ip(payload[4:8])
        area = _fmt_ip(payload[8:12])
        oname = OSPF_TYPES.get(otype, f"Type-{otype}")
        info["protocol"] = "OSPF"
        info["summary"] = (
            f"OSPFv{ver} {oname} router-id={rid} area={area} ({src} -> {dst})"
        )
        return info

    if proto == 47 and len(payload) >= 4:  # GRE
        flags_ver, gre_proto = struct.unpack("!HH", payload[:4])
        gre_hdr = 4
        if flags_ver & 0x8000:  # Checksum present
            gre_hdr += 4
        if flags_ver & 0x2000:  # Key present
            gre_hdr += 4
        if flags_ver & 0x1000:  # Sequence present
            gre_hdr += 4
        inner = payload[gre_hdr:]
        info["protocol"] = "GRE"
        if gre_proto == 0x0800 and len(inner) >= 20 and depth < 2:
            inner_dec = _decode_ipv4(inner, depth=depth + 1)
            info["inner"] = inner_dec
            info["summary"] = (
                f"GRE ({src} -> {dst}) encapsulating [{inner_dec.get('summary', 'IPv4')}]"
            )
        elif gre_proto == 0x0000:
            info["summary"] = f"GRE Keepalive ({src} -> {dst}, ttl={ttl})"
        else:
            info["summary"] = (
                f"GRE inner_proto=0x{gre_proto:04x} ({src} -> {dst}, ttl={ttl})"
            )
        return info

    if proto == 6 and len(payload) >= 20:  # TCP
        sport, dport = struct.unpack("!HH", payload[:4])
        flags = payload[13]
        flag_names = []
        for bit, fname in (
            (0x02, "SYN"),
            (0x10, "ACK"),
            (0x08, "PSH"),
            (0x01, "FIN"),
            (0x04, "RST"),
        ):
            if flags & bit:
                flag_names.append(fname)
        svc = TCP_WELL_KNOWN.get(dport) or TCP_WELL_KNOWN.get(sport)
        info["protocol"] = svc or "TCP"
        info["src_port"] = sport
        info["dst_port"] = dport
        fstr = ",".join(flag_names) or "NONE"
        info["summary"] = f"TCP [{fstr}] {src}:{sport} -> {dst}:{dport}"
        return info

    if proto == 17 and len(payload) >= 8:  # UDP
        sport, dport, ulen = struct.unpack("!HHH", payload[:6])
        svc = UDP_WELL_KNOWN.get(dport) or UDP_WELL_KNOWN.get(sport)
        info["protocol"] = svc or "UDP"
        info["src_port"] = sport
        info["dst_port"] = dport
        info["summary"] = f"{info['protocol']} {src}:{sport} -> {dst}:{dport} len={ulen}"
        return info

    info["protocol"] = f"IP-Proto-{proto}"
    info["summary"] = f"IPv4 proto={proto} {src} -> {dst} ttl={ttl} len={len(ip_bytes)}"
    return info


def _decode_frame(pkt: bytes) -> dict[str, Any] | None:
    if len(pkt) < 14:
        return None
    dst_mac = _fmt_mac(pkt[0:6])
    src_mac = _fmt_mac(pkt[6:12])
    eth_type = struct.unpack("!H", pkt[12:14])[0]
    offset = 14
    vlan_id: int | None = None

    # 802.1Q VLAN tag
    if eth_type == 0x8100 and len(pkt) >= 18:
        tci = struct.unpack("!H", pkt[14:16])[0]
        vlan_id = tci & 0x0FFF
        eth_type = struct.unpack("!H", pkt[16:18])[0]
        offset = 18

    base: dict[str, Any] = {
        "src_mac": src_mac,
        "dst_mac": dst_mac,
        "length": len(pkt),
    }
    if vlan_id is not None:
        base["vlan"] = vlan_id

    # HCL Simware link keepalive heartbeat (0xB003)
    if eth_type == 0xB003:
        base["protocol"] = "HCL-Keepalive"
        base["is_hcl_keepalive"] = True
        base["summary"] = f"HCL Simware link heartbeat ({src_mac})"
        return base

    # HCL Simware Serial / PPP frame (0xB004)
    if eth_type == 0xB004:
        body = pkt[offset:]
        # Layout: 2-byte Simware header + optional FF 03 HDLC + 2-byte PPP protocol
        ppp_off = 2
        if len(body) >= 6 and body[2:4] == b"\xff\x03":
            ppp_off = 4
        if len(body) >= ppp_off + 2:
            ppp_proto = struct.unpack("!H", body[ppp_off : ppp_off + 2])[0]
            ppp_payload = body[ppp_off + 2 :]
            if ppp_proto == 0x0021 and len(ppp_payload) >= 20:
                dec = _decode_ipv4(ppp_payload)
                base.update(dec)
                base["encap"] = "PPP"
                return base
            pname = PPP_PROTOS.get(ppp_proto, f"PPP-0x{ppp_proto:04x}")
            base["protocol"] = pname
            base["encap"] = "PPP"
            base["summary"] = f"{pname} control frame len={len(ppp_payload)}"
            return base
        base["protocol"] = "HCL-Serial"
        base["summary"] = f"HCL Serial frame len={len(pkt)}"
        return base

    # Standard IPv4
    if eth_type == 0x0800:
        dec = _decode_ipv4(pkt[offset:])
        base.update(dec)
        return base

    # ARP
    if eth_type == 0x0806 and len(pkt) >= offset + 28:
        arp = pkt[offset : offset + 28]
        op = struct.unpack("!H", arp[6:8])[0]
        sha = _fmt_mac(arp[8:14])
        spa = _fmt_ip(arp[14:18])
        tpa = _fmt_ip(arp[24:28])
        base["protocol"] = "ARP"
        base["src"] = spa
        base["dst"] = tpa
        if op == 1:
            base["summary"] = f"ARP Request: Who has {tpa}? Tell {spa} ({sha})"
        elif op == 2:
            base["summary"] = f"ARP Reply: {spa} is at {sha} (to {tpa})"
        else:
            base["summary"] = f"ARP op={op} {spa} -> {tpa}"
        return base

    # IPv6
    if eth_type == 0x86DD and len(pkt) >= offset + 40:
        ip6 = pkt[offset:]
        nh = ip6[6]
        src6 = socket.inet_ntop(socket.AF_INET6, ip6[8:24])
        dst6 = socket.inet_ntop(socket.AF_INET6, ip6[24:40])
        base["protocol"] = "ICMPv6" if nh == 58 else "IPv6"
        base["src"] = src6
        base["dst"] = dst6
        base["summary"] = f"{base['protocol']} {src6} -> {dst6} nh={nh}"
        return base

    # LLDP
    if eth_type == 0x88CC:
        base["protocol"] = "LLDP"
        base["summary"] = f"LLDP frame from {src_mac} len={len(pkt)}"
        return base

    # IEEE 802.3 LLC (STP BPDU etc.)
    if eth_type <= 1500 and len(pkt) >= offset + 3:
        dsap, ssap = pkt[offset], pkt[offset + 1]
        if dsap == 0x42 and ssap == 0x42:
            base["protocol"] = "STP"
            base["summary"] = f"STP/RSTP/MSTP BPDU from {src_mac} len={len(pkt)}"
            return base
        base["protocol"] = f"LLC-0x{dsap:02x}"
        base["summary"] = f"802.3 LLC dsap=0x{dsap:02x} from {src_mac} len={len(pkt)}"
        return base

    base["protocol"] = f"ETH-0x{eth_type:04x}"
    base["summary"] = f"Ethernet 0x{eth_type:04x} {src_mac} -> {dst_mac} len={len(pkt)}"
    return base


def _classify_ipv4_proto_fast(ip_bytes: bytes, ip_off: int, ip_len: int) -> str:
    if ip_len < 20:
        return "IPv4-Truncated"
    ihl = (ip_bytes[ip_off] & 0x0F) * 4
    if ihl < 20 or ihl > ip_len:
        return "IPv4-Malformed"
    total_len = struct.unpack_from("!H", ip_bytes, ip_off + 2)[0]
    end_len = total_len if ihl <= total_len <= ip_len else ip_len
    pay_off = ip_off + ihl
    pay_len = end_len - ihl
    proto = ip_bytes[ip_off + 9]
    if proto == 1 and pay_len >= 4:
        return "ICMP"
    if proto == 89 and pay_len >= 24:
        return "OSPF"
    if proto == 47 and pay_len >= 4:
        return "GRE"
    if proto == 6 and pay_len >= 20:
        sport, dport = struct.unpack_from("!HH", ip_bytes, pay_off)
        return TCP_WELL_KNOWN.get(dport) or TCP_WELL_KNOWN.get(sport) or "TCP"
    if proto == 17 and pay_len >= 8:
        sport, dport = struct.unpack_from("!HH", ip_bytes, pay_off)
        return UDP_WELL_KNOWN.get(dport) or UDP_WELL_KNOWN.get(sport) or "UDP"
    return f"IP-Proto-{proto}"


def _classify_frame_fast(pkt: bytes) -> tuple[str | None, bool]:
    """Lightweight protocol classifier used after `max_packets` is reached (no filter active)."""
    plen = len(pkt)
    if plen < 14:
        return None, False
    eth_type = struct.unpack_from("!H", pkt, 12)[0]
    offset = 14
    if eth_type == 0x8100 and plen >= 18:
        eth_type = struct.unpack_from("!H", pkt, 16)[0]
        offset = 18
    if eth_type == 0xB003:
        return "HCL-Keepalive", True
    if eth_type == 0xB004:
        body_len = plen - offset
        ppp_off = 2
        if body_len >= 6 and pkt[offset + 2 : offset + 4] == b"\xff\x03":
            ppp_off = 4
        if body_len >= ppp_off + 2:
            ppp_proto = struct.unpack_from("!H", pkt, offset + ppp_off)[0]
            ip_off = offset + ppp_off + 2
            ip_len = plen - ip_off
            if ppp_proto == 0x0021 and ip_len >= 20:
                return _classify_ipv4_proto_fast(pkt, ip_off, ip_len), False
            return PPP_PROTOS.get(ppp_proto, f"PPP-0x{ppp_proto:04x}"), False
        return "HCL-Serial", False
    if eth_type == 0x0800:
        return _classify_ipv4_proto_fast(pkt, offset, plen - offset), False
    if eth_type == 0x0806 and plen >= offset + 28:
        return "ARP", False
    if eth_type == 0x86DD and plen >= offset + 40:
        nh = pkt[offset + 6]
        return ("ICMPv6" if nh == 58 else "IPv6"), False
    if eth_type == 0x88CC:
        return "LLDP", False
    if eth_type <= 1500 and plen >= offset + 3:
        dsap, ssap = pkt[offset], pkt[offset + 1]
        if dsap == 0x42 and ssap == 0x42:
            return "STP", False
        return f"LLC-0x{dsap:02x}", False
    return f"ETH-0x{eth_type:04x}", False


_PCAP_MAGIC_SPECS: dict[int, tuple[str, float]] = {
    0xA1B2C3D4: ("<", 1_000_000.0),      # Little-endian microsecond
    0xA1B23C4D: ("<", 1_000_000_000.0),  # Little-endian nanosecond
    0xD4C3B2A1: (">", 1_000_000.0),      # Big-endian microsecond
    0x4D3CB2A1: (">", 1_000_000_000.0),  # Big-endian nanosecond
}


def parse_pcap_file(
    pcap_path: str | Path,
    filter_protocol: str | None = None,
    filter_ip: str | None = None,
    include_hcl_keepalive: bool = False,
    max_packets: int = 60,
) -> dict[str, Any]:
    """Stream-parse a standard libpcap (`.pcap`) file into structured packet summaries."""
    path = Path(pcap_path)
    if not path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

    file_size = path.stat().st_size
    if file_size < 24:
        return {
            "pcap_file": str(path),
            "file_bytes": file_size,
            "total_raw_packets": 0,
            "matched_packets": 0,
            "protocol_summary": {},
            "packets": [],
        }

    proto_f = filter_protocol.strip().lower() if filter_protocol else None
    ip_f = filter_ip.strip().lower() if filter_ip else None
    has_text_filter = bool(proto_f or ip_f)

    raw_count = 0
    matched_count = 0
    proto_counts: Counter[str] = Counter()
    packets: list[dict[str, Any]] = []
    first_ts: float | None = None

    with path.open("rb") as fh:
        ghdr = fh.read(24)
        if len(ghdr) < 24:
            return {
                "pcap_file": str(path),
                "file_bytes": len(ghdr),
                "total_raw_packets": 0,
                "matched_packets": 0,
                "protocol_summary": {},
                "packets": [],
            }

        magic_le = struct.unpack("<I", ghdr[:4])[0]
        if magic_le == 0x0A0D0D0A:
            raise ValueError(
                f"File '{path.name}' is in PCAPNG format, not standard libpcap (.pcap). "
                "Export as libpcap (.pcap) in Wireshark or editcap to parse it."
            )
        spec = _PCAP_MAGIC_SPECS.get(magic_le)
        if spec is None:
            raise ValueError(
                f"Unrecognized or corrupted PCAP file '{path.name}' (magic=0x{magic_le:08x})."
            )
        endian, ts_div = spec
        pkt_hdr_struct = struct.Struct(f"{endian}IIII")
        read = fh.read

        while True:
            phdr = read(16)
            if len(phdr) < 16:
                break
            ts_sec, ts_subsec, incl_len, _orig_len = pkt_hdr_struct.unpack(phdr)
            if incl_len > file_size:
                break
            raw_pkt = read(incl_len)
            if len(raw_pkt) < incl_len:
                break
            raw_count += 1

            # Fast path once sample list is full and no text filter needs full summaries
            if len(packets) >= max_packets and not has_text_filter:
                proto_name, is_ka = _classify_frame_fast(raw_pkt)
                if proto_name is None:
                    continue
                if is_ka and not include_hcl_keepalive:
                    continue
                matched_count += 1
                proto_counts[proto_name] += 1
                continue

            decoded = _decode_frame(raw_pkt)
            if decoded is None:
                continue
            if decoded.get("is_hcl_keepalive") and not include_hcl_keepalive:
                continue

            ts = ts_sec + ts_subsec / ts_div
            if first_ts is None:
                first_ts = ts
            decoded["rel_time_s"] = round(ts - first_ts, 4)
            decoded["no"] = raw_count

            proto_name = str(decoded.get("protocol", "UNKNOWN"))
            if proto_f:
                summary_low = str(decoded.get("summary", "")).lower()
                if proto_f not in proto_name.lower() and proto_f not in summary_low:
                    continue
            if ip_f:
                hay = " ".join(
                    str(decoded.get(k, ""))
                    for k in ("src", "dst", "summary")
                ).lower()
                if ip_f not in hay:
                    continue

            matched_count += 1
            proto_counts[proto_name] += 1
            if len(packets) < max_packets:
                decoded.pop("is_hcl_keepalive", None)
                packets.append(decoded)

    return {
        "pcap_file": str(path),
        "file_bytes": file_size,
        "total_raw_packets": raw_count,
        "matched_packets": matched_count,
        "truncated": matched_count > len(packets),
        "protocol_summary": dict(proto_counts.most_common()),
        "packets": packets,
    }


def resolve_vm_nic_map(vm: DiscoveredDevice) -> list[dict[str, Any]]:
    """Resolve active VirtualBox data NICs (nic2..nic8) and map them to HCL topology ports."""
    rc, out, err = _run_vboxmanage(["showvminfo", vm.uuid, "--machinereadable"])
    if rc != 0:
        raise RuntimeError(f"VBoxManage showvminfo failed for {vm.vm_name}: {err.strip()}")
    info = _parse_machinereadable(out)

    active_nics: list[int] = []
    for idx in range(2, 9):
        if info.get(f"nic{idx}", "null") != "null" and info.get(f"cableconnected{idx}") == "on":
            active_nics.append(idx)

    # Map active data NICs in order to the device's links from the active HCL .net topology
    topo_links: list[tuple[str, str]] = []
    if vm.topo_name:
        topo_paths = detect_active_topo_paths()
        tpath = topo_paths.get(vm.topo_name.lower())
        if tpath and Path(tpath).exists():
            try:
                topo = parse_hcl_project(tpath)
                for td in topo.devices:
                    if td.name.lower() == vm.device_name.lower() or (
                        vm.device_id is not None and td.device_id == vm.device_id
                    ):
                        topo_links = list(td.links.items())
                        break
            except Exception as exc:
                logger.debug("Failed to map topology links for %s: %s", vm.device_name, exc)

    nic_entries: list[dict[str, Any]] = []
    for i, nic_idx in enumerate(active_nics):
        port_name = topo_links[i][0] if i < len(topo_links) else f"nic{nic_idx}"
        peer = topo_links[i][1] if i < len(topo_links) else ""
        nic_entries.append(
            {
                "nic_index": nic_idx,
                "port": port_name,
                "peer": peer,
                "mac": info.get(f"macaddress{nic_idx}", ""),
            }
        )
    return nic_entries


def select_target_nics(
    vm: DiscoveredDevice,
    interface: str | None = None,
) -> list[dict[str, Any]]:
    """Select one or all VirtualBox data NICs matching the requested interface string."""
    nic_map = resolve_vm_nic_map(vm)
    if not nic_map:
        raise RuntimeError(
            f"Device '{vm.device_name}' ({vm.vm_name}) has no connected VirtualBox data NICs."
        )
    if not interface or interface.strip().lower() in ("all", "*"):
        return nic_map

    q = interface.strip()
    q_low = q.lower()
    # Direct nicN match (e.g. "nic2" or "2")
    if q_low.startswith("nic") and q_low[3:].isdigit():
        idx = int(q_low[3:])
        matched = [n for n in nic_map if n["nic_index"] == idx]
        if matched:
            return matched
    if q_low.isdigit():
        idx = int(q_low)
        matched = [n for n in nic_map if n["nic_index"] == idx]
        if matched:
            return matched

    # Normalize Comware/HCL port name (e.g. g0/0 -> GE_0/0, s1/0 -> Ser_1/0, GE1/0/24 -> GE_0/24)
    try:
        tmpl = resolve_device_template(vm.model or "MSR36-20")
    except ValueError:
        tmpl = DEVICE_CATALOG["msr36-20"]
    norm = normalize_hcl_port(q, tmpl).lower()

    matched = [
        n
        for n in nic_map
        if n["port"].lower() in (q_low, norm)
        or n["port"].lower().replace("_", "") == q_low.replace("_", "")
    ]
    if matched:
        return matched

    avail = ", ".join(f"{n['port']} (nic{n['nic_index']})" for n in nic_map)
    raise ValueError(
        f"Interface '{interface}' not found on '{vm.device_name}'. "
        f"Available connected interfaces: {avail}"
    )


def find_running_vm(device_query: str) -> DiscoveredDevice:
    q = device_query.strip().lower()
    vms = discover_vms(include_stopped=False, include_templates=False)
    for vm in vms:
        if q in (vm.device_name.lower(), vm.vm_name.lower(), vm.uuid.lower()):
            return vm
    partial = [
        vm for vm in vms if q in vm.device_name.lower() or q in vm.vm_name.lower()
    ]
    if len(partial) == 1:
        return partial[0]
    raise RuntimeError(
        f"Running HCL VM matching '{device_query}' not found. "
        f"Running devices: {[v.device_name for v in vms]}"
    )


def start_nic_trace(vm_uuid: str, nic_index: int, pcap_file: Path) -> None:
    rc1, _, err1 = _run_vboxmanage(
        ["controlvm", vm_uuid, f"nictracefile{nic_index}", str(pcap_file)]
    )
    if rc1 != 0:
        raise RuntimeError(
            f"Failed to set nictracefile{nic_index}: {err1.strip()}"
        )
    rc2, _, err2 = _run_vboxmanage(
        ["controlvm", vm_uuid, f"nictrace{nic_index}", "on"]
    )
    if rc2 != 0:
        raise RuntimeError(f"Failed to enable nictrace{nic_index}: {err2.strip()}")


def stop_nic_trace(vm_uuid: str, nic_index: int) -> None:
    try:
        _run_vboxmanage(["controlvm", vm_uuid, f"nictrace{nic_index}", "off"])
    except Exception as exc:
        logger.warning("Failed to stop nictrace%d on VM %s: %s", nic_index, vm_uuid, exc)


def default_capture_dir() -> Path:
    root = find_hcl_projects_dir() or Path.cwd()
    cap_dir = root / "captures"
    cap_dir.mkdir(parents=True, exist_ok=True)
    return cap_dir


def make_capture_filename(device_name: str, port_name: str, out_dir: Path) -> Path:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
    safe_dev = device_name.replace("/", "_").replace(":", "_")
    safe_port = port_name.replace("/", "-").replace(":", "_")
    return out_dir / f"{ts}_{safe_dev}_{safe_port}.pcap"


def prune_old_captures(cap_dir: Path, max_files: int) -> list[str]:
    """Delete oldest `.pcap` files in `cap_dir` when total exceeds `max_files`."""
    if max_files <= 0 or not cap_dir.is_dir():
        return []
    try:
        files = sorted(
            cap_dir.glob("*.pcap"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
    except OSError:
        return []
    removed: list[str] = []
    for old in files[max_files:]:
        try:
            old.unlink(missing_ok=True)
            removed.append(str(old))
        except OSError as exc:
            logger.debug("Could not prune old capture %s: %s", old, exc)
    return removed
