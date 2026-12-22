"""One-click H3C Cloud Lab (HCL 5.10.x) single-file `.hcl` topology & config builder."""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import tempfile
import threading
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from .discovery import SECTION_RE, find_hcl_projects_dir, parse_net_text
from .logging_utils import get_logger

logger = get_logger(__name__)

_HCL_PORT_ALREADY_RE = re.compile(r"^(?:GE|XGE|FGE|Ser|M-GE)_\d+/\d+$")
_GE3_PORT_RE = re.compile(r"^(?:gigabitethernet|ge|g)(\d+)/(\d+)/(\d+)$")
_GE2_PORT_RE = re.compile(r"^(?:gigabitethernet|ge|g)(\d+)/(\d+)$")
_XGE_PORT_RE = re.compile(r"^(?:tengigabitethernet|xge)(\d+)/(\d+)(?:/(\d+))?$")
_SER_PORT_RE = re.compile(r"^(?:serial|ser|s)(\d+)/(\d+)$")
_SLUG_INVALID_RE = re.compile(r"[^A-Za-z0-9_\-]+")

_ARCHIVE_LOCKS_GUARD = threading.Lock()
_ARCHIVE_LOCKS: dict[str, threading.RLock] = {}


def _get_archive_lock(archive_path: Path) -> threading.RLock:
    """Return a per-archive reentrant lock to prevent concurrent `.hcl` lost-update races."""
    key = str(archive_path.resolve()).lower()
    with _ARCHIVE_LOCKS_GUARD:
        lock = _ARCHIVE_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _ARCHIVE_LOCKS[key] = lock
        return lock


@dataclass(frozen=True)
class DeviceSpecTemplate:
    net_model: str
    slot0: str
    category: str
    version: str
    layer: int  # 0=core/router/fw, 1=switch/ac, 2=pc/server/ap
    default_ports: tuple[str, ...]
    symbol: str | None = None


DEVICE_CATALOG: dict[str, DeviceSpecTemplate] = {
    "msr36-20": DeviceSpecTemplate(
        net_model="MSR36-20",
        slot0="MSR36 384",
        category="路由器",
        version="CMW7.1.064-R0821P11",
        layer=0,
        default_ports=(
            "GE_0/0",
            "GE_0/1",
            "GE_0/2",
            "Ser_1/0",
            "Ser_2/0",
            "Ser_3/0",
            "Ser_4/0",
            "GE_5/0",
            "GE_5/1",
            "GE_6/0",
            "GE_6/1",
        ),
    ),
    "s6850": DeviceSpecTemplate(
        net_model="S6850",
        slot0="S5800 512",
        category="交换机",
        version="CMW7.1.070-A7170",
        layer=1,
        default_ports=tuple(f"GE_0/{i}" for i in range(1, 49)),
    ),
    "f1090": DeviceSpecTemplate(
        net_model="F1090",
        slot0="F1060 512",
        category="防火墙",
        version="CMW7.1.064-R9322P01",
        layer=0,
        default_ports=tuple(f"GE_0/{i}" for i in range(0, 24)),
    ),
    "f1060": DeviceSpecTemplate(
        net_model="F1060",
        slot0="F1060 512",
        category="防火墙",
        version="CMW7.1.064-R9322P01",
        layer=0,
        default_ports=tuple(f"GE_0/{i}" for i in range(0, 24)),
    ),
    "pc": DeviceSpecTemplate(
        net_model="PC",
        slot0="PC 250",
        category="终端",
        version="",
        layer=2,
        default_ports=("GE_0/1",),
        symbol="PC",
    ),
    "server": DeviceSpecTemplate(
        net_model="Server",
        slot0="Server 256",
        category="终端",
        version="",
        layer=2,
        default_ports=("GE_0/1",),
        symbol="Server",
    ),
    "ac": DeviceSpecTemplate(
        net_model="AC",
        slot0="AC 512",
        category="无线",
        version="",
        layer=1,
        default_ports=tuple(f"GE_0/{i}" for i in range(0, 24)),
    ),
    "ap": DeviceSpecTemplate(
        net_model="AP",
        slot0="AP 256",
        category="无线",
        version="",
        layer=2,
        default_ports=("GE_0/0", "GE_0/1"),
    ),
}

MODEL_ALIASES: dict[str, str] = {
    "router": "msr36-20",
    "msr": "msr36-20",
    "msr36": "msr36-20",
    "msr3620": "msr36-20",
    "msr36-20": "msr36-20",
    "switch": "s6850",
    "sw": "s6850",
    "s5800": "s6850",
    "s6850": "s6850",
    "firewall": "f1090",
    "fw": "f1090",
    "f1090": "f1090",
    "f1060": "f1060",
    "pc": "pc",
    "vpcs": "pc",
    "host_pc": "pc",
    "server": "server",
    "ac": "ac",
    "ap": "ap",
}

DEFAULT_DEVICE_VERSION_TXT = "MSR36:b75\nS6850:b70\nF1090:b64\n"


def resolve_device_template(model: str) -> DeviceSpecTemplate:
    key = MODEL_ALIASES.get(model.strip().lower())
    if not key:
        raise ValueError(
            f"Unsupported HCL device model '{model}'. "
            f"Supported: MSR36-20 (router), S6850 (switch), F1090/F1060 (firewall), PC, Server, AC, AP."
        )
    return DEVICE_CATALOG[key]


def normalize_hcl_port(port: str, template: DeviceSpecTemplate) -> str:
    """Normalize user-provided port strings (e.g. 'g0/0', 'GE1/0/1', 'Ser1/0') to HCL .net format."""
    p = port.strip()
    if not p:
        return ""
    # Already HCL style like GE_0/0 or Ser_1/0
    if _HCL_PORT_ALREADY_RE.match(p):
        return p

    low = p.lower().replace("-", "").replace("_", "")
    # Match GigabitEthernet1/0/24 or GE1/0/24 (S6850 Comware style -> HCL .net GE_0/24)
    m3 = _GE3_PORT_RE.match(low)
    if m3:
        if template.net_model == "S6850":
            return f"GE_0/{int(m3.group(3))}"
        if template.net_model in ("PC", "Server"):
            return f"GE_0/{int(m3.group(3))}"
        return f"GE_{int(m3.group(2))}/{int(m3.group(3))}"

    # Match GE0/0, g0/0, GigabitEthernet0/0
    m2 = _GE2_PORT_RE.match(low)
    if m2:
        return f"GE_{int(m2.group(1))}/{int(m2.group(2))}"

    # Match Ten-GigabitEthernet / XGE
    mx = _XGE_PORT_RE.match(low)
    if mx:
        idx = mx.group(3) if mx.group(3) is not None else mx.group(2)
        return f"XGE_0/{int(idx)}"

    # Match Serial1/0, Ser1/0, s1/0
    ms = _SER_PORT_RE.match(low)
    if ms:
        return f"Ser_{int(ms.group(1))}/{int(ms.group(2))}"

    return p


def _sanitize_slug(name: str) -> str:
    slug = _SLUG_INVALID_RE.sub("_", name.strip()).strip("_")
    if not slug:
        h = hashlib.sha1(name.encode("utf-8", errors="ignore")).hexdigest()[:10]
        slug = f"hcl_{h}"
    return slug


def _make_bridge_mac(project_slug: str, device_id: int) -> str:
    digest = hashlib.md5(f"{project_slug}:{device_id}".encode("utf-8")).digest()
    hi = (device_id >> 8) & 0xFF
    lo = device_id & 0xFF
    b2 = digest[2] ^ hi
    return f"72-{digest[0]:02x}-{digest[1]:02x}-{b2:02x}-{lo:02x}-00"


@dataclass
class PlannedDevice:
    name: str
    template: DeviceSpecTemplate
    device_id: int
    bridge_mac: str
    x: float
    y: float
    z: float = 5.0
    links: dict[str, str] = field(default_factory=dict)
    config_text: str = ""


def _parse_endpoint(spec: str) -> tuple[str, str | None]:
    if ":" in spec:
        dev, port = spec.split(":", 1)
        return dev.strip(), port.strip() or None
    parts = spec.strip().split(None, 1)
    if len(parts) == 2:
        return parts[0].strip(), parts[1].strip()
    return spec.strip(), None


def _next_free_port(dev: PlannedDevice, prefer_serial: bool = False) -> str:
    candidates = list(dev.template.default_ports)
    if prefer_serial:
        candidates = sorted(
            candidates, key=lambda p: (0 if p.startswith("Ser_") else 1)
        )
    for port in candidates:
        if port not in dev.links:
            return port
    raise ValueError(f"No free ports left on device '{dev.name}' ({dev.template.net_model}).")


def _build_default_cfg(dev: PlannedDevice) -> str:
    if dev.template.net_model in ("PC", "Server"):
        return (
            "#\n"
            " version 7.1.075, Alpha 7572\n"
            "#\n"
            f" sysname {dev.name}\n"
            "#\n"
            "interface NULL0\n"
            "#\n"
            "interface GigabitEthernet0/0/1\n"
            " combo enable copper\n"
            "#\n"
            "return\n"
        )
    return (
        "#\n"
        f" sysname {dev.name}\n"
        "#\n"
        "return\n"
    )


def _to_config_lines(raw: str | list[str]) -> list[str]:
    if isinstance(raw, list):
        lines = [str(line).rstrip() for line in raw]
    else:
        lines = [line.rstrip() for line in str(raw).replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def _normalize_config_text(custom: str | list[str]) -> str:
    """Normalize Comware `.cfg` text while preserving leading indentation."""
    lines = _to_config_lines(custom)
    if not lines:
        return ""
    if lines[0].strip() != "#":
        lines.insert(0, "#")
    if lines[-1].strip().lower() != "return":
        if lines[-1].strip() != "#":
            lines.append("#")
        lines.append("return")
    return "\n".join(lines) + "\n"


def _merge_append_config(existing_text: str, addition: str | list[str]) -> str:
    """Append Comware config stanzas cleanly before the trailing `return`."""
    add_lines = _to_config_lines(addition)
    while add_lines and add_lines[0].strip() in ("", "#"):
        add_lines.pop(0)
    while add_lines and add_lines[-1].strip().lower() in ("", "#", "return"):
        add_lines.pop()

    existing_lines = _to_config_lines(existing_text)
    if not add_lines:
        return _normalize_config_text(existing_lines) if existing_lines else ""

    if existing_lines and existing_lines[-1].strip().lower() == "return":
        existing_lines.pop()
    while existing_lines and existing_lines[-1].strip() in ("", "#"):
        existing_lines.pop()

    if not existing_lines:
        return _normalize_config_text(add_lines)

    if existing_lines[0].strip() != "#":
        existing_lines.insert(0, "#")

    merged = [*existing_lines, "#", *add_lines, "#", "return"]
    return "\n".join(merged) + "\n"


def _resolve_config_keys(
    configs: dict[str, str | list[str]] | None,
    device_names: list[str],
) -> dict[str, str | list[str]]:
    """Map config keys onto canonical device names; raise on unknown devices."""
    if not configs:
        return {}
    exact_set = set(device_names)
    lower_map = {n.lower(): n for n in device_names}
    resolved: dict[str, str | list[str]] = {}
    unknown: list[str] = []
    for key, val in configs.items():
        k = str(key).strip()
        if k in exact_set:
            resolved[k] = val
        elif k.lower() in lower_map:
            resolved[lower_map[k.lower()]] = val
        else:
            unknown.append(k)
    if unknown:
        raise ValueError(
            f"Config specifies unknown device(s): {', '.join(unknown)}. "
            f"Known devices in topology: {', '.join(device_names)}."
        )
    return resolved


def _write_zip_atomic(archive_path: Path, entries: dict[str, bytes]) -> None:
    """Atomically write all zip members into a single `.hcl` archive."""
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{archive_path.stem}_",
        suffix=".hcl.tmp",
        dir=str(archive_path.parent),
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for arcname, data in entries.items():
                zf.writestr(arcname, data)
        os.replace(tmp_path, archive_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _rewrite_zip_streaming_atomic(
    archive_path: Path,
    overrides: dict[str, bytes],
    deletes: set[str] | None = None,
) -> list[str]:
    """Atomically rewrite an existing `.hcl` zip, streaming untouched members in 64 KB chunks."""
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{archive_path.stem}_",
        suffix=".hcl.tmp",
        dir=str(archive_path.parent),
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    delete_set = deletes or set()
    final_names: list[str] = []
    written_overrides: set[str] = set()
    try:
        with (
            zipfile.ZipFile(archive_path, "r") as zin,
            zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zout,
        ):
            for info in zin.infolist():
                if info.is_dir():
                    continue
                name = info.filename
                if name in overrides:
                    zout.writestr(name, overrides[name])
                    written_overrides.add(name)
                    final_names.append(name)
                elif name in delete_set:
                    continue
                else:
                    dest_info = zipfile.ZipInfo(filename=name, date_time=info.date_time)
                    dest_info.compress_type = info.compress_type
                    dest_info.external_attr = info.external_attr
                    with zin.open(info, "r") as src, zout.open(dest_info, "w") as dst:
                        shutil.copyfileobj(src, dst, length=65536)
                    final_names.append(name)

            for name, data in overrides.items():
                if name not in written_overrides:
                    zout.writestr(name, data)
                    final_names.append(name)
        os.replace(tmp_path, archive_path)
        return final_names
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def diff_config_texts(
    left_text: str,
    right_text: str,
    left_label: str = "saved.cfg",
    right_label: str = "running.cfg",
    context_lines: int = 3,
    ignore_whitespace_lines: bool = True,
) -> dict[str, Any]:
    """Compute a concise unified diff between two Comware configuration texts."""
    def _prep(raw: str) -> list[str]:
        lines = raw.replace("\r\n", "\n").replace("\r", "\n").splitlines()
        if ignore_whitespace_lines:
            lines = [ln.rstrip() for ln in lines if ln.strip()]
        else:
            lines = [ln.rstrip() for ln in lines]
        return lines

    left_lines = _prep(left_text)
    right_lines = _prep(right_text)
    diff_lines = list(
        difflib.unified_diff(
            left_lines,
            right_lines,
            fromfile=left_label,
            tofile=right_label,
            lineterm="",
            n=max(0, int(context_lines)),
        )
    )
    added = sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---"))
    return {
        "has_diff": bool(diff_lines),
        "added_lines": added,
        "removed_lines": removed,
        "left_line_count": len(left_lines),
        "right_line_count": len(right_lines),
        "unified_diff": "\n".join(diff_lines),
    }


def resolve_hcl_archive_path(hcl_path: str) -> Path:
    """Resolve an explicit `.hcl` path or bare project name to an existing `.hcl` file."""
    raw = hcl_path.strip()
    if not raw:
        raise ValueError("hcl_path must not be empty.")

    candidates: list[Path] = []
    p = Path(raw)
    candidates.append(p)
    if p.suffix.lower() != ".hcl":
        candidates.append(p.with_suffix(".hcl"))

    proj_dir = find_hcl_projects_dir()
    if proj_dir and not p.is_absolute():
        candidates.append(proj_dir / raw)
        if not raw.lower().endswith(".hcl"):
            candidates.append(proj_dir / f"{raw}.hcl")
            candidates.append(proj_dir / f"{_sanitize_slug(raw)}.hcl")

    for cand in candidates:
        if cand.is_file() and cand.suffix.lower() == ".hcl":
            return cand.resolve()

    raise FileNotFoundError(
        f"HCL archive file not found: '{hcl_path}'. "
        "Provide the full path to an existing `.hcl` file (or its name under the HCL projects directory)."
    )


def _render_readme(
    project_name: str,
    description: str,
    devices_meta: list[dict[str, Any]],
    links: list[dict[str, str]],
) -> str:
    readme_lines = [
        f"# {project_name}",
        "",
        description or "Generated by H3C Cloud Lab MCP Server (`hcl-mcp`).",
        "",
        "## Devices",
        "",
    ]
    for d in devices_meta:
        readme_lines.append(
            f"- **{d['name']}** ({d['model']}, ID={d['device_id']})"
        )
    readme_lines.extend(["", "## Links", ""])
    for lk in links:
        readme_lines.append(
            f"- `{lk['from_device']} {lk['from_port']}` <-> `{lk['to_device']} {lk['to_port']}`"
        )
    return "\n".join(readme_lines) + "\n"


def _render_device_net_block(pdev: PlannedDevice) -> list[str]:
    lines = [
        f"    [[{pdev.template.net_model} {pdev.name}]]",
        f"        device_id = {pdev.device_id}",
        f"        bridge_mac = {pdev.bridge_mac}",
        f"        slot0 = {pdev.template.slot0}",
    ]
    for local_port, remote_spec in pdev.links.items():
        lines.append(f"        {local_port} = {remote_spec}")
    if pdev.template.symbol:
        lines.append(f"        symbol = {pdev.template.symbol}")
    lines.append(f"        x = {pdev.x}")
    lines.append(f"        y = {pdev.y}")
    lines.append(f"        z = {pdev.z}")
    return lines


def _fallback_template(model: str) -> DeviceSpecTemplate:
    try:
        return resolve_device_template(model)
    except ValueError:
        return DeviceSpecTemplate(
            net_model=model or "Unknown",
            slot0="",
            category="其他",
            version="",
            layer=1,
            default_ports=tuple(f"GE_0/{i}" for i in range(0, 24)),
        )


def _parse_net_device_coords(net_text: str) -> dict[str, tuple[float, float, float]]:
    coords: dict[str, tuple[float, float, float]] = {}
    current_name: str | None = None
    cur_x, cur_y, cur_z = 0.0, 0.0, 5.0

    def _flush() -> None:
        if current_name is not None:
            coords[current_name] = (cur_x, cur_y, cur_z)

    for raw_line in net_text.splitlines():
        line = raw_line.strip()
        sec_match = SECTION_RE.match(raw_line)
        if sec_match:
            _flush()
            header = sec_match.group(1).strip()
            parts = header.split(None, 1)
            current_name = parts[1].strip() if len(parts) == 2 else parts[0].strip()
            cur_x, cur_y, cur_z = 0.0, 0.0, 5.0
            continue
        if line.startswith("[") and not line.startswith("[["):
            _flush()
            current_name = None
            continue
        if current_name is not None and "=" in line:
            k, v = [p.strip() for p in line.split("=", 1)]
            kl = k.lower()
            try:
                if kl == "x":
                    cur_x = float(v)
                elif kl == "y":
                    cur_y = float(v)
                elif kl == "z":
                    cur_z = float(v)
            except ValueError:
                pass
    _flush()
    return coords


def _patch_net_text(
    net_text: str,
    new_links_for_existing: dict[str, list[tuple[str, str]]],
    new_devices: list[PlannedDevice],
    removed_devices: set[str] | None = None,
    removed_ports_by_dev: dict[str, set[str]] | None = None,
) -> str:
    """Patch an HCL `.net` file in-place: remove devices/links, insert new links, and append devices."""
    lines = net_text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    out: list[str] = []
    current_dev: str | None = None
    skip_current_dev = False
    in_vbox = False
    pending_inserted: set[str] = set()
    devices_inserted = False
    rm_devs = removed_devices or set()
    rm_ports = removed_ports_by_dev or {}

    def _flush_pending_links() -> None:
        if (
            not skip_current_dev
            and current_dev is not None
            and current_dev in new_links_for_existing
            and current_dev not in pending_inserted
        ):
            for local_port, remote_spec in new_links_for_existing[current_dev]:
                out.append(f"        {local_port} = {remote_spec}")
            pending_inserted.add(current_dev)

    for raw_line in lines:
        stripped = raw_line.strip()
        sec_match = SECTION_RE.match(raw_line)
        if sec_match:
            _flush_pending_links()
            header = sec_match.group(1).strip()
            parts = header.split(None, 1)
            current_dev = parts[1].strip() if len(parts) == 2 else parts[0].strip()
            if current_dev in rm_devs:
                skip_current_dev = True
                continue
            skip_current_dev = False
            out.append(raw_line)
            continue

        if stripped.startswith("[") and not stripped.startswith("[["):
            _flush_pending_links()
            skip_current_dev = False
            if in_vbox and new_devices and not devices_inserted:
                for ndev in new_devices:
                    out.extend(_render_device_net_block(ndev))
                devices_inserted = True
            current_dev = None
            in_vbox = stripped.lower().startswith("[vbox")
            out.append(raw_line)
            continue

        if skip_current_dev:
            continue

        if current_dev is not None and "=" in stripped:
            key = stripped.split("=", 1)[0].strip().lower()
            dev_rm_ports = rm_ports.get(current_dev)
            if dev_rm_ports and key in dev_rm_ports:
                continue
            if (
                current_dev in new_links_for_existing
                and current_dev not in pending_inserted
                and key in ("symbol", "x", "y", "z")
            ):
                _flush_pending_links()

        out.append(raw_line)

    _flush_pending_links()
    if new_devices and not devices_inserted:
        for ndev in new_devices:
            out.extend(_render_device_net_block(ndev))

    return "\n".join(out) + "\n"


def build_hcl_topology(
    project_name: str,
    devices: list[dict[str, Any]],
    links: list[Any],
    configs: dict[str, str | list[str]] | None = None,
    output_dir: str | None = None,
    export_hcl_archive: bool = True,
    keep_project_dir: bool = False,
    hcl_version: str = "5.10.3",
    udp_base: int = 10000,
    description: str = "",
    overwrite: bool = False,
) -> dict[str, Any]:
    """Generate a single portable `.hcl` archive containing the topology and all device configs.

    By default (`keep_project_dir=False`, `export_hcl_archive=True`), ONLY a single `<project_slug>.hcl`
    file is written to disk — with `.net`, `project.json`, `deviceversion.txt`, `README.md`, and every
    device's `DeviceConfig/<name>.cfg` embedded inside it, leaving no unpacked folder or loose files.

    Args:
        project_name: Display name for the HCL project (e.g. 'OSPF_GRE_Lab').
        devices: List of device specs, each dict with:
            - name (str): unique device name (e.g. 'R1', 'SW1', 'PC1')
            - model (str): 'MSR36-20'|'router', 'S6850'|'switch', 'F1090'|'firewall', 'PC', 'Server', 'AC', 'AP'
            - x, y (optional float): explicit canvas coordinates
        links: List of links connecting devices. Supported item formats:
            - {"from": "R1:GE_0/0", "to": "SW1:GE_0/24"}
            - {"from_device": "R1", "from_port": "GE_0/0", "to_device": "SW1", "to_port": "GE_0/24"}
            - ["R1:GE_0/0", "R2:GE_0/0"] or ["R1", "R2"] (auto-allocates ports!)
        configs: Optional mapping of device_name -> startup config string or list of CLI lines.
            All provided device configs are embedded directly inside the single `.hcl` file.
        output_dir: Parent directory for `<project_slug>.hcl`, or an explicit `.hcl` file path.
            Defaults to HCL's projects directory (`~/hcl/projects`).
        export_hcl_archive: Create the portable `.hcl` zip archive (default True).
        keep_project_dir: If True, also write an unpacked project folder on disk (default False;
            keep False so only a single `.hcl` file is generated).
        hcl_version: HCL version header (default '5.10.3').
        udp_base: Base UDP port in `.net` (default 10000).
        description: Optional markdown description saved in README.md and project.json inside `.hcl`.
        overwrite: Allow overwriting an existing `.hcl` file (or project folder if keep_project_dir=True).
    """
    if not devices:
        raise ValueError("At least one device is required to build a topology.")
    if not export_hcl_archive and not keep_project_dir:
        raise ValueError(
            "Cannot disable both export_hcl_archive and keep_project_dir; "
            "by default hcl-mcp generates a single `.hcl` file."
        )

    explicit_archive_path: Path | None = None
    if output_dir and str(output_dir).strip().lower().endswith(".hcl"):
        explicit_archive_path = Path(output_dir)
        base_parent = explicit_archive_path.parent
        slug = _sanitize_slug(explicit_archive_path.stem or project_name)
    else:
        slug = _sanitize_slug(project_name)
        base_parent = Path(output_dir) if output_dir else (find_hcl_projects_dir() or Path.cwd())

    project_dir = base_parent / slug
    archive_path = explicit_archive_path or (base_parent / f"{slug}.hcl")

    if export_hcl_archive and archive_path.exists() and not overwrite:
        raise FileExistsError(
            f"HCL archive already exists: {archive_path}. "
            "Pass overwrite=True to replace it, or use hcl_update_topology to update configs in the same `.hcl` file."
        )
    if keep_project_dir and project_dir.exists() and not overwrite:
        raise FileExistsError(
            f"Project directory already exists: {project_dir}. "
            "Pass overwrite=True or choose a different project_name."
        )

    # 1. Plan devices and assign deterministic IDs, MACs, and layered coordinates
    planned_list: list[PlannedDevice] = []
    by_name: dict[str, PlannedDevice] = {}
    layers: dict[int, list[PlannedDevice]] = {0: [], 1: [], 2: []}

    for idx, spec in enumerate(devices, start=1):
        name = str(spec.get("name", "")).strip()
        if not name:
            raise ValueError(f"Device #{idx} is missing a 'name'.")
        if name in by_name:
            raise ValueError(f"Duplicate device name '{name}'.")
        model = str(spec.get("model", "MSR36-20")).strip()
        tmpl = resolve_device_template(model)
        x = float(spec["x"]) if "x" in spec and spec["x"] is not None else float("nan")
        y = float(spec["y"]) if "y" in spec and spec["y"] is not None else float("nan")
        pdev = PlannedDevice(
            name=name,
            template=tmpl,
            device_id=idx,
            bridge_mac=_make_bridge_mac(slug, idx),
            x=x,
            y=y,
        )
        planned_list.append(pdev)
        by_name[name] = pdev
        layers[tmpl.layer].append(pdev)

    # Compute clean auto-layout coordinates for devices without explicit x/y
    layer_y = {0: -200.0, 1: -10.0, 2: 180.0}
    spacing_x = 210.0
    for layer_id, group in layers.items():
        n = len(group)
        if n == 0:
            continue
        start_x = -((n - 1) * spacing_x) / 2.0
        for pos, pdev in enumerate(group):
            if pdev.x != pdev.x:  # NaN check
                pdev.x = round(start_x + pos * spacing_x, 1)
            if pdev.y != pdev.y:
                pdev.y = layer_y[layer_id]

    # 2. Wire links with port normalization and collision checks
    resolved_links: list[dict[str, str]] = []
    for raw_link in links:
        if isinstance(raw_link, (list, tuple)) and len(raw_link) == 2:
            d1, p1 = _parse_endpoint(str(raw_link[0]))
            d2, p2 = _parse_endpoint(str(raw_link[1]))
        elif isinstance(raw_link, dict):
            if "from_device" in raw_link and "to_device" in raw_link:
                d1 = str(raw_link["from_device"]).strip()
                p1 = str(raw_link.get("from_port") or "").strip() or None
                d2 = str(raw_link["to_device"]).strip()
                p2 = str(raw_link.get("to_port") or "").strip() or None
            elif "from" in raw_link and "to" in raw_link:
                d1, p1 = _parse_endpoint(str(raw_link["from"]))
                d2, p2 = _parse_endpoint(str(raw_link["to"]))
            else:
                raise ValueError(f"Invalid link specification: {raw_link}")
        else:
            raise ValueError(f"Unsupported link format: {raw_link}")

        if d1 not in by_name:
            raise ValueError(f"Link references unknown device '{d1}'.")
        if d2 not in by_name:
            raise ValueError(f"Link references unknown device '{d2}'.")
        if d1 == d2:
            raise ValueError(f"Self-loop link on device '{d1}' is not supported.")

        dev1, dev2 = by_name[d1], by_name[d2]
        port1 = normalize_hcl_port(p1, dev1.template) if p1 else _next_free_port(dev1)
        port2 = normalize_hcl_port(p2, dev2.template) if p2 else _next_free_port(dev2)

        if port1 in dev1.links:
            raise ValueError(
                f"Port conflict: {dev1.name} {port1} is already connected to {dev1.links[port1]}."
            )
        if port2 in dev2.links:
            raise ValueError(
                f"Port conflict: {dev2.name} {port2} is already connected to {dev2.links[port2]}."
            )

        dev1.links[port1] = f"{dev2.name} {port2}"
        dev2.links[port2] = f"{dev1.name} {port1}"
        resolved_links.append(
            {
                "from_device": dev1.name,
                "from_port": port1,
                "to_device": dev2.name,
                "to_port": port2,
            }
        )

    # 3. Prepare startup config files (strictly validated against device list)
    cfg_map = _resolve_config_keys(configs, [p.name for p in planned_list])
    configured_devices: list[str] = []
    for pdev in planned_list:
        custom = cfg_map.get(pdev.name)
        normalized = _normalize_config_text(custom) if custom is not None else ""
        if normalized:
            pdev.config_text = normalized
            configured_devices.append(pdev.name)
        else:
            pdev.config_text = _build_default_cfg(pdev)

    # 4. Render .net file
    net_lines = [
        f"version = {hcl_version}",
        "[vbox 127.0.0.1:16600]",
        f"    workingdir = {project_dir / 'working'}",
        f"    udp = {udp_base}",
    ]
    for pdev in planned_list:
        net_lines.extend(_render_device_net_block(pdev))
    net_lines.extend(["[Non-vBox-DATA]", "    m11 = 1.0", "    m22 = 1.0"])
    net_text = "\n".join(net_lines) + "\n"

    # 5. Render project.json
    project_json = {
        "projectInfo": {
            "name": project_name,
            "path": slug,
            "visibility": "2",
            "introduction": description,
            "label": ["hcl-mcp"],
        },
        "deviceInfoList": [
            {
                "resourceName": pdev.name,
                "resourceCategory": pdev.template.category,
                "resourceModel": pdev.template.net_model,
                "resourceVersion": pdev.template.version,
                "configPath": f"DeviceConfig\\{pdev.name}.cfg",
            }
            for pdev in planned_list
        ],
    }
    project_json_text = json.dumps(project_json, ensure_ascii=False, indent=1)

    # 6. Render README.md (embedded inside the .hcl archive)
    readme_text = _render_readme(
        project_name=project_name,
        description=description,
        devices_meta=[
            {
                "name": pdev.name,
                "model": pdev.template.net_model,
                "device_id": pdev.device_id,
            }
            for pdev in planned_list
        ],
        links=resolved_links,
    )
    gitignore_text = "ConfigDisk/\nSerialFile/\n"

    # 7. Write single `.hcl` archive directly in-memory (and optional project dir if requested)
    archive_entries: dict[str, bytes] = {
        f"{slug}.net": net_text.encode("utf-8"),
        "project.json": project_json_text.encode("utf-8"),
        "deviceversion.txt": DEFAULT_DEVICE_VERSION_TXT.encode("utf-8"),
        "README.md": readme_text.encode("utf-8"),
        ".gitignore": gitignore_text.encode("utf-8"),
    }
    for pdev in planned_list:
        archive_entries[f"DeviceConfig/{pdev.name}.cfg"] = pdev.config_text.encode("utf-8")

    written_archive: Path | None = None
    if export_hcl_archive:
        with _get_archive_lock(archive_path):
            _write_zip_atomic(archive_path, archive_entries)
        written_archive = archive_path

    net_file: Path | None = None
    dev_cfg_dir: Path | None = None
    if keep_project_dir:
        dev_cfg_dir = project_dir / "DeviceConfig"
        dev_cfg_dir.mkdir(parents=True, exist_ok=True)
        (project_dir / "ConfigDisk").mkdir(exist_ok=True)
        (project_dir / "SerialFile").mkdir(exist_ok=True)

        net_file = project_dir / f"{slug}.net"
        net_file.write_text(net_text, encoding="utf-8")
        (project_dir / "project.json").write_text(project_json_text, encoding="utf-8")
        (project_dir / "deviceversion.txt").write_text(DEFAULT_DEVICE_VERSION_TXT, encoding="utf-8")
        (project_dir / "README.md").write_text(readme_text, encoding="utf-8")
        (project_dir / ".gitignore").write_text(gitignore_text, encoding="utf-8")
        for pdev in planned_list:
            (dev_cfg_dir / f"{pdev.name}.cfg").write_text(pdev.config_text, encoding="utf-8")

    return {
        "ok": True,
        "single_file_only": not keep_project_dir,
        "project_name": project_name,
        "project_slug": slug,
        "hcl_archive": str(written_archive) if written_archive else None,
        "project_dir": str(project_dir) if keep_project_dir else None,
        "net_file": str(net_file) if net_file else None,
        "device_count": len(planned_list),
        "link_count": len(resolved_links),
        "configured_devices": configured_devices,
        "embedded_configs": [f"DeviceConfig/{pdev.name}.cfg" for pdev in planned_list],
        "devices": [
            {
                "name": pdev.name,
                "model": pdev.template.net_model,
                "device_id": pdev.device_id,
                "x": pdev.x,
                "y": pdev.y,
                "links": pdev.links,
                "config_file": (
                    str(dev_cfg_dir / f"{pdev.name}.cfg")
                    if dev_cfg_dir is not None
                    else f"{written_archive}::DeviceConfig/{pdev.name}.cfg"
                ),
            }
            for pdev in planned_list
        ],
        "links": resolved_links,
    }


def update_hcl_topology(
    hcl_path: str,
    configs: dict[str, str | list[str]] | None = None,
    config_mode: str = "replace",
    add_devices: list[dict[str, Any]] | None = None,
    add_links: list[Any] | None = None,
    remove_devices: list[str] | None = None,
    remove_links: list[Any] | None = None,
    description: str | None = None,
    base_configs: dict[str, str | list[str]] | None = None,
) -> dict[str, Any]:
    """Update an existing `.hcl` archive in-place without creating extra files or folders.

    Preserves all untouched entries inside the `.hcl` file (streamed in chunks without loading
    large binary files into RAM) and atomically updates device configurations, added/removed
    devices & links, and metadata under a per-archive lock.

    Args:
        hcl_path: Path to an existing `.hcl` archive (or bare project name/slug in HCL projects dir).
        configs: Mapping of device_name -> Comware config string or list of CLI lines.
        config_mode: 'replace' (default, replace each specified device's full `.cfg`) or
            'append' (append new config stanzas into the device's existing `.cfg` before `return`).
        add_devices: Optional list of new device specs (same format as `build_hcl_topology`).
        add_links: Optional list of new links connecting existing and/or newly added devices.
        remove_devices: Optional list of existing device names to delete (also cleans peer links & `.cfg`).
        remove_links: Optional list of existing links to disconnect (same formats as `add_links`, or `["R1", "R2"]`).
        description: Optional updated project description for `project.json` and `README.md`.
        base_configs: Optional replace-mode configs applied first before `configs` (enables single
            atomic write when combining live config sync with `config_mode='append'`).
    """
    mode = config_mode.strip().lower()
    if mode not in ("replace", "append"):
        raise ValueError("config_mode must be 'replace' or 'append'.")

    if (
        not configs
        and not base_configs
        and not add_devices
        and not add_links
        and not remove_devices
        and not remove_links
        and description is None
    ):
        raise ValueError(
            "Nothing to update: provide at least one of configs, add_devices, add_links, "
            "remove_devices, remove_links, or description."
        )

    archive_path = resolve_hcl_archive_path(hcl_path)

    with _get_archive_lock(archive_path):
        with zipfile.ZipFile(archive_path, "r") as zf:
            existing_names_list = [
                info.filename for info in zf.infolist() if not info.is_dir()
            ]
            existing_member_set = set(existing_names_list)

            net_members = [n for n in existing_names_list if n.lower().endswith(".net")]
            if not net_members:
                raise ValueError(f"Invalid `.hcl` archive (missing `.net` file): {archive_path}")
            net_member = net_members[0]
            parent_posix = PurePosixPath(net_member.replace("\\", "/")).parent
            zip_prefix = "" if str(parent_posix) in ("", ".") else f"{parent_posix.as_posix()}/"
            slug = PurePosixPath(net_member.replace("\\", "/")).stem

            net_text = zf.read(net_member).decode("utf-8", errors="replace")
            topo = parse_net_text(net_text, str(archive_path), slug)
            coords = _parse_net_device_coords(net_text)

            # Load or initialize project.json
            pj_members = [
                n
                for n in existing_names_list
                if n.replace("\\", "/").lower() == f"{zip_prefix.lower()}project.json"
            ]
            if not pj_members:
                pj_members = [n for n in existing_names_list if n.lower().endswith("project.json")]
            pj_member = pj_members[0] if pj_members else f"{zip_prefix}project.json"
            if pj_member in existing_member_set:
                project_json: dict[str, Any] = json.loads(
                    zf.read(pj_member).decode("utf-8", errors="replace")
                )
            else:
                project_json = {
                    "projectInfo": {
                        "name": slug,
                        "path": slug,
                        "visibility": "2",
                        "introduction": "",
                        "label": ["hcl-mcp"],
                    },
                    "deviceInfoList": [],
                }

            pinfo = project_json.setdefault("projectInfo", {})
            dev_info_list: list[dict[str, Any]] = project_json.setdefault("deviceInfoList", [])
            dev_info_by_lower: dict[str, dict[str, Any]] = {
                str(item.get("resourceName", "")).lower(): item
                for item in dev_info_list
                if isinstance(item, dict) and item.get("resourceName")
            }

            # Build unified device map from existing `.net`
            by_name: dict[str, PlannedDevice] = {}
            existing_names: set[str] = set()
            max_device_id = 0
            for td in topo.devices:
                did = td.device_id or 0
                if did > max_device_id:
                    max_device_id = did
                cx, cy, cz = coords.get(td.name, (0.0, 0.0, 5.0))
                pdev = PlannedDevice(
                    name=td.name,
                    template=_fallback_template(td.model),
                    device_id=did,
                    bridge_mac=td.bridge_mac,
                    x=cx,
                    y=cy,
                    z=cz,
                    links=dict(td.links),
                )
                by_name[td.name] = pdev
                existing_names.add(td.name)

            lower_entry_map = {k.replace("\\", "/").lower(): k for k in existing_names_list}
            deletes: set[str] = set()
            pj_dirty = False

            def _cfg_zip_key(dev_name: str) -> str:
                item = dev_info_by_lower.get(dev_name.lower())
                if item and item.get("configPath"):
                    rel = str(item["configPath"]).replace("\\", "/").lstrip("/")
                    cand = (
                        f"{zip_prefix}{rel}"
                        if not rel.lower().startswith(zip_prefix.lower())
                        else rel
                    )
                    if cand.lower() in lower_entry_map:
                        return lower_entry_map[cand.lower()]
                    return cand
                default_key = f"{zip_prefix}DeviceConfig/{dev_name}.cfg"
                if default_key.lower() in lower_entry_map:
                    return lower_entry_map[default_key.lower()]
                return default_key

            # 0a. Plan device removals (before link/device additions so freed ports & names can be reused)
            removed_device_names: list[str] = []
            removed_device_set: set[str] = set()
            removed_ports_by_dev: dict[str, set[str]] = {}
            removed_links_out: list[dict[str, str]] = []

            if remove_devices:
                lower_to_canon_rm = {n.lower(): n for n in by_name}
                for raw_rm in remove_devices:
                    rn = str(raw_rm).strip()
                    if not rn:
                        continue
                    canon = by_name[rn].name if rn in by_name else lower_to_canon_rm.get(rn.lower())
                    if canon is None:
                        raise ValueError(
                            f"Cannot remove unknown device '{rn}'. "
                            f"Known devices: {', '.join(by_name)}."
                        )
                    if canon in removed_device_set:
                        continue
                    removed_device_set.add(canon)
                    removed_device_names.append(canon)

                # Clean peer links pointing to any removed device, and mark its .cfg for deletion
                for rm_name in removed_device_names:
                    rm_dev = by_name[rm_name]
                    for local_port, remote_spec in list(rm_dev.links.items()):
                        rparts = remote_spec.split(None, 1)
                        rdev_name = rparts[0] if rparts else ""
                        rport = rparts[1] if len(rparts) > 1 else ""
                        if rdev_name in by_name and rdev_name not in removed_device_set:
                            peer = by_name[rdev_name]
                            matched_peer_ports = [
                                pp
                                for pp, rspec in list(peer.links.items())
                                if (rport and pp.lower() == rport.lower())
                                or rspec.split(None, 1)[0].lower() == rm_name.lower()
                            ]
                            for pp in matched_peer_ports:
                                peer.links.pop(pp, None)
                                removed_ports_by_dev.setdefault(peer.name, set()).add(pp.lower())
                        removed_links_out.append(
                            {
                                "from_device": rm_name,
                                "from_port": local_port,
                                "to_device": rdev_name,
                                "to_port": rport,
                            }
                        )

                    cfg_key = _cfg_zip_key(rm_name)
                    if cfg_key in existing_member_set:
                        deletes.add(cfg_key)
                    by_name.pop(rm_name, None)
                    existing_names.discard(rm_name)
                    dev_info_by_lower.pop(rm_name.lower(), None)

                if removed_device_set:
                    rm_low = {n.lower() for n in removed_device_set}
                    project_json["deviceInfoList"] = [
                        item
                        for item in dev_info_list
                        if not (
                            isinstance(item, dict)
                            and str(item.get("resourceName", "")).lower() in rm_low
                        )
                    ]
                    dev_info_list = project_json["deviceInfoList"]
                    pj_dirty = True

            # 0b. Plan explicit link removals
            if remove_links:
                lower_to_canon_rl = {n.lower(): n for n in by_name}

                def _canon_rm_dev(raw_name: str) -> str:
                    if raw_name in by_name:
                        return raw_name
                    low = raw_name.lower()
                    if low in lower_to_canon_rl:
                        return lower_to_canon_rl[low]
                    raise ValueError(
                        f"remove_links references unknown device '{raw_name}'. "
                        f"Known devices: {', '.join(by_name)}."
                    )

                for raw_link in remove_links:
                    if isinstance(raw_link, (list, tuple)) and len(raw_link) == 2:
                        d1, p1 = _parse_endpoint(str(raw_link[0]))
                        d2, p2 = _parse_endpoint(str(raw_link[1]))
                    elif isinstance(raw_link, dict):
                        if "from_device" in raw_link and "to_device" in raw_link:
                            d1 = str(raw_link["from_device"]).strip()
                            p1 = str(raw_link.get("from_port") or "").strip() or None
                            d2 = str(raw_link["to_device"]).strip()
                            p2 = str(raw_link.get("to_port") or "").strip() or None
                        elif "from" in raw_link and "to" in raw_link:
                            d1, p1 = _parse_endpoint(str(raw_link["from"]))
                            d2, p2 = _parse_endpoint(str(raw_link["to"]))
                        else:
                            raise ValueError(f"Invalid remove_links specification: {raw_link}")
                    else:
                        raise ValueError(f"Unsupported remove_links format: {raw_link}")

                    c1, c2 = _canon_rm_dev(d1), _canon_rm_dev(d2)
                    dev1, dev2 = by_name[c1], by_name[c2]
                    norm_p1 = normalize_hcl_port(p1, dev1.template).lower() if p1 else None
                    norm_p2 = normalize_hcl_port(p2, dev2.template).lower() if p2 else None

                    matched_pairs: list[tuple[str, str]] = []
                    for lp, rspec in list(dev1.links.items()):
                        rparts = rspec.split(None, 1)
                        rdev = rparts[0] if rparts else ""
                        rp = rparts[1] if len(rparts) > 1 else ""
                        if rdev.lower() != dev2.name.lower():
                            continue
                        if norm_p1 and lp.lower() != norm_p1:
                            continue
                        if norm_p2 and rp.lower() != norm_p2:
                            continue
                        matched_pairs.append((lp, rp))

                    if not matched_pairs:
                        raise ValueError(
                            f"No existing link found matching {dev1.name}"
                            f"{(':' + p1) if p1 else ''} <-> {dev2.name}{(':' + p2) if p2 else ''}."
                        )

                    for lp, rp in matched_pairs:
                        dev1.links.pop(lp, None)
                        removed_ports_by_dev.setdefault(dev1.name, set()).add(lp.lower())
                        # Find exact key on dev2 (case-insensitive)
                        for kp in list(dev2.links.keys()):
                            if kp.lower() == rp.lower():
                                dev2.links.pop(kp, None)
                                removed_ports_by_dev.setdefault(dev2.name, set()).add(kp.lower())
                                break
                        removed_links_out.append(
                            {
                                "from_device": dev1.name,
                                "from_port": lp,
                                "to_device": dev2.name,
                                "to_port": rp,
                            }
                        )

            # 1. Plan any newly added devices
            added_devices: list[PlannedDevice] = []
            layer_y = {0: -200.0, 1: -10.0, 2: 180.0}
            spacing_x = 210.0
            if add_devices:
                existing_lower = {n.lower() for n in by_name}
                next_id = max_device_id + 1
                for idx, spec in enumerate(add_devices, start=1):
                    name = str(spec.get("name", "")).strip()
                    if not name:
                        raise ValueError(f"New device #{idx} is missing a 'name'.")
                    if name.lower() in existing_lower:
                        raise ValueError(f"Device '{name}' already exists in {archive_path.name}.")
                    model = str(spec.get("model", "MSR36-20")).strip()
                    tmpl = resolve_device_template(model)

                    if "x" in spec and spec["x"] is not None:
                        x = float(spec["x"])
                    else:
                        target_y = (
                            float(spec["y"])
                            if "y" in spec and spec["y"] is not None
                            else layer_y[tmpl.layer]
                        )
                        same_row_xs = [
                            d.x for d in by_name.values() if abs(d.y - target_y) <= 60.0
                        ]
                        x = round((max(same_row_xs) + spacing_x) if same_row_xs else 0.0, 1)

                    y = (
                        float(spec["y"])
                        if "y" in spec and spec["y"] is not None
                        else layer_y[tmpl.layer]
                    )

                    pdev = PlannedDevice(
                        name=name,
                        template=tmpl,
                        device_id=next_id,
                        bridge_mac=_make_bridge_mac(slug, next_id),
                        x=x,
                        y=y,
                    )
                    next_id += 1
                    by_name[name] = pdev
                    existing_lower.add(name.lower())
                    added_devices.append(pdev)

            # 2. Plan any newly added links
            added_links: list[dict[str, str]] = []
            new_links_for_existing: dict[str, list[tuple[str, str]]] = {}
            if add_links:
                lower_to_canon = {n.lower(): n for n in by_name}

                def _canon_dev(raw_name: str) -> str:
                    if raw_name in by_name:
                        return raw_name
                    low = raw_name.lower()
                    if low in lower_to_canon:
                        return lower_to_canon[low]
                    raise ValueError(
                        f"Link references unknown device '{raw_name}'. "
                        f"Known devices: {', '.join(by_name)}."
                    )

                for raw_link in add_links:
                    if isinstance(raw_link, (list, tuple)) and len(raw_link) == 2:
                        d1, p1 = _parse_endpoint(str(raw_link[0]))
                        d2, p2 = _parse_endpoint(str(raw_link[1]))
                    elif isinstance(raw_link, dict):
                        if "from_device" in raw_link and "to_device" in raw_link:
                            d1 = str(raw_link["from_device"]).strip()
                            p1 = str(raw_link.get("from_port") or "").strip() or None
                            d2 = str(raw_link["to_device"]).strip()
                            p2 = str(raw_link.get("to_port") or "").strip() or None
                        elif "from" in raw_link and "to" in raw_link:
                            d1, p1 = _parse_endpoint(str(raw_link["from"]))
                            d2, p2 = _parse_endpoint(str(raw_link["to"]))
                        else:
                            raise ValueError(f"Invalid link specification: {raw_link}")
                    else:
                        raise ValueError(f"Unsupported link format: {raw_link}")

                    c1, c2 = _canon_dev(d1), _canon_dev(d2)
                    if c1 == c2:
                        raise ValueError(f"Self-loop link on device '{c1}' is not supported.")

                    dev1, dev2 = by_name[c1], by_name[c2]
                    port1 = normalize_hcl_port(p1, dev1.template) if p1 else _next_free_port(dev1)
                    port2 = normalize_hcl_port(p2, dev2.template) if p2 else _next_free_port(dev2)

                    if port1 in dev1.links:
                        raise ValueError(
                            f"Port conflict: {dev1.name} {port1} is already connected to {dev1.links[port1]}."
                        )
                    if port2 in dev2.links:
                        raise ValueError(
                            f"Port conflict: {dev2.name} {port2} is already connected to {dev2.links[port2]}."
                        )

                    dev1.links[port1] = f"{dev2.name} {port2}"
                    dev2.links[port2] = f"{dev1.name} {port1}"
                    if dev1.name in existing_names:
                        new_links_for_existing.setdefault(dev1.name, []).append(
                            (port1, f"{dev2.name} {port2}")
                        )
                    if dev2.name in existing_names:
                        new_links_for_existing.setdefault(dev2.name, []).append(
                            (port2, f"{dev1.name} {port1}")
                        )
                    added_links.append(
                        {
                            "from_device": dev1.name,
                            "from_port": port1,
                            "to_device": dev2.name,
                            "to_port": port2,
                        }
                    )

            # 3. Resolve and stage only modified entries (keep untouched members streamed on disk)
            all_dev_names = list(by_name.keys())
            base_cfg_map = _resolve_config_keys(base_configs, all_dev_names)
            cfg_map = _resolve_config_keys(configs, all_dev_names)

            overrides: dict[str, bytes] = {}

            def _ensure_dev_in_project_json(dev_name: str) -> None:
                nonlocal pj_dirty
                info_item = dev_info_by_lower.get(dev_name.lower())
                if info_item is not None:
                    if not info_item.get("configPath"):
                        info_item["configPath"] = f"DeviceConfig\\{dev_name}.cfg"
                        pj_dirty = True
                else:
                    pdev = by_name[dev_name]
                    new_info = {
                        "resourceName": pdev.name,
                        "resourceCategory": pdev.template.category,
                        "resourceModel": pdev.template.net_model,
                        "resourceVersion": pdev.template.version,
                        "configPath": f"DeviceConfig\\{pdev.name}.cfg",
                    }
                    dev_info_list.append(new_info)
                    dev_info_by_lower[pdev.name.lower()] = new_info
                    pj_dirty = True

            # Ensure newly added devices get default configs + project.json entries
            for ndev in added_devices:
                cfg_key = f"{zip_prefix}DeviceConfig/{ndev.name}.cfg"
                if ndev.name not in cfg_map and ndev.name not in base_cfg_map:
                    overrides[cfg_key] = _build_default_cfg(ndev).encode("utf-8")
                    lower_entry_map[cfg_key.lower()] = cfg_key
                new_info = {
                    "resourceName": ndev.name,
                    "resourceCategory": ndev.template.category,
                    "resourceModel": ndev.template.net_model,
                    "resourceVersion": ndev.template.version,
                    "configPath": f"DeviceConfig\\{ndev.name}.cfg",
                }
                dev_info_list.append(new_info)
                dev_info_by_lower[ndev.name.lower()] = new_info
                pj_dirty = True

            updated_configs_set: set[str] = set()
            updated_configs_order: list[str] = []

            def _record_updated(dev_name: str) -> None:
                if dev_name not in updated_configs_set:
                    updated_configs_set.add(dev_name)
                    updated_configs_order.append(dev_name)

            # Apply base_configs first (always replace mode)
            for dev_name, raw_cfg in base_cfg_map.items():
                cfg_key = _cfg_zip_key(dev_name)
                final_cfg = _normalize_config_text(raw_cfg)
                if not final_cfg:
                    final_cfg = _build_default_cfg(by_name[dev_name])
                overrides[cfg_key] = final_cfg.encode("utf-8")
                lower_entry_map[cfg_key.lower()] = cfg_key
                _record_updated(dev_name)
                _ensure_dev_in_project_json(dev_name)

            # Apply primary configs (replace or append)
            for dev_name, raw_cfg in cfg_map.items():
                cfg_key = _cfg_zip_key(dev_name)
                if mode == "append" and (cfg_key in overrides or cfg_key in existing_member_set):
                    if cfg_key in overrides:
                        existing_cfg = overrides[cfg_key].decode("utf-8", errors="replace")
                    else:
                        existing_cfg = zf.read(cfg_key).decode("utf-8", errors="replace")
                    final_cfg = _merge_append_config(existing_cfg, raw_cfg)
                else:
                    final_cfg = _normalize_config_text(raw_cfg)
                    if not final_cfg:
                        final_cfg = _build_default_cfg(by_name[dev_name])
                overrides[cfg_key] = final_cfg.encode("utf-8")
                lower_entry_map[cfg_key.lower()] = cfg_key
                _record_updated(dev_name)
                _ensure_dev_in_project_json(dev_name)

            # 4. Patch `.net` only if topology structure changed (preserve byte-for-byte otherwise)
            topo_changed = bool(
                added_devices or added_links or removed_device_set or removed_ports_by_dev
            )
            if topo_changed:
                patched_net = _patch_net_text(
                    net_text,
                    new_links_for_existing,
                    added_devices,
                    removed_devices=removed_device_set,
                    removed_ports_by_dev=removed_ports_by_dev,
                )
                overrides[net_member] = patched_net.encode("utf-8")
                updated_topo = parse_net_text(patched_net, str(archive_path), slug)
            else:
                updated_topo = topo

            # 5. Update project.json and embedded README.md when needed
            if description is not None:
                pinfo["introduction"] = description
                pj_dirty = True

            if pj_dirty:
                overrides[pj_member] = json.dumps(
                    project_json, ensure_ascii=False, indent=1
                ).encode("utf-8")

            if topo_changed or description is not None:
                readme_member = f"{zip_prefix}README.md"
                if readme_member.lower() in lower_entry_map:
                    readme_member = lower_entry_map[readme_member.lower()]
                readme_text = _render_readme(
                    project_name=str(pinfo.get("name") or slug),
                    description=str(pinfo.get("introduction") or ""),
                    devices_meta=[
                        {
                            "name": d.name,
                            "model": d.model,
                            "device_id": d.device_id,
                        }
                        for d in updated_topo.devices
                    ],
                    links=updated_topo.links,
                )
                overrides[readme_member] = readme_text.encode("utf-8")

        # 6. Atomically rewrite the exact same `.hcl` file, streaming untouched members
        final_members = _rewrite_zip_streaming_atomic(archive_path, overrides, deletes=deletes)

    embedded_cfgs = sorted(
        k for k in final_members if k.replace("\\", "/").lower().endswith(".cfg")
    )
    return {
        "ok": True,
        "hcl_archive": str(archive_path),
        "project_name": str(pinfo.get("name") or slug),
        "config_mode": mode,
        "updated_configs": updated_configs_order,
        "added_devices": [d.name for d in added_devices],
        "added_links": added_links,
        "removed_devices": removed_device_names,
        "removed_links": removed_links_out,
        "device_count": len(updated_topo.devices),
        "link_count": len(updated_topo.links),
        "embedded_configs": embedded_cfgs,
    }
