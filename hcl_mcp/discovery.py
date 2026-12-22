"""Discovery and topology parsing for H3C Cloud Lab (HCL) & VirtualBox."""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .logging_utils import get_logger

logger = get_logger(__name__)


PORT_KEY_RE = re.compile(
    r"^(?:M-?GE|GE|XGE|FGE|HGE|TGE|FE|Eth|Ser|POS|BRI|E1|T1|E3|T3|ATM|WLAN-Radio|Aux|Console)[_\-\s]?\d+(?:/\d+)*$",
    re.IGNORECASE,
)
VM_LINE_RE = re.compile(r'^"(.+?)"\s+\{([0-9a-fA-F-]+)\}$')
TOPO_DEV_RE = re.compile(r"^(?P<topo>.+?)[-_]device(?P<id>\d+)$", re.IGNORECASE)
WRAPPER_TOPO_RE = re.compile(
    r"TopoName is (?P<topo>[^,\s]+),\s*TopoPath is ['\"](?P<path>[^'\"]+)['\"]"
)
TELNET_CREATE_RE = re.compile(
    r"create_telnet_server\s+success\s+strPipeName:(?P<pipe>[^,\s]+),\s*telnet_port:(?P<port>\d+)",
    re.IGNORECASE,
)
TELNET_CLOSE_RE = re.compile(
    r"(?:close\s+telnet_server|clear\s+telnet\s+success)\s+strPipeName:(?P<pipe>[^,\s]+)",
    re.IGNORECASE,
)
SECTION_RE = re.compile(r"^\s*\[\[(.+?)\]\]\s*$")
HCL_PROCESS_RE = re.compile(
    r"H3C Cloud Lab|HCL|VBox|VirtualBox|Simware|vpcs",
    re.IGNORECASE,
)

# Internal caches (protected by locks; automatically invalidated on env/file changes)
_PATH_CACHE_LOCK = threading.Lock()
_HCL_DIR_CACHE: tuple[tuple[str | None, ...], Path] | None = None
_VBOX_CACHE: tuple[tuple[str | None, ...], str] | None = None
_PROJECTS_DIR_CACHE: tuple[str | None, Path] | None = None

_LOG_CACHE_LOCK = threading.Lock()
_TOPO_LOG_CACHE: tuple[tuple[tuple[str, int, int], ...], dict[str, str]] | None = None
_TELNET_LOG_CACHE: tuple[tuple[tuple[str, int, int], ...], dict[str, int]] | None = None

_VM_CACHE_LOCK = threading.Lock()
_VM_CACHE_TTL_S = 2.5
_VM_CACHE: dict[tuple[bool, bool], tuple[float, list["DiscoveredDevice"]]] = {}
_SHOWVMINFO_MAX_WORKERS = 4

_PROJECT_CACHE_LOCK = threading.Lock()
_PROJECT_META_CACHE: dict[str, tuple[tuple[int, int], str]] = {}


@dataclass
class ConsoleEndpoint:
    transport: str  # "pipe" | "tcp" | "none"
    target: str  # "\\.\pipe\topo1-device1" or "127.0.0.1:2001"
    raw_mode: str = ""


@dataclass
class DiscoveredDevice:
    vm_name: str
    uuid: str
    state: str
    device_name: str  # Friendly HCL name (e.g. MSR36-20_1), falls back to vm_name
    device_id: int | None = None
    topo_name: str | None = None
    model: str = ""
    category: str = ""
    version: str = ""
    console: ConsoleEndpoint = field(
        default_factory=lambda: ConsoleEndpoint("none", "")
    )
    host_only_adapters: list[str] = field(default_factory=list)
    config_file: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


@dataclass
class TopologyDevice:
    name: str
    model: str
    device_id: int | None = None
    category: str = ""
    version: str = ""
    bridge_mac: str = ""
    slot0: str = ""
    config_path: str | None = None
    links: dict[str, str] = field(default_factory=dict)


@dataclass
class TopologyInfo:
    project_name: str
    project_path: str
    hcl_version: str = ""
    devices: list[TopologyDevice] = field(default_factory=list)
    links: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_name": self.project_name,
            "project_path": self.project_path,
            "hcl_version": self.hcl_version,
            "device_count": len(self.devices),
            "link_count": len(self.links),
            "devices": [asdict(d) for d in self.devices],
            "links": self.links,
        }


def find_hcl_install_dir() -> Path | None:
    """Locate the H3C Cloud Lab installation directory."""
    global _HCL_DIR_CACHE
    env_key = (
        os.environ.get("HCL_INSTALL_DIR"),
        os.environ.get("HCL_VBOXMANAGE"),
        os.environ.get("VBOX_MSI_INSTALL_PATH"),
    )
    with _PATH_CACHE_LOCK:
        if _HCL_DIR_CACHE is not None and _HCL_DIR_CACHE[0] == env_key:
            cached = _HCL_DIR_CACHE[1]
            if (cached / "H3C Cloud Lab.exe").is_file():
                return cached

    candidates: list[Path] = []
    if env_key[0]:
        candidates.append(Path(env_key[0]))
    if env_key[1]:
        candidates.append(Path(env_key[1]).parent)
    if env_key[2]:
        candidates.append(Path(env_key[2]))

    for drive in ("E", "C", "D", "F"):
        candidates.extend(
            [
                Path(f"{drive}:/HCL"),
                Path(f"{drive}:/Program Files/HCL"),
                Path(f"{drive}:/Program Files (x86)/HCL"),
                Path(f"{drive}:/Program Files/H3C/HCL"),
            ]
        )

    for path in candidates:
        if (path / "H3C Cloud Lab.exe").is_file():
            with _PATH_CACHE_LOCK:
                _HCL_DIR_CACHE = (env_key, path)
            return path
    return None


def find_vboxmanage() -> str | None:
    """Locate VBoxManage.exe (checking HCL bundled VirtualBox first)."""
    global _VBOX_CACHE
    env_key = (
        os.environ.get("HCL_VBOXMANAGE"),
        os.environ.get("HCL_INSTALL_DIR"),
        os.environ.get("VBOX_MSI_INSTALL_PATH"),
    )
    with _PATH_CACHE_LOCK:
        if _VBOX_CACHE is not None and _VBOX_CACHE[0] == env_key:
            cached = _VBOX_CACHE[1]
            if Path(cached).is_file():
                return cached

    found: str | None = None
    if env_key[0] and Path(env_key[0]).is_file():
        found = str(Path(env_key[0]))
    else:
        hcl_dir = find_hcl_install_dir()
        if hcl_dir and (hcl_dir / "VBoxManage.exe").is_file():
            found = str(hcl_dir / "VBoxManage.exe")
        elif env_key[2] and (Path(env_key[2]) / "VBoxManage.exe").is_file():
            found = str(Path(env_key[2]) / "VBoxManage.exe")
        else:
            for candidate in (
                Path("C:/Program Files/Oracle/VirtualBox/VBoxManage.exe"),
                Path("D:/Program Files/Oracle/VirtualBox/VBoxManage.exe"),
                Path("E:/HCL/VBoxManage.exe"),
            ):
                if candidate.is_file():
                    found = str(candidate)
                    break
            if not found:
                found = shutil.which("VBoxManage") or shutil.which("VBoxManage.exe")

    if found:
        with _PATH_CACHE_LOCK:
            _VBOX_CACHE = (env_key, found)
    return found


def find_hcl_projects_dir() -> Path | None:
    """Locate the default HCL projects directory."""
    global _PROJECTS_DIR_CACHE
    env_dir = os.environ.get("HCL_PROJECTS_DIR")
    with _PATH_CACHE_LOCK:
        if _PROJECTS_DIR_CACHE is not None and _PROJECTS_DIR_CACHE[0] == env_dir:
            cached = _PROJECTS_DIR_CACHE[1]
            if cached.is_dir():
                return cached

    found: Path | None = None
    if env_dir and Path(env_dir).is_dir():
        found = Path(env_dir)
    else:
        home = Path.home()
        for candidate in (
            home / "hcl" / "projects",
            home / "HCL" / "projects",
            home / "hcl" / "Projects",
        ):
            if candidate.is_dir():
                found = candidate
                break

    if found is not None:
        with _PATH_CACHE_LOCK:
            _PROJECTS_DIR_CACHE = (env_dir, found)
    return found


def _run_vboxmanage(args: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
    vbox = find_vboxmanage()
    if not vbox:
        raise FileNotFoundError(
            "VBoxManage.exe not found. Set HCL_VBOXMANAGE environment variable."
        )
    proc = subprocess.run(
        [vbox, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return proc.returncode, proc.stdout, proc.stderr


def _parse_machinereadable(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip().strip('"')
        v = v.strip()
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            v = v[1:-1]
        result[k] = v
    return result


def _parse_uart_endpoint(info: dict[str, str]) -> ConsoleEndpoint:
    for idx in (1, 2, 3, 4):
        mode = info.get(f"uartmode{idx}", "")
        if not mode or mode.lower() in ("disconnected", "off"):
            continue
        parts = mode.split(",", 1)
        kind = parts[0].strip().lower()
        target = parts[1].strip() if len(parts) > 1 else ""
        if kind in ("server", "client") and target:
            return ConsoleEndpoint(transport="pipe", target=target, raw_mode=mode)
        if kind in ("tcpserver", "tcpclient") and target:
            if ":" not in target:
                target = f"127.0.0.1:{target}"
            return ConsoleEndpoint(transport="tcp", target=target, raw_mode=mode)
    return ConsoleEndpoint(transport="none", target="", raw_mode="")


def _safe_stat_sig(path: Path) -> tuple[str, int, int]:
    try:
        st = path.stat()
        return (str(path), st.st_mtime_ns, st.st_size)
    except OSError:
        return (str(path), 0, 0)


def _safe_mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def detect_active_topo_paths() -> dict[str, str]:
    """Read SimwareWrapper logs (streamed & fingerprint-cached) to map topo names to project dirs."""
    global _TOPO_LOG_CACHE
    hcl_dir = find_hcl_install_dir()
    if not hcl_dir:
        return {}
    log_dir = hcl_dir / "Log" / "SimwareWrapperLog"
    if not log_dir.is_dir():
        return {}

    log_files = sorted(
        log_dir.glob("*.log"),
        key=_safe_mtime,
        reverse=True,
    )[:3]
    sig = tuple(_safe_stat_sig(p) for p in log_files)
    with _LOG_CACHE_LOCK:
        if _TOPO_LOG_CACHE is not None and _TOPO_LOG_CACHE[0] == sig:
            return dict(_TOPO_LOG_CACHE[1])

    mapping: dict[str, str] = {}
    for log_file in log_files:
        try:
            with log_file.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    for match in WRAPPER_TOPO_RE.finditer(line):
                        topo = match.group("topo").strip()
                        path = match.group("path").strip()
                        if topo and path:
                            mapping[topo.lower()] = path
        except OSError:
            continue

    with _LOG_CACHE_LOCK:
        _TOPO_LOG_CACHE = (sig, dict(mapping))
    return mapping


def _is_tcp_port_open(host: str, port: int, timeout: float = 0.15) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def detect_hcl_telnet_ports(verify_open: bool = True) -> dict[str, int]:
    """Parse HCL.log (streamed & fingerprint-cached) to map VirtualBox serial pipes to local Telnet ports."""
    global _TELNET_LOG_CACHE
    hcl_dir = find_hcl_install_dir()
    if not hcl_dir:
        return {}
    log_dir = hcl_dir / "Log" / "HCLLog"
    if not log_dir.is_dir():
        return {}

    log_files = sorted(
        log_dir.glob("*.log"),
        key=_safe_mtime,
    )[-3:]
    sig = tuple(_safe_stat_sig(p) for p in log_files)

    mapping: dict[str, int] | None = None
    with _LOG_CACHE_LOCK:
        if _TELNET_LOG_CACHE is not None and _TELNET_LOG_CACHE[0] == sig:
            mapping = dict(_TELNET_LOG_CACHE[1])

    if mapping is None:
        mapping = {}
        for log_file in log_files:
            try:
                with log_file.open("r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        if "telnet" not in line.lower():
                            continue
                        m_open = TELNET_CREATE_RE.search(line)
                        if m_open:
                            pipe = m_open.group("pipe").strip().lower()
                            port = int(m_open.group("port"))
                            mapping[pipe] = port
                            continue
                        m_close = TELNET_CLOSE_RE.search(line)
                        if m_close:
                            pipe = m_close.group("pipe").strip().lower()
                            mapping.pop(pipe, None)
            except OSError:
                continue
        with _LOG_CACHE_LOCK:
            _TELNET_LOG_CACHE = (sig, dict(mapping))

    if verify_open and mapping:
        items = list(mapping.items())
        if len(items) == 1:
            pipe, port = items[0]
            mapping = {pipe: port} if _is_tcp_port_open("127.0.0.1", port) else {}
        else:
            workers = min(8, len(items))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                checks = list(
                    pool.map(lambda it: _is_tcp_port_open("127.0.0.1", it[1]), items)
                )
            mapping = {
                pipe: port
                for (pipe, port), ok in zip(items, checks)
                if ok
            }
    return mapping


def parse_net_text(text: str, project_path: str, project_name: str = "") -> TopologyInfo:
    """Parse an HCL `.net` topology file."""
    hcl_version = ""
    devices: list[TopologyDevice] = []
    current: TopologyDevice | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("version") and "=" in line and current is None:
            hcl_version = line.split("=", 1)[1].strip()
            continue
        sec_match = SECTION_RE.match(raw_line)
        if sec_match:
            header = sec_match.group(1).strip()
            parts = header.split(None, 1)
            if len(parts) == 2:
                model, name = parts[0].strip(), parts[1].strip()
            else:
                model, name = "", parts[0].strip()
            current = TopologyDevice(name=name, model=model)
            devices.append(current)
            continue
        if raw_line.startswith("[") and not raw_line.startswith("[["):
            current = None
            continue
        if current is not None and "=" in line:
            k, v = [p.strip() for p in line.split("=", 1)]
            k_low = k.lower()
            if k_low == "device_id":
                try:
                    current.device_id = int(v)
                except ValueError:
                    pass
            elif k_low == "bridge_mac":
                current.bridge_mac = v
            elif k_low == "slot0":
                current.slot0 = v
            elif PORT_KEY_RE.match(k):
                current.links[k] = v

    # Deduplicate undirected links
    links: list[dict[str, str]] = []
    seen: set[tuple[tuple[str, str], tuple[str, str]]] = set()
    for dev in devices:
        for local_port, remote_spec in dev.links.items():
            rparts = remote_spec.split(None, 1)
            remote_dev = rparts[0] if rparts else remote_spec
            remote_port = rparts[1] if len(rparts) > 1 else ""
            a = (dev.name, local_port)
            b = (remote_dev, remote_port)
            key = (a, b) if a <= b else (b, a)
            if key not in seen:
                seen.add(key)
                links.append(
                    {
                        "from_device": dev.name,
                        "from_port": local_port,
                        "to_device": remote_dev,
                        "to_port": remote_port,
                    }
                )

    return TopologyInfo(
        project_name=project_name or Path(project_path).stem,
        project_path=project_path,
        hcl_version=hcl_version,
        devices=devices,
        links=links,
    )


def parse_hcl_project(path_str: str) -> TopologyInfo:
    """Parse an HCL project directory, `.net` file, or `.hcl` archive."""
    path = Path(path_str)
    if not path.exists():
        raise FileNotFoundError(f"HCL project path not found: {path_str}")

    if path.is_file() and path.suffix.lower() == ".net":
        return parse_net_text(
            path.read_text(encoding="utf-8", errors="replace"),
            str(path.parent),
            path.stem,
        )

    if path.is_file() and path.suffix.lower() == ".hcl":
        with zipfile.ZipFile(path, "r") as zf:
            net_names = [n for n in zf.namelist() if n.lower().endswith(".net")]
            if not net_names:
                raise ValueError(f"No .net file found inside archive: {path_str}")
            net_text = zf.read(net_names[0]).decode("utf-8", errors="replace")
            topo = parse_net_text(net_text, str(path), path.stem)
            json_names = [
                n for n in zf.namelist() if n.lower().endswith("project.json")
            ]
            if json_names:
                _merge_project_json(
                    topo,
                    json.loads(zf.read(json_names[0]).decode("utf-8", errors="replace")),
                    base_dir=None,
                )
            return topo

    if path.is_dir():
        net_files = list(path.glob("*.net"))
        if not net_files:
            raise FileNotFoundError(f"No .net file found in directory: {path_str}")
        topo = parse_net_text(
            net_files[0].read_text(encoding="utf-8", errors="replace"),
            str(path),
            path.name,
        )
        pj = path / "project.json"
        if pj.is_file():
            try:
                _merge_project_json(
                    topo,
                    json.loads(pj.read_text(encoding="utf-8", errors="replace")),
                    base_dir=path,
                )
            except (OSError, json.JSONDecodeError) as exc:
                logger.debug("Failed to parse project.json in %s: %s", path, exc)
        return topo

    raise ValueError(f"Unsupported HCL project path: {path_str}")


def _merge_project_json(
    topo: TopologyInfo, data: dict[str, Any], base_dir: Path | None
) -> None:
    pinfo = data.get("projectInfo", {})
    if isinstance(pinfo, dict) and pinfo.get("name"):
        topo.project_name = str(pinfo["name"])
    dev_map = {d.name: d for d in topo.devices}
    for item in data.get("deviceInfoList", []):
        if not isinstance(item, dict):
            continue
        rname = item.get("resourceName")
        if rname and rname in dev_map:
            dev = dev_map[rname]
            dev.category = str(item.get("resourceCategory", dev.category))
            dev.model = str(item.get("resourceModel", dev.model))
            dev.version = str(item.get("resourceVersion", dev.version))
            cpath = item.get("configPath")
            if cpath:
                dev.config_path = (
                    str(base_dir / cpath) if base_dir is not None else str(cpath)
                )


def read_config_from_hcl_archive(
    archive_path: str | Path,
    device_name: str,
    config_path_hint: str | None = None,
) -> tuple[str, str]:
    """Read a device's `.cfg` text directly from inside a `.hcl` zip archive.

    Returns:
        Tuple of (zip_member_name, config_text).
    """
    path = Path(archive_path)
    if not path.is_file() or path.suffix.lower() != ".hcl":
        raise FileNotFoundError(f"HCL archive not found: {archive_path}")

    with zipfile.ZipFile(path, "r") as zf:
        names = [info.filename for info in zf.infolist() if not info.is_dir()]
        lower_map = {n.replace("\\", "/").lower(): n for n in names}

        candidates: list[str] = []
        if config_path_hint:
            hint_posix = config_path_hint.replace("\\", "/").lstrip("/")
            candidates.append(hint_posix)
        candidates.append(f"DeviceConfig/{device_name}.cfg")

        for cand in candidates:
            cand_low = cand.lower()
            if cand_low in lower_map:
                member = lower_map[cand_low]
                return member, zf.read(member).decode("utf-8", errors="replace")
            # Also match with an optional root folder prefix inside the zip
            suffix = f"/{cand_low}"
            for norm_low, orig in lower_map.items():
                if norm_low.endswith(suffix):
                    return orig, zf.read(orig).decode("utf-8", errors="replace")

        target_leaf = f"{device_name.lower()}.cfg"
        for norm_low, orig in lower_map.items():
            if norm_low.rsplit("/", 1)[-1] == target_leaf:
                return orig, zf.read(orig).decode("utf-8", errors="replace")

    raise FileNotFoundError(
        f"Config file for device '{device_name}' not found inside archive: {archive_path}"
    )


def _read_cached_project_name(entry: Path, is_archive: bool) -> str:
    """Return project display name cached by (path, mtime_ns, size) to avoid re-opening `.hcl` zips."""
    cache_target = entry if is_archive else (entry / "project.json")
    default_name = entry.stem if is_archive else entry.name
    if not cache_target.is_file():
        return default_name
    try:
        st = cache_target.stat()
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        return default_name

    cache_key = str(cache_target).lower()
    with _PROJECT_CACHE_LOCK:
        hit = _PROJECT_META_CACHE.get(cache_key)
        if hit is not None and hit[0] == sig:
            return hit[1]

    name = default_name
    try:
        if is_archive:
            with zipfile.ZipFile(entry, "r") as zf:
                json_names = [
                    n for n in zf.namelist() if n.lower().endswith("project.json")
                ]
                if json_names:
                    data = json.loads(
                        zf.read(json_names[0]).decode("utf-8", errors="replace")
                    )
                    name = data.get("projectInfo", {}).get("name") or name
        else:
            data = json.loads(cache_target.read_text(encoding="utf-8", errors="replace"))
            name = data.get("projectInfo", {}).get("name") or name
    except Exception as exc:
        logger.debug("Failed to read project name from %s: %s", entry, exc)

    with _PROJECT_CACHE_LOCK:
        _PROJECT_META_CACHE[cache_key] = (sig, name)
    return name


def list_hcl_projects() -> list[dict[str, Any]]:
    """List available HCL projects under the HCL projects directory (with zip metadata cache)."""
    proj_dir = find_hcl_projects_dir()
    if not proj_dir:
        return []

    results: list[dict[str, Any]] = []
    try:
        entries = list(proj_dir.iterdir())
    except OSError as exc:
        logger.debug("Failed to list HCL projects dir %s: %s", proj_dir, exc)
        return results
    for entry in sorted(
        entries,
        key=_safe_mtime,
        reverse=True,
    ):
        if entry.is_dir() and list(entry.glob("*.net")):
            name = _read_cached_project_name(entry, is_archive=False)
            results.append(
                {
                    "name": name,
                    "folder": entry.name,
                    "path": str(entry),
                    "type": "project_dir",
                }
            )
        elif entry.is_file() and entry.suffix.lower() == ".hcl":
            name = _read_cached_project_name(entry, is_archive=True)
            results.append(
                {
                    "name": name,
                    "folder": entry.name,
                    "path": str(entry),
                    "type": "hcl_archive",
                }
            )
    return results


def is_hcl_vm(vm: DiscoveredDevice) -> bool:
    """Return True if a VirtualBox VM appears to belong to H3C Cloud Lab."""
    if vm.topo_name or vm.device_id is not None:
        return True
    if TOPO_DEV_RE.match(vm.vm_name):
        return True
    raw_low = (vm.console.raw_mode or "").lower()
    tgt_low = (vm.console.target or "").lower()
    if "hcl_telnet_relay" in raw_low:
        return True
    if vm.console.transport == "pipe" and any(
        tok in tgt_low for tok in ("topo", "device", "hcl", "simware")
    ):
        return True
    return False


def invalidate_vm_cache() -> None:
    """Clear the short-TTL VM discovery cache (e.g. after VM power changes or connect errors)."""
    with _VM_CACHE_LOCK:
        _VM_CACHE.clear()


def _query_showvminfo_batch(uuids: list[str]) -> dict[str, dict[str, str]]:
    """Query VirtualBox showvminfo for multiple VMs with conservative bounded parallelism."""
    if not uuids:
        return {}

    def _one(uuid: str) -> tuple[str, int, str]:
        rc, out, _ = _run_vboxmanage(["showvminfo", uuid, "--machinereadable"])
        return uuid, rc, out

    results: dict[str, dict[str, str]] = {}
    failed: list[str] = []

    if len(uuids) == 1:
        uuid, rc, out = _one(uuids[0])
        results[uuid] = _parse_machinereadable(out) if rc == 0 else {}
        return results

    workers = min(_SHOWVMINFO_MAX_WORKERS, len(uuids))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for uuid, rc, out in pool.map(_one, uuids):
            if rc == 0:
                results[uuid] = _parse_machinereadable(out)
            else:
                failed.append(uuid)

    # Serial retry once for any COM-busy failure on older VirtualBox VBoxSVC
    for uuid in failed:
        rc, out, _ = _run_vboxmanage(["showvminfo", uuid, "--machinereadable"])
        results[uuid] = _parse_machinereadable(out) if rc == 0 else {}

    return results


def discover_vms(
    include_stopped: bool = False,
    include_templates: bool = False,
    force_refresh: bool = False,
) -> list[DiscoveredDevice]:
    """Discover VirtualBox VMs (especially HCL simulated devices) and enrich with topology.

    Uses a short 2.5s single-flight cache by default to prevent O(N^2) VBoxManage storms
    during concurrent batch operations. Pass `force_refresh=True` for an immediate fresh probe.
    """
    cache_key = (bool(include_stopped), bool(include_templates))

    with _VM_CACHE_LOCK:
        if not force_refresh:
            cached = _VM_CACHE.get(cache_key)
            if cached is not None and (time.monotonic() - cached[0]) < _VM_CACHE_TTL_S:
                return list(cached[1])

        cmd = ["list", "vms"] if include_stopped else ["list", "runningvms"]
        rc, stdout, stderr = _run_vboxmanage(cmd)
        if rc != 0:
            raise RuntimeError(f"VBoxManage {' '.join(cmd)} failed: {stderr.strip()}")

        vm_entries: list[tuple[str, str]] = []
        for line in stdout.splitlines():
            m = VM_LINE_RE.match(line.strip())
            if not m:
                continue
            vm_name, uuid = m.group(1), m.group(2)
            if not include_templates and vm_name.lower() in ("simware_base",):
                continue
            vm_entries.append((vm_name, uuid))

        topo_paths = detect_active_topo_paths()
        telnet_ports = detect_hcl_telnet_ports(verify_open=True)
        info_by_uuid = _query_showvminfo_batch([u for _, u in vm_entries])
        topo_cache: dict[str, TopologyInfo | None] = {}

        def _get_topo(topo_name: str) -> TopologyInfo | None:
            key = topo_name.lower()
            if key in topo_cache:
                return topo_cache[key]
            path = topo_paths.get(key)
            if path and Path(path).exists():
                try:
                    topo_cache[key] = parse_hcl_project(path)
                    return topo_cache[key]
                except Exception as exc:
                    logger.debug("Failed to parse topology %s: %s", path, exc)
            topo_cache[key] = None
            return None

        devices: list[DiscoveredDevice] = []
        for vm_name, uuid in vm_entries:
            info = info_by_uuid.get(uuid, {})
            state = info.get("VMState", "running" if not include_stopped else "unknown")
            endpoint = _parse_uart_endpoint(info)
            if endpoint.transport == "pipe":
                relay_port = telnet_ports.get(endpoint.target.lower())
                if relay_port:
                    endpoint = ConsoleEndpoint(
                        transport="telnet",
                        target=f"127.0.0.1:{relay_port}",
                        raw_mode=f"hcl_telnet_relay,{relay_port} -> {endpoint.target}",
                    )

            host_only: list[str] = []
            for idx in range(1, 9):
                if info.get(f"nic{idx}") == "hostonly":
                    adapter = info.get(f"hostonlyadapter{idx}", "")
                    if adapter:
                        host_only.append(adapter)

            topo_name: str | None = None
            device_id: int | None = None
            tm = TOPO_DEV_RE.match(vm_name)
            if tm:
                topo_name = tm.group("topo")
                device_id = int(tm.group("id"))
            elif endpoint.transport == "pipe":
                pipe_leaf = endpoint.target.rsplit("\\", 1)[-1]
                pm = TOPO_DEV_RE.match(pipe_leaf)
                if pm:
                    topo_name = pm.group("topo")
                    device_id = int(pm.group("id"))

            dev = DiscoveredDevice(
                vm_name=vm_name,
                uuid=uuid,
                state=state,
                device_name=vm_name,
                device_id=device_id,
                topo_name=topo_name,
                console=endpoint,
                host_only_adapters=host_only,
            )

            # Enrich with HCL project metadata if matched
            if topo_name and device_id is not None:
                topo = _get_topo(topo_name)
                if topo:
                    for td in topo.devices:
                        if td.device_id == device_id:
                            dev.device_name = td.name
                            dev.model = td.model
                            dev.category = td.category
                            dev.version = td.version
                            dev.config_file = td.config_path
                            break

            devices.append(dev)

        _VM_CACHE[cache_key] = (time.monotonic(), list(devices))
        return devices


def vm_power_action(vm_identifier: str, action: str) -> dict[str, Any]:
    """Control a VirtualBox VM power state via VBoxManage."""
    action_low = action.lower().strip()
    valid = {
        "start": ["startvm", vm_identifier, "--type", "headless"],
        "poweroff": ["controlvm", vm_identifier, "poweroff"],
        "stop": ["controlvm", vm_identifier, "poweroff"],
        "reset": ["controlvm", vm_identifier, "reset"],
        "pause": ["controlvm", vm_identifier, "pause"],
        "resume": ["controlvm", vm_identifier, "resume"],
    }
    if action_low not in valid:
        raise ValueError(
            f"Unsupported VM action '{action}'. Choose from: {', '.join(valid)}"
        )
    rc, out, err = _run_vboxmanage(valid[action_low], timeout=30.0)
    invalidate_vm_cache()
    return {
        "ok": rc == 0,
        "action": action_low,
        "vm": vm_identifier,
        "stdout": out.strip(),
        "stderr": err.strip(),
    }


def list_active_hcl_pipes() -> list[str]:
    """List Windows named pipes that look like HCL/VirtualBox device pipes."""
    pipe_dir = Path(r"\\.\pipe")
    results: list[str] = []
    try:
        for name in os.listdir(str(pipe_dir)):
            low = name.lower()
            if "device" in low or "topo" in low or "hcl" in low or "vbox" in low:
                results.append(rf"\\.\pipe\{name}")
    except OSError:
        pass
    return sorted(results)


def _get_running_hcl_processes_win32() -> list[dict[str, Any]]:
    """Fast zero-subprocess Windows process enumeration via CreateToolhelp32Snapshot."""
    TH32CS_SNAPPROCESS = 0x00000002
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    MAX_PATH = 260

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.wintypes.DWORD),
            ("cntUsage", ctypes.wintypes.DWORD),
            ("th32ProcessID", ctypes.wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", ctypes.wintypes.DWORD),
            ("cntThreads", ctypes.wintypes.DWORD),
            ("th32ParentProcessID", ctypes.wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", ctypes.wintypes.DWORD),
            ("szExeFile", ctypes.c_wchar * MAX_PATH),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = ctypes.wintypes.BOOL
    kernel32.Process32NextW.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = ctypes.wintypes.BOOL
    kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
    kernel32.CloseHandle.restype = ctypes.wintypes.BOOL

    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        raise OSError(f"CreateToolhelp32Snapshot failed: {ctypes.get_last_error()}")

    results: list[dict[str, Any]] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            exe = entry.szExeFile
            proc_name = exe[:-4] if exe.lower().endswith(".exe") else exe
            if HCL_PROCESS_RE.search(proc_name):
                results.append({"ProcessName": proc_name, "Id": int(entry.th32ProcessID)})
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    return results


def get_running_hcl_processes() -> list[dict[str, Any]]:
    """Check whether HCL / VirtualBox processes are currently running."""
    if sys.platform == "win32":
        try:
            return _get_running_hcl_processes_win32()
        except Exception as exc:
            logger.debug("Win32 process snapshot failed; falling back to PowerShell: %s", exc)

    ps_cmd = (
        "Get-Process | Where-Object { $_.ProcessName -match "
        "'H3C Cloud Lab|HCL|VBox|VirtualBox|Simware|vpcs' } | "
        "Select-Object ProcessName, Id | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10.0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        raw = proc.stdout.strip()
        if not raw:
            return []
        data = json.loads(raw)
        if isinstance(data, dict):
            return [data]
        return data if isinstance(data, list) else []
    except Exception:
        return []
