"""Discovery and topology parsing for H3C Cloud Lab (HCL) & VirtualBox."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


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
    candidates: list[Path] = []
    env_dir = os.environ.get("HCL_INSTALL_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    vbox_env = os.environ.get("HCL_VBOXMANAGE")
    if vbox_env:
        candidates.append(Path(vbox_env).parent)
    vbox_msi = os.environ.get("VBOX_MSI_INSTALL_PATH")
    if vbox_msi:
        candidates.append(Path(vbox_msi))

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
            return path
    return None


def find_vboxmanage() -> str | None:
    """Locate VBoxManage.exe (checking HCL bundled VirtualBox first)."""
    env_path = os.environ.get("HCL_VBOXMANAGE")
    if env_path and Path(env_path).is_file():
        return str(Path(env_path))

    hcl_dir = find_hcl_install_dir()
    if hcl_dir and (hcl_dir / "VBoxManage.exe").is_file():
        return str(hcl_dir / "VBoxManage.exe")

    vbox_msi = os.environ.get("VBOX_MSI_INSTALL_PATH")
    if vbox_msi:
        p = Path(vbox_msi) / "VBoxManage.exe"
        if p.is_file():
            return str(p)

    for candidate in (
        Path("C:/Program Files/Oracle/VirtualBox/VBoxManage.exe"),
        Path("D:/Program Files/Oracle/VirtualBox/VBoxManage.exe"),
        Path("E:/HCL/VBoxManage.exe"),
    ):
        if candidate.is_file():
            return str(candidate)

    found = shutil.which("VBoxManage") or shutil.which("VBoxManage.exe")
    return found


def find_hcl_projects_dir() -> Path | None:
    """Locate the default HCL projects directory."""
    env_dir = os.environ.get("HCL_PROJECTS_DIR")
    if env_dir and Path(env_dir).is_dir():
        return Path(env_dir)

    home = Path.home()
    for candidate in (
        home / "hcl" / "projects",
        home / "HCL" / "projects",
        home / "hcl" / "Projects",
    ):
        if candidate.is_dir():
            return candidate
    return None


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


def detect_active_topo_paths() -> dict[str, str]:
    """Read SimwareWrapper logs to map active topo names (e.g. 'topo1') to project dirs."""
    mapping: dict[str, str] = {}
    hcl_dir = find_hcl_install_dir()
    if not hcl_dir:
        return mapping
    log_dir = hcl_dir / "Log" / "SimwareWrapperLog"
    if not log_dir.is_dir():
        return mapping

    log_files = sorted(
        log_dir.glob("*.log"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for log_file in log_files[:3]:
        try:
            content = log_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in WRAPPER_TOPO_RE.finditer(content):
            topo = match.group("topo").strip()
            path = match.group("path").strip()
            if topo and path:
                mapping[topo.lower()] = path
    return mapping


def _is_tcp_port_open(host: str, port: int, timeout: float = 0.15) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def detect_hcl_telnet_ports(verify_open: bool = True) -> dict[str, int]:
    """Parse HCL.log to map VirtualBox serial pipes to HCL's local Telnet console relay ports."""
    mapping: dict[str, int] = {}
    hcl_dir = find_hcl_install_dir()
    if not hcl_dir:
        return mapping
    log_dir = hcl_dir / "Log" / "HCLLog"
    if not log_dir.is_dir():
        return mapping

    log_files = sorted(
        log_dir.glob("*.log"),
        key=lambda p: p.stat().st_mtime,
    )
    for log_file in log_files[-3:]:
        try:
            content = log_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in content.splitlines():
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

    if verify_open and mapping:
        mapping = {
            pipe: port
            for pipe, port in mapping.items()
            if _is_tcp_port_open("127.0.0.1", port)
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
            except (OSError, json.JSONDecodeError):
                pass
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


def list_hcl_projects() -> list[dict[str, Any]]:
    """List available HCL projects under the HCL projects directory."""
    proj_dir = find_hcl_projects_dir()
    if not proj_dir:
        return []

    results: list[dict[str, Any]] = []
    for entry in sorted(
        proj_dir.iterdir(),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    ):
        if entry.is_dir() and list(entry.glob("*.net")):
            name = entry.name
            pj = entry / "project.json"
            if pj.is_file():
                try:
                    data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
                    name = data.get("projectInfo", {}).get("name") or name
                except Exception:
                    pass
            results.append(
                {
                    "name": name,
                    "folder": entry.name,
                    "path": str(entry),
                    "type": "project_dir",
                }
            )
        elif entry.is_file() and entry.suffix.lower() == ".hcl":
            name = entry.stem
            try:
                with zipfile.ZipFile(entry, "r") as zf:
                    json_names = [
                        n for n in zf.namelist() if n.lower().endswith("project.json")
                    ]
                    if json_names:
                        data = json.loads(
                            zf.read(json_names[0]).decode("utf-8", errors="replace")
                        )
                        name = data.get("projectInfo", {}).get("name") or name
            except Exception:
                pass
            results.append(
                {
                    "name": name,
                    "folder": entry.name,
                    "path": str(entry),
                    "type": "hcl_archive",
                }
            )
    return results


def discover_vms(
    include_stopped: bool = False,
    include_templates: bool = False,
) -> list[DiscoveredDevice]:
    """Discover VirtualBox VMs (especially HCL simulated devices) and enrich with topology."""
    cmd = ["list", "vms"] if include_stopped else ["list", "runningvms"]
    rc, stdout, stderr = _run_vboxmanage(cmd)
    if rc != 0:
        raise RuntimeError(f"VBoxManage {' '.join(cmd)} failed: {stderr.strip()}")

    topo_paths = detect_active_topo_paths()
    telnet_ports = detect_hcl_telnet_ports(verify_open=True)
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
            except Exception:
                pass
        topo_cache[key] = None
        return None

    devices: list[DiscoveredDevice] = []
    for line in stdout.splitlines():
        m = VM_LINE_RE.match(line.strip())
        if not m:
            continue
        vm_name, uuid = m.group(1), m.group(2)
        if not include_templates and vm_name.lower() in ("simware_base",):
            continue
        rc_info, info_out, _ = _run_vboxmanage(
            ["showvminfo", uuid, "--machinereadable"]
        )
        info = _parse_machinereadable(info_out) if rc_info == 0 else {}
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


def get_running_hcl_processes() -> list[dict[str, Any]]:
    """Check whether HCL / VirtualBox processes are currently running."""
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
