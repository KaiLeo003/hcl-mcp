"""H3C Cloud Lab (HCL) MCP Server.

Provides native MCP tools, resources, and prompts to build, discover, connect to,
configure, inspect, backup, and test H3C Cloud Lab topologies and devices over
HCL Telnet Console Relays, VirtualBox Named Pipes, Telnet/TCP, and SSH.
"""

from __future__ import annotations

import atexit
import json
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from .capture import (
    default_capture_dir,
    find_running_vm,
    make_capture_filename,
    parse_pcap_file,
    select_target_nics,
    start_nic_trace,
    stop_nic_trace,
)
from .comware import SessionManager, clean_cli_text, extract_sysname, parse_ping_output
from .discovery import (
    detect_active_topo_paths,
    discover_vms,
    find_hcl_install_dir,
    find_hcl_projects_dir,
    find_vboxmanage,
    get_running_hcl_processes,
    list_active_hcl_pipes,
    list_hcl_projects,
    parse_hcl_project,
    read_config_from_hcl_archive,
    vm_power_action,
)
from .topology_builder import (
    _sanitize_slug,
    build_hcl_topology,
    resolve_hcl_archive_path,
    update_hcl_topology,
)
from .transports import available_transports


mcp = FastMCP(
    "h3c-hcl",
    instructions=(
        "H3C Cloud Lab (HCL) local automation server. "
        "IMPORTANT SINGLE-.HCL FILE RULE: When creating an HCL lab/topology, ALWAYS generate ONLY ONE "
        "single `.hcl` file per lab via `hcl_create_topology` (default `keep_project_dir=False`, leaving "
        "NO unpacked project folders and NO standalone `.cfg`/`.txt`/`.md` config files on disk), and embed "
        "ALL device startup configurations directly inside that single `.hcl` file via the `configs` argument. "
        "For any subsequent config additions, edits, new devices/links, or syncing live running device configs, "
        "ALWAYS call `hcl_update_topology` to update that SAME `.hcl` file in-place instead of creating a second "
        "`.hcl` file or separate config files. "
        "Also supports auto-discovering running HCL/VirtualBox devices and local Telnet console relays, "
        "connecting via Telnet / Named Pipe / TCP / SSH, running parallel batch commands, "
        "pushing Comware configurations safely (with auto `save force` and automatic `.hcl` file sync enabled by default), "
        "backing up configs, running ping tests, "
        "live .pcap packet capture via VirtualBox nictrace, and controlled Comware debugging. "
        "Call hcl_disconnect (or set auto_disconnect=True) when finished to release console sessions."
    ),
)

_sessions = SessionManager(idle_timeout_seconds=300.0)
_last_hcl_archive: Path | None = None
atexit.register(lambda: _sessions.disconnect(disconnect_all=True))


INSPECT_MODULE_COMMANDS: dict[str, list[str]] = {
    "base": [
        "display version",
        "display ip interface brief",
        "display interface brief",
    ],
    "routing": [
        "display ip routing-table",
    ],
    "lldp": [
        "display lldp neighbor-information list",
    ],
    "ospf": [
        "display ospf peer",
        "display ospf brief",
    ],
    "bgp": [
        "display bgp peer ipv4",
    ],
    "vlan": [
        "display vlan brief",
        "display port trunk",
    ],
    "stp": [
        "display stp brief",
    ],
    "arp": [
        "display arp",
    ],
    "mac": [
        "display mac-address",
    ],
    "nat": [
        "display nat all",
    ],
    "acl": [
        "display acl all",
    ],
    "vrrp": [
        "display vrrp verbose",
    ],
}


# ---------------------------------------------------------------------------
# Environment & Discovery Tools
# ---------------------------------------------------------------------------


@mcp.tool()
def hcl_status() -> dict[str, Any]:
    """Check H3C Cloud Lab & VirtualBox environment, active processes, pipes, aliases, and open MCP sessions."""
    hcl_dir = find_hcl_install_dir()
    vbox = find_vboxmanage()
    projects_dir = find_hcl_projects_dir()
    return {
        "hcl_install_dir": str(hcl_dir) if hcl_dir else None,
        "vboxmanage_path": vbox,
        "hcl_projects_dir": str(projects_dir) if projects_dir else None,
        "transports_available": available_transports(),
        "running_processes": get_running_hcl_processes(),
        "active_topo_paths": detect_active_topo_paths(),
        "active_named_pipes": list_active_hcl_pipes(),
        "known_sysname_aliases": _sessions.known_aliases(),
        "open_sessions": _sessions.list_sessions(),
        "last_hcl_archive": str(_last_hcl_archive) if _last_hcl_archive else None,
    }


@mcp.tool()
def hcl_discover_devices(
    include_stopped: bool = False,
    include_templates: bool = False,
) -> dict[str, Any]:
    """Auto-discover HCL / VirtualBox devices, live Telnet console relay ports / Named Pipes, and friendly names.

    Args:
        include_stopped: If True, include powered-off VMs in addition to running VMs.
        include_templates: If True, include VirtualBox base template VMs such as 'Simware_Base'.
    """
    vms = discover_vms(
        include_stopped=include_stopped,
        include_templates=include_templates,
    )
    pipes = list_active_hcl_pipes()
    return {
        "count": len(vms),
        "devices": [v.to_dict() for v in vms],
        "active_named_pipes": pipes,
        "known_sysname_aliases": _sessions.known_aliases(),
        "open_sessions": _sessions.list_sessions(),
        "last_hcl_archive": str(_last_hcl_archive) if _last_hcl_archive else None,
    }


@mcp.tool()
def hcl_get_topology(project_path: str | None = None) -> dict[str, Any]:
    """Parse an HCL project's topology (devices, models, port-to-port links, config files).

    Args:
        project_path: Path to an HCL project directory, `.net` file, or `.hcl` archive.
            If omitted, lists available projects and parses the active (or most recent) project.
    """
    if project_path:
        topo = parse_hcl_project(project_path)
        return topo.to_dict()

    active = detect_active_topo_paths()
    projects = list_hcl_projects()

    chosen_path: str | None = None
    for p in active.values():
        if Path(p).exists():
            chosen_path = p
            break
    if not chosen_path and projects:
        chosen_path = projects[0]["path"]

    result: dict[str, Any] = {
        "available_projects": projects,
        "active_topo_paths": active,
        "topology": None,
    }
    if chosen_path:
        try:
            result["topology"] = parse_hcl_project(chosen_path).to_dict()
        except Exception as exc:
            result["topology_error"] = str(exc)
    return result


@mcp.tool()
def hcl_create_topology(
    project_name: str,
    devices: list[dict[str, Any]],
    links: list[Any],
    configs: dict[str, str | list[str]] | None = None,
    output_dir: str | None = None,
    export_hcl_archive: bool = True,
    keep_project_dir: bool = False,
    description: str = "",
    overwrite: bool = False,
    open_in_hcl: bool = False,
) -> dict[str, Any]:
    """One-click H3C Cloud Lab topology builder: generates ONLY a single `.hcl` file with all configs embedded.

    By default (`keep_project_dir=False`, `export_hcl_archive=True`), writes ONLY one portable `<project_slug>.hcl`
    file on disk — no unpacked project directory and no separate `.cfg`/`.txt`/`.md` files. All device startup
    configurations passed in `configs` are embedded directly as `DeviceConfig/<name>.cfg` inside that `.hcl` file.

    Automatically assigns valid device_ids, bridge MACs, layered non-overlapping (x, y) canvas coordinates,
    normalizes port names (e.g. 'g0/0' -> 'GE_0/0', 's1/0' -> 'Ser_1/0'), and checks for port conflicts.
    To add or modify configs/devices/links later, call `hcl_update_topology` on the SAME `.hcl` file instead
    of creating another `.hcl` file.

    Args:
        project_name: Display name for the topology (e.g. 'OSPF_GRE_Lab').
        devices: List of device objects, e.g.:
            [{"name": "R1", "model": "MSR36-20"}, {"name": "SW1", "model": "S6850"}, {"name": "PC1", "model": "PC"}]
            Supported models/aliases: MSR36-20 (router), S6850 (switch), F1090/F1060 (firewall), PC, Server, AC, AP.
        links: List of links connecting devices, e.g.:
            [["R1:GE_0/0", "SW1:GE_0/24"], ["SW1:GE_0/1", "PC1:GE_0/1"]]
            or [["R1", "R2"]] to auto-allocate the next free ports.
        configs: Mapping of device name -> complete Comware startup config string or list of CLI lines.
            Embed all devices' configurations here so everything lives in this single `.hcl` file.
        output_dir: Parent directory for `<project_slug>.hcl`, or an explicit `.hcl` file path.
            Defaults to HCL's projects directory (`~/hcl/projects`).
        export_hcl_archive: Create the portable `.hcl` file for direct import in HCL (default True).
        keep_project_dir: Keep an unpacked project folder alongside `.hcl` (default False; leave False
            so only a single `.hcl` file is generated).
        description: Optional lab notes embedded in README.md and project.json inside the `.hcl` file.
        overwrite: Allow replacing an existing `.hcl` file of the same name.
        open_in_hcl: If True, launch `H3C Cloud Lab.exe` after generating the `.hcl` file.
    """
    global _last_hcl_archive
    result = build_hcl_topology(
        project_name=project_name,
        devices=devices,
        links=links,
        configs=configs,
        output_dir=output_dir,
        export_hcl_archive=export_hcl_archive,
        keep_project_dir=keep_project_dir,
        description=description,
        overwrite=overwrite,
    )
    if result.get("hcl_archive"):
        _last_hcl_archive = Path(result["hcl_archive"])
    if open_in_hcl:
        hcl_dir = find_hcl_install_dir()
        exe = (hcl_dir / "H3C Cloud Lab.exe") if hcl_dir else None
        if exe and exe.is_file():
            target_arg = result.get("hcl_archive") or result.get("net_file")
            subprocess.Popen(
                [str(exe), str(target_arg)],
                cwd=str(hcl_dir),
                creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
            )
            result["launched_hcl"] = True
        else:
            result["launched_hcl"] = False
            result["launch_note"] = "H3C Cloud Lab.exe not found; import the generated .hcl file manually."
    return result


@mcp.tool()
def hcl_update_topology(
    hcl_path: str,
    configs: dict[str, str | list[str]] | None = None,
    config_mode: str = "replace",
    add_devices: list[dict[str, Any]] | None = None,
    add_links: list[Any] | None = None,
    description: str | None = None,
    sync_from_running: bool = False,
    sync_devices: list[str] | None = None,
    auto_disconnect: bool = True,
) -> dict[str, Any]:
    """Update an existing `.hcl` file in-place: add/edit configs, add devices/links, or sync live configs.

    ALWAYS use this tool instead of creating a new `.hcl` file or writing standalone `.cfg`/`.txt` files
    whenever adding or modifying configurations for an existing lab. Atomically updates the exact same
    `.hcl` archive while preserving all untouched devices, coordinates, links, and configs inside it.

    Args:
        hcl_path: Path to the existing `.hcl` file (or bare project name/slug under `~/hcl/projects`).
        configs: Optional mapping of device name -> Comware config string or list of CLI lines.
        config_mode: 'replace' (default, replace each specified device's `.cfg` inside the `.hcl`) or
            'append' (append new Comware stanzas cleanly before `return` in the device's existing `.cfg`).
        add_devices: Optional list of new devices to add to the same `.hcl` topology.
        add_links: Optional list of new links between existing and/or newly added devices.
        description: Optional updated lab description stored inside the `.hcl` file.
        sync_from_running: If True, pull `display current-configuration` from matching running HCL VMs
            and write those live configs directly into this same `.hcl` file (no separate backup folder).
        sync_devices: Optional subset of running device names to sync when `sync_from_running=True`.
        auto_disconnect: Release console sessions after syncing live configs (default True).
    """
    global _last_hcl_archive
    archive_path = resolve_hcl_archive_path(hcl_path)
    sync_summary: dict[str, Any] | None = None
    synced_configs: dict[str, str] = {}

    if sync_from_running:
        topo = parse_hcl_project(str(archive_path))
        topo_by_lower = {d.name.lower(): d.name for d in topo.devices}
        topo_by_id = {d.device_id: d.name for d in topo.devices if d.device_id is not None}

        vms = discover_vms(include_stopped=False, include_templates=False)
        vm_by_lower = {v.device_name.lower(): v for v in vms}
        if sync_devices:
            target_devices = list(sync_devices)
        else:
            target_devices = [
                v.device_name
                for v in vms
                if v.console.transport in ("telnet", "tcp")
                and (
                    v.device_name.lower() in topo_by_lower
                    or (v.device_id is not None and v.device_id in topo_by_id)
                )
            ]

        synced_list: list[dict[str, str]] = []
        skipped_list: list[dict[str, str]] = []
        failed_list: list[dict[str, str]] = []

        if target_devices:
            batch = hcl_batch_exec(
                commands=["display current-configuration"],
                devices=target_devices,
                timeout=30.0,
                auto_disconnect=auto_disconnect,
            )
            for dev_key, item in batch.get("results", {}).items():
                if not (item.get("ok") and item.get("results")):
                    failed_list.append(
                        {"device": dev_key, "error": str(item.get("error", "command failed"))}
                    )
                    continue

                cfg_text = str(item["results"][0].get("output", ""))
                canon: str | None = topo_by_lower.get(dev_key.strip().lower())
                if canon is None:
                    prompt = str(item.get("current_prompt") or "").strip()
                    if prompt.startswith("<") and prompt.endswith(">"):
                        canon = topo_by_lower.get(prompt[1:-1].strip().lower())
                if canon is None:
                    vm = vm_by_lower.get(dev_key.strip().lower())
                    if vm and vm.device_id in topo_by_id:
                        canon = topo_by_id[vm.device_id]

                if canon is None:
                    skipped_list.append(
                        {
                            "device": dev_key,
                            "reason": "does not match any device in target .hcl archive",
                        }
                    )
                    continue

                synced_configs[canon] = cfg_text
                synced_list.append({"running_device": dev_key, "hcl_device": canon})

        sync_summary = {
            "synced_count": len(synced_list),
            "synced": synced_list,
            "skipped": skipped_list,
            "failed": failed_list,
        }

        if not synced_configs and not configs and not add_devices and not add_links and description is None:
            return {
                "ok": False,
                "hcl_archive": str(archive_path),
                "error": "No matching running device configs were collected to update the .hcl archive.",
                "sync_summary": sync_summary,
            }

    mode = config_mode.strip().lower()
    if synced_configs and configs and mode == "append":
        update_hcl_topology(
            hcl_path=str(archive_path),
            configs=synced_configs,
            config_mode="replace",
        )
        result = update_hcl_topology(
            hcl_path=str(archive_path),
            configs=configs,
            config_mode="append",
            add_devices=add_devices,
            add_links=add_links,
            description=description,
        )
        result["updated_configs"] = sorted(
            set(synced_configs.keys()) | set(result.get("updated_configs", []))
        )
    else:
        merged_configs: dict[str, str | list[str]] | None = None
        if synced_configs and configs:
            merged_configs = {**synced_configs, **configs}
            effective_mode = "replace"
        elif synced_configs:
            merged_configs = synced_configs
            effective_mode = "replace"
        else:
            merged_configs = configs
            effective_mode = mode

        result = update_hcl_topology(
            hcl_path=str(archive_path),
            configs=merged_configs,
            config_mode=effective_mode,
            add_devices=add_devices,
            add_links=add_links,
            description=description,
        )

    if result.get("hcl_archive"):
        _last_hcl_archive = Path(result["hcl_archive"])
    if sync_summary is not None:
        result["sync_summary"] = sync_summary
    return result


# ---------------------------------------------------------------------------
# Session & CLI Execution Tools
# ---------------------------------------------------------------------------


@mcp.tool()
def hcl_connect(
    device: str,
    transport: str = "auto",
    port: int | None = None,
    username: str = "",
    password: str = "",
    timeout: float = 10.0,
    disable_paging: bool = True,
) -> dict[str, Any]:
    """Connect to an H3C Cloud Lab device (router, switch, firewall, or virtual PC).

    Args:
        device: Friendly HCL device name (e.g. 'MSR36-20_1', 'S6850_5'), cached sysname ('R1', 'SW3'),
            VM name ('topo1-device1'), Named Pipe ('\\\\.\\pipe\\topo1-device1'), or IP/host ('127.0.0.1:30001').
        transport: 'auto' (recommended), 'telnet', 'pipe', 'tcp', or 'ssh'.
        port: Optional TCP port (defaults: 23 for telnet, 22 for ssh).
        username: Optional login username for Telnet/SSH/Console AAA.
        password: Optional login password.
        timeout: Connection and initial prompt timeout in seconds.
        disable_paging: Automatically disable Comware CLI paging ('screen-length disable').
    """
    return _sessions.connect(
        device=device,
        transport=transport,
        port=port,
        username=username,
        password=password,
        timeout=timeout,
        disable_paging=disable_paging,
    )


@mcp.tool()
def hcl_disconnect(
    device: str | None = None,
    disconnect_all: bool = False,
) -> dict[str, Any]:
    """Disconnect one or all active HCL device sessions, releasing console connections immediately.

    Args:
        device: Device name/alias to disconnect. Ignored if disconnect_all=True.
        disconnect_all: If True, close all open sessions.
    """
    closed = _sessions.disconnect(device=device, disconnect_all=disconnect_all)
    return {
        "disconnected": closed,
        "remaining_sessions": _sessions.list_sessions(),
    }


@mcp.tool()
def hcl_send_break(
    device: str,
    signal: str = "ctrl_c",
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Send an interrupt key sequence ('ctrl_c', 'ctrl_z', 'ctrl_d', 'enter') to recover a stuck CLI session.

    Args:
        device: Connected device name/alias.
        signal: Interrupt sequence to send ('ctrl_c' default, 'ctrl_z' to exit to user view, 'enter').
        timeout: Seconds to wait for the CLI prompt to return.
    """
    sess = _sessions.get_session(device)
    if sess is None:
        raise RuntimeError(f"No active session for device '{device}'. Connect first.")
    return sess.send_break(kind=signal, timeout=timeout)


@mcp.tool()
def hcl_exec(
    device: str,
    commands: list[str] | str,
    view: str = "auto",
    timeout: float = 15.0,
    confirm: bool = False,
    auto_disconnect: bool = False,
    transport: str = "auto",
    port: int | None = None,
    username: str = "",
    password: str = "",
) -> dict[str, Any]:
    """Execute one or more CLI commands on an H3C device or virtual PC (auto-connects if needed).

    Args:
        device: Device name, sysname alias, VM name, Named Pipe, or IP:port.
        commands: Single command string or list of CLI commands.
        view: 'auto' (keep current view), 'user' (ensure '<Hostname>'), or 'system' (ensure '[Hostname]').
        timeout: Per-command timeout in seconds.
        confirm: If True, automatically answer '[Y/N]' confirmation prompts with 'Y'.
        auto_disconnect: If True, close the session after executing.
        transport: Transport override if auto-connecting ('auto', 'telnet', 'pipe', 'tcp', 'ssh').
        port: Optional port if auto-connecting.
        username: Optional username if auto-connecting.
        password: Optional password if auto-connecting.
    """
    cmd_list = [commands] if isinstance(commands, str) else list(commands)
    sess = _sessions.get_or_connect(
        device=device,
        transport=transport,
        port=port,
        username=username,
        password=password,
        timeout=min(timeout, 15.0),
    )

    try:
        v = view.strip().lower()
        if v == "user":
            sess.ensure_user_view()
        elif v == "system":
            sess.ensure_system_view()

        results = []
        all_ok = True
        for cmd in cmd_list:
            c = cmd.strip()
            if not c:
                continue
            res = sess.send_command(c, timeout=timeout, confirm=confirm)
            results.append(res.to_dict())
            if not res.ok:
                all_ok = False

        return {
            "device": sess.alias,
            "transport": sess.transport.transport_name,
            "ok": all_ok,
            "current_view": sess.view,
            "current_prompt": sess.prompt,
            "results": results,
        }
    finally:
        if auto_disconnect:
            _sessions.disconnect(device=sess.alias)


@mcp.tool()
def hcl_batch_exec(
    commands: list[str] | str,
    devices: list[str] | None = None,
    view: str = "auto",
    timeout: float = 15.0,
    auto_disconnect: bool = True,
    max_workers: int = 8,
) -> dict[str, Any]:
    """Execute CLI commands concurrently across multiple HCL devices in one call.

    Ideal for fast full-topology inspection (e.g. checking interfaces, routing tables, and OSPF peers
    on all routers/switches simultaneously in 2-3 seconds).

    Args:
        commands: Single command or list of commands to run on every target device.
        devices: List of device names/aliases/IP:ports. If omitted, automatically targets ALL
            running HCL devices that have an active Telnet/TCP console relay.
        view: 'auto', 'user', or 'system'.
        timeout: Per-command timeout in seconds.
        auto_disconnect: Release sessions after batch execution (default True).
        max_workers: Maximum concurrent device workers (default 8).
    """
    target_devices = list(devices) if devices else []
    if not target_devices:
        vms = discover_vms(include_stopped=False, include_templates=False)
        target_devices = [
            v.device_name
            for v in vms
            if v.console.transport in ("telnet", "tcp")
        ]
    if not target_devices:
        return {
            "ok": False,
            "error": "No target devices specified and no running devices with Telnet/TCP consoles found.",
            "device_count": 0,
            "results": {},
        }

    def _run_one(dev_name: str) -> tuple[str, dict[str, Any]]:
        try:
            res = hcl_exec(
                device=dev_name,
                commands=commands,
                view=view,
                timeout=timeout,
                auto_disconnect=auto_disconnect,
            )
            return dev_name, res
        except Exception as exc:
            return dev_name, {"device": dev_name, "ok": False, "error": str(exc)}

    results_by_dev: dict[str, dict[str, Any]] = {}
    workers = max(1, min(max_workers, len(target_devices)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_run_one, d) for d in target_devices]
        for fut in as_completed(futures):
            dev_name, res = fut.result()
            results_by_dev[dev_name] = res

    ordered = {d: results_by_dev[d] for d in target_devices if d in results_by_dev}
    all_ok = all(item.get("ok", False) for item in ordered.values())
    return {
        "ok": all_ok,
        "device_count": len(ordered),
        "devices": target_devices,
        "results": ordered,
    }


def _match_device_in_hcl(
    archive_path: Path,
    candidate_names: list[str],
    device_id: int | None = None,
) -> str | None:
    topo = parse_hcl_project(str(archive_path))
    by_lower = {d.name.lower(): d.name for d in topo.devices}
    for name in candidate_names:
        low = name.strip().lower()
        if low and low in by_lower:
            return by_lower[low]
    if device_id is not None:
        by_id = {d.device_id: d.name for d in topo.devices if d.device_id is not None}
        if device_id in by_id:
            return by_id[device_id]
    return None


def _lookup_running_device_id(candidate_names: list[str]) -> int | None:
    low_set = {n.strip().lower() for n in candidate_names if n.strip()}
    if not low_set:
        return None
    try:
        vms = discover_vms(include_stopped=False, include_templates=False)
    except Exception:
        return None
    for vm in vms:
        if vm.device_name.lower() in low_set or vm.vm_name.lower() in low_set:
            if vm.device_id is not None:
                return vm.device_id
    return None


def _find_auto_sync_hcl(
    hcl_path: str | None,
    candidate_names: list[str],
) -> tuple[Path | None, str | None, str]:
    """Locate the target `.hcl` file and canonical device name for automatic config sync."""
    if hcl_path:
        target = resolve_hcl_archive_path(hcl_path)
        canon = _match_device_in_hcl(target, candidate_names)
        if canon is None:
            dev_id = _lookup_running_device_id(candidate_names)
            if dev_id is not None:
                canon = _match_device_in_hcl(target, [], device_id=dev_id)
        if canon is None:
            return (
                target,
                None,
                f"Device ({', '.join(candidate_names)}) not found in {target.name}.",
            )
        return target, canon, ""

    candidates: list[Path] = []
    seen: set[str] = set()

    def _add_candidate(p: Path | None) -> None:
        if p is None or not p.is_file() or p.suffix.lower() != ".hcl":
            return
        resolved = p.resolve()
        key = str(resolved).lower()
        if key not in seen:
            seen.add(key)
            candidates.append(resolved)

    # 1. Sibling `.hcl` matching currently active HCL topology directory
    for raw_active in detect_active_topo_paths().values():
        ap = Path(raw_active)
        if ap.is_file() and ap.suffix.lower() == ".hcl":
            _add_candidate(ap)
        elif ap.is_dir():
            _add_candidate(ap.with_suffix(".hcl"))
            pj = ap / "project.json"
            if pj.is_file():
                try:
                    data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
                    pinfo = data.get("projectInfo", {})
                    if isinstance(pinfo, dict):
                        for field_key in ("path", "name"):
                            val = str(pinfo.get(field_key) or "").strip()
                            if val:
                                _add_candidate(ap.parent / f"{val}.hcl")
                                _add_candidate(ap.parent / f"{_sanitize_slug(val)}.hcl")
                except Exception:
                    pass

    # 2. Last `.hcl` file created or updated in this server session
    _add_candidate(_last_hcl_archive)

    # 3. Unambiguous single `.hcl` archive in HCL projects directory
    if not candidates:
        hcl_archives = [
            Path(item["path"])
            for item in list_hcl_projects()
            if item.get("type") == "hcl_archive"
        ]
        if len(hcl_archives) == 1:
            _add_candidate(hcl_archives[0])
        elif len(hcl_archives) > 1:
            return (
                None,
                None,
                "Multiple `.hcl` archives exist and none matches the active topology; "
                "pass `hcl_path` to choose which `.hcl` file to auto-sync.",
            )

    if not candidates:
        return (
            None,
            None,
            "No matching `.hcl` archive found for auto-sync; pass `hcl_path` to specify one.",
        )

    for cand in candidates:
        try:
            canon = _match_device_in_hcl(cand, candidate_names)
            if canon is not None:
                return cand, canon, ""
        except Exception:
            continue

    dev_id = _lookup_running_device_id(candidate_names)
    if dev_id is not None:
        for cand in candidates:
            try:
                canon = _match_device_in_hcl(cand, [], device_id=dev_id)
                if canon is not None:
                    return cand, canon, ""
            except Exception:
                continue

    return (
        None,
        None,
        f"Device ({', '.join(candidate_names)}) did not match any candidate `.hcl` archive.",
    )


@mcp.tool()
def hcl_configure(
    device: str,
    commands: list[str],
    save: bool = True,
    sync_to_hcl: bool = True,
    hcl_path: str | None = None,
    stop_on_error: bool = True,
    return_to_user_view: bool = True,
    auto_disconnect: bool = False,
    timeout: float = 15.0,
    transport: str = "auto",
    port: int | None = None,
    username: str = "",
    password: str = "",
) -> dict[str, Any]:
    """Push a batch of Comware configuration commands inside system-view with error checking and auto-save.

    By default, when all commands succeed without errors, automatically saves the device configuration
    (`save force` on Comware, `save` on VPCS) AND syncs the updated running config back into the
    matching single `.hcl` file (`sync_to_hcl=True`).

    Args:
        device: Target H3C device name, sysname alias, VM name, pipe, or IP:port.
        commands: Ordered list of configuration commands (e.g. ['interface g0/0', 'ip address 10.0.0.1 24', 'undo shutdown']).
        save: If True (default), automatically execute 'save force' (or 'save' on VPCS) after applying commands cleanly.
        sync_to_hcl: If True (default), automatically pull 'display current-configuration' and update the matching
            single `.hcl` file in-place when commands succeed.
        hcl_path: Optional `.hcl` file path (or bare project name) to auto-sync into. If omitted, automatically
            resolves the active topology's `.hcl`, the most recently created/updated `.hcl`, or a sole `.hcl` file.
        stop_on_error: Stop pushing remaining commands if a Comware syntax/parameter error is detected.
        return_to_user_view: Return to '<Hostname>' user view after configuration completes.
        auto_disconnect: Release the connection after finishing.
        timeout: Per-command timeout in seconds.
        transport: Transport override if auto-connecting.
        port: Optional port if auto-connecting.
        username: Optional username if auto-connecting.
        password: Optional password if auto-connecting.
    """
    global _last_hcl_archive
    sess = _sessions.get_or_connect(
        device=device,
        transport=transport,
        port=port,
        username=username,
        password=password,
    )

    try:
        sess.ensure_system_view()
        results: list[dict[str, Any]] = []
        failed_commands: list[dict[str, Any]] = []

        for raw_cmd in commands:
            cmd = raw_cmd.strip()
            if not cmd or cmd.startswith("#"):
                continue
            if cmd.lower() in ("sys", "system-view") and sess.view == "system":
                continue
            res = sess.send_command(cmd, timeout=timeout, confirm=True)
            item = res.to_dict()
            results.append(item)
            if not res.ok:
                failed_commands.append(item)
                if stop_on_error:
                    break

        if return_to_user_view:
            sess.ensure_user_view()

        save_result: dict[str, Any] | None = None
        if save and not failed_commands:
            save_cmd = "save" if sess.device_type == "vpcs" else "save force"
            save_res = sess.send_command(save_cmd, timeout=max(timeout, 25.0), confirm=True)
            save_result = save_res.to_dict()

        hcl_sync: dict[str, Any] | None = None
        if sync_to_hcl and not failed_commands:
            if sess.device_type == "vpcs":
                hcl_sync = {
                    "synced": False,
                    "reason": "VPCS devices do not support Comware 'display current-configuration'.",
                }
            else:
                try:
                    raw_candidates = [
                        extract_sysname(sess.prompt) or "",
                        sess.alias or "",
                        device or "",
                    ]
                    candidate_names: list[str] = []
                    seen_names: set[str] = set()
                    for cn in raw_candidates:
                        c = cn.strip()
                        if c and c.lower() not in seen_names:
                            seen_names.add(c.lower())
                            candidate_names.append(c)

                    target_hcl, canon_name, reason = _find_auto_sync_hcl(
                        hcl_path=hcl_path,
                        candidate_names=candidate_names,
                    )
                    if target_hcl is not None and canon_name is not None:
                        cfg_res = sess.send_command(
                            "display current-configuration",
                            timeout=max(timeout, 30.0),
                        )
                        if cfg_res.ok and cfg_res.output.strip():
                            update_hcl_topology(
                                hcl_path=str(target_hcl),
                                configs={canon_name: cfg_res.output},
                                config_mode="replace",
                            )
                            _last_hcl_archive = target_hcl
                            hcl_sync = {
                                "synced": True,
                                "hcl_archive": str(target_hcl),
                                "device": canon_name,
                            }
                        else:
                            hcl_sync = {
                                "synced": False,
                                "hcl_archive": str(target_hcl),
                                "device": canon_name,
                                "error": "Failed to read 'display current-configuration' from device.",
                            }
                    else:
                        hcl_sync = {
                            "synced": False,
                            "hcl_archive": str(target_hcl) if target_hcl else None,
                            "reason": reason,
                        }
                except Exception as exc:
                    hcl_sync = {
                        "synced": False,
                        "error": str(exc),
                    }

        return {
            "device": sess.alias,
            "ok": len(failed_commands) == 0 and (save_result is None or save_result["ok"]),
            "applied_count": len(results),
            "failed_count": len(failed_commands),
            "failed_commands": failed_commands,
            "save_result": save_result,
            "hcl_sync": hcl_sync,
            "current_view": sess.view,
            "current_prompt": sess.prompt,
            "results": results,
        }
    finally:
        if auto_disconnect:
            _sessions.disconnect(device=sess.alias)


@mcp.tool()
def hcl_get_config(
    device: str,
    section: str | None = None,
    from_saved_file: bool = False,
    project_path: str | None = None,
    auto_disconnect: bool = False,
    transport: str = "auto",
    port: int | None = None,
    username: str = "",
    password: str = "",
) -> dict[str, Any]:
    """Fetch an H3C device's running configuration (or offline saved `.cfg` file from an HCL project).

    Args:
        device: Device name, sysname alias, VM name, pipe, or IP:port.
        section: Optional Comware configuration filter (e.g. 'interface', 'ospf', 'bgp', 'vlan', 'acl').
        from_saved_file: If True, read the saved `.cfg` file from the HCL project's DeviceConfig folder
            (works even when the VM is powered off).
        project_path: Optional HCL project path when from_saved_file=True.
        auto_disconnect: Release live connection after reading config.
        transport: Transport override if reading live config.
        port: Optional port if reading live config.
        username: Optional username if reading live config.
        password: Optional password if reading live config.
    """
    if from_saved_file:
        topo_data = hcl_get_topology(project_path=project_path)
        topo = topo_data if "devices" in topo_data else (topo_data.get("topology") or {})
        topo_proj_path = topo.get("project_path") or project_path
        target_low = device.strip().lower()
        for dev in topo.get("devices", []):
            if dev.get("name", "").lower() == target_low:
                cpath = dev.get("config_path")
                if cpath and Path(cpath).is_file():
                    text = Path(cpath).read_text(encoding="utf-8", errors="replace")
                    if section:
                        text = _filter_cfg_section(text, section)
                    return {
                        "device": dev["name"],
                        "source": "saved_file",
                        "file_path": cpath,
                        "section": section,
                        "config": text,
                    }
                if topo_proj_path and Path(topo_proj_path).is_file() and Path(topo_proj_path).suffix.lower() == ".hcl":
                    member, text = read_config_from_hcl_archive(
                        topo_proj_path,
                        dev["name"],
                        config_path_hint=cpath,
                    )
                    if section:
                        text = _filter_cfg_section(text, section)
                    return {
                        "device": dev["name"],
                        "source": "hcl_archive",
                        "file_path": f"{topo_proj_path}::{member}",
                        "section": section,
                        "config": text,
                    }
                raise FileNotFoundError(
                    f"Saved config file not found for '{device}' (expected: {cpath})."
                )
        raise FileNotFoundError(f"Device '{device}' not found in HCL project topology.")

    sess = _sessions.get_or_connect(
        device=device,
        transport=transport,
        port=port,
        username=username,
        password=password,
    )
    try:
        cmd = "display current-configuration"
        if section:
            sec = section.strip()
            if sec.lower() in (
                "interface",
                "ospf",
                "bgp",
                "isis",
                "rip",
                "vlan",
                "acl",
                "system",
                "user",
                "post-system",
            ):
                cmd = f"display current-configuration configuration {sec}"
        res = sess.send_command(cmd, timeout=30.0)
        output = res.output
        if section and cmd == "display current-configuration":
            output = _filter_cfg_section(output, section)
        return {
            "device": sess.alias,
            "source": "live",
            "command": cmd,
            "section": section,
            "ok": res.ok,
            "config": output,
        }
    finally:
        if auto_disconnect:
            _sessions.disconnect(device=sess.alias)


@mcp.tool()
def hcl_backup_configs(
    devices: list[str] | None = None,
    output_dir: str | None = None,
    save_to_project: bool = False,
    auto_disconnect: bool = True,
) -> dict[str, Any]:
    """Concurrently backup running configurations of running HCL devices to local `.cfg` files.

    Args:
        devices: Optional list of device names. If omitted, backs up all running devices with Telnet/TCP consoles.
        output_dir: Destination folder for timestamped `.cfg` files. Defaults to `<hcl_projects_dir>/backups/<timestamp>`.
        save_to_project: If True, also writes each `.cfg` into the active HCL project's `DeviceConfig/` folder.
        auto_disconnect: Release sessions after backing up (default True).
    """
    target_devices = list(devices) if devices else []
    if not target_devices:
        vms = discover_vms(include_stopped=False, include_templates=False)
        target_devices = [
            v.device_name
            for v in vms
            if v.console.transport in ("telnet", "tcp")
        ]
    if not target_devices:
        return {"ok": False, "error": "No running devices found to backup.", "files": []}

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    if output_dir:
        dest_dir = Path(output_dir)
    else:
        proj_root = find_hcl_projects_dir() or Path.cwd()
        dest_dir = proj_root / "backups" / ts
    dest_dir.mkdir(parents=True, exist_ok=True)

    active_proj_cfg_dir: Path | None = None
    if save_to_project:
        active = detect_active_topo_paths()
        for p in active.values():
            cand = Path(p) / "DeviceConfig"
            if cand.is_dir():
                active_proj_cfg_dir = cand
                break

    batch = hcl_batch_exec(
        commands=["display current-configuration"],
        devices=target_devices,
        timeout=30.0,
        auto_disconnect=auto_disconnect,
    )

    saved: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for dev_name, item in batch.get("results", {}).items():
        if item.get("ok") and item.get("results"):
            cfg_text = item["results"][0].get("output", "")
            safe_name = dev_name.replace(":", "_").replace("/", "_")
            out_file = dest_dir / f"{safe_name}.cfg"
            out_file.write_text(cfg_text + "\n", encoding="utf-8")
            entry: dict[str, Any] = {
                "device": dev_name,
                "prompt": item.get("current_prompt"),
                "file": str(out_file),
                "bytes": len(cfg_text.encode("utf-8")),
            }
            if active_proj_cfg_dir is not None:
                proj_file = active_proj_cfg_dir / f"{safe_name}.cfg"
                proj_file.write_text(cfg_text + "\n", encoding="utf-8")
                entry["project_cfg_file"] = str(proj_file)
            saved.append(entry)
        else:
            failed.append({"device": dev_name, "error": item.get("error", "command failed")})

    return {
        "ok": len(failed) == 0 and len(saved) > 0,
        "backup_dir": str(dest_dir),
        "saved_count": len(saved),
        "failed_count": len(failed),
        "saved": saved,
        "failed": failed,
    }


def _filter_cfg_section(cfg_text: str, keyword: str) -> str:
    """Filter `#`-delimited Comware config stanzas containing keyword."""
    kw = keyword.strip().lower()
    stanzas = cfg_text.split("\n#")
    matched = [s.strip() for s in stanzas if kw in s.lower()]
    return "\n#\n".join(matched) if matched else ""


@mcp.tool()
def hcl_ping_test(
    device: str,
    targets: list[str],
    count: int = 4,
    source_ip: str | None = None,
    vpn_instance: str | None = None,
    timeout: float = 25.0,
    auto_disconnect: bool = False,
    transport: str = "auto",
    port: int | None = None,
    username: str = "",
    password: str = "",
) -> dict[str, Any]:
    """Run structured ping connectivity tests from an H3C device or virtual PC (VPCS).

    Args:
        device: Source device name, sysname alias, VM name, pipe, or IP:port.
        targets: List of target IPv4/IPv6 addresses to ping.
        count: Number of echo requests per target (default: 4).
        source_ip: Optional source IP address (`ping -a <source_ip>` on Comware).
        vpn_instance: Optional VPN instance name (`ping -vpn-instance <name>` on Comware).
        timeout: Timeout per ping command in seconds.
        auto_disconnect: Release session after tests complete.
        transport: Transport override if auto-connecting.
        port: Optional port if auto-connecting.
        username: Optional username if auto-connecting.
        password: Optional password if auto-connecting.
    """
    sess = _sessions.get_or_connect(
        device=device,
        transport=transport,
        port=port,
        username=username,
        password=password,
    )
    try:
        results: list[dict[str, Any]] = []
        all_reachable = True
        for tgt in targets:
            t = tgt.strip()
            if not t:
                continue
            if sess.device_type == "vpcs":
                cmd = f"ping {t} -c {count}"
            else:
                parts = ["ping"]
                if vpn_instance:
                    parts.extend(["-vpn-instance", vpn_instance.strip()])
                parts.extend(["-c", str(count)])
                if source_ip:
                    parts.extend(["-a", source_ip.strip()])
                parts.append(t)
                cmd = " ".join(parts)

            res = sess.send_command(cmd, timeout=timeout)
            parsed = parse_ping_output(res.output, t)
            parsed["command"] = cmd
            parsed["timed_out"] = res.timed_out
            results.append(parsed)
            if not parsed["reachable"]:
                all_reachable = False

        return {
            "source_device": sess.alias,
            "device_type": sess.device_type,
            "all_reachable": all_reachable,
            "results": results,
        }
    finally:
        if auto_disconnect:
            _sessions.disconnect(device=sess.alias)


@mcp.tool()
def hcl_inspect_device(
    device: str,
    modules: list[str] | None = None,
    auto_disconnect: bool = False,
    transport: str = "auto",
    port: int | None = None,
    username: str = "",
    password: str = "",
) -> dict[str, Any]:
    """Run a structured read-only health/diagnostic snapshot on an H3C Comware device.

    Args:
        device: Target H3C device name, sysname alias, VM name, pipe, or IP:port.
        modules: Diagnostic modules to collect. Defaults to ['base', 'routing', 'lldp'].
            Available modules: base, routing, lldp, ospf, bgp, vlan, stp, arp, mac, nat, acl, vrrp.
        auto_disconnect: Release session after inspection.
        transport: Transport override if auto-connecting.
        port: Optional port if auto-connecting.
        username: Optional username if auto-connecting.
        password: Optional password if auto-connecting.
    """
    chosen = modules or ["base", "routing", "lldp"]
    sess = _sessions.get_or_connect(
        device=device,
        transport=transport,
        port=port,
        username=username,
        password=password,
    )
    try:
        if sess.device_type == "vpcs":
            res = sess.send_command("show ip", timeout=10.0)
            return {
                "device": sess.alias,
                "device_type": "vpcs",
                "outputs": {"show ip": res.output},
            }

        outputs: dict[str, str] = {}
        unknown_modules: list[str] = []
        for mod in chosen:
            m = mod.strip().lower()
            cmds = INSPECT_MODULE_COMMANDS.get(m)
            if not cmds:
                unknown_modules.append(mod)
                continue
            for cmd in cmds:
                res = sess.send_command(cmd, timeout=20.0)
                outputs[cmd] = res.output

        return {
            "device": sess.alias,
            "device_type": sess.device_type,
            "prompt": sess.prompt,
            "modules": chosen,
            "unknown_modules": unknown_modules,
            "outputs": outputs,
        }
    finally:
        if auto_disconnect:
            _sessions.disconnect(device=sess.alias)


@mcp.tool()
def hcl_vm_control(vm: str, action: str) -> dict[str, Any]:
    """Control a VirtualBox/HCL VM's power state via VBoxManage.

    Args:
        vm: VM name (e.g. 'topo1-device1'), friendly HCL device name (e.g. 'MSR36-20_1'), or UUID.
        action: One of 'start', 'stop', 'poweroff', 'reset', 'pause', 'resume'.
    """
    target = vm.strip()
    try:
        all_vms = discover_vms(include_stopped=True, include_templates=False)
        for item in all_vms:
            if target.lower() in (
                item.device_name.lower(),
                item.vm_name.lower(),
                item.uuid.lower(),
            ):
                target = item.uuid
                break
    except Exception:
        pass

    if action.lower() in ("stop", "poweroff", "reset"):
        _sessions.disconnect(device=vm)

    return vm_power_action(target, action)


# ---------------------------------------------------------------------------
# Packet Capture & Controlled Comware Debugging Tools
# ---------------------------------------------------------------------------


@mcp.tool()
def hcl_capture_packets(
    device: str,
    interface: str = "all",
    duration: float = 5.0,
    trigger_commands: list[str] | None = None,
    trigger_device: str | None = None,
    filter_protocol: str | None = None,
    filter_ip: str | None = None,
    include_hcl_keepalive: bool = False,
    max_packets: int = 60,
    output_dir: str | None = None,
) -> dict[str, Any]:
    """Capture live packets on an HCL device interface into standard `.pcap` files and decode them.

    Uses VirtualBox `nictrace` natively (no Wireshark or Npcap required). Decodes Ethernet, 802.1Q VLAN,
    ARP, IPv4, IPv6, ICMP, OSPF, GRE (including inner IPv4/ICMP), TCP, UDP, STP, LLDP, and HCL 5.x
    Simware Serial/PPP frames (`0xB004`). Saved `.pcap` files can also be opened directly in Wireshark.

    Args:
        device: Running HCL device name (e.g. 'MSR36-20_1', 'S6850_5'), cached sysname ('R1'), or VM name.
        interface: Target port (e.g. 'Ser1/0', 'GE0/0', 'GE1/0/24', 'nic2') or 'all' (default) to capture
            every connected link on the device simultaneously.
        duration: Capture window in seconds (0.5 to 60.0, default 5.0).
        trigger_commands: Optional CLI command(s) executed during the capture window to generate traffic
            (e.g. ['ping -c 3 10.1.1.2']).
        trigger_device: Optional device on which to execute `trigger_commands` (defaults to `device`).
        filter_protocol: Optional protocol filter (e.g. 'icmp', 'ospf', 'gre', 'arp', 'tcp', 'udp', 'stp').
        filter_ip: Optional IP address substring filter (e.g. '10.1.1.2').
        include_hcl_keepalive: Include HCL internal 0xB003 link heartbeats (default False).
        max_packets: Maximum decoded packet entries returned per interface (default 60).
        output_dir: Optional directory for saved `.pcap` files (defaults to `<hcl_projects_dir>/captures`).
    """
    dur = max(0.5, min(float(duration), 60.0))
    lookup = _sessions.known_aliases().get(device.strip().lower(), device)
    vm = find_running_vm(lookup)
    targets = select_target_nics(vm, interface=interface)

    out_path = Path(output_dir) if output_dir else default_capture_dir()
    out_path.mkdir(parents=True, exist_ok=True)

    started: list[tuple[dict[str, Any], Path]] = []
    trigger_result: dict[str, Any] | None = None

    try:
        for nic in targets:
            pcap_file = make_capture_filename(vm.device_name, nic["port"], out_path)
            start_nic_trace(vm.uuid, nic["nic_index"], pcap_file)
            started.append((nic, pcap_file))

        t0 = time.monotonic()
        if trigger_commands:
            trig_dev = trigger_device or vm.device_name
            trigger_result = hcl_exec(
                device=trig_dev,
                commands=trigger_commands,
                timeout=max(dur, 15.0),
                auto_disconnect=True,
            )

        remaining = dur - (time.monotonic() - t0)
        if remaining > 0:
            time.sleep(remaining)
    finally:
        for nic, _ in started:
            stop_nic_trace(vm.uuid, nic["nic_index"])

    # Brief flush window for VirtualBox to close/flush the pcap file handles
    time.sleep(0.15)

    captures: list[dict[str, Any]] = []
    for nic, pcap_file in started:
        parsed = parse_pcap_file(
            pcap_file,
            filter_protocol=filter_protocol,
            filter_ip=filter_ip,
            include_hcl_keepalive=include_hcl_keepalive,
            max_packets=max_packets,
        )
        captures.append(
            {
                "port": nic["port"],
                "peer": nic["peer"],
                "nic_index": nic["nic_index"],
                **parsed,
            }
        )

    return {
        "ok": True,
        "device": vm.device_name,
        "vm_name": vm.vm_name,
        "duration_s": dur,
        "filter_protocol": filter_protocol,
        "filter_ip": filter_ip,
        "trigger_result": trigger_result,
        "captures": captures,
    }


@mcp.tool()
def hcl_parse_pcap(
    pcap_path: str,
    filter_protocol: str | None = None,
    filter_ip: str | None = None,
    include_hcl_keepalive: bool = False,
    max_packets: int = 80,
) -> dict[str, Any]:
    """Parse and filter an existing `.pcap` capture file (including HCL Simware PPP/GRE frames).

    Args:
        pcap_path: Absolute path to the `.pcap` file.
        filter_protocol: Optional protocol filter (e.g. 'ospf', 'icmp', 'gre', 'arp', 'tcp', 'udp', 'stp').
        filter_ip: Optional IP filter (e.g. '10.1.1.2').
        include_hcl_keepalive: Include HCL 0xB003 link heartbeats (default False).
        max_packets: Maximum decoded packets to return (default 80).
    """
    return parse_pcap_file(
        pcap_path=pcap_path,
        filter_protocol=filter_protocol,
        filter_ip=filter_ip,
        include_hcl_keepalive=include_hcl_keepalive,
        max_packets=max_packets,
    )


@mcp.tool()
def hcl_debug_capture(
    device: str,
    debug_commands: list[str] | str,
    duration: float = 5.0,
    trigger_commands: list[str] | None = None,
    trigger_device: str | None = None,
    auto_disconnect: bool = True,
) -> dict[str, Any]:
    """Run controlled Comware `debugging` on a device for a short window and ALWAYS turn it off afterward.

    Useful for diagnosing control-plane issues (e.g. `debugging ospf packet`, `debugging ip icmp`,
    `debugging arp packet`, `debugging nat packet`). Guarantees `undo debugging all` is executed in
    a finally block so console output never floods indefinitely.

    Args:
        device: Target H3C Comware device name, sysname alias, or IP:port.
        debug_commands: One or more Comware debugging commands (e.g. 'debugging ospf packet' or ['debugging ip icmp']).
        duration: Seconds to collect debug output (1.0 to 30.0, default 5.0).
        trigger_commands: Optional CLI commands to trigger events during the debug window.
        trigger_device: Optional device to run `trigger_commands` on (defaults to `device` if different session
            is needed, or runs inline on `device`).
        auto_disconnect: Release session after cleaning up debugging (default True).
    """
    dur = max(1.0, min(float(duration), 30.0))
    raw_cmds = [debug_commands] if isinstance(debug_commands, str) else list(debug_commands)
    cmds: list[str] = []
    for c in raw_cmds:
        s = c.strip()
        if not s:
            continue
        if not s.lower().startswith("debugging ") and not s.lower().startswith("debug "):
            s = f"debugging {s}"
        cmds.append(s)
    if not cmds:
        raise ValueError("At least one debugging command is required.")

    sess = _sessions.get_or_connect(device=device)
    trigger_result: dict[str, Any] | None = None
    captured_chunks: list[str] = []
    setup_results: list[dict[str, Any]] = []

    try:
        sess.ensure_user_view()
        for init_cmd in ("terminal monitor", "terminal debugging", *cmds):
            r = sess.send_command(init_cmd, timeout=8.0)
            setup_results.append(r.to_dict())

        t0 = time.monotonic()
        if trigger_commands:
            if trigger_device and trigger_device.strip().lower() != device.strip().lower():
                trigger_result = hcl_exec(
                    device=trigger_device,
                    commands=trigger_commands,
                    timeout=max(dur, 12.0),
                    auto_disconnect=True,
                )
            else:
                trig_list = [trigger_commands] if isinstance(trigger_commands, str) else list(trigger_commands)
                for tc in trig_list:
                    tr = sess.send_command(tc, timeout=max(dur, 10.0))
                    captured_chunks.append(tr.output)

        # Collect streaming console debugging output for remaining duration
        while (time.monotonic() - t0) < dur:
            chunk = sess.transport.read_available()
            if chunk:
                captured_chunks.append(chunk.decode("utf-8", errors="replace"))
            else:
                time.sleep(0.05)
    finally:
        # Always turn off debugging to prevent console flooding
        try:
            sess.send_command("undo debugging all", timeout=6.0)
            sess.send_command("undo terminal debugging", timeout=6.0)
        except Exception:
            pass
        if auto_disconnect:
            _sessions.disconnect(device=sess.alias)

    debug_text = clean_cli_text("".join(captured_chunks)).strip()
    return {
        "ok": True,
        "device": sess.alias,
        "debug_commands": cmds,
        "duration_s": dur,
        "setup_results": setup_results,
        "trigger_result": trigger_result,
        "debug_output": debug_text,
        "debugging_disabled": True,
    }


# ---------------------------------------------------------------------------
# MCP Resources & Prompts (portable across Claude, Cursor, Cherry Studio, etc.)
# ---------------------------------------------------------------------------


@mcp.resource("hcl://topology")
def resource_active_topology() -> str:
    """Active H3C Cloud Lab project topology JSON (devices, models, and port-to-port links)."""
    return json.dumps(hcl_get_topology(), ensure_ascii=False, indent=2)


@mcp.resource("hcl://devices")
def resource_running_devices() -> str:
    """Currently running H3C Cloud Lab devices and their discovered console endpoints."""
    return json.dumps(hcl_discover_devices(include_stopped=False), ensure_ascii=False, indent=2)


@mcp.prompt()
def h3c_troubleshoot_topology(symptom: str = "端到端网络不通或协议邻接异常") -> str:
    """Guided H3C Comware full-topology troubleshooting workflow."""
    return (
        f"请作为 H3C Comware 网络排错专家，针对当前 H3C Cloud Lab 拓扑排查以下故障：{symptom}\n\n"
        "推荐执行步骤：\n"
        "1. 调用 `hcl_get_topology` 获取完整物理连线与设备清单，调用 `hcl_discover_devices` 确认开机设备。\n"
        "2. 调用 `hcl_batch_exec` 并发在所有开机路由器/交换机上执行：\n"
        "   - `display ip interface brief`\n"
        "   - `display ip routing-table`\n"
        "   - `display ospf peer`（及按需 `display vlan brief` / `display interface Tunnel0` / `display nat all`）\n"
        "3. 对照物理拓扑连线，逐项核查：物理接口状态、直连子网掩码与对端是否匹配、路由协议宣告是否遗漏、Tunnel/ACL/NAT 是否拦截。\n"
        "4. 输出清晰的问题定位表与最小化修复命令；经用户确认后用 `hcl_configure` 下发并通过 `hcl_ping_test` 实测验证，最后释放会话。"
    )


@mcp.prompt()
def h3c_design_lab(requirement: str = "3台MSR36-20串联+1台S6850+2台PC的OSPF实验") -> str:
    """Guided H3C Cloud Lab topology design and single-file `.hcl` creation workflow."""
    return (
        f"请根据以下实验需求设计并一键生成 H3C Cloud Lab 拓扑：{requirement}\n\n"
        "执行步骤与强制约束：\n"
        "1. 规划设备清单（型号可选 `MSR36-20`、`S6850`、`F1090`、`PC`、`Server`、`AC`、`AP`）、接口连线与 IP/路由规划表。\n"
        "2. 为每台设备准备完整的 Comware V7 启动配置（包含 `sysname`、接口 IP、VLAN、路由/NAT/ACL 等）。\n"
        "3. 调用 `hcl_create_topology`（保持默认 `keep_project_dir=False`）**只生成单个 `.hcl` 文件**，把所有设备的配置全部通过 `configs` 参数打包进这一个 `.hcl` 文件内，不要在磁盘上额外生成散落的工程目录或独立的 `.cfg`/`.txt`/`.md` 配置文件。\n"
        "4. 后续如需新增或修改配置、增补设备/连线，或把实机配置回写保存，始终调用 `hcl_update_topology` 原地更新这同一个 `.hcl` 文件，不要再生成第二个 `.hcl` 文件。\n"
        "5. 返回拓扑规划表、单个 `.hcl` 文件路径，以及在 HCL 中导入并启动后的验证步骤。"
    )


def run(
    transport: str = "stdio",
    host: str = "127.0.0.1",
    port: int = 8765,
) -> None:
    """Run the H3C Cloud Lab MCP server over stdio or Streamable HTTP."""
    tr = transport.strip().lower()
    if tr in ("http", "streamable-http", "streamable_http"):
        mcp.settings.host = host
        mcp.settings.port = port
        mcp.run(transport="streamable-http")
    else:
        mcp.run(transport="stdio")
