"""CLI entrypoint & multi-client config generator for H3C Cloud Lab MCP Server."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .discovery import find_hcl_install_dir, find_vboxmanage


def _build_stdio_entry() -> dict[str, Any]:
    hcl_dir = find_hcl_install_dir()
    vbox = find_vboxmanage()
    env: dict[str, str] = {"PYTHONIOENCODING": "utf-8"}
    if hcl_dir:
        env["HCL_INSTALL_DIR"] = str(hcl_dir)
    if vbox:
        env["HCL_VBOXMANAGE"] = str(vbox)

    exe = shutil.which("hcl-mcp")
    if exe:
        return {"command": exe, "args": [], "env": env}

    main_py = Path(__file__).resolve().parent.parent / "main.py"
    return {
        "command": sys.executable,
        "args": [str(main_py)],
        "env": env,
    }


def generate_client_configs(host: str = "127.0.0.1", port: int = 8765) -> dict[str, dict[str, Any]]:
    stdio_entry = _build_stdio_entry()
    http_url = f"http://{host}:{port}/mcp"

    standard_mcp = {"mcpServers": {"h3c-hcl": stdio_entry}}
    http_mcp = {"mcpServers": {"h3c-hcl": {"url": http_url}}}

    return {
        "antigravity": {
            "file": "~/.gemini/config/mcp_config.json",
            "config": standard_mcp,
        },
        "claude": {
            "file": "%APPDATA%\\Claude\\claude_desktop_config.json",
            "config": standard_mcp,
        },
        "cursor": {
            "file": "~/.cursor/mcp.json (or .cursor/mcp.json)",
            "config": standard_mcp,
        },
        "windsurf": {
            "file": "~/.codeium/windsurf/mcp_config.json",
            "config": standard_mcp,
        },
        "cline": {
            "file": "Cline -> MCP Servers -> Configure MCP Servers",
            "config": standard_mcp,
        },
        "cherry": {
            "file": "Cherry Studio -> Settings -> MCP Servers -> Add (Stdio)",
            "config": stdio_entry,
        },
        "workbuddy": {
            "file": "C:\\Users\\<username>\\.workbuddy\\mcp.json (or WorkBuddy Settings -> MCP)",
            "config": standard_mcp,
        },
        "trae": {
            "file": "Trae IDE -> Settings -> MCP -> Add Manually (JSON)",
            "config": standard_mcp,
        },
        "dsh": {
            "file": "C:\\Users\\<username>\\.dsh\\profiles\\desktop\\cordis.patch.yml",
            "yaml": (
                "# Option 1: cordis.patch.yml (stdio)\n"
                "- insert:\n"
                "    - id: mcp-h3c-hcl\n"
                "      name: '@deepseek-ai/dsh-mcp-client'\n"
                "      config:\n"
                "        serverName: h3c-hcl\n"
                "        transport: stdio\n"
                f"        command: '{stdio_entry['command']}'\n"
                f"        args: {json.dumps(stdio_entry['args'])}\n"
                "        env:\n"
                + "".join(
                    f"          {k}: '{v}'\n" for k, v in stdio_entry["env"].items()
                )
                + "\n# Option 2: cordis.patch.yml (streamable-http)\n"
                + "# (Start first: hcl-mcp --transport streamable-http --port 8765)\n"
                + "- insert:\n"
                + "    - id: mcp-h3c-hcl\n"
                + "      name: '@deepseek-ai/dsh-mcp-client'\n"
                + "      config:\n"
                + "        serverName: h3c-hcl\n"
                + "        transport: streamable-http\n"
                + f"        url: '{http_url}'\n"
            ),
            "json_config": standard_mcp,
        },
        "codex": {
            "file": "~/.codex/config.toml",
            "toml": (
                "[mcp_servers.h3c-hcl]\n"
                f'command = "{stdio_entry["command"].replace(chr(92), chr(92) * 2)}"\n'
                f'args = {json.dumps(stdio_entry["args"])}\n'
                f'env = {json.dumps(stdio_entry["env"])}\n'
            ),
        },
        "http": {
            "note": f"Start server first with: hcl-mcp --transport streamable-http --host {host} --port {port}",
            "endpoint": http_url,
            "config": http_mcp,
        },
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="hcl-mcp",
        description="H3C Cloud Lab (HCL) MCP Server — supports stdio and Streamable HTTP transports.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "http"),
        default="stdio",
        help="MCP transport mode (default: stdio).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for streamable-http mode (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Bind port for streamable-http mode (default: 8765).",
    )
    parser.add_argument(
        "--profile",
        choices=("full", "core"),
        default=None,
        help="Tool profile: 'full' (all tools, default) or 'core' (11 essential tools for lower token usage).",
    )
    parser.add_argument(
        "--api-key",
        default=None,
        help="Optional Bearer API key for streamable-http mode (or set HCL_MCP_API_KEY).",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default=None,
        help="Diagnostic stderr log level (default: WARNING, or set HCL_MCP_LOG_LEVEL).",
    )
    parser.add_argument(
        "--print-config",
        choices=("antigravity", "claude", "cursor", "windsurf", "cline", "cherry", "trae", "workbuddy", "dsh", "codex", "http", "all"),
        default=None,
        help="Print ready-to-paste MCP client configuration and exit.",
    )
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="Print local HCL / VirtualBox environment diagnostic report and exit.",
    )

    args = parser.parse_args(argv)

    if args.log_level:
        from .logging_utils import configure_logging

        configure_logging(args.log_level)

    if args.doctor:
        from .server import get_hcl_status

        print(json.dumps(get_hcl_status(), ensure_ascii=False, indent=2))
        return

    if args.print_config:
        all_cfgs = generate_client_configs(host=args.host, port=args.port)
        if args.print_config == "all":
            print(json.dumps(all_cfgs, ensure_ascii=False, indent=2))
        else:
            item = all_cfgs[args.print_config]
            if "toml" in item:
                print(f"# {item['file']}\n{item['toml']}")
            elif "yaml" in item:
                print(f"# {item['file']}\n{item['yaml']}")
            else:
                print(json.dumps(item, ensure_ascii=False, indent=2))
        return

    from .server import run

    run(
        transport=args.transport,
        host=args.host,
        port=args.port,
        profile=args.profile,
        api_key=args.api_key,
    )


if __name__ == "__main__":
    main()
