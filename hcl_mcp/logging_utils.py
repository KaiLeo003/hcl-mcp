"""Lightweight stderr-only diagnostic logging for h3c-hcl-mcp.

NEVER writes to stdout so MCP stdio JSON-RPC framing is never corrupted.
Controlled via the `HCL_MCP_LOG_LEVEL` environment variable (default: WARNING).
"""

from __future__ import annotations

import logging
import os
import sys

_ROOT_LOGGER_NAME = "hcl_mcp"
_CONFIGURED = False


def configure_logging(level_name: str | None = None) -> logging.Logger:
    """Configure the package root logger to emit structured messages to stderr only."""
    global _CONFIGURED
    root = logging.getLogger(_ROOT_LOGGER_NAME)
    raw_level = (level_name or os.environ.get("HCL_MCP_LOG_LEVEL", "WARNING")).strip().upper()
    level = getattr(logging, raw_level, logging.WARNING)
    root.setLevel(level)

    if not _CONFIGURED:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                datefmt="%H:%M:%S",
            )
        )
        root.addHandler(handler)
        root.propagate = False
        _CONFIGURED = True
    return root


def get_logger(name: str) -> logging.Logger:
    """Return a child logger under `hcl_mcp`, ensuring stderr handler is initialized."""
    configure_logging()
    if name.startswith(_ROOT_LOGGER_NAME):
        return logging.getLogger(name)
    return logging.getLogger(f"{_ROOT_LOGGER_NAME}.{name}")
