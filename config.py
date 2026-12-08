"""
Thread-safe configuration loader/writer for Gemini PC Agent (F-001 / F-002).

Single source of truth: ``config.json`` in the project root.
- Cached by file mtime for zero-overhead hot-reload.
- Deep-merged with DEFAULT_CONFIG so newly added keys always have safe defaults.
- Atomic writes via temporary file + os.replace.
- Enforces non-negotiable security invariants:
    * admin.host MUST stay "127.0.0.1" (never exposed publicly)
    * admin.port MUST NOT collide with server.port or tunnel.target_port
"""

from __future__ import annotations

import copy
import json
import os
import threading
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config.json"

DEFAULT_CONFIG: dict[str, Any] = {
    "version": 1,
    "server": {
        "host": "127.0.0.1",
        "port": 8767,
        "session_idle_timeout": 1800,
        "max_output_chars": 50000,
    },
    "tunnel": {
        "mode": "tailscale",  # tailscale | cloudflare | none
        "target_port": 8767,
        "expose": "public",  # public (Funnel) | private (Tailscale Serve)
    },
    "auth": {
        "enabled": True,
        "token_file": "secret-token.txt",
    },
    "admin": {
        "enabled": True,
        "host": "127.0.0.1",  # NON-NEGOTIABLE: localhost only
        "port": 8768,
        "token_file": "admin-token.txt",
        "session_minutes": 120,
        "totp": False,
    },
    "security": {
        "default_policy": "allow",  # Fase 0 default preserves existing 23 tools; tightened in F2
        "tool_policy": {},
        "path_allowlist": [],
        "path_denylist": [
            "/etc/shadow",
            "/etc/sudoers",
            "/root/.ssh",
            ".git",
            ".ssh",
            "secret-token.txt",
            "admin-token.txt",
            "admin-totp.txt",
        ],
        "command_denylist_regex": [
            "(?i)\\bmkfs(\\.\\w+)?\\b",
            "(?i)\\bdd\\b.*\\bof=/dev/(sd|nvme|hd)",
            "(?i)\\b(shred|wipefs)\\b",
            "(?i)\\brm\\s+-[a-z]*r[a-z]*f?\\s+/\\s*$",
            "(?i)>\\s*/dev/(sd|nvme|hd)",
        ],
        "rate_limit": {
            "per_minute": 60,
            "per_hour": 300,
            "per_day": 2000,
        },
        "require_approval": False,
        "approval_timeout_seconds": 300,
        "undo_enabled": True,
        "undo_max_snapshots": 20,
        "access_scope": {
            "mode": "full",  # full | project | app | combined
            "allowed_projects": [],
            "allowed_apps": [],
            "restrict_global_gui": True,
        },
    },
    "features": {
        "clipboard_history": True,
        "snapshot_gallery": True,
        "shots_max_files": 50,
        "prompt_library": True,
        "scheduled_tasks": True,
        "memory_file": "memory.md",
        "obsidian_export_dir": "",
        "tool_cache": True,
        "notifications": {
            "provider": "none",  # none | ntfy
            "topic": "",
        },
    },
    "logging": {
        "audit_max_bytes": 10485760,
        "record_tool_args": True,
        "record_tool_results": False,
        "record_duration": True,
    },
}

_lock = threading.RLock()
_cached_mtime: float | None = None
_cached_data: dict[str, Any] | None = None


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def _validate(cfg: dict[str, Any]) -> dict[str, Any]:
    """Enforce non-negotiable security & port invariants."""
    admin = cfg.setdefault("admin", {})
    server = cfg.setdefault("server", {})
    tunnel = cfg.setdefault("tunnel", {})

    # Admin dashboard must NEVER bind externally.
    admin["host"] = "127.0.0.1"

    server_port = int(server.get("port", 8767))
    target_port = int(tunnel.get("target_port", server_port))
    admin_port = int(admin.get("port", 8768))

    if admin_port == server_port or admin_port == target_port:
        raise ValueError(
            f"admin.port ({admin_port}) cannot equal server.port ({server_port}) "
            f"or tunnel.target_port ({target_port})"
        )

    server["port"] = server_port
    tunnel["target_port"] = target_port
    admin["port"] = admin_port

    if tunnel.get("mode") not in ("tailscale", "cloudflare", "none"):
        tunnel["mode"] = "tailscale"

    scope = cfg.setdefault("security", {}).setdefault("access_scope", {})
    if scope.get("mode") not in ("full", "project", "app", "combined"):
        scope["mode"] = "full"

    return cfg


def ensure_exists(path: Path = CONFIG_FILE) -> Path:
    """Create config.json with defaults if missing."""
    with _lock:
        if not path.exists():
            save(copy.deepcopy(DEFAULT_CONFIG), path=path)
        return path


def load(path: Path = CONFIG_FILE, *, force: bool = False) -> dict[str, Any]:
    """Load config.json with mtime caching and deep-merged defaults."""
    global _cached_mtime, _cached_data
    with _lock:
        if path != CONFIG_FILE:
            raw = json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else {}
            return _validate(_deep_merge(DEFAULT_CONFIG, raw if isinstance(raw, dict) else {}))

        try:
            mtime = path.stat().st_mtime
        except OSError:
            mtime = None

        if not force and _cached_data is not None and mtime == _cached_mtime:
            return copy.deepcopy(_cached_data)

        raw: dict[str, Any] = {}
        if mtime is not None:
            try:
                loaded = json.loads(path.read_text(encoding="utf-8-sig"))
                if isinstance(loaded, dict):
                    raw = loaded
            except (OSError, ValueError):
                raw = {}

        merged = _validate(_deep_merge(DEFAULT_CONFIG, raw))
        _cached_mtime = mtime
        _cached_data = merged
        return copy.deepcopy(merged)


def save(cfg: dict[str, Any], path: Path = CONFIG_FILE) -> dict[str, Any]:
    """Validate and atomically write config.json."""
    global _cached_mtime, _cached_data
    with _lock:
        validated = _validate(_deep_merge(DEFAULT_CONFIG, cfg))
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(validated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, path)
        if path == CONFIG_FILE:
            _cached_mtime = path.stat().st_mtime
            _cached_data = validated
        return copy.deepcopy(validated)


def get(dotted_key: str, default: Any = None, path: Path = CONFIG_FILE) -> Any:
    """Read a nested key using dot notation, e.g. ``get('admin.port')``."""
    cur: Any = load(path)
    for part in dotted_key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


def set_value(dotted_key: str, value: Any, path: Path = CONFIG_FILE) -> dict[str, Any]:
    """Update a nested key using dot notation and persist atomically."""
    with _lock:
        cfg = load(path, force=True)
        parts = dotted_key.split(".")
        cur = cfg
        for part in parts[:-1]:
            if not isinstance(cur.get(part), dict):
                cur[part] = {}
            cur = cur[part]
        cur[parts[-1]] = value
        return save(cfg, path=path)


def get_redacted(path: Path = CONFIG_FILE) -> dict[str, Any]:
    """Return config safe for API responses (no raw token values)."""
    cfg = load(path)
    # Token files only hold filenames, never raw secrets, but mark status explicitly.
    auth_file = BASE_DIR / str(cfg.get("auth", {}).get("token_file", "secret-token.txt"))
    admin_file = BASE_DIR / str(cfg.get("admin", {}).get("token_file", "admin-token.txt"))
    cfg.setdefault("auth", {})["token_present"] = auth_file.exists() and bool(auth_file.read_text(encoding="utf-8-sig").strip())
    cfg.setdefault("admin", {})["token_present"] = admin_file.exists() and bool(admin_file.read_text(encoding="utf-8-sig").strip())
    return cfg
