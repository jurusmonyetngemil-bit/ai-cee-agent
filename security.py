"""
Security & Control Engine for Gemini PC Agent (Fase 2: F-201 .. F-209).

Provides:
  - F-201: Per-tool policy (`allow` / `ask` / `deny`) + tool catalog metadata
  - F-202 & F-209: Canonical path allowlist/denylist + hard-protected secret files
  - F-203: Command regex denylist + stdout/stderr secret redaction
  - F-204: Cross-process Approval Workflow backed by `approvals/pending.json`
  - F-205: Thread-safe sliding-window rate limiter (minute / hour / day)
  - F-206: Undo Stack (`undo/index.json` + snapshots) with 1-click restore
  - F-207: RFC 6238 TOTP (pure stdlib HMAC-SHA1, zero extra dependencies)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import struct
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

import config as cfg

BASE_DIR = Path(__file__).resolve().parent
LOGS_DIR = BASE_DIR / "logs"
ACTION_LOG = LOGS_DIR / "actions.log"
APPROVALS_DIR = BASE_DIR / "approvals"
APPROVALS_FILE = APPROVALS_DIR / "pending.json"
UNDO_DIR = BASE_DIR / "undo"
UNDO_INDEX_FILE = UNDO_DIR / "index.json"
TOTP_FILE = BASE_DIR / "admin-totp.txt"

MAX_UNDO_SNAPSHOT_BYTES = 50 * 1024 * 1024  # 50 MB safety cap per snapshot

# Hard-protected filenames that the agent may NEVER read, overwrite, move, or delete.
HARD_PROTECTED_FILENAMES = {
    "secret-token.txt",
    "admin-token.txt",
    "admin-totp.txt",
    "dashboard-token.txt",
    ".dashboard-secret",
    "public-url.txt",
}

# Canonical catalog of the 23 built-in MCP tools (for Dashboard Tools tab & presets).
TOOL_CATALOG: list[dict[str, Any]] = [
    {"name": "run_command", "category": "Shell", "read_only": False},
    {"name": "get_system_info", "category": "System", "read_only": True},
    {"name": "list_processes", "category": "System", "read_only": True},
    {"name": "kill_process", "category": "System", "read_only": False},
    {"name": "open_application", "category": "System", "read_only": False},
    {"name": "read_file", "category": "File", "read_only": True},
    {"name": "write_file", "category": "File", "read_only": False},
    {"name": "list_directory", "category": "File", "read_only": True},
    {"name": "search_files", "category": "File", "read_only": True},
    {"name": "delete_path", "category": "File", "read_only": False},
    {"name": "move_path", "category": "File", "read_only": False},
    {"name": "take_screenshot", "category": "Screen", "read_only": True},
    {"name": "get_screen_info", "category": "Screen", "read_only": True},
    {"name": "mouse_move", "category": "Mouse", "read_only": False},
    {"name": "mouse_click", "category": "Mouse", "read_only": False},
    {"name": "mouse_drag", "category": "Mouse", "read_only": False},
    {"name": "mouse_scroll", "category": "Mouse", "read_only": False},
    {"name": "type_text", "category": "Keyboard", "read_only": False},
    {"name": "press_key", "category": "Keyboard", "read_only": False},
    {"name": "clipboard", "category": "Keyboard", "read_only": False},
    {"name": "list_windows", "category": "Window", "read_only": True},
    {"name": "focus_window", "category": "Window", "read_only": False},
    {"name": "close_window", "category": "Window", "read_only": False},
    # Fase 3 productivity extensions (tools/)
    {"name": "edit_file", "category": "File", "read_only": False},
    {"name": "read_image", "category": "File", "read_only": True},
    {"name": "start_job", "category": "Shell", "read_only": False},
    {"name": "get_job_output", "category": "Shell", "read_only": True},
    {"name": "list_jobs", "category": "Shell", "read_only": True},
    {"name": "stop_job", "category": "Shell", "read_only": False},
    {"name": "notify_user", "category": "Productivity", "read_only": False},
    {"name": "memory_read", "category": "Productivity", "read_only": True},
    {"name": "memory_write", "category": "Productivity", "read_only": False},
    {"name": "clipboard_history", "category": "Keyboard", "read_only": True},
    {"name": "clipboard_image", "category": "Keyboard", "read_only": True},
    # Fase 4 intelligence & control extensions (tools/)
    {"name": "inspect_ui", "category": "GUI / UIA", "read_only": True},
    {"name": "click_element", "category": "GUI / UIA", "read_only": False},
    {"name": "wait_for_window", "category": "Window", "read_only": True},
    {"name": "sleep_seconds", "category": "Window", "read_only": True},
    {"name": "resize_move_window", "category": "Window", "read_only": False},
    {"name": "set_window_state", "category": "Window", "read_only": False},
    {"name": "prevent_sleep", "category": "System", "read_only": False},
    {"name": "get_battery_info", "category": "System", "read_only": True},
    {"name": "set_volume", "category": "System", "read_only": False},
    {"name": "lock_screen", "category": "System", "read_only": False},
    # Fase 5 integration extensions (tools/)
    {"name": "browser_open", "category": "Browser", "read_only": False},
    {"name": "browser_click", "category": "Browser", "read_only": False},
    {"name": "browser_type", "category": "Browser", "read_only": False},
    {"name": "browser_read", "category": "Browser", "read_only": True},
    {"name": "browser_screenshot", "category": "Browser", "read_only": True},
    {"name": "browser_close", "category": "Browser", "read_only": False},
    {"name": "git_status", "category": "Git", "read_only": True},
    {"name": "git_diff", "category": "Git", "read_only": True},
    {"name": "git_branch", "category": "Git", "read_only": False},
    {"name": "git_commit", "category": "Git", "read_only": False},
]

TOOL_META_BY_NAME: dict[str, dict[str, Any]] = {t["name"]: t for t in TOOL_CATALOG}

_rate_lock = threading.RLock()
_call_timestamps: deque[float] = deque()
_file_lock = threading.RLock()


# ---------------------------------------------------------------------------
# Audit & atomic JSON helpers
# ---------------------------------------------------------------------------


def audit_log(action: str, detail: str) -> None:
    stamp = datetime.now().isoformat(timespec="seconds")
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        with ACTION_LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] {action} :: {detail}\n")
    except OSError:
        pass


def _read_json_retry(path: Path, default: Any) -> Any:
    for _ in range(6):
        if not path.exists():
            return default
        try:
            return json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            time.sleep(0.05)
    return default


def _write_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    tmp.write_text(payload, encoding="utf-8")
    last_err: Exception | None = None
    for _ in range(8):
        try:
            os.replace(tmp, path)
            return
        except OSError as exc:
            last_err = exc
            time.sleep(0.05)
    try:
        tmp.unlink(missing_ok=True)
    except OSError:
        pass
    if last_err:
        raise last_err


# ---------------------------------------------------------------------------
# F-201: Tool policy
# ---------------------------------------------------------------------------


def effective_policy(tool_name: str, config_data: dict[str, Any] | None = None) -> str:
    """Return effective policy ('allow' | 'ask' | 'deny') for a tool."""
    c = config_data if config_data is not None else cfg.load()
    sec = c.get("security", {})
    overrides = sec.get("tool_policy") or {}

    if tool_name in overrides and overrides[tool_name] in ("allow", "ask", "deny"):
        return str(overrides[tool_name])

    default_pol = str(sec.get("default_policy", "allow")).lower()
    if default_pol not in ("allow", "ask", "deny"):
        default_pol = "allow"

    meta = TOOL_META_BY_NAME.get(tool_name, {"read_only": False})
    if sec.get("require_approval") and not meta.get("read_only", False) and default_pol == "allow":
        return "ask"

    return default_pol


# ---------------------------------------------------------------------------
# F-602: Access Scope Engine (full / project / app / combined)
# ---------------------------------------------------------------------------

_APP_ALIASES: dict[str, tuple[str, ...]] = {
    "code": ("code", "visual studio code", "vscode"),
    "vscode": ("code", "visual studio code", "vscode"),
    "chrome": ("chrome", "google chrome"),
    "edge": ("msedge", "edge", "microsoft edge"),
    "msedge": ("msedge", "edge", "microsoft edge"),
    "notepad": ("notepad",),
    "obsidian": ("obsidian",),
    "explorer": ("explorer", "file explorer"),
    "word": ("winword", "word", "microsoft word"),
    "excel": ("excel", "microsoft excel"),
    "powerpoint": ("powerpnt", "powerpoint", "microsoft powerpoint"),
    "terminal": ("windowsterminal", "terminal", "powershell", "cmd"),
}

_FILE_AND_GIT_TOOLS = {
    "read_file",
    "write_file",
    "edit_file",
    "list_directory",
    "search_files",
    "delete_path",
    "move_path",
    "read_image",
    "git_status",
    "git_diff",
    "git_branch",
    "git_commit",
}
_SHELL_TOOLS = {"run_command", "start_job"}
_WINDOW_TITLE_TOOLS = {
    "focus_window",
    "close_window",
    "wait_for_window",
    "resize_move_window",
    "set_window_state",
}
_ACTIVE_INPUT_TOOLS = {
    "mouse_move",
    "mouse_click",
    "mouse_drag",
    "mouse_scroll",
    "type_text",
    "press_key",
}
_UIA_TOOLS = {"inspect_ui", "click_element"}
_ALWAYS_OK_META_TOOLS = {
    "get_system_info",
    "get_screen_info",
    "get_battery_info",
    "get_job_output",
    "list_jobs",
    "stop_job",
    "notify_user",
    "memory_read",
    "memory_write",
    "sleep_seconds",
    "prevent_sleep",
    "clipboard_history",
}

_ABS_PATH_RE = re.compile(r"""(?<![\w.])(/(?:[\w.\-]+/)*[\w.\-]+)""")


def get_access_scope(config_data: dict[str, Any] | None = None) -> dict[str, Any]:
    c = config_data if config_data is not None else cfg.load()
    scope = (c.get("security", {}) or {}).get("access_scope") or {}
    mode = str(scope.get("mode", "full")).lower()
    if mode not in ("full", "project", "app", "combined"):
        mode = "full"
    projects = [str(p).strip() for p in (scope.get("allowed_projects") or []) if str(p).strip()]
    apps = [str(a).strip() for a in (scope.get("allowed_apps") or []) if str(a).strip()]
    restrict_gui = bool(scope.get("restrict_global_gui", True))
    return {
        "mode": mode,
        "allowed_projects": projects,
        "allowed_apps": apps,
        "restrict_global_gui": restrict_gui,
    }


def _expand_app_tokens(entry: str) -> set[str]:
    clean = Path(entry.strip().strip('"')).stem.lower()
    raw = entry.strip().lower()
    tokens = {clean, raw}
    if clean in _APP_ALIASES:
        tokens.update(_APP_ALIASES[clean])
    return {t for t in tokens if t}


def app_is_allowed(candidate: str, allowed_apps: list[str]) -> bool:
    cand_low = (candidate or "").strip().lower()
    if not cand_low:
        return False
    cand_stem = Path(cand_low.strip('"')).stem.lower()
    for entry in allowed_apps:
        tokens = _expand_app_tokens(entry)
        if cand_stem in tokens or any(tok in cand_low for tok in tokens):
            return True
    return False


def _active_window_title() -> str:
    return ""


def _path_in_projects(raw_path: str, allowed_projects: list[str]) -> bool:
    if not raw_path or not str(raw_path).strip():
        return False
    target = _norm_path(raw_path)
    return any(_is_within(target, _norm_path(root)) for root in allowed_projects)


def _command_stays_in_projects(command: str, allowed_projects: list[str]) -> tuple[bool, str]:
    """Prevent obvious path escape in shell commands when restricted to project folders."""
    # Check explicit absolute POSIX paths referenced in the command
    for match in _ABS_PATH_RE.findall(command):
        cleaned = match.rstrip(".,;:)]}")
        if not _path_in_projects(cleaned, allowed_projects):
            return False, f"ERROR: Command references path outside allowed_projects: {cleaned}"
    # Block parent directory traversal escapes and home/env-root escapes
    if re.search(r"(^|[\s\"'/;])(\.\./){1,}", command) or re.search(r"(?i)\b(cd|pushd)\s+\.\.", command):
        return False, "ERROR: Parent directory traversal ('..') is blocked in project scope mode."
    if re.search(r"(?i)(\$home|\$\{home\}|~)", command):
        return False, "ERROR: Home directory shortcuts are blocked in project scope mode."
    return True, ""


def check_access_scope(tool_name: str, arguments: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    """Enforce F-602 Access Scope (`full` | `project` | `app` | `combined`).

    Returns `(allowed, error_message, possibly_adjusted_arguments)`.
    """
    scope = get_access_scope()
    mode = scope["mode"]
    if mode == "full":
        return True, "", arguments

    projects = scope["allowed_projects"]
    apps = scope["allowed_apps"]
    restrict_gui = scope["restrict_global_gui"]
    args = dict(arguments or {})

    # Fail-closed checks when scope is active but lists are empty
    if mode in ("project", "combined") and not projects:
        audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=no_allowed_projects")
        return False, f"ERROR: Access scope is '{mode}' but no allowed_projects folders are configured in Dashboard.", args
    if mode in ("app", "combined") and not apps:
        audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=no_allowed_apps")
        return False, f"ERROR: Access scope is '{mode}' but no allowed_apps are configured in Dashboard.", args

    if tool_name in _ALWAYS_OK_META_TOOLS:
        return True, "", args

    # --- Project scope rules ---
    project_active = mode in ("project", "combined")
    app_active = mode in ("app", "combined")

    if tool_name in _FILE_AND_GIT_TOOLS:
        if not project_active:
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=file_blocked_in_app_mode")
            return False, f"ERROR: '{tool_name}' is blocked in 'app' scope mode. Switch to 'project', 'combined', or 'full'.", args
        path_fields = (
            ("source", "destination")
            if tool_name == "move_path"
            else (("root",) if tool_name == "search_files" else (("repo_path",) if tool_name.startswith("git_") else ("path",)))
        )
        for fld in path_fields:
            raw = str(args.get(fld, "")).strip()
            if not raw or raw == ".":
                raw = projects[0]
                args[fld] = raw
            if not _path_in_projects(raw, projects):
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} path={raw}")
                return False, f"ERROR: Path '{raw}' is outside allowed_projects ({projects}).", args
        return True, "", args

    if tool_name in _SHELL_TOOLS:
        if not project_active:
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=shell_blocked_in_app_mode")
            return False, f"ERROR: '{tool_name}' is blocked in 'app' scope mode. Switch to 'project', 'combined', or 'full'.", args
        cwd = str(args.get("cwd") or "").strip()
        if not cwd:
            args["cwd"] = projects[0]
        elif not _path_in_projects(cwd, projects):
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} cwd={cwd}")
            return False, f"ERROR: Working directory '{cwd}' is outside allowed_projects ({projects}).", args
        ok_cmd, msg_cmd = _command_stays_in_projects(str(args.get("command", "")), projects)
        if not ok_cmd:
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=cmd_path_escape")
            return False, msg_cmd, args
        return True, "", args

    # --- App / GUI scope rules ---
    if tool_name == "open_application":
        if not app_active:
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=app_not_enabled")
            return False, f"ERROR: 'open_application' is blocked in '{mode}' scope mode.", args
        target = str(args.get("target", "")).strip()
        if not app_is_allowed(target, apps):
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} target={target!r}")
            return False, f"ERROR: Application '{target}' is not in allowed_apps ({apps}).", args
        return True, "", args

    if tool_name in _WINDOW_TITLE_TOOLS:
        if not app_active:
            if restrict_gui:
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=gui_restricted")
                return False, f"ERROR: '{tool_name}' is blocked in '{mode}' scope mode.", args
            return True, "", args
        tf = str(args.get("title_filter", "")).strip()
        if not app_is_allowed(tf, apps):
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} title={tf!r}")
            return False, f"ERROR: Window '{tf}' is not in allowed_apps ({apps}).", args
        return True, "", args

    if tool_name in _UIA_TOOLS:
        if not app_active:
            if restrict_gui:
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=gui_restricted")
                return False, f"ERROR: '{tool_name}' is blocked in '{mode}' scope mode.", args
            return True, "", args
        wt = str(args.get("window_title", "")).strip() or _active_window_title()
        if not app_is_allowed(wt, apps):
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} window={wt!r}")
            return False, f"ERROR: UI target window '{wt}' is not in allowed_apps ({apps}).", args
        return True, "", args

    if tool_name == "take_screenshot":
        if not app_active:
            if restrict_gui:
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=gui_restricted")
                return False, f"ERROR: 'take_screenshot' is blocked in '{mode}' scope mode (restrict_global_gui=true).", args
            return True, "", args
        wt = str(args.get("window_title", "")).strip()
        if wt:
            if not app_is_allowed(wt, apps):
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} window={wt!r}")
                return False, f"ERROR: Screenshot window '{wt}' is not in allowed_apps ({apps}).", args
        elif restrict_gui:
            active = _active_window_title()
            if not app_is_allowed(active, apps):
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} active={active!r}")
                return False, f"ERROR: Active window '{active}' is not in allowed_apps ({apps}). Pass an allowed window_title or focus an allowed app.", args
        return True, "", args

    if tool_name in _ACTIVE_INPUT_TOOLS:
        if not app_active:
            if restrict_gui:
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=gui_restricted")
                return False, f"ERROR: '{tool_name}' is blocked in '{mode}' scope mode.", args
            return True, "", args
        active = _active_window_title()
        if not app_is_allowed(active, apps):
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} active={active!r}")
            return False, f"ERROR: Input blocked — active window '{active}' is not in allowed_apps ({apps}). Focus an allowed app first.", args
        return True, "", args

    if tool_name == "list_windows":
        return True, "", args

    if tool_name.startswith("browser_"):
        if app_active and not any(app_is_allowed(b, apps) for b in ("chrome", "edge", "browser", "playwright")):
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=browser_not_in_allowed_apps")
            return False, f"ERROR: Browser tools require 'chrome' or 'browser' in allowed_apps ({apps}).", args
        return True, "", args

    if tool_name in ("kill_process", "lock_screen", "set_volume"):
        if restrict_gui:
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=system_restricted")
            return False, f"ERROR: System tool '{tool_name}' is blocked in '{mode}' scope mode.", args

    return True, "", args


# ---------------------------------------------------------------------------
# F-202 & F-209: Path allowlist & denylist
# ---------------------------------------------------------------------------


def _norm_path(p: str | Path) -> Path:
    return Path(os.path.normpath(str(Path(p).expanduser().resolve(strict=False))))


def _is_within(target: Path, parent: Path) -> bool:
    t_str = os.path.normcase(str(target))
    p_str = os.path.normcase(str(parent))
    if t_str == p_str:
        return True
    if not p_str.endswith(os.sep):
        p_str += os.sep
    return t_str.startswith(p_str)


def check_path_access(raw_path: str, *, tool_name: str = "file") -> tuple[bool, str]:
    """Validate path against hard-protected files, denylist, and allowlist."""
    if not raw_path or not str(raw_path).strip():
        return False, "ERROR: empty path is not allowed."

    target = _norm_path(raw_path)
    parts_lower = [part.lower() for part in target.parts]

    # 1. Hard-protected secret files are NEVER accessible via file tools.
    if target.name.lower() in HARD_PROTECTED_FILENAMES:
        audit_log("path_blocked", f"tool={tool_name} reason=hard_protected path={target}")
        return False, f"ERROR: Access denied — '{target.name}' is a protected secret file."

    c = cfg.load()
    sec = c.get("security", {})

    # 2. Denylist check (absolute prefixes OR path segment / filename matches).
    for entry in sec.get("path_denylist") or []:
        entry_s = str(entry).strip()
        if not entry_s:
            continue
        ep = Path(entry_s)
        if ep.is_absolute():
            if _is_within(target, _norm_path(ep)):
                audit_log("path_blocked", f"tool={tool_name} reason=denylist({entry_s}) path={target}")
                return False, f"ERROR: Access denied — path is blocked by denylist ({entry_s}): {target}"
        else:
            needle = entry_s.lower().strip("\\/")
            if needle in parts_lower or target.name.lower() == needle:
                audit_log("path_blocked", f"tool={tool_name} reason=denylist({entry_s}) path={target}")
                return False, f"ERROR: Access denied — path matches protected segment '{entry_s}': {target}"

    # 3. Allowlist check (enforced whenever non-empty).
    allowlist = [str(x).strip() for x in (sec.get("path_allowlist") or []) if str(x).strip()]
    if allowlist:
        allowed = any(_is_within(target, _norm_path(root)) for root in allowlist)
        if not allowed:
            audit_log("path_blocked", f"tool={tool_name} reason=outside_allowlist path={target}")
            return (
                False,
                f"ERROR: Access denied — '{target}' is outside configured path_allowlist ({allowlist}).",
            )

    return True, ""


def is_hidden_secret_name(filename: str) -> bool:
    return filename.lower() in HARD_PROTECTED_FILENAMES


# ---------------------------------------------------------------------------
# F-203: Command regex denylist & output secret sanitization
# ---------------------------------------------------------------------------


def check_command(command: str) -> tuple[bool, str]:
    c = cfg.load()
    patterns = (c.get("security", {}) or {}).get("command_denylist_regex") or []
    for pat in patterns:
        pat_s = str(pat).strip()
        if not pat_s:
            continue
        try:
            if re.search(pat_s, command):
                audit_log("command_blocked", f"pattern={pat_s!r} cmd={command[:160]!r}")
                return (
                    False,
                    f"ERROR: Command blocked by security denylist pattern: {pat_s}",
                )
        except re.error:
            continue
    return True, ""


def sanitize_output(text: str) -> str:
    """Redact MCP/admin/TOTP secrets if they ever appear in command output."""
    if not text:
        return text
    secrets_to_mask: list[str] = []
    env_tok = os.environ.get("GEMINI_AGENT_TOKEN", "").strip()
    if env_tok:
        secrets_to_mask.append(env_tok)
    for fname in HARD_PROTECTED_FILENAMES:
        fp = BASE_DIR / fname
        if fp.exists():
            try:
                val = fp.read_text(encoding="utf-8-sig").strip()
                if len(val) >= 8:
                    secrets_to_mask.append(val)
            except (OSError, UnicodeDecodeError):
                pass
    cleaned = text
    for sec_val in secrets_to_mask:
        if sec_val in cleaned:
            cleaned = cleaned.replace(sec_val, "[REDACTED]")
    return cleaned


# ---------------------------------------------------------------------------
# F-205: Sliding-window rate limiter
# ---------------------------------------------------------------------------


def check_rate_limit(tool_name: str) -> tuple[bool, str]:
    c = cfg.load()
    rl = (c.get("security", {}) or {}).get("rate_limit") or {}
    per_min = int(rl.get("per_minute", 60) or 0)
    per_hr = int(rl.get("per_hour", 300) or 0)
    per_day = int(rl.get("per_day", 2000) or 0)

    now = time.time()
    with _rate_lock:
        # Prune older than 24 hours
        cutoff_day = now - 86400
        while _call_timestamps and _call_timestamps[0] < cutoff_day:
            _call_timestamps.popleft()

        if per_day > 0 and len(_call_timestamps) >= per_day:
            audit_log("rate_limited", f"tool={tool_name} window=day limit={per_day}")
            return False, f"ERROR: Rate limit exceeded ({per_day} calls/day). Try again later."

        if per_hr > 0:
            cutoff_hr = now - 3600
            cnt_hr = sum(1 for t in _call_timestamps if t >= cutoff_hr)
            if cnt_hr >= per_hr:
                audit_log("rate_limited", f"tool={tool_name} window=hour limit={per_hr}")
                return False, f"ERROR: Rate limit exceeded ({per_hr} calls/hour). Try again later."

        if per_min > 0:
            cutoff_min = now - 60
            cnt_min = sum(1 for t in _call_timestamps if t >= cutoff_min)
            if cnt_min >= per_min:
                audit_log("rate_limited", f"tool={tool_name} window=minute limit={per_min}")
                return False, f"ERROR: Rate limit exceeded ({per_min} calls/minute). Slow down."

        _call_timestamps.append(now)
    return True, ""


def reset_rate_limiter() -> None:
    """Helper for unit tests."""
    with _rate_lock:
        _call_timestamps.clear()


# ---------------------------------------------------------------------------
# F-204: Approval workflow (cross-process via approvals/pending.json)
# ---------------------------------------------------------------------------


def build_impact_preview(tool_name: str, arguments: dict[str, Any]) -> str:
    if tool_name == "delete_path":
        raw = str(arguments.get("path", ""))
        p = Path(raw).expanduser()
        if p.is_dir():
            files, total = 0, 0
            try:
                for root, _, fns in os.walk(p):
                    for fn in fns:
                        files += 1
                        try:
                            total += (Path(root) / fn).stat().st_size
                        except OSError:
                            pass
                        if files >= 2000:
                            break
            except OSError:
                pass
            return f"Will delete folder '{p}' (~{files} files, {total / 1024:.1f} KB)"
        if p.exists():
            try:
                sz = p.stat().st_size
                return f"Will delete file '{p}' ({sz} B)"
            except OSError:
                pass
        return f"Will delete path '{p}'"

    if tool_name == "write_file":
        p = Path(str(arguments.get("path", ""))).expanduser()
        content = str(arguments.get("content", ""))
        verb = "Appending to" if arguments.get("append") else ("Overwriting" if p.exists() else "Creating")
        return f"{verb} file '{p}' ({len(content)} chars)"

    if tool_name == "move_path":
        return f"Moving '{arguments.get('source', '')}' -> '{arguments.get('destination', '')}'"

    if tool_name == "run_command":
        shell = arguments.get("shell", "powershell")
        cmd = str(arguments.get("command", ""))[:180]
        return f"Running {shell}: {cmd}"

    if tool_name == "kill_process":
        return f"Terminating process PID={arguments.get('pid')} (force={arguments.get('force', True)})"

    return f"Calling tool '{tool_name}' with {len(arguments)} argument(s)"


def _prune_and_expire_approvals(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    now = time.time()
    for it in items:
        if it.get("status") == "pending" and float(it.get("expires_ts", 0)) <= now:
            it["status"] = "expired"
            it["decided_at"] = datetime.now().isoformat(timespec="seconds")
    # Keep all pending + latest 50 decided items
    pending = [i for i in items if i.get("status") == "pending"]
    decided = [i for i in items if i.get("status") != "pending"][-50:]
    return decided + pending


def list_approvals() -> list[dict[str, Any]]:
    with _file_lock:
        raw = _read_json_retry(APPROVALS_FILE, [])
        if not isinstance(raw, list):
            raw = []
        updated = _prune_and_expire_approvals(raw)
        if updated != raw:
            try:
                _write_json_atomic(APPROVALS_FILE, updated)
            except OSError:
                pass
        return list(reversed(updated))


def decide_approval(approval_id: str, decision: str) -> tuple[bool, dict[str, Any] | str]:
    decision = decision.strip().lower()
    if decision not in ("approve", "deny"):
        return False, "decision must be 'approve' or 'deny'"
    new_status = "approved" if decision == "approve" else "denied"

    with _file_lock:
        items = _read_json_retry(APPROVALS_FILE, [])
        if not isinstance(items, list):
            items = []
        items = _prune_and_expire_approvals(items)
        target = next((i for i in items if i.get("id") == approval_id), None)
        if target is None:
            return False, f"approval '{approval_id}' not found"
        if target.get("status") != "pending":
            return False, f"approval '{approval_id}' is already {target.get('status')}"
        target["status"] = new_status
        target["decided_at"] = datetime.now().isoformat(timespec="seconds")
        _write_json_atomic(APPROVALS_FILE, items)

    audit_log(f"approval_{new_status}", f"id={approval_id} tool={target.get('tool')}")
    return True, target


def request_approval(tool_name: str, arguments: dict[str, Any]) -> tuple[bool, str]:
    """Enqueue an approval request and block (in worker thread) until decided or timed out."""
    c = cfg.load()
    timeout_sec = max(5, int((c.get("security", {}) or {}).get("approval_timeout_seconds", 300)))
    approval_id = f"apr_{int(time.time())}_{secrets.token_hex(4)}"
    now = time.time()
    impact = build_impact_preview(tool_name, arguments)

    # Truncate very large argument values for safe dashboard rendering
    safe_args: dict[str, Any] = {}
    for k, v in arguments.items():
        s = str(v)
        safe_args[k] = s if len(s) <= 600 else (s[:600] + f"... [{len(s)} chars]")

    entry = {
        "id": approval_id,
        "tool": tool_name,
        "args": safe_args,
        "impact": impact,
        "status": "pending",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "expires_ts": now + timeout_sec,
        "timeout_seconds": timeout_sec,
    }

    with _file_lock:
        items = _read_json_retry(APPROVALS_FILE, [])
        if not isinstance(items, list):
            items = []
        items = _prune_and_expire_approvals(items)
        items.append(entry)
        _write_json_atomic(APPROVALS_FILE, items)

    audit_log("approval_requested", f"id={approval_id} tool={tool_name} impact={impact!r}")

    deadline = now + timeout_sec
    while time.time() < deadline:
        time.sleep(0.3)
        items = _read_json_retry(APPROVALS_FILE, [])
        if not isinstance(items, list):
            continue
        cur = next((i for i in items if i.get("id") == approval_id), None)
        if cur is None:
            return False, "ERROR: Approval request was removed before decision."
        st = cur.get("status")
        if st == "approved":
            return True, ""
        if st == "denied":
            return False, f"ERROR: Action '{tool_name}' was DENIED by user via dashboard."
        if st == "expired":
            return False, f"ERROR: Approval for '{tool_name}' timed out after {timeout_sec}s (auto-denied)."

    # Timed out: mark expired
    with _file_lock:
        items = _read_json_retry(APPROVALS_FILE, [])
        if isinstance(items, list):
            for it in items:
                if it.get("id") == approval_id and it.get("status") == "pending":
                    it["status"] = "expired"
                    it["decided_at"] = datetime.now().isoformat(timespec="seconds")
            _write_json_atomic(APPROVALS_FILE, items)
    audit_log("approval_expired", f"id={approval_id} tool={tool_name} timeout={timeout_sec}s")
    return False, f"ERROR: Approval for '{tool_name}' timed out after {timeout_sec}s (auto-denied)."


# ---------------------------------------------------------------------------
# F-206: Undo stack (snapshots before write_file / delete_path / move_path)
# ---------------------------------------------------------------------------


def _dir_size(path: Path, cap: int = MAX_UNDO_SNAPSHOT_BYTES) -> int:
    total = 0
    for root, _, fns in os.walk(path):
        for fn in fns:
            try:
                total += (Path(root) / fn).stat().st_size
            except OSError:
                pass
            if total > cap:
                return total
    return total


def snapshot_for_undo(action: str, path_str: str, destination_str: str = "") -> str | None:
    """Capture a pre-mutation snapshot if `security.undo_enabled` is True."""
    c = cfg.load()
    sec = c.get("security", {}) or {}
    if not sec.get("undo_enabled", False):
        return None
    max_snaps = max(1, int(sec.get("undo_max_snapshots", 20)))

    src = Path(path_str).expanduser().resolve(strict=False)
    dst = Path(destination_str).expanduser().resolve(strict=False) if destination_str else None

    snap_id = f"undo_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    snap_dir = UNDO_DIR / snap_id
    payload_path = snap_dir / "payload"

    existed = src.exists()
    is_dir = src.is_dir() if existed else False
    size_bytes = 0
    stored_payload = False

    if action in ("write_file", "delete_path") and existed:
        if is_dir:
            size_bytes = _dir_size(src)
            if size_bytes > MAX_UNDO_SNAPSHOT_BYTES:
                audit_log("undo_skipped", f"action={action} path={src} reason=exceeds_50mb_cap")
                return None
            snap_dir.mkdir(parents=True, exist_ok=True)
            shutil.copytree(src, payload_path)
            stored_payload = True
        else:
            try:
                size_bytes = src.stat().st_size
            except OSError:
                size_bytes = 0
            if size_bytes > MAX_UNDO_SNAPSHOT_BYTES:
                audit_log("undo_skipped", f"action={action} path={src} reason=exceeds_50mb_cap")
                return None
            snap_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, payload_path)
            stored_payload = True
    elif action == "move_path" and existed:
        # Store overwritten destination if any, plus record move coordinates.
        if dst and dst.exists():
            dst_size = _dir_size(dst) if dst.is_dir() else dst.stat().st_size
            if dst_size <= MAX_UNDO_SNAPSHOT_BYTES:
                snap_dir.mkdir(parents=True, exist_ok=True)
                if dst.is_dir():
                    shutil.copytree(dst, payload_path)
                else:
                    shutil.copy2(dst, payload_path)
                stored_payload = True
                size_bytes = dst_size

    meta = {
        "id": snap_id,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "action": action,
        "original_path": str(src),
        "destination_path": str(dst) if dst else "",
        "existed": existed,
        "is_dir": is_dir,
        "stored_payload": stored_payload,
        "size_bytes": size_bytes,
        "restored": False,
    }

    with _file_lock:
        index = _read_json_retry(UNDO_INDEX_FILE, [])
        if not isinstance(index, list):
            index = []
        index.append(meta)
        # Prune oldest beyond max_snaps
        while len(index) > max_snaps:
            dropped = index.pop(0)
            old_dir = UNDO_DIR / str(dropped.get("id", ""))
            if old_dir.exists():
                shutil.rmtree(old_dir, ignore_errors=True)
        _write_json_atomic(UNDO_INDEX_FILE, index)

    return snap_id


def list_undo() -> list[dict[str, Any]]:
    with _file_lock:
        index = _read_json_retry(UNDO_INDEX_FILE, [])
        if not isinstance(index, list):
            return []
        return list(reversed(index))


def restore_undo(snapshot_id: str) -> tuple[bool, str]:
    with _file_lock:
        index = _read_json_retry(UNDO_INDEX_FILE, [])
        if not isinstance(index, list):
            return False, "Undo index is empty."
        item = next((i for i in index if i.get("id") == snapshot_id), None)
        if item is None:
            return False, f"Snapshot '{snapshot_id}' not found."

        action = item.get("action")
        orig = Path(item["original_path"])
        dst_str = item.get("destination_path") or ""
        snap_dir = UNDO_DIR / snapshot_id
        payload = snap_dir / "payload"

        try:
            if action == "move_path" and dst_str:
                dst = Path(dst_str)
                if dst.exists():
                    orig.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(dst), str(orig))
                if item.get("stored_payload") and payload.exists():
                    if payload.is_dir():
                        shutil.copytree(payload, dst, dirs_exist_ok=True)
                    else:
                        shutil.copy2(payload, dst)
                msg = f"Restored move: {dst} -> {orig}"
            elif action == "write_file" and not item.get("existed"):
                if orig.exists() and orig.is_file():
                    orig.unlink()
                msg = f"Removed newly created file: {orig}"
            else:
                if not item.get("stored_payload") or not payload.exists():
                    return False, f"Snapshot payload missing for '{snapshot_id}'."
                orig.parent.mkdir(parents=True, exist_ok=True)
                if item.get("is_dir"):
                    if orig.exists():
                        shutil.rmtree(orig)
                    shutil.copytree(payload, orig)
                else:
                    shutil.copy2(payload, orig)
                msg = f"Restored '{orig}' from snapshot {snapshot_id}"
        except Exception as exc:
            return False, f"Restore failed: {exc}"

        item["restored"] = True
        item["restored_at"] = datetime.now().isoformat(timespec="seconds")
        _write_json_atomic(UNDO_INDEX_FILE, index)

    audit_log("undo_restore", f"id={snapshot_id} detail={msg}")
    return True, msg


# ---------------------------------------------------------------------------
# F-207: RFC 6238 TOTP (pure stdlib)
# ---------------------------------------------------------------------------


def totp_generate_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret_b32: str, *, for_time: float | None = None, step: int = 30, digits: int = 6) -> str:
    padded = secret_b32.strip().upper().replace(" ", "")
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def totp_verify(secret_b32: str, code: str, *, window: int = 1) -> bool:
    code_clean = re.sub(r"\s+", "", str(code or ""))
    if not code_clean.isdigit() or len(code_clean) != 6:
        return False
    now = time.time()
    for delta in range(-window, window + 1):
        expected = totp_code(secret_b32, for_time=now + delta * 30)
        if hmac.compare_digest(code_clean, expected):
            return True
    return False


def totp_uri(secret_b32: str, account: str = "admin", issuer: str = "GeminiPCAgent") -> str:
    return f"otpauth://totp/{issuer}:{account}?secret={secret_b32}&issuer={issuer}&digits=6&period=30"


def load_totp_secret() -> str:
    if not TOTP_FILE.exists():
        return ""
    try:
        return TOTP_FILE.read_text(encoding="utf-8-sig").strip()
    except OSError:
        return ""


def save_totp_secret(secret_b32: str) -> None:
    TOTP_FILE.write_text(secret_b32.strip(), encoding="utf-8")


def clear_totp_secret() -> None:
    TOTP_FILE.unlink(missing_ok=True)
