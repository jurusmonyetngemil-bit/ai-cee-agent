"""Productivity tools (Linux port): notifications via ntfy, persistent memory.

Windows Toast and clipboard features were removed in the Linux port because a
headless server has no desktop session or clipboard.
"""

from __future__ import annotations

import urllib.request
from pathlib import Path
from typing import Literal

from mcp.types import ToolAnnotations

import config as cfg
import security

BASE_DIR = Path(__file__).resolve().parent

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)


def _memory_path() -> Path:
    name = str(cfg.get("features.memory_file", "memory.md") or "memory.md")
    return BASE_DIR / Path(name).name


def send_notification(title: str, message: str, channel: str = "auto") -> tuple[bool, str]:
    provider = channel.lower()
    if provider == "auto":
        configured = str(cfg.get("features.notifications.provider", "none") or "none").lower()
        provider = "none" if configured in ("windows", "auto") else configured

    if provider == "none":
        return False, "No notification provider configured (set features.notifications.provider to 'ntfy')."

    if provider == "ntfy":
        topic = str(cfg.get("features.notifications.topic", "") or "").strip()
        if not topic:
            return False, "ntfy topic is not configured in config.json (features.notifications.topic)"
        url = topic if topic.startswith("http") else f"https://ntfy.sh/{topic}"
        req = urllib.request.Request(
            url,
            data=message.encode("utf-8"),
            headers={"Title": title},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status < 300, f"ntfy status={resp.status}"

    return False, f"Unsupported notification channel: {provider}"


def register(mcp) -> None:
    @mcp.tool(annotations=RW, structured_output=False)
    def notify_user(
        title: str,
        message: str,
        channel: Literal["auto", "ntfy"] = "auto",
    ) -> str:
        """Send a push notification via ntfy to alert the user (needs features.notifications.topic in config.json)."""
        security.audit_log("notify_user", f"channel={channel} title={title!r}")
        try:
            ok, detail = send_notification(title, message, channel=channel)
            return f"OK: {detail}" if ok else f"ERROR: {detail}"
        except Exception as exc:
            return f"ERROR: {exc}"

    @mcp.tool(annotations=RO, structured_output=False)
    def memory_read() -> str:
        """Read persistent cross-session memory (`memory.md`) about user preferences and projects."""
        mp = _memory_path()
        if not mp.exists():
            return "(memory.md is empty — use memory_write to save preferences or project notes)"
        return mp.read_text(encoding="utf-8", errors="replace")

    @mcp.tool(annotations=RW, structured_output=False)
    def memory_write(content: str, append: bool = True) -> str:
        """Save or append persistent notes into `memory.md` so future sessions remember context."""
        mp = _memory_path()
        security.audit_log("memory_write", f"append={append} chars={len(content)}")
        if append and mp.exists():
            existing = mp.read_text(encoding="utf-8", errors="replace")
            sep = "\n\n" if existing and not existing.endswith("\n\n") else ""
            mp.write_text(existing + sep + content, encoding="utf-8")
        else:
            mp.write_text(content, encoding="utf-8")
        return f"OK: {'appended to' if append else 'wrote'} {mp.name} ({len(content)} chars)"
