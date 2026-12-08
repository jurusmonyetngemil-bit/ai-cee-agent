"""
Gemini PC Agent — Linux port (headless server edition).

Ported from AmajinXLab/gemini-pc-agent (Windows). GUI tools (screen capture,
mouse/keyboard, window control, clipboard, Windows power tools) were removed
because a headless Linux server has no interactive desktop.

Two run modes:
  - stdio (default for Command Code):  python server.py --stdio
  - HTTP   (optional, for Gemini Web): python server.py [--port 8767] [--host 127.0.0.1]

HTTP mode accepts the token as 'Authorization: Bearer <token>', '?token=<token>'
or a '/<token>/mcp' path prefix (GEMINI_AGENT_TOKEN env var).
"""

from __future__ import annotations

import hmac
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import anyio
import uvicorn
from mcp.server.fastmcp import FastMCP, Image
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import Icon, ToolAnnotations
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Route

import config as cfg
import security
from tools import browser as _tools_browser
from tools import files_ext as _tools_files_ext
from tools import git_tools as _tools_git
from tools import jobs as _tools_jobs
from tools import mcp_bridge as _mcp_bridge
from tools import productivity as _tools_productivity

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

HOST = os.environ.get("GEMINI_AGENT_HOST", "127.0.0.1")
PORT = int(os.environ.get("GEMINI_AGENT_PORT", "8767"))

# Command-line override: python server.py [PORT] [HOST]
if len(sys.argv) > 1 and sys.argv[1].isdigit():
    PORT = int(sys.argv[1])
if len(sys.argv) > 2 and sys.argv[2] and not sys.argv[2].startswith("-"):
    HOST = sys.argv[2]

BASE_DIR = Path(__file__).resolve().parent
LOGS_DIR = BASE_DIR / "logs"
LOGS_DIR.mkdir(parents=True, exist_ok=True)
ACTION_LOG = LOGS_DIR / "actions.log"

TOKEN_FILE = BASE_DIR / "secret-token.txt"


def _load_or_create_mcp_token() -> str:
    env_tok = os.environ.get("GEMINI_AGENT_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if TOKEN_FILE.exists():
        tok = TOKEN_FILE.read_text(encoding="utf-8-sig").strip()
        if tok:
            return tok
    tok = secrets.token_urlsafe(24)
    TOKEN_FILE.write_text(tok + "\n", encoding="utf-8")
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except OSError:
        pass
    return tok


MCP_TOKEN = _load_or_create_mcp_token()

try:
    from importlib.metadata import version as _pkg_version

    MCP_VERSION = _pkg_version("mcp")
except Exception:  # pragma: no cover
    MCP_VERSION = "unknown"

MAX_OUTPUT_CHARS = 50_000
COMMAND_TIMEOUT_DEFAULT = 120
COMMAND_TIMEOUT_MAX = 900

SHELL_CHOICES = Literal["auto", "bash", "sh", "zsh", "ksh", "powershell", "cmd"]


def _resolve_shell_argv(shell: str, command: str) -> list[str]:
    """Resolve shell executable across Linux, macOS, Windows, and OpenBSD."""
    if shell == "powershell":
        exe = shutil.which("pwsh") or shutil.which("powershell") or "powershell"
        return [exe, "-NoProfile", "-Command", command]
    if shell == "cmd":
        return ["cmd.exe", "/c", command]
    if shell == "auto" or (shell == "bash" and not shutil.which("bash")):
        if os.name == "nt":
            exe = shutil.which("pwsh") or shutil.which("powershell")
            if exe:
                return [exe, "-NoProfile", "-Command", command]
            return ["cmd.exe", "/c", command]
        if sys.platform == "darwin":
            exe = shutil.which("zsh") or shutil.which("bash") or "/bin/sh"
            return [exe, "-c", command]
        if sys.platform.startswith("openbsd"):
            exe = shutil.which("ksh") or shutil.which("bash") or "/bin/sh"
            return [exe, "-c", command]
        exe = shutil.which("bash") or "/bin/sh"
        return [exe, "-c", command]
    return [shell, "-c", command]

# --------------------------------------------------------------------------
# MCP server
# --------------------------------------------------------------------------

class PolicyFastMCP(FastMCP):
    """FastMCP with hot-reloaded security guardrails and external MCP bridge."""

    async def list_tools(self):
        tools = list(await super().list_tools())
        try:
            ext_tools = await _mcp_bridge.list_external_tools()
            tools.extend(ext_tools)
        except Exception:
            pass
        return [t for t in tools if security.effective_policy(t.name) != "deny"]

    async def call_tool(self, name: str, arguments: dict[str, Any]):
        return await execute_tool(name, arguments)


async def execute_tool(name: str, arguments: dict[str, Any]):
    """Guarded execution pipeline shared by the MCP transport and the web dashboard."""
    args = arguments or {}

    # 1. Sliding-window rate limit
    ok_rl, reason_rl = security.check_rate_limit(name)
    if not ok_rl:
        raise ToolError(reason_rl)

    # 2. Per-tool policy
    policy = security.effective_policy(name)
    if policy == "deny":
        security.audit_log("policy_denied", f"tool={name}")
        raise ToolError(f"ERROR: Tool '{name}' is blocked by security policy (deny).")

    # 2b. Access Scope enforcement
    ok_sc, reason_sc, args = security.check_access_scope(name, args)
    if not ok_sc:
        raise ToolError(reason_sc)
    arguments = args

    # 3. Path allowlist / denylist + hard-protected secrets
    if name in ("read_file", "write_file", "edit_file", "read_image", "list_directory", "delete_path"):
        ok_p, reason_p = security.check_path_access(str(args.get("path", "")), tool_name=name)
        if not ok_p:
            raise ToolError(reason_p)
    elif name == "search_files":
        ok_p, reason_p = security.check_path_access(str(args.get("root", ".")), tool_name=name)
        if not ok_p:
            raise ToolError(reason_p)
    elif name == "move_path":
        for field in ("source", "destination"):
            ok_p, reason_p = security.check_path_access(str(args.get(field, "")), tool_name=name)
            if not ok_p:
                raise ToolError(reason_p)
    elif name in ("git_status", "git_diff", "git_branch", "git_commit"):
        ok_p, reason_p = security.check_path_access(str(args.get("repo_path", ".")), tool_name=name)
        if not ok_p:
            raise ToolError(reason_p)

    # 4. Command regex denylist
    if name in ("run_command", "start_job"):
        ok_cmd, reason_cmd = security.check_command(str(args.get("command", "")))
        if not ok_cmd:
            raise ToolError(reason_cmd)

    # 5. Approval workflow when policy == 'ask'
    if policy == "ask":
        approved, reason_apr = await anyio.to_thread.run_sync(
            security.request_approval, name, args
        )
        if not approved:
            raise ToolError(reason_apr)

    # 6. Pre-mutation undo snapshot
    if name in ("write_file", "edit_file", "delete_path"):
        snap_action = "write_file" if name == "edit_file" else name
        await anyio.to_thread.run_sync(
            security.snapshot_for_undo, snap_action, str(args.get("path", ""))
        )
    elif name == "move_path":
        await anyio.to_thread.run_sync(
            security.snapshot_for_undo,
            "move_path",
            str(args.get("source", "")),
            str(args.get("destination", "")),
        )

    # 7. Forward external MCP tools
    if _mcp_bridge.parse_external_tool_name(name) is not None:
        try:
            return await _mcp_bridge.call_external_tool(name, args)
        except Exception as exc:
            raise ToolError(f"ERROR (external MCP '{name}'): {exc}") from exc

    return await mcp._tool_manager.call_tool(name, arguments, context=None, convert_result=True)


mcp = PolicyFastMCP(
    name="LinuxServerAgent",
    website_url="https://gemini.broacee.my.id",
    icons=[
        Icon(
            src="https://gemini-mcp.broacee.my.id/logo.png",
            mimeType="image/png",
            sizes=["256x256"],
        )
    ],
    instructions=(
        "Control the user's headless Linux server. You can run bash commands, "
        "read/write files, operate Git repositories, automate a headless "
        "Chromium browser, and bridge external MCP servers. There is no "
        "graphical desktop: prefer shell and file tools over any GUI ideas. "
        "Destructive tools require user confirmation."
    ),
    host=HOST,
    port=PORT,
    streamable_http_path="/mcp",
    sse_path="/sse",
    message_path="/messages/",
    stateless_http=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)


def _log(action: str, detail: str) -> None:
    """Append an audit entry for every mutating action."""
    stamp = datetime.now().isoformat(timespec="seconds")
    try:
        with ACTION_LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] {action} :: {detail}\n")
    except OSError:
        pass


def _clip(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if text is None:
        return ""
    if len(text) <= limit:
        return text
    dropped = len(text) - limit
    return text[:limit] + f"\n... [truncated {dropped} chars]"


# --------------------------------------------------------------------------
# Shell / system
# --------------------------------------------------------------------------


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True),
    structured_output=False,
)
def run_command(
    command: str,
    shell: SHELL_CHOICES = "auto",
    timeout: int = COMMAND_TIMEOUT_DEFAULT,
    cwd: str | None = None,
) -> str:
    """Execute a shell command on this host (Linux, macOS, Windows, OpenBSD) and return stdout, stderr and exit code.

    Args:
        command: The command line to run.
        shell: "auto" (default), "bash", "sh", "zsh", "ksh", "powershell", or "cmd".
        timeout: Seconds to wait before killing the process (max 900).
        cwd: Optional working directory.
    """
    timeout = max(5, min(int(timeout), COMMAND_TIMEOUT_MAX))
    workdir = cwd or str(Path.home())
    if not Path(workdir).is_dir():
        return f"ERROR: working directory does not exist: {workdir}"

    _log("run_command", f"shell={shell} cwd={workdir} cmd={command!r}")

    argv = _resolve_shell_argv(shell, command)

    started = time.time()
    try:
        proc = subprocess.run(
            argv,
            cwd=workdir,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        out = security.sanitize_output((exc.stdout or b"").decode("utf-8", "replace"))
        err = security.sanitize_output((exc.stderr or b"").decode("utf-8", "replace"))
        return (
            f"TIMEOUT after {timeout}s (process killed)\n"
            f"--- stdout ---\n{_clip(out)}\n--- stderr ---\n{_clip(err)}"
        )
    except FileNotFoundError:
        return f"ERROR: shell not found: {shell}"
    except Exception as exc:  # pragma: no cover
        return f"ERROR: failed to launch command: {exc}"

    elapsed = time.time() - started
    out = security.sanitize_output(proc.stdout.decode("utf-8", "replace"))
    err = security.sanitize_output(proc.stderr.decode("utf-8", "replace"))
    return (
        f"exit_code: {proc.returncode}\n"
        f"elapsed: {elapsed:.2f}s\n"
        f"--- stdout ---\n{_clip(out)}\n"
        f"--- stderr ---\n{_clip(err)}"
    )


@mcp.tool(annotations=RO, structured_output=False)
def get_system_info() -> str:
    """Get OS, CPU, RAM and disk information about this host (Linux, macOS, Windows, OpenBSD)."""
    import platform

    total_gb = free_gb = None
    if Path("/proc/meminfo").exists():
        try:
            mem_total = mem_free = 0
            with open("/proc/meminfo", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("MemTotal:"):
                        mem_total = int(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        mem_free = int(line.split()[1])
            if mem_total:
                total_gb = mem_total / 1024**2
                free_gb = mem_free / 1024**2
        except OSError:
            pass
    elif os.name == "nt":
        try:
            import ctypes

            class _MemStat(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            ms = _MemStat()
            ms.dwLength = ctypes.sizeof(_MemStat)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                total_gb = ms.ullTotalPhys / 1024**3
                free_gb = ms.ullAvailPhys / 1024**3
        except Exception:
            pass
    elif sys.platform == "darwin" or sys.platform.startswith("openbsd"):
        try:
            key = "hw.memsize" if sys.platform == "darwin" else "hw.physmem"
            raw = subprocess.check_output(["sysctl", "-n", key], text=True, timeout=3).strip()
            total_gb = int(raw) / 1024**3
            if sys.platform.startswith("openbsd"):
                raw_u = subprocess.check_output(["sysctl", "-n", "hw.usermem"], text=True, timeout=3).strip()
                free_gb = int(raw_u) / 1024**3
        except Exception:
            pass

    try:
        disk_root = Path.home().anchor or "/"
        disk = shutil.disk_usage(disk_root)
        disk_s = f"{disk.total / 1024**3:.1f} GB total / {disk.free / 1024**3:.1f} GB free"
    except OSError:
        disk_s = "n/a"

    try:
        load1, load5, load15 = os.getloadavg()
        load_s = f"{load1:.2f} / {load5:.2f} / {load15:.2f}"
    except (OSError, AttributeError):
        load_s = "n/a"

    try:
        import psutil  # type: ignore

        cpu_pct = psutil.cpu_percent(interval=0.2)
        procs = len(psutil.pids())
        if total_gb is None or free_gb is None:
            vm = psutil.virtual_memory()
            total_gb = vm.total / 1024**3
            free_gb = vm.available / 1024**3
    except Exception:
        cpu_pct = "n/a"
        procs = "n/a"

    ram_s = (
        f"{total_gb:.1f} GB total / {free_gb:.1f} GB free"
        if (total_gb is not None and free_gb is not None)
        else (f"{total_gb:.1f} GB total" if total_gb is not None else "n/a")
    )
    user = os.environ.get("USER") or os.environ.get("USERNAME") or "?"
    return (
        f"hostname: {platform.node()}\n"
        f"os: {platform.platform()}\n"
        f"python: {sys.version.split()[0]}\n"
        f"cpu_cores: {os.cpu_count()}  cpu_usage: {cpu_pct}\n"
        f"load_avg (1/5/15m): {load_s}\n"
        f"ram: {ram_s}\n"
        f"disk_root: {disk_s}\n"
        f"user: {user}\n"
        f"processes: {procs}\n"
        f"now: {datetime.now().isoformat(timespec='seconds')}"
    )


@mcp.tool(annotations=RO, structured_output=False)
def list_processes(name_filter: str = "") -> str:
    """List running processes across Linux, macOS, Windows, and OpenBSD."""
    needle = name_filter.lower().strip()
    if os.name == "nt":
        proc = subprocess.run(
            ["tasklist", "/FO", "TABLE"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        lines = proc.stdout.splitlines()
        header = lines[0] if lines else "Image Name                     PID Session Name"
        rows = [ln for ln in lines[2:] if ln.strip() and (not needle or needle in ln.lower())]
        if not rows:
            return "No matching processes."
        return "\n".join([header, *rows[:200]]) + f"\n[total shown: {len(rows)}]"

    if sys.platform.startswith("openbsd"):
        cmd = ["ps", "-axo", "pid,user,pcpu,comm,args"]
        header = "  PID USER     %CPU COMMAND ARGS"
    else:
        cmd = ["ps", "-eo", "pid,user,etime,pcpu,comm,args"]
        header = "  PID USER     ELAPSED %CPU COMMAND ARGS"

    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        proc = subprocess.run(
            ["ps", "-axo", "pid,user,pcpu,comm,args"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        header = "  PID USER     %CPU COMMAND ARGS"

    rows = []
    for line in proc.stdout.splitlines()[1:]:
        if not line.strip():
            continue
        if needle and needle not in line.lower():
            continue
        rows.append(line)
    if not rows:
        return "No matching processes."
    return "\n".join([header, *rows[:200]]) + f"\n[total shown: {len(rows)}]"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def kill_process(pid: int, force: bool = True) -> str:
    """Terminate a running process by PID (cross-platform)."""
    _log("kill_process", f"pid={pid} force={force}")
    if os.name == "nt":
        cmd = ["taskkill", "/PID", str(int(pid)), "/T"]
        if force:
            cmd.append("/F")
        res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if res.returncode != 0:
            return f"ERROR: {(res.stderr or res.stdout).strip()}"
        return f"OK: terminated pid={pid}"
    try:
        if force:
            os.kill(int(pid), 9)
        else:
            os.kill(int(pid), 15)
    except ProcessLookupError:
        return f"ERROR: no process with pid={pid}"
    except PermissionError:
        return f"ERROR: permission denied for pid={pid}"
    except Exception as exc:
        return f"ERROR: {exc}"
    return f"OK: signal sent to pid={pid} ({'SIGKILL' if force else 'SIGTERM'})"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True),
    structured_output=False,
)
def open_application(target: str, arguments: str = "") -> str:
    """Launch a program or open a URL/file with the default handler (Linux, macOS, Windows, OpenBSD).

    Args:
        target: Executable name/path, or URL / document / folder.
        arguments: Optional command line arguments.
    """
    _log("open_application", f"target={target!r} args={arguments!r}")
    try:
        if os.name == "nt" and not arguments and ("://" in target or Path(target).exists()):
            os.startfile(target)  # type: ignore[attr-defined]
            return f"launched via startfile: {target}"
        if "://" in target:
            opener = "open" if sys.platform == "darwin" else "xdg-open"
            argv = [opener, target]
        elif arguments:
            argv = [target, *shlex.split(arguments)]
        else:
            argv = [target]
        proc = subprocess.Popen(argv, shell=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        return f"launched pid={proc.pid}: {' '.join(argv)}"
    except Exception as exc:
        return f"ERROR: {exc}"


# --------------------------------------------------------------------------
# Files
# --------------------------------------------------------------------------

_READ_CACHE: dict[tuple, tuple[int, int, str]] = {}


@mcp.tool(annotations=RO, structured_output=False)
def read_file(
    path: str,
    max_bytes: int = 200_000,
    encoding: str = "utf-8",
    start_line: int | None = None,
    end_line: int | None = None,
) -> str:
    """Read a text file from disk, optionally sliced by 1-indexed line range.

    Args:
        path: Absolute or relative file path.
        max_bytes: Maximum number of bytes to read (default 200000).
        encoding: Text encoding (default utf-8).
        start_line: Optional 1-indexed first line to return.
        end_line: Optional 1-indexed last line to return (inclusive).
    """
    p = Path(path).expanduser()
    if not p.exists():
        return f"ERROR: file not found: {p}"
    if p.is_dir():
        return f"ERROR: path is a directory, use list_directory: {p}"

    use_cache = bool(cfg.get("features.tool_cache", True))
    st = p.stat()
    cache_key = (str(p.resolve()), max_bytes, encoding, start_line, end_line)
    if use_cache:
        cached = _READ_CACHE.get(cache_key)
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2]

    if start_line is not None or end_line is not None:
        all_lines = p.read_text(encoding=encoding, errors="replace").splitlines()
        total = len(all_lines)
        s = max(1, int(start_line or 1))
        e = min(total, int(end_line or total))
        if s > e:
            return f"(empty range {s}-{e} of {total} lines)"
        numbered = [f"{idx}: {all_lines[idx - 1]}" for idx in range(s, e + 1)]
        result = _clip("\n".join(numbered)) + f"\n[lines {s}-{e} of {total}]"
    else:
        max_bytes = max(1, min(int(max_bytes), 5_000_000))
        data = p.read_bytes()[:max_bytes]
        text = data.decode(encoding, errors="replace")
        suffix = " [truncated]" if len(data) == max_bytes and st.st_size > max_bytes else ""
        result = f"{text}{suffix}"

    if use_cache:
        if len(_READ_CACHE) > 100:
            _READ_CACHE.clear()
        _READ_CACHE[cache_key] = (st.st_mtime_ns, st.st_size, result)
    return result


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def write_file(path: str, content: str, append: bool = False, make_parents: bool = True) -> str:
    """Write text to a file, creating parent folders if needed.

    Args:
        path: Absolute or relative file path.
        content: Text content to write.
        append: Append instead of overwriting.
        make_parents: Create missing parent directories.
    """
    p = Path(path).expanduser()
    _log("write_file", f"path={p} append={append} bytes={len(content)}")
    try:
        if make_parents:
            p.parent.mkdir(parents=True, exist_ok=True)
        mode = "a" if append else "w"
        with p.open(mode, encoding="utf-8", newline="") as fh:
            fh.write(content)
    except Exception as exc:
        return f"ERROR: {exc}"
    return f"OK: {'appended to' if append else 'wrote'} {p} ({len(content)} chars)"


@mcp.tool(annotations=RO, structured_output=False)
def list_directory(path: str, recursive: bool = False, pattern: str = "*", limit: int = 500) -> str:
    """List files and folders in a directory.

    Args:
        path: Directory to list.
        recursive: Walk sub-directories too.
        pattern: Glob filter such as "*.txt" or "*".
        limit: Maximum entries to return.
    """
    root = Path(path).expanduser()
    if not root.is_dir():
        return f"ERROR: not a directory: {root}"
    limit = max(1, min(int(limit), 5000))
    entries: list[str] = []
    try:
        if recursive:
            for item in sorted(root.rglob(pattern)):
                try:
                    rel = item.relative_to(root)
                except ValueError:
                    rel = item
                kind = "D" if item.is_dir() else "F"
                size = "" if item.is_dir() else f"  {item.stat().st_size}B"
                entries.append(f"[{kind}] {rel}{size}")
                if len(entries) >= limit:
                    entries.append("... [truncated]")
                    break
        else:
            for item in sorted(root.glob(pattern)):
                kind = "D" if item.is_dir() else "F"
                size = "" if item.is_dir() else f"  {item.stat().st_size}B"
                entries.append(f"[{kind}] {item.name}{size}")
                if len(entries) >= limit:
                    entries.append("... [truncated]")
                    break
    except Exception as exc:
        return f"ERROR: {exc}"
    if not entries:
        return f"(empty) {root}"
    return "\n".join(entries)


@mcp.tool(annotations=RO, structured_output=False)
def search_files(query: str, root: str = ".", max_results: int = 100, search_content: bool = False) -> str:
    """Search for files by name (and optionally by content) under a root folder.

    Args:
        query: File name fragment, or content substring when search_content is True.
        root: Folder to search in.
        max_results: Maximum matches to return.
        search_content: Also grep inside text files.
    """
    base = Path(root).expanduser().resolve()
    if not base.is_dir():
        return f"ERROR: not a directory: {base}"
    max_results = max(1, min(int(max_results), 2000))
    hits: list[str] = []

    if not search_content:
        needle = query.lower()
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "__pycache__"}]
            for fn in filenames:
                if needle in fn.lower():
                    hits.append(str(Path(dirpath) / fn))
                    if len(hits) >= max_results:
                        break
            if len(hits) >= max_results:
                break
    else:
        needle = query.lower()
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "__pycache__"}]
            for fn in filenames:
                if security.is_hidden_secret_name(fn):
                    continue
                fp = Path(dirpath) / fn
                try:
                    if fp.stat().st_size > 5_000_000:
                        continue
                    text = fp.read_text(encoding="utf-8", errors="ignore").lower()
                except OSError:
                    continue
                if needle in text:
                    hits.append(str(fp))
                if len(hits) >= max_results:
                    break
            if len(hits) >= max_results:
                break

    if not hits:
        return f"No matches for {query!r} under {base}"
    return "\n".join(hits) + f"\n[total: {len(hits)}]"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def delete_path(path: str, recursive: bool = False) -> str:
    """Delete a file or folder.

    Args:
        path: File or folder to delete.
        recursive: Allow deleting a non-empty folder.
    """
    p = Path(path).expanduser()
    _log("delete_path", f"path={p} recursive={recursive}")
    if not p.exists():
        return f"ERROR: not found: {p}"
    try:
        if p.is_dir():
            if not recursive:
                return f"ERROR: {p} is a folder. Set recursive=true to delete it."
            shutil.rmtree(p)
        else:
            p.unlink()
    except Exception as exc:
        return f"ERROR: {exc}"
    return f"OK: deleted {p}"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def move_path(source: str, destination: str, overwrite: bool = False) -> str:
    """Move or rename a file/folder."""
    src = Path(source).expanduser()
    dst = Path(destination).expanduser()
    _log("move_path", f"src={src} dst={dst} overwrite={overwrite}")
    if not src.exists():
        return f"ERROR: source not found: {src}"
    if dst.exists() and not overwrite:
        return f"ERROR: destination already exists (use overwrite=true): {dst}"
    try:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
    except Exception as exc:
        return f"ERROR: {exc}"
    return f"OK: moved {src} -> {dst}"


# Register modular tools (browser, git, files_ext, jobs, productivity, mcp bridge)
_tools_files_ext.register(mcp)
_tools_jobs.register(mcp)
_tools_productivity.register(mcp)
_tools_browser.register(mcp)
_tools_git.register(mcp)


# --------------------------------------------------------------------------
# MCP Resources & Prompts
# --------------------------------------------------------------------------


@mcp.resource("pc://system/summary")
def resource_system_summary() -> str:
    """Live snapshot of OS, CPU, RAM, and disk usage."""
    return get_system_info()


@mcp.resource("pc://memory")
def resource_memory() -> str:
    """Persistent cross-session memory (`memory.md`)."""
    mp = BASE_DIR / Path(str(cfg.get("features.memory_file", "memory.md") or "memory.md")).name
    return mp.read_text(encoding="utf-8", errors="replace") if mp.exists() else "(memory.md is empty)"


@mcp.resource("pc://logs/recent")
def resource_recent_logs() -> str:
    """Latest 40 entries from the mutation audit log."""
    if not ACTION_LOG.exists():
        return "(no audit log entries yet)"
    lines = ACTION_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(lines[-40:])


@mcp.prompt()
def daily_health_check() -> str:
    """Prompt template to inspect server health, disk space, and recent agent logs."""
    return (
        "Check this Linux server's health: call get_system_info, "
        "and read pc://logs/recent. Summarize CPU/RAM/disk headroom "
        "and flag any errors or unusual activity."
    )


@mcp.prompt()
def safe_workspace_cleanup(folder: str = "") -> str:
    """Prompt template to inspect a folder and propose safe cleanup actions before deleting."""
    target = folder.strip() or str(Path.home())
    return (
        f"Inspect {target} with list_directory. Group files by type/size, identify large "
        "or duplicate archives, and propose a cleanup plan before calling move_path or delete_path."
    )

# --------------------------------------------------------------------------
# ASGI assembly: Streamable HTTP (/mcp) + SSE (/sse) on one port
# --------------------------------------------------------------------------


class BearerTokenMiddleware:
    """Optional shared-secret gate (only active when GEMINI_AGENT_TOKEN is set).

    Accepts the token in any of these ways:
      1. Authorization header  ->  "Authorization: Bearer <token>"
      2. Query string          ->  "https://host/mcp?token=<token>"
      3. Path prefix           ->  "https://host/<token>/mcp"
    """

    def __init__(self, app, token: str):
        self.app = app
        self.token = token

    def _extract(self, scope) -> str | None:
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}

        auth = headers.get("authorization", "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        if headers.get("x-api-key"):
            return headers["x-api-key"].strip()

        query = scope.get("query_string", b"").decode()
        for part in query.split("&"):
            if part.startswith("token="):
                return part[6:]
            if part.startswith("access_token="):
                return part[13:]

        return None

    def _strip_token_prefix(self, scope) -> None:
        path = scope.get("path", "")
        parts = path.strip("/").split("/")
        if parts and parts[0] == self.token:
            new_path = ("/" + "/".join(parts[1:])).rstrip("/") or "/"
            scope["path"] = new_path
            raw_path = scope.get("raw_path")
            if raw_path:
                scope["raw_path"] = raw_path.replace(
                    ("/" + self.token).encode(), b"", 1
                )

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_req_path = scope.get("path", "")
        if raw_req_path.rstrip("/") in ("/health", "", "/logo.png", "/favicon.ico", "/apple-touch-icon.png"):
            await self.app(scope, receive, send)
            return

        if raw_req_path.startswith("/.well-known/"):
            print(f"MCP HTTP {scope.get('method')} /.well-known/... -> 404", flush=True)
            resp = JSONResponse({"error": "oauth_not_configured"}, status_code=404)
            await resp(scope, receive, send)
            return

        supplied = self._extract(scope)

        if supplied is None:
            parts = raw_req_path.strip("/").split("/")
            if parts and hmac.compare_digest(parts[0], self.token):
                supplied = self.token
                self._strip_token_prefix(scope)

        if not supplied or not hmac.compare_digest(supplied, self.token):
            redacted = raw_req_path.replace(self.token, "[TOKEN]") if self.token else raw_req_path
            print(f"MCP HTTP {scope.get('method')} {redacted} -> 401", flush=True)
            response = JSONResponse(
                {
                    "error": "unauthorized",
                    "hint": "Provide the token as 'Authorization: Bearer <token>', "
                    "'?token=<token>', or as a path prefix '/<token>/mcp'.",
                },
                status_code=401,
            )
            await response(scope, receive, send)
            return

        if scope.get("method") == "HEAD" and scope.get("path") in ("/mcp", "/health", "/"):
            print(f"MCP HTTP HEAD {scope.get('path')} -> 200", flush=True)
            resp = Response(status_code=200)
            await resp(scope, receive, send)
            return

        if scope.get("method") == "DELETE" and scope.get("path") == "/mcp":
            print("MCP HTTP DELETE /mcp -> 200", flush=True)
            resp = Response(status_code=200)
            await resp(scope, receive, send)
            return

        req_headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        sid = req_headers.get("mcp-session-id", "")
        acc = req_headers.get("accept", "")
        status_holder = [200]

        async def send_logged(message):
            if message.get("type") == "http.response.start":
                status_holder[0] = message.get("status", 200)
            await send(message)

        try:
            await self.app(scope, receive, send_logged)
        finally:
            print(
                f"MCP HTTP {scope.get('method')} {scope.get('path')} sid={sid[:8] or '-'} acc={acc[:40]} -> {status_holder[0]}",
                flush=True,
            )


def build_app() -> Starlette:
    http_app = mcp.streamable_http_app()
    sse_app = mcp.sse_app()

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "server": "LinuxServerAgent",
                "transports": ["/mcp (streamable http)", "/sse (sse)"],
                "auth": "bearer-token" if MCP_TOKEN else "none",
                "tools": len(mcp._tool_manager._tools),
                "tools_visible": sum(1 for t in mcp._tool_manager._tools if security.effective_policy(t) != "deny"),
                "mcp_version": MCP_VERSION,
                "python": sys.executable,
            }
        )

    async def logo_png(_request: Request) -> Response:
        p = BASE_DIR / "web" / "logo.png"
        return FileResponse(p, media_type="image/png") if p.exists() else Response(status_code=404)

    async def favicon_ico(_request: Request) -> Response:
        p = BASE_DIR / "web" / "favicon.ico"
        return FileResponse(p, media_type="image/x-icon") if p.exists() else Response(status_code=404)

    routes = [
        *http_app.routes,
        *sse_app.routes,
        Route("/", health, methods=["GET"]),
        Route("/health", health, methods=["GET"]),
        Route("/logo.png", logo_png, methods=["GET"]),
        Route("/apple-touch-icon.png", logo_png, methods=["GET"]),
        Route("/favicon.ico", favicon_ico, methods=["GET"]),
    ]
    app = Starlette(routes=routes, lifespan=http_app.router.lifespan_context)
    if MCP_TOKEN:
        app = BearerTokenMiddleware(app, MCP_TOKEN)
    return app


if __name__ == "__main__":
    if "--stdio" in sys.argv:
        mcp.run(transport="stdio")
    else:
        pub_base = os.environ.get("GPA_PUBLIC_MCP_URL", "").strip().rstrip("/")
        if pub_base and MCP_TOKEN:
            pub_file = BASE_DIR / "public-url.txt"
            pub_file.write_text(f"{pub_base}/{MCP_TOKEN}/mcp\n", encoding="utf-8")
            try:
                os.chmod(pub_file, 0o600)
            except OSError:
                pass
        app = build_app()
        print(f"LinuxServerAgent listening on http://{HOST}:{PORT}", flush=True)
        print(f"  streamable http : http://{HOST}:{PORT}/mcp", flush=True)
        print(f"  sse             : http://{HOST}:{PORT}/sse", flush=True)
        print(f"  health          : http://{HOST}:{PORT}/health", flush=True)
        print(f"  auth            : {'bearer token' if MCP_TOKEN else 'NONE (open endpoint)'}", flush=True)
        print(f"  stdio mode      : python server.py --stdio", flush=True)
        uvicorn.run(app, host=HOST, port=PORT, log_level="info", access_log=False)
