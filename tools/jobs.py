"""Background job queue & long-running command manager (F-305)."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from mcp.types import ToolAnnotations

import security

BASE_DIR = Path(__file__).resolve().parent.parent
LOGS_DIR = BASE_DIR / "logs"
JOBS_FILE = LOGS_DIR / "jobs.json"

_jobs_lock = threading.RLock()
_running_procs: dict[str, subprocess.Popen] = {}

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)


def _load_jobs() -> list[dict[str, Any]]:
    data = security._read_json_retry(JOBS_FILE, [])
    return data if isinstance(data, list) else []


def _save_jobs(items: list[dict[str, Any]]) -> None:
    security._write_json_atomic(JOBS_FILE, items[-50:])


def _update_job(job_id: str, **fields: Any) -> None:
    with _jobs_lock:
        items = _load_jobs()
        for it in items:
            if it.get("id") == job_id:
                it.update(fields)
                break
        _save_jobs(items)


def _watch_job(job_id: str, proc: subprocess.Popen, log_fh) -> None:
    rc = proc.wait()
    try:
        log_fh.close()
    except OSError:
        pass
    with _jobs_lock:
        _running_procs.pop(job_id, None)
        items = _load_jobs()
        for it in items:
            if it.get("id") == job_id:
                if it.get("status") != "stopped":
                    it["status"] = "done" if rc == 0 else "failed"
                it["exit_code"] = rc
                it["finished_at"] = datetime.now().isoformat(timespec="seconds")
                break
        _save_jobs(items)


def _resolve_job_shell(shell: str, command: str) -> list[str]:
    import shutil
    import sys

    if shell == "powershell":
        exe = shutil.which("pwsh") or shutil.which("powershell") or "powershell"
        return [exe, "-NoProfile", "-Command", command]
    if shell == "cmd":
        return ["cmd.exe", "/c", command]
    if shell == "auto" or (shell == "bash" and not shutil.which("bash")):
        if os.name == "nt":
            exe = shutil.which("pwsh") or shutil.which("powershell")
            return [exe, "-NoProfile", "-Command", command] if exe else ["cmd.exe", "/c", command]
        if sys.platform == "darwin":
            return [shutil.which("zsh") or shutil.which("bash") or "/bin/sh", "-c", command]
        if sys.platform.startswith("openbsd"):
            return [shutil.which("ksh") or shutil.which("bash") or "/bin/sh", "-c", command]
        return [shutil.which("bash") or "/bin/sh", "-c", command]
    return [shell, "-c", command]


def start_background_job(
    command: str,
    *,
    shell: Literal["auto", "bash", "sh", "zsh", "ksh", "powershell", "cmd"] = "auto",
    cwd: str | None = None,
    label: str = "",
) -> dict[str, Any]:
    """Launch a detached background command and stream stdout+stderr to logs/job_<id>.log."""
    ok_cmd, reason = security.check_command(command)
    if not ok_cmd:
        raise ValueError(reason)

    workdir = cwd or str(Path.home())
    if not Path(workdir).is_dir():
        raise ValueError(f"Working directory does not exist: {workdir}")

    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    job_id = f"job_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    log_path = LOGS_DIR / f"{job_id}.log"

    argv = _resolve_job_shell(shell, command)

    log_fh = log_path.open("w", encoding="utf-8", errors="replace")
    popen_kwargs: dict[str, Any] = {
        "cwd": workdir,
        "stdout": log_fh,
        "stderr": subprocess.STDOUT,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True
    proc = subprocess.Popen(argv, **popen_kwargs)

    meta = {
        "id": job_id,
        "label": label or command[:60],
        "command": command,
        "shell": shell,
        "cwd": workdir,
        "pid": proc.pid,
        "status": "running",
        "exit_code": None,
        "log_file": str(log_path),
        "started_at": datetime.now().isoformat(timespec="seconds"),
        "finished_at": None,
    }
    with _jobs_lock:
        _running_procs[job_id] = proc
        items = _load_jobs()
        items.append(meta)
        _save_jobs(items)

    threading.Thread(target=_watch_job, args=(job_id, proc, log_fh), daemon=True).start()
    security.audit_log("start_job", f"id={job_id} pid={proc.pid} cmd={command[:140]!r}")
    return meta


def list_all_jobs() -> list[dict[str, Any]]:
    with _jobs_lock:
        items = _load_jobs()
        return list(reversed(items))


def get_job_detail(job_id: str, tail_lines: int = 80) -> dict[str, Any] | None:
    with _jobs_lock:
        items = _load_jobs()
        item = next((i for i in items if i.get("id") == job_id), None)
    if not item:
        return None
    out = ""
    log_path = Path(item.get("log_file", ""))
    if log_path.exists():
        try:
            lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            out = security.sanitize_output("\n".join(lines[-max(1, min(tail_lines, 500)) :]))
        except OSError:
            out = ""
    return {**item, "output_tail": out}


def stop_background_job(job_id: str) -> tuple[bool, str]:
    with _jobs_lock:
        items = _load_jobs()
        item = next((i for i in items if i.get("id") == job_id), None)
    if not item:
        return False, f"Job '{job_id}' not found."

    pid = item.get("pid")
    if pid:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(int(pid)), "/T", "/F"], capture_output=True)
        else:
            try:
                os.killpg(int(pid), 9)
            except (ProcessLookupError, PermissionError, AttributeError):
                try:
                    os.kill(int(pid), 9)
                except (ProcessLookupError, PermissionError):
                    pass
    _update_job(job_id, status="stopped", finished_at=datetime.now().isoformat(timespec="seconds"))
    security.audit_log("stop_job", f"id={job_id} pid={pid}")
    return True, f"Stopped job {job_id} (pid={pid})"


def register(mcp) -> None:
    @mcp.tool(annotations=RW, structured_output=False)
    def start_job(
        command: str,
        shell: Literal["auto", "bash", "sh", "zsh", "ksh", "powershell", "cmd"] = "auto",
        cwd: str | None = None,
        label: str = "",
    ) -> str:
        """Start a long-running shell command in the background (non-blocking).

        Use get_job_output(job_id) to monitor progress and stop_job(job_id) to cancel.
        """
        try:
            meta = start_background_job(command, shell=shell, cwd=cwd, label=label)
        except Exception as exc:
            return f"ERROR: {exc}"
        return f"OK: started {meta['id']} (pid={meta['pid']})\nlog: {meta['log_file']}"

    @mcp.tool(annotations=RO, structured_output=False)
    def get_job_output(job_id: str, tail_lines: int = 80) -> str:
        """Check status and recent output of a background job."""
        detail = get_job_detail(job_id, tail_lines=tail_lines)
        if not detail:
            return f"ERROR: job not found: {job_id}"
        return (
            f"job: {detail['id']}  status: {detail['status']}  exit_code: {detail['exit_code']}\n"
            f"started: {detail['started_at']}  finished: {detail['finished_at']}\n"
            f"--- output (last {tail_lines} lines) ---\n{detail['output_tail']}"
        )

    @mcp.tool(annotations=RO, structured_output=False)
    def list_jobs() -> str:
        """List recent and currently running background jobs."""
        items = list_all_jobs()
        if not items:
            return "No background jobs recorded."
        rows = [
            f"{j['id']}  [{j['status']:7s}]  pid={j.get('pid')}  {j.get('label', '')}"
            for j in items[:30]
        ]
        return "\n".join(rows)

    @mcp.tool(annotations=RW, structured_output=False)
    def stop_job(job_id: str) -> str:
        """Terminate a running background job by job_id."""
        ok, msg = stop_background_job(job_id)
        return f"OK: {msg}" if ok else f"ERROR: {msg}"
