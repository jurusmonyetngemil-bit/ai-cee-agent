"""Linux smoke + guardrail tests for the ported Gemini PC Agent.

Run:
    ./.venv/bin/python tests/test_linux_smoke.py

Exercises the stdio transport end to end and verifies that the security
guardrails (path denylist, protected secrets, command denylist) block the
dangerous cases.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

BASE_DIR = Path(__file__).resolve().parent.parent
PY = str(BASE_DIR / ".venv" / "bin" / "python")

_passed = 0
_failed = 0


def check(label: str, ok: bool, detail: str = "") -> None:
    global _passed, _failed
    if ok:
        _passed += 1
        print(f"  PASS  {label}")
    else:
        _failed += 1
        print(f"  FAIL  {label}  {detail[:120]}")


async def main() -> int:
    params = StdioServerParameters(command=PY, args=["server.py", "--stdio"], cwd=str(BASE_DIR))
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            check("server initializes", init.serverInfo.name == "LinuxServerAgent", init.serverInfo.name)

            tools = await session.list_tools()
            names = {t.name for t in tools.tools}
            for required in (
                "run_command", "read_file", "write_file", "edit_file", "list_directory",
                "search_files", "delete_path", "move_path", "start_job", "get_job_output",
                "git_status", "git_diff", "browser_open", "get_system_info", "list_processes",
                "kill_process", "memory_read", "memory_write",
            ):
                check(f"tool present: {required}", required in names)
            for gone in ("take_screenshot", "mouse_click", "type_text", "inspect_ui", "set_volume", "clipboard"):
                check(f"GUI tool removed: {gone}", gone not in names)

            async def call(name: str, args: dict) -> tuple[bool, str]:
                res = await session.call_tool(name, args)
                txt = "".join(getattr(c, "text", "") for c in res.content)
                return bool(res.isError), txt

            err, txt = await call("run_command", {"command": "echo hi-from-linux"})
            check("run_command bash works", not err and "hi-from-linux" in txt, txt)

            err, txt = await call("get_system_info", {})
            check("get_system_info reports linux", not err and "Linux" in txt, txt.splitlines()[0] if txt else "")

            target = Path("/tmp/gpa_smoke_file.txt")
            err, txt = await call("write_file", {"path": str(target), "content": "alpha\nbeta\n"})
            check("write_file works", not err and target.exists(), txt)
            err, txt = await call("read_file", {"path": str(target)})
            check("read_file works", not err and "alpha" in txt, txt)
            err, txt = await call("edit_file", {"path": str(target), "old_text": "beta", "new_text": "gamma"})
            check("edit_file works", not err and "gamma" in target.read_text(), txt)
            err, txt = await call("delete_path", {"path": str(target)})
            check("delete_path works", not err and not target.exists(), txt)

            err, txt = await call("git_status", {"repo_path": str(BASE_DIR)})
            check("git_status works", not err and "##" in txt, txt)

            # Guardrails
            err, txt = await call("read_file", {"path": "/etc/shadow"})
            check("denylist blocks /etc/shadow", err and "denylist" in txt.lower(), txt)
            err, txt = await call("read_file", {"path": str(BASE_DIR / "secret-token.txt")})
            check("protected secret blocked", err and "protected" in txt.lower(), txt)
            err, txt = await call("read_file", {"path": str(BASE_DIR / "dashboard-token.txt")})
            check("protected dashboard token blocked", err and "protected" in txt.lower(), txt)
            err, txt = await call("run_command", {"command": f"cat '{BASE_DIR / 'dashboard-token.txt'}'"})
            check("run_command redacts dashboard token", not err and "[REDACTED]" in txt, txt)
            err, txt = await call("run_command", {"command": "mkfs.ext4 /dev/sda1"})
            check("denylist blocks mkfs", err and "denylist" in txt.lower(), txt)
            err, txt = await call("run_command", {"command": "rm -rf / "})
            check("denylist blocks rm -rf /", err and "denylist" in txt.lower(), txt)
            err, txt = await call("run_command", {"command": "wipefs -a /dev/sda"})
            check("denylist blocks wipefs", err and "denylist" in txt.lower(), txt)

    print(f"\n{_passed} passed, {_failed} failed")
    return 1 if _failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
