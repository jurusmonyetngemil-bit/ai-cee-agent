# Gemini PC Agent → Linux Server Port

Hasil porting dari [AmajinXLab/gemini-pc-agent](https://github.com/AmajinXLab/gemini-pc-agent)
(versi Windows) menjadi **MCP server headless untuk Linux**, dan sudah terhubung ke
Command Code (ccode) sebagai MCP server bernama `linuxserver`.

## Apa yang berubah dari versi Windows

| Bagian | Windows | Port Linux |
|---|---|---|
| Shell | PowerShell / cmd | `bash` / `sh` |
| Daftar proses | `tasklist` | `ps -eo` |
| Matikan proses | `taskkill` | `os.kill` / `os.killpg` |
| Info sistem | Win32 MemoryStatus | `/proc/meminfo`, `os.getloadavg`, `df` |
| Notifikasi | Windows Toast | ntfy (opsional) |
| Buka aplikasi | `os.startfile` | `xdg-open` / `subprocess` |
| Job latar | powershell | `bash -c` + `start_new_session` |
| Browser | Playwright (Chrome/Chromium) | Playwright (Chromium headless) — sama |
| Dashboard admin | web dashboard | `admin.py` + `web/` asli — port Linux (`https://gemini.broacee.my.id` / port `8768`) |
| Watchdog / autostart | PS1 + Startup folder | **dihapus** |
| Tool GUI | screenshot, mouse, keyboard, window, clipboard, UIA, volume, battery, lock screen | **dihapus** (server headless, tidak ada desktop) |

Tool yang tersisa (30): `run_command`, `get_system_info`, `list_processes`,
`kill_process`, `open_application`, `read_file`, `write_file`, `edit_file`,
`list_directory`, `search_files`, `delete_path`, `move_path`, `read_image`,
`start_job`, `get_job_output`, `list_jobs`, `stop_job`, `git_status`, `git_diff`,
`git_branch`, `git_commit`, `browser_open`, `browser_click`, `browser_type`,
`browser_read`, `browser_screenshot`, `browser_close`, `notify_user`,
`memory_read`, `memory_write`.

## Instalasi

```bash
python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt
./.venv/bin/python -m playwright install --with-deps chromium
```

## Menjalankan

**Web Dashboard (systemd: `gemini-pc-agent-dashboard`):**

```bash
./.venv/bin/python admin.py 8768
# Publik (Cloudflare Tunnel): https://gemini.broacee.my.id
# Token login: admin-token.txt (dilindungi guardrail)
```

**Mode stdio (untuk Command Code):**

```bash
./.venv/bin/python server.py --stdio
```

**Mode HTTP Publik (Cloudflare Tunnel — systemd: `gemini-pc-agent-mcp`):**

```bash
./.venv/bin/python server.py 8767 127.0.0.1
# Publik (Cloudflare Tunnel): https://gemini-mcp.broacee.my.id/<TOKEN>/mcp
# Token tersimpan otomatis di: secret-token.txt (dilindungi guardrail)
# endpoints: /mcp (streamable http), /sse, /health
```

Token diterima sebagai `Authorization: Bearer <token>`, `?token=<token>`,
atau prefix path `/<token>/mcp`.

## Terhubung ke Command Code

Sudah terdaftar (scope `user`):

```bash
cmd mcp list        # -> linuxserver  stdio  user  enabled
```

Kalau perlu daftar ulang:

```bash
cmd mcp add --scope user linuxserver -- \
  /root/ccode-chat/workspace/gemini-pc-agent/.venv/bin/python \
  /root/ccode-chat/workspace/gemini-pc-agent/server.py --stdio
```

Tool akan muncul sebagai `mcp__linuxserver__*` di dalam sesi ccode, dan bisa
dipanggil otomatis lewat bahasa natural.

## Keamanan

Guardrail dari versi asli tetap aktif dan sudah diuji:

- **Path denylist**: `/etc/shadow`, `/etc/sudoers`, `/root/.ssh`, `.git`, `.ssh`
- **Protected secrets**: `secret-token.txt`, `admin-token.txt`, `admin-totp.txt`
- **Command denylist** (regex): `mkfs`, `dd of=/dev/...`, `shred`/`wipefs`, `rm -rf /`
- **Rate limit** per menit/jam/hari, per-tool policy `allow/ask/deny`
- **Access scope** `full` / `project` / `app` / `combined`
- **Undo snapshot** sebelum write/edit/delete/move
- **Audit log** di `logs/actions.log`

Atur semuanya di `config.json` (lihat `config.example.json`).

## Tes

```bash
./.venv/bin/python tests/test_linux_smoke.py
```

Menguji semua tool inti lewat stdio dan memastikan guardrail memblokir kasus
berbahaya. Hasil saat ini: **37 passed, 0 failed**.

## Catatan

- Server ini **headless** — tidak ada layar. Semua tool GUI versi Windows sengaja
  tidak di-port karena tidak bisa dipakai.
- Dashboard web asli (`admin.py` + `web/`) telah di-port ke Linux: live SSE CPU/RAM/Disk, Log Audit, Persetujuan (`ask`), Undo File + Diff, External MCP Hub, TOTP 2FA, dan Emergency Kill.
- Lisensi tetap MIT (lihat `LICENSE`).
