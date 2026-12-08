<p align="center">
  <img src="web/logo.png" alt="AI-cee Agent Logo" width="120" />
</p>

<h1 align="center">AI-cee Agent (Cross-Platform Claude Gemini MCP Agent)</h1>

<p align="center">
  <strong>Self-Hosted Remote MCP Server (Model Context Protocol), AI Agent &amp; Offline-First Web Admin Dashboard</strong><br/>
  Mendukung <b>Linux Server</b> · <b>Linux Desktop OS</b> · <b>macOS</b> · <b>Windows</b> · <b>OpenBSD</b><br/>
  Kompatibel dengan <b>Claude Code</b> · <b>Claude Desktop</b> · <b>Gemini CLI</b> · <b>Gemini Web</b> · <b>Cursor</b> · <b>Windsurf</b> · <b>Command Code</b> · <b>OpenCode</b> &amp; klien MCP lainnya.
</p>

---

## Tampilan Antarmuka Desktop (Admin Dashboard)

<p align="center">
  <img src="docs/ai-cee-dashboard.png" alt="AI-cee Agent Desktop Admin Dashboard" width="100%" />
</p>

<details>
<summary>Lihat tampilan halaman Login Admin</summary>
<p align="center">
  <img src="docs/ai-cee-login.png" alt="AI-cee Agent Admin Login" width="85%" />
</p>
</details>

---

## Gambaran Umum & Arsitektur

**AI-cee Agent (Cross-Platform Claude Gemini MCP Agent)** adalah server **Model Context Protocol (MCP)** ringan lintas sistem operasi lengkap dengan **Web Admin Dashboard** lokal/remote. Agent ini memungkinkan AI assistant seperti **Claude, Gemini, Command Code, Cursor, Windsurf, maupun klien MCP lain** untuk mengontrol mesin Anda secara aman: menjalankan perintah shell, mengelola file & Git, menjalankan background job, otomasi browser headless (Playwright), dan menjembatani server MCP eksternal — semuanya dilindungi guardrail keamanan berlapis.

```text
Claude / Gemini / Cursor / MCP Client          Browser Anda (Admin)
        │  stdio atau HTTPS + Secret Token             │  http://127.0.0.1:8768
        ▼                                              ▼
Cloudflare Tunnel / Tailscale / Local          Web Admin Dashboard (admin.py)
        │  → http://127.0.0.1:8767                     │  (admin-token.txt + CSRF + TOTP 2FA)
        ▼                                              │
AI-cee Agent MCP Server (server.py) ◄── config.json ───┘
  • 30 Built-in MCP Tools + Resources + Prompts
  • Dual Transport: HTTP/SSE (/mcp, /sse) & stdio (--stdio)
        │
        ▼
Linux Server / Linux OS / macOS / Windows / OpenBSD + External MCP Hub (mcp_servers.json)
```

---

## Dukungan Sistem Operasi

| Sistem Operasi | Shell Default (`auto`) | Metrik Sistem | Proses & Job | Browser Playwright |
|---|---|---|---|---|
| **Linux Server (VPS / Headless)** | `bash` / `sh` | `/proc` (native) | `ps` / `killpg` | Chromium headless |
| **Linux Desktop OS** (Ubuntu, Debian, Fedora, Arch) | `bash` / `sh` | `/proc` (native) | `ps` / `killpg` + `xdg-open` | Chromium headless |
| **macOS** (Apple Silicon & Intel) | `zsh` / `bash` / `sh` | `sysctl` + `psutil` | `ps` / `killpg` + `open` | Chromium headless |
| **Windows 10 / 11** | `pwsh` / `powershell` / `cmd` | Win32 API (`GlobalMemoryStatusEx`) | `tasklist` / `taskkill` + `startfile` | Chromium headless |
| **OpenBSD** | `ksh` / `bash` / `sh` | `sysctl` (`hw.physmem`, `hw.usermem`) | `ps -axo` / `killpg` | Opsional (tanpa Playwright tetap berjalan penuh) |

---

## Fitur Utama

- **30 Built-in MCP Tools** + MCP Resources (`pc://system/summary`, `pc://memory`, `pc://logs/recent`) + MCP Prompts (`daily_health_check`, `safe_workspace_cleanup`).
- **Dual Transport**:
  - **Mode HTTP / Streamable HTTP & SSE** (`server.py 8767 127.0.0.1`) untuk koneksi jarak jauh (Gemini Web, Claude Code HTTP, remote MCP).
  - **Mode `stdio`** (`server.py --stdio`) untuk koneksi lokal (Claude Desktop, Claude Code, Gemini CLI, Command Code, Cursor, Windsurf).
- **Web Admin Dashboard (`admin.py`, port `8768`)**:
  - Offline-first (tanpa npm/CDN), tema **Light & Dark**, **5 bahasa** (`EN`, `ID`, `ZH`, `JA`, `ES`).
  - Live SSE monitor: CPU, RAM, Disk Storage, Watchdog, dan Live Audit Stream.
  - **Live Approval Queue**: tool dengan policy `ask` akan dijeda hingga Anda klik **Approve/Deny** di Dashboard.
  - **Undo Stack + Diff Viewer**: snapshot otomatis sebelum `write_file`/`edit_file`/`delete_path`/`move_path`.
  - **External MCP Hub**: gabungkan server MCP lain (`stdio`, `http`, `sse`) dalam satu endpoint.
  - **Keamanan**: token terpisah (`secret-token.txt` & `admin-token.txt`), CSRF protection, **TOTP 2FA**, Access Scope (`full`/`project`/`app`/`combined`), Per-Tool Policy (`allow`/`ask`/`deny`), Path & Command Denylist, Rate Limiter, dan **Emergency Kill**.

---

## Tatacara Instalasi Lengkap per Sistem Operasi

> **Penting:** Paket `mcp` di-pin ke versi `1.x` (`mcp>=1.9,<2`) sesuai `requirements.txt`. Gunakan selalu virtual environment (`.venv`).

### 1. Linux Server (VPS) & Linux Desktop OS (Ubuntu / Debian / Fedora / Arch)

```bash
# 1. Install prasyarat (contoh Ubuntu/Debian)
sudo apt update && sudo apt install -y git python3 python3-venv python3-pip

# 2. Clone repository
git clone https://github.com/jurusmonyetngemil-bit/ai-cee-agent.git
cd ai-cee-agent

# 3. Buat virtual environment & install dependensi
python3 -m venv .venv
./.venv/bin/python -m pip install --upgrade pip
./.venv/bin/python -m pip install -r requirements.txt

# 4. (Opsional) Install Chromium untuk tool browser_*
./.venv/bin/python -m playwright install --with-deps chromium

# 5. Salin konfigurasi awal
cp config.example.json config.json
```

**Menjalankan otomatis dengan `systemd` (direkomendasikan untuk Linux Server):**

Buat `/etc/systemd/system/ai-cee-mcp.service`:
```ini
[Unit]
Description=AI-cee Agent MCP Server
After=network.target

[Service]
Type=simple
WorkingDirectory=/path/to/ai-cee-agent
ExecStart=/path/to/ai-cee-agent/.venv/bin/python /path/to/ai-cee-agent/server.py 8767 127.0.0.1
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Buat `/etc/systemd/system/ai-cee-dashboard.service`:
```ini
[Unit]
Description=AI-cee Agent Admin Dashboard
After=network.target

[Service]
Type=simple
WorkingDirectory=/path/to/ai-cee-agent
Environment="GPA_PUBLIC_MCP_URL=https://mcp.domainanda.com"
ExecStart=/path/to/ai-cee-agent/.venv/bin/python /path/to/ai-cee-agent/admin.py 8768
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Aktifkan service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ai-cee-mcp.service ai-cee-dashboard.service
sudo systemctl status ai-cee-mcp.service ai-cee-dashboard.service
```

---

### 2. macOS (Apple Silicon & Intel)

```bash
# 1. Install Python 3.11+ & Git via Homebrew (jika belum ada)
brew install python@3.12 git

# 2. Clone repository
git clone https://github.com/jurusmonyetngemil-bit/ai-cee-agent.git
cd ai-cee-agent

# 3. Buat venv & install dependensi (+ psutil untuk metrik CPU/RAM akurat di macOS)
python3 -m venv .venv
./.venv/bin/python -m pip install --upgrade pip
./.venv/bin/python -m pip install -r requirements.txt psutil

# 4. (Opsional) Install Chromium untuk tool browser_*
./.venv/bin/python -m playwright install chromium

# 5. Salin konfigurasi awal
cp config.example.json config.json
```

**Menjalankan di macOS:**
```bash
# Terminal 1 — MCP Server (HTTP)
./.venv/bin/python server.py 8767 127.0.0.1

# Terminal 2 — Admin Dashboard
./.venv/bin/python admin.py 8768
```

*(Untuk autostart di macOS, Anda bisa menambahkan LaunchAgent plist di `~/Library/LaunchAgents/`.)*

---

### 3. Windows 10 / 11

Pastikan **Python 3.11 – 3.14** (centang *"Add Python to PATH"*) dan **Git** sudah terpasang. Buka **PowerShell**:

```powershell
# 1. Clone repository
git clone https://github.com/jurusmonyetngemil-bit/ai-cee-agent.git
cd ai-cee-agent

# 2. Buat virtual environment & install dependensi
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt psutil

# 3. (Opsional) Install Chromium untuk tool browser_*
.\.venv\Scripts\python.exe -m playwright install chromium

# 4. Salin konfigurasi awal
Copy-Item config.example.json config.json
```

**Menjalankan di Windows:**
```powershell
# Terminal 1 — MCP Server (HTTP)
.\.venv\Scripts\python.exe server.py 8767 127.0.0.1

# Terminal 2 — Admin Dashboard
.\.venv\Scripts\python.exe admin.py 8768
```

*(Untuk mode `stdio` di Windows, gunakan `.\.venv\Scripts\python.exe server.py --stdio`.)*

---

### 4. OpenBSD

OpenBSD didukung secara native menggunakan `ksh`/`sh`, `sysctl`, dan `ps -axo`.

```sh
# 1. Install Python 3, pip, dan git sebagai root/doas
doas pkg_add python3 py3-pip git

# 2. Clone repository
git clone https://github.com/jurusmonyetngemil-bit/ai-cee-agent.git
cd ai-cee-agent

# 3. Buat virtual environment & install dependensi inti (tanpa playwright jika tidak tersedia wheel OpenBSD)
python3 -m venv .venv
./.venv/bin/python -m pip install --upgrade pip
./.venv/bin/python -m pip install "mcp>=1.9,<2" "uvicorn>=0.30,<1" "starlette>=0.37,<1" "sse-starlette>=2,<4" "pillow>=10,<13"

# 4. Salin konfigurasi awal
cp config.example.json config.json

# 5. Jalankan MCP Server & Admin Dashboard
./.venv/bin/python server.py 8767 127.0.0.1 &
./.venv/bin/python admin.py 8768 &
```

> **Catatan OpenBSD:** Semua tool inti (shell, file, git, proses, background job, memori, dashboard, security guardrails) berjalan penuh di OpenBSD. Hanya tool `browser_*` (Playwright) yang bersifat opsional karena Playwright tidak menyediakan binary resmi untuk OpenBSD.

---

## Ekspos ke Internet (HTTPS) untuk Koneksi Remote

Jika ingin menghubungkan ke **Gemini Web** atau klien MCP dari jaringan lain, ekspos port `8767` melalui HTTPS:

### Opsi A: Cloudflare Tunnel (`cloudflared`) — Direkomendasikan

Tambahkan ke konfigurasi `cloudflared`:
```yaml
ingress:
  - hostname: mcp.domainanda.com
    service: http://127.0.0.1:8767
  - hostname: dashboard.domainanda.com
    service: http://127.0.0.1:8768
  - service: http_status:404
```

URL MCP publik Anda menjadi:
```text
https://mcp.domainanda.com/<ISI_SECRET_TOKEN>/mcp
```

### Opsi B: Tailscale Funnel

```bash
tailscale funnel --bg 8767
```

URL MCP publik Anda:
```text
https://<nama-host>.<tailnet>.ts.net/<ISI_SECRET_TOKEN>/mcp
```

> **Catatan Token:** File `secret-token.txt` dan `admin-token.txt` otomatis dibuat saat pertama kali server dijalankan. Token diterima melalui prefix path `/<TOKEN>/mcp`, header `Authorization: Bearer <TOKEN>`, atau query `?token=<TOKEN>`.

---

## Tatacara Koneksi ke Claude, Gemini, & Klien MCP Lainnya

### 1. Claude Desktop (macOS / Windows / Linux)

Edit file konfigurasi Claude Desktop:
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
- **Linux:** `~/.config/Claude/claude_desktop_config.json`

Tambahkan konfigurasi `stdio`:
```json
{
  "mcpServers": {
    "ai-cee-agent": {
      "command": "/path/to/ai-cee-agent/.venv/bin/python",
      "args": ["/path/to/ai-cee-agent/server.py", "--stdio"]
    }
  }
}
```
*(Di Windows, ganti path Python menjadi `C:\\path\\to\\ai-cee-agent\\.venv\\Scripts\\python.exe` dan `server.py` dengan path lengkap.)*  
Restart **Claude Desktop** — 30 tool AI-cee Agent langsung muncul di daftar MCP tools.

### 2. Claude Code CLI

**Mode Lokal (`stdio`):**
```bash
claude mcp add ai-cee-agent -- \
  /path/to/ai-cee-agent/.venv/bin/python \
  /path/to/ai-cee-agent/server.py --stdio
```

**Mode Remote (HTTP):**
```bash
claude mcp add --transport http ai-cee-agent \
  "https://mcp.domainanda.com/<SECRET_TOKEN>/mcp"
```

### 3. Gemini Web (`gemini.google.com`)

1. Buka [gemini.google.com](https://gemini.google.com).
2. Buka **Settings** → **Connected Apps** → **Custom apps** → **Add a custom app**.
3. Masukkan URL MCP publik Anda:
   ```text
   https://mcp.domainanda.com/<SECRET_TOKEN>/mcp
   ```
4. Simpan dan setujui koneksi. Gemini Web kini bisa menggunakan seluruh tool yang diizinkan.

### 4. Gemini CLI (`~/.gemini/settings.json`)

```json
{
  "mcpServers": {
    "ai-cee-agent": {
      "command": "/path/to/ai-cee-agent/.venv/bin/python",
      "args": ["/path/to/ai-cee-agent/server.py", "--stdio"]
    }
  }
}
```
Atau mode remote HTTP:
```json
{
  "mcpServers": {
    "ai-cee-agent": {
      "httpUrl": "https://mcp.domainanda.com/<SECRET_TOKEN>/mcp"
    }
  }
}
```

### 5. Command Code (`cmd`)

```bash
cmd mcp add --scope user aicee -- \
  /path/to/ai-cee-agent/.venv/bin/python \
  /path/to/ai-cee-agent/server.py --stdio
```

### 6. Cursor / Windsurf / Cline / OpenCode / Klien MCP Lain

Sebagian besar klien MCP menggunakan format standar `mcpServers`:

- **Local (`stdio`):**
  ```json
  {
    "mcpServers": {
      "ai-cee-agent": {
        "command": "/path/to/ai-cee-agent/.venv/bin/python",
        "args": ["/path/to/ai-cee-agent/server.py", "--stdio"]
      }
    }
  }
  ```
- **Remote (Streamable HTTP / SSE):**
  ```json
  {
    "mcpServers": {
      "ai-cee-agent": {
        "url": "https://mcp.domainanda.com/<SECRET_TOKEN>/mcp"
      }
    }
  }
  ```

---

## Tatacara Penggunaan Admin Dashboard & Keamanan

1. **Buka Dashboard**: Akses `http://127.0.0.1:8768` di browser Anda.
2. **Login**: Masukkan token dari file `admin-token.txt`.
3. **Aktifkan 2FA (TOTP)**: Sangat disarankan jika dashboard diakses lewat internet.
4. **Access Scope**:
   - `full`: akses penuh (tetap tunduk pada denylist).
   - `project`: hanya boleh mengakses folder yang didaftarkan di `allowed_projects`.
   - `app`: hanya boleh membuka aplikasi tertentu.
   - `combined`: gabungan aturan proyek & aplikasi.
5. **Per-Tool Policy**:
   - `allow`: langsung jalan.
   - `ask`: dijeda & muncul di tab **Approvals** untuk 1-klik Approve/Deny.
   - `deny`: diblokir dan disembunyikan dari AI client.
6. **Undo & Audit Log**:
   - Setiap perubahan file otomatis tersimpan snapshot-nya di `undo/` (bisa restore 1-klik beserta diff).
   - Riwayat semua aksi tercatat di `logs/actions.log`.
7. **Rotasi Token**:
   - Hapus `secret-token.txt` atau `admin-token.txt`, lalu restart service — token baru akan otomatis digenerate.

---

## Daftar Lengkap 30 Built-in MCP Tools

| Kategori | Tools |
|---|---|
| **Shell & Sistem** | `run_command`, `get_system_info`, `list_processes`, `kill_process`, `open_application` |
| **File & Gambar** | `read_file`, `write_file`, `edit_file`, `list_directory`, `search_files`, `delete_path`, `move_path`, `read_image` |
| **Background Jobs** | `start_job`, `get_job_output`, `list_jobs`, `stop_job` |
| **Git** | `git_status`, `git_diff`, `git_branch`, `git_commit` |
| **Browser (Playwright)** | `browser_open`, `browser_click`, `browser_type`, `browser_read`, `browser_screenshot`, `browser_close` |
| **Produktivitas & Memori** | `notify_user` (ntfy opsional), `memory_read`, `memory_write` |

---

## Verifikasi & Smoke Test

Jalankan smoke test untuk memastikan seluruh tool dan security guardrails bekerja dengan baik:

```bash
./.venv/bin/python tests/test_linux_smoke.py
```

---

## Troubleshooting

- **Error `FastMCP` / `mcp` version mismatch**: Pastikan memakai `.venv` dengan `mcp>=1.9,<2` (jangan upgrade ke `mcp 2.x`).
- **401 Unauthorized pada `/mcp`**: Pastikan token di URL/header cocok persis dengan `secret-token.txt` tanpa spasi/newline.
- **Playwright gagal meluncurkan browser**: Jalankan `./.venv/bin/python -m playwright install --with-deps chromium` (Linux) atau `playwright install chromium` (macOS/Windows).
- **Metrik CPU/RAM 0% di macOS/OpenBSD**: Install paket opsional `pip install psutil` di dalam `.venv`.

---

## Peringatan Keamanan

Baca [SECURITY.md](SECURITY.md) sebelum mengekspos endpoint ke internet. **Jangan pernah commit** file rahasia berikut:
- `secret-token.txt`, `admin-token.txt`, `admin-totp.txt`, `dashboard-token.txt`, `.dashboard-secret`
- `public-url.txt`, `config.json`, `mcp_servers.json`

## Lisensi

MIT — lihat [LICENSE](LICENSE).
