(() => {
  const state = {
    csrf: "",
    es: null,
    config: null,
    auditEntries: [],
    approvals: [],
    toolsList: [],
    selectedToolCat: "all",
    selectedDrive: null,
    lastDisks: {},
    activeTab: "dashboard",
  };

  const $ = (id) => document.getElementById(id);

  // --- Theme persistence & toggle ---
  function applyTheme(theme) {
    const t = theme === "dark" ? "dark" : "light";
    if (t === "dark") document.documentElement.setAttribute("data-theme", "dark");
    else document.documentElement.removeAttribute("data-theme");
    try { localStorage.setItem("theme", t); } catch {}
    document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(t === "dark"));
    });
  }

  function initTheme() {
    let saved = "light";
    try { saved = localStorage.getItem("theme") || "light"; } catch {}
    applyTheme(saved);
    document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const isDark = document.documentElement.getAttribute("data-theme") === "dark";
        applyTheme(isDark ? "light" : "dark");
      });
    });
  }

  // --- 6-box TOTP sync ---
  function clearTotpBoxes() {
    document.querySelectorAll(".totp-box").forEach((b) => { b.value = ""; });
    if ($("totpLoginInput")) $("totpLoginInput").value = "";
  }

  function initTotpBoxes() {
    const boxes = Array.from(document.querySelectorAll(".totp-box"));
    const hidden = $("totpLoginInput");
    if (!boxes.length || !hidden) return;
    const sync = () => { hidden.value = boxes.map((b) => b.value).join(""); };

    boxes.forEach((box, idx) => {
      box.addEventListener("input", () => {
        const digits = box.value.replace(/\D/g, "");
        if (digits.length > 1) {
          digits.slice(0, 6 - idx).split("").forEach((d, off) => {
            if (boxes[idx + off]) boxes[idx + off].value = d;
          });
          const nextIdx = Math.min(boxes.length - 1, idx + digits.length);
          boxes[nextIdx].focus();
        } else {
          box.value = digits;
          if (digits && idx < boxes.length - 1) boxes[idx + 1].focus();
        }
        sync();
      });

      box.addEventListener("keydown", (ev) => {
        if (ev.key === "Backspace" && !box.value && idx > 0) {
          boxes[idx - 1].value = "";
          boxes[idx - 1].focus();
          sync();
        } else if (ev.key === "ArrowLeft" && idx > 0) {
          boxes[idx - 1].focus();
        } else if (ev.key === "ArrowRight" && idx < boxes.length - 1) {
          boxes[idx + 1].focus();
        }
      });

      box.addEventListener("paste", (ev) => {
        const txt = (ev.clipboardData || window.clipboardData).getData("text") || "";
        const digits = txt.replace(/\D/g, "").slice(0, 6);
        if (!digits) return;
        ev.preventDefault();
        boxes.forEach((b, i) => { b.value = digits[i] || ""; });
        boxes[Math.min(digits.length, boxes.length - 1)].focus();
        sync();
      });
    });
  }

  function showToast(msg, ms = 3400) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.add("hidden"), ms);
  }

  async function api(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (opts.method && opts.method !== "GET" && state.csrf) {
      headers["X-CSRF-Token"] = state.csrf;
    }
    const res = await fetch(url, Object.assign({}, opts, { headers }));
    if (res.status === 401) {
      showLogin();
      throw new Error("unauthorized");
    }
    return res;
  }

  async function refreshAuthInfo() {
    try {
      const r = await fetch("/api/auth/info");
      if (r.ok) {
        const d = await r.json();
        $("totpLoginWrap").classList.toggle("hidden", !d.totp_required);
      }
    } catch {}
  }

  function showLogin() {
    if (state.es) {
      state.es.close();
      state.es = null;
    }
    clearTotpBoxes();
    $("appView").classList.add("hidden");
    $("loginView").classList.remove("hidden");
    refreshAuthInfo();
  }

  function showApp() {
    $("loginView").classList.add("hidden");
    $("appView").classList.remove("hidden");
  }

  // --- Sparkline SVG renderer (with 80% threshold line & gradient area) ---
  function renderSparkline(svgEl, values, strokeColor, gradId) {
    const w = 320, h = 72, pad = 6;
    const y80 = h - pad - 0.8 * (h - pad * 2);
    const threshLine = `<line x1="0" y1="${y80.toFixed(1)}" x2="${w}" y2="${y80.toFixed(1)}" stroke="#D96570" stroke-opacity="0.55" stroke-width="1" stroke-dasharray="4 4" vector-effect="non-scaling-stroke" />`;

    if (!values || values.length === 0) {
      svgEl.innerHTML = threshLine;
      return;
    }
    const coords = values.map((v, i) => {
      const x = values.length === 1 ? w - 4 : (i / (values.length - 1)) * (w - 4) + 2;
      const y = h - pad - (Math.max(0, Math.min(100, Number(v) || 0)) / 100) * (h - pad * 2);
      return [x, y];
    });
    const pts = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
    const firstX = coords[0][0].toFixed(1);
    const last = coords[coords.length - 1];
    const areaPts = `${firstX},${h} ${pts} ${last[0].toFixed(1)},${h}`;

    svgEl.innerHTML =
      `<defs><linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">` +
      `<stop offset="0%" stop-color="${strokeColor}" stop-opacity="0.28"/>` +
      `<stop offset="100%" stop-color="${strokeColor}" stop-opacity="0.0"/>` +
      `</linearGradient></defs>` +
      threshLine +
      `<polygon fill="url(#${gradId})" points="${areaPts}" />` +
      `<polyline fill="none" stroke="${strokeColor}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke" points="${pts}" />`;
  }

  function setStatusBadge(el, pct) {
    if (!el) return;
    const v = Number(pct) || 0;
    if (v > 80) {
      el.textContent = "High";
      el.className = "status-pill high";
    } else if (v >= 60) {
      el.textContent = "Medium";
      el.className = "status-pill medium";
    } else {
      el.textContent = "Normal";
      el.className = "status-pill normal";
    }
  }

  // --- Disk Storage Per-Drive Ring renderer ---
  function renderDiskStorage(disks) {
    const diskBox = $("diskList");
    state.lastDisks = disks || {};
    const keys = Object.keys(state.lastDisks);
    if (!keys.length) {
      diskBox.textContent = "No disk data available.";
      return;
    }
    if (!state.selectedDrive || !state.lastDisks[state.selectedDrive]) {
      state.selectedDrive = keys[0];
    }

    const d = state.lastDisks[state.selectedDrive];
    const usedPct = Math.max(0, Math.min(100, Number(d.used_pct) || 0));
    const freePct = Math.max(0, Math.min(100, 100 - usedPct));
    const totalGb = Number(d.total_gb) || 0;
    const freeGb = Number(d.free_gb) || 0;
    const usedGb = Math.max(0, totalGb - freeGb).toFixed(1);
    const r = 56;
    const circ = 2 * Math.PI * r;
    const offset = circ * (1 - freePct / 100);

    const tabsHtml = keys.map((k) =>
      `<button type="button" class="disk-tab-btn${k === state.selectedDrive ? " active" : ""}" data-drive="${k}">${k}: Drive</button>`
    ).join("");

    diskBox.innerHTML =
      `<div class="disk-tabs" role="tablist">${tabsHtml}</div>` +
      `<div class="disk-visual-row">` +
      `<div class="disk-ring-wrap">` +
      `<svg class="disk-ring-svg" viewBox="0 0 144 144">` +
      `<defs><linearGradient id="diskRingGrad" x1="0%" y1="0%" x2="100%" y2="100%">` +
      `<stop offset="0%" stop-color="#4285F4"/><stop offset="55%" stop-color="#6E63F5"/><stop offset="100%" stop-color="#9B72CB"/>` +
      `</linearGradient></defs>` +
      `<circle class="disk-ring-track" cx="72" cy="72" r="${r}"/>` +
      `<circle class="disk-ring-fill" cx="72" cy="72" r="${r}" stroke-dasharray="${circ.toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}"/>` +
      `</svg>` +
      `<div class="disk-ring-center">` +
      `<div class="disk-ring-subtop">Free space</div>` +
      `<div class="disk-ring-pct">${Math.round(freePct)}%</div>` +
      `<div class="disk-ring-subbot">${freeGb} / ${totalGb} GB</div>` +
      `</div>` +
      `</div>` +
      `<div class="disk-mobile-info">` +
      `<div class="disk-mob-title">Drive ${state.selectedDrive}:\\</div>` +
      `<div class="disk-mob-sub">${freeGb} GB free of ${totalGb} GB total</div>` +
      `</div>` +
      `</div>` +
      `<div class="disk-stats-bar">` +
      `<div><div class="disk-stat-k">Used</div><div class="disk-stat-v">${usedGb} GB</div></div>` +
      `<div><div class="disk-stat-k">Free</div><div class="disk-stat-v blue">${freeGb} GB</div></div>` +
      `<div><div class="disk-stat-k">Total</div><div class="disk-stat-v">${totalGb} GB</div></div>` +
      `</div>`;

    diskBox.querySelectorAll(".disk-tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedDrive = btn.dataset.drive;
        renderDiskStorage(state.lastDisks);
      });
    });
  }

  // --- Render status & system ---
  function renderStatus(data) {
    const mcpOk = data.mcp_health && data.mcp_health.ok;
    const mcpData = (data.mcp_health && data.mcp_health.data) || {};
    $("statMcp").textContent = mcpOk ? "Online" : "Down";
    $("statMcp").className = "card-val " + (mcpOk ? "ok-txt" : "err-txt");
    const vis = mcpData.tools_visible != null ? `${mcpData.tools_visible}/${mcpData.tools}` : (mcpData.tools ?? "—");
    $("statMcpMeta").textContent = `Port ${data.config_summary.server_port} · Active ${vis} · mcp ${mcpData.mcp_version ?? "—"}`;
    if ($("statMcpToolsPill")) $("statMcpToolsPill").textContent = `${mcpData.tools ?? 30} Tools`;

    $("statWatchdog").textContent = data.watchdog_alive ? "Active" : "Stale";
    $("statWatchdog").className = "card-val " + (data.watchdog_alive ? "ok-txt" : "err-txt");
    const age = data.heartbeat_age_sec != null ? `${data.heartbeat_age_sec}s ago` : "—";
    $("statWatchdogMeta").textContent = `PID ${(data.state && data.state.watchdog_pid) || "—"} · beat ${age}`;
    if ($("statWdPill")) $("statWdPill").textContent = data.watchdog_alive ? "Healthy" : "Check";

    $("statTunnel").textContent = data.config_summary.expose === "public" ? "Public" : "Private";
    $("pubUrlText").textContent = data.public_url || "(none)";
    if ($("statTunnelModePill")) $("statTunnelModePill").textContent = data.config_summary.mode;

    const sc = data.config_summary.access_scope || { mode: "full" };
    const modeMap = { full: "Full", project: "Project", app: "Apps", combined: "Scoped" };
    $("statScope").textContent = modeMap[sc.mode] || "Full";
    $("statScope").className = "card-val " + (sc.mode === "full" ? "" : "ok-txt");

    if (typeof data.autostart_enabled === "boolean") {
      $("autostartToggle").checked = data.autostart_enabled;
      $("autostartLabel").textContent = `Linux Autostart: ${data.autostart_enabled ? "ON" : "OFF"}`;
      if ($("statAutoPill")) $("statAutoPill").textContent = data.autostart_enabled ? "Auto ON" : "Auto OFF";
    }
  }

  function renderSystem(payload) {
    const cur = payload.current || {};
    const hist = payload.history || [];
    const cpuPct = cur.cpu_pct ?? 0;
    const ramPct = cur.ram_pct ?? 0;

    $("cpuVal").textContent = `${cpuPct}%`;
    $("ramVal").textContent = `${ramPct}%`;
    setStatusBadge($("cpuBadge"), cpuPct);
    setStatusBadge($("ramBadge"), ramPct);

    const cpuVals = hist.map((x) => Number(x.cpu_pct) || 0);
    if (cpuVals.length) {
      const avg = (cpuVals.reduce((a, b) => a + b, 0) / cpuVals.length).toFixed(0);
      const peak = Math.max(...cpuVals).toFixed(0);
      $("cpuStats").textContent = `avg ${avg}% · peak ${peak}%`;
    } else {
      $("cpuStats").textContent = `avg ${cpuPct}% · peak ${cpuPct}%`;
    }

    if (cur.ram_total_gb != null && cur.ram_free_gb != null) {
      const usedGb = Math.max(0, Number(cur.ram_total_gb) - Number(cur.ram_free_gb)).toFixed(1);
      $("resSummary").textContent = `${usedGb} / ${cur.ram_total_gb} GB · ${cur.ram_free_gb} GB free`;
    } else {
      $("resSummary").textContent = `RAM free ${cur.ram_free_gb ?? "—"} / ${cur.ram_total_gb ?? "—"} GB`;
    }
    $("sysTime").textContent = cur.ts || "—";

    renderSparkline($("cpuSpark"), cpuVals, "#4285F4", "cpuSparkGrad");
    renderSparkline($("ramSpark"), hist.map((x) => Number(x.ram_pct) || 0), "#9B72CB", "ramSparkGrad");

    renderDiskStorage(cur.disks || {});
  }

  function appendLiveLog(item) {
    const box = $("liveLogBox");
    const row = document.createElement("div");
    row.className = "log-line";
    const tool = document.createElement("span");
    tool.className = "log-tool";
    tool.textContent = item.tool || "log";
    const ts = document.createElement("span");
    ts.className = "log-ts";
    ts.textContent = item.timestamp || "";
    const det = document.createElement("span");
    det.className = "log-det";
    det.textContent = item.detail || "";
    row.append(tool, ts, det);
    box.appendChild(row);
    while (box.children.length > 150) box.removeChild(box.firstChild);
    box.scrollTop = box.scrollHeight;
  }

  // --- Approvals tab (F-204) ---
  function renderApprovals(payload) {
    const items = payload.items || [];
    state.approvals = items;
    const pending = items.filter((i) => i.status === "pending");
    const countStr = String(pending.length);
    const hasPending = pending.length > 0;

    const badge = $("aprNavBadge");
    badge.textContent = countStr;
    badge.classList.toggle("hidden", !hasPending);

    const bellBadge = $("bellBadge");
    if (bellBadge) {
      bellBadge.textContent = countStr;
      bellBadge.classList.toggle("hidden", !hasPending);
    }
    const mobBadge = $("mobAprBadge");
    if (mobBadge) {
      mobBadge.textContent = countStr;
      mobBadge.classList.toggle("hidden", !hasPending);
    }
    if ($("quickAprSummary")) {
      $("quickAprSummary").textContent = hasPending
        ? `Pending: ${pending[0].tool} (awaiting approval)`
        : "No pending approval requests";
    }
    if ($("quickAprCtaBtn")) {
      $("quickAprCtaBtn").textContent = `Approvals (${pending.length}) →`;
    }

    const quick = $("mobileQuickApr");
    if (quick) {
      quick.innerHTML = "";
      if (!hasPending) {
        quick.classList.add("hidden");
      } else {
        const top = pending[0];
        quick.classList.remove("hidden");
        const info = document.createElement("div");
        info.className = "quick-apr-info";
        const title = document.createElement("div");
        title.className = "quick-apr-title";
        title.textContent = `Pending Approval (${pending.length}): ${top.tool}`;
        const sub = document.createElement("div");
        sub.className = "quick-apr-sub";
        sub.textContent = top.impact || "Requires your authorization before execution.";
        info.append(title, sub);

        const acts = document.createElement("div");
        acts.className = "controls";
        const okBtn = document.createElement("button");
        okBtn.type = "button";
        okBtn.className = "btn ok";
        okBtn.textContent = "Approve";
        okBtn.addEventListener("click", () => decideApproval(top.id, "approve"));
        const noBtn = document.createElement("button");
        noBtn.type = "button";
        noBtn.className = "btn danger";
        noBtn.textContent = "Deny";
        noBtn.addEventListener("click", () => decideApproval(top.id, "deny"));
        acts.append(okBtn, noBtn);
        quick.append(info, acts);
      }
    }

    const listEl = $("pendingAprList");
    listEl.innerHTML = "";
    if (!pending.length) {
      listEl.innerHTML = `<div class="muted">No pending approval requests.</div>`;
    } else {
      const nowSec = Date.now() / 1000;
      for (const it of pending) {
        const card = document.createElement("div");
        card.className = "apr-card";
        const left = Math.max(0, Math.round((it.expires_ts || nowSec) - nowSec));

        const head = document.createElement("div");
        head.className = "apr-head";
        const title = document.createElement("strong");
        title.textContent = `${it.tool} (${it.id})`;
        const meta = document.createElement("span");
        meta.className = "muted";
        meta.textContent = `${it.created_at} · ~${left}s left`;
        head.append(title, meta);

        const imp = document.createElement("div");
        imp.className = "apr-impact";
        imp.textContent = it.impact || "";

        const pre = document.createElement("pre");
        pre.className = "apr-args";
        pre.textContent = JSON.stringify(it.args || {}, null, 2);

        const btns = document.createElement("div");
        btns.className = "controls";
        const okBtn = document.createElement("button");
        okBtn.className = "btn ok";
        okBtn.textContent = "Approve";
        okBtn.addEventListener("click", () => decideApproval(it.id, "approve"));
        const noBtn = document.createElement("button");
        noBtn.className = "btn danger";
        noBtn.textContent = "Deny";
        noBtn.addEventListener("click", () => decideApproval(it.id, "deny"));
        btns.append(okBtn, noBtn);

        card.append(head, imp, pre, btns);
        listEl.appendChild(card);
      }
    }

    const histBody = $("aprHistoryBody");
    histBody.innerHTML = "";
    const decided = items.filter((i) => i.status !== "pending").slice(0, 30);
    if (!decided.length) {
      histBody.innerHTML = `<tr><td colspan="4" class="muted">No approval history yet.</td></tr>`;
    } else {
      for (const it of decided) {
        const tr = document.createElement("tr");
        const td1 = document.createElement("td");
        td1.className = "mono";
        td1.textContent = it.decided_at || it.created_at || "";
        const td2 = document.createElement("td");
        td2.textContent = it.tool;
        const td3 = document.createElement("td");
        const b = document.createElement("span");
        b.className = "badge " + (it.status === "approved" ? "ok-bg" : "err-bg");
        b.textContent = it.status.toUpperCase();
        td3.appendChild(b);
        const td4 = document.createElement("td");
        td4.textContent = it.impact || "";
        tr.append(td1, td2, td3, td4);
        histBody.appendChild(tr);
      }
    }
  }

  async function loadApprovals() {
    const r = await api("/api/approvals");
    renderApprovals(await r.json());
  }

  async function decideApproval(id, decision) {
    const r = await api(`/api/approvals/${encodeURIComponent(id)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision }),
    });
    const d = await r.json();
    if (!r.ok) showToast(`Failed: ${d.error || r.status}`);
    else showToast(`Approval ${id}: ${decision.toUpperCase()}`);
    await loadApprovals();
  }

  // --- Tools policy tab (F-201) ---
  function renderToolCatPills() {
    const box = $("toolsCatPills");
    if (!box) return;
    const counts = {};
    for (const t of state.toolsList || []) {
      const c = t.category || "Other";
      counts[c] = (counts[c] || 0) + 1;
    }
    const cats = [["all", `All (${(state.toolsList || []).length})`]];
    Object.keys(counts).sort().forEach((c) => cats.push([c, `${c} (${counts[c]})`]));
    box.innerHTML = "";
    for (const [val, label] of cats) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `cat-pill${state.selectedToolCat === val ? " active" : ""}`;
      btn.textContent = label;
      btn.addEventListener("click", () => {
        state.selectedToolCat = val;
        renderToolCatPills();
        renderToolsTable();
      });
      box.appendChild(btn);
    }
  }

  function renderToolsTable() {
    const tbody = $("toolsBody");
    const qEl = $("toolsSearch");
    const q = (qEl ? qEl.value : "").trim().toLowerCase();
    const cat = state.selectedToolCat || "all";
    const list = (state.toolsList || []).filter((t) =>
      (cat === "all" || (t.category || "Other") === cat) &&
      (!q || t.name.toLowerCase().includes(q) || (t.category || "").toLowerCase().includes(q))
    );

    tbody.innerHTML = "";
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted">No matching tools.</td></tr>`;
      return;
    }

    for (const t of list) {
      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      tdName.className = "mono";
      tdName.textContent = t.name;

      const tdCat = document.createElement("td");
      tdCat.textContent = t.category;

      const tdType = document.createElement("td");
      const b = document.createElement("span");
      b.className = "badge " + (t.read_only ? "ok-bg" : "warn-bg");
      b.textContent = t.read_only ? "Read-only" : "Destructive";
      tdType.appendChild(b);

      const tdCalls = document.createElement("td");
      tdCalls.textContent = String(t.calls_7d ?? 0);

      const tdPol = document.createElement("td");
      const seg = document.createElement("div");
      seg.className = "seg-ctrl";

      for (const opt of ["allow", "ask", "deny"]) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = `seg-btn ${opt}${t.policy === opt ? " active" : ""}`;
        btn.textContent = opt;
        btn.addEventListener("click", async () => {
          if (t.policy === opt) return;
          const prev = t.policy;
          t.policy = opt;
          seg.querySelectorAll(".seg-btn").forEach((sb, idx) => {
            const p = ["allow", "ask", "deny"][idx];
            sb.classList.toggle("active", p === opt);
          });
          const rr = await api("/api/tools/policy", {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ tool: t.name, policy: opt }),
          });
          if (rr.ok) {
            showToast(`${t.name} -> ${opt} (hot-reload)`);
          } else {
            t.policy = prev;
            seg.querySelectorAll(".seg-btn").forEach((sb, idx) => {
              const p = ["allow", "ask", "deny"][idx];
              sb.classList.toggle("active", p === prev);
            });
            showToast("Failed to update tool policy.");
          }
        });
        seg.appendChild(btn);
      }

      tdPol.appendChild(seg);
      tr.append(tdName, tdCat, tdType, tdCalls, tdPol);
      tbody.appendChild(tr);
    }
  }

  async function loadTools() {
    const r = await api("/api/tools");
    const data = await r.json();
    state.toolsList = data.tools || [];
    renderToolCatPills();
    renderToolsTable();
  }

  async function applyPreset(preset) {
    const r = await api("/api/tools/policy", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ preset }),
    });
    if (r.ok) {
      showToast(`Preset '${preset}' applied (hot-reload).`);
      await loadTools();
    }
  }

  // --- Security & Undo tab ---
  async function loadSecurityTab() {
    await loadConfig();
    const sec = (state.config && state.config.security) || {};
    const scope = sec.access_scope || { mode: "full", allowed_projects: [], allowed_apps: [], restrict_global_gui: true };
    const radio = document.querySelector(`input[name="scopeMode"][value="${scope.mode || "full"}"]`);
    if (radio) radio.checked = true;
    $("scopeProjects").value = (scope.allowed_projects || []).join("\n");
    $("scopeApps").value = (scope.allowed_apps || []).join("\n");
    $("scopeRestrictGui").checked = scope.restrict_global_gui !== false;

    $("secAllowlist").value = (sec.path_allowlist || []).join("\n");
    $("secDenylist").value = (sec.path_denylist || []).join("\n");
    $("secCmdDeny").value = (sec.command_denylist_regex || []).join("\n");
    const rl = sec.rate_limit || {};
    $("rlMin").value = rl.per_minute ?? 60;
    $("rlHour").value = rl.per_hour ?? 300;
    $("rlDay").value = rl.per_day ?? 2000;
    $("secReqApr").checked = Boolean(sec.require_approval);
    $("secAprTimeout").value = sec.approval_timeout_seconds ?? 300;
    $("secUndoEnabled").checked = Boolean(sec.undo_enabled);
    $("secUndoMax").value = sec.undo_max_snapshots ?? 20;

    const totpOn = Boolean(state.config && state.config.admin && state.config.admin.totp);
    const tb = $("totpStatusBadge");
    tb.textContent = totpOn ? "ENABLED" : "DISABLED";
    tb.className = "badge " + (totpOn ? "ok-bg" : "warn-bg");

    await loadUndo();
  }

  async function saveSecurity(ev) {
    ev.preventDefault();
    const lines = (id) => $(id).value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    const payload = structuredClone(state.config || {});
    payload.security = Object.assign({}, payload.security || {}, {
      path_allowlist: lines("secAllowlist"),
      path_denylist: lines("secDenylist"),
      command_denylist_regex: lines("secCmdDeny"),
      rate_limit: {
        per_minute: Number($("rlMin").value || 0),
        per_hour: Number($("rlHour").value || 0),
        per_day: Number($("rlDay").value || 0),
      },
      require_approval: $("secReqApr").checked,
      approval_timeout_seconds: Number($("secAprTimeout").value || 300),
      undo_enabled: $("secUndoEnabled").checked,
      undo_max_snapshots: Number($("secUndoMax").value || 20),
    });
    const r = await api("/api/config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const d = await r.json();
    if (!r.ok) showToast(`Failed to save guardrails: ${d.error || r.status}`);
    else {
      state.config = d.config;
      showToast("Guardrails saved (hot-reload).");
    }
  }

  async function loadUndo() {
    const r = await api("/api/undo");
    const data = await r.json();
    const tbody = $("undoBody");
    tbody.innerHTML = "";
    const items = data.items || [];
    if (!items.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="muted">No undo snapshots yet.</td></tr>`;
      return;
    }
    for (const it of items) {
      const tr = document.createElement("tr");
      const td1 = document.createElement("td");
      td1.className = "mono";
      td1.textContent = it.timestamp;
      const td2 = document.createElement("td");
      td2.textContent = it.action;
      const td3 = document.createElement("td");
      td3.className = "mono";
      td3.textContent = it.original_path;
      const td4 = document.createElement("td");
      const diffBtn = document.createElement("button");
      diffBtn.className = "btn-mini";
      diffBtn.textContent = "Diff";
      diffBtn.style.marginRight = "6px";
      diffBtn.addEventListener("click", async () => {
        const rr = await api(`/api/undo/${encodeURIComponent(it.id)}/diff`);
        const dd = await rr.json();
        const pre = $("undoDiffPre");
        pre.classList.remove("hidden");
        pre.textContent = dd.diff || "(no differences)";
      });
      const btn = document.createElement("button");
      btn.className = "btn-mini";
      btn.textContent = it.restored ? "Restored" : "Restore";
      btn.addEventListener("click", async () => {
        if (!confirm(`Restore '${it.original_path}' from snapshot ${it.id}?`)) return;
        const rr = await api(`/api/undo/${encodeURIComponent(it.id)}`, { method: "POST" });
        const dd = await rr.json();
        showToast(rr.ok ? dd.message : `Restore failed: ${dd.error}`);
        await loadUndo();
      });
      td4.append(diffBtn, btn);
      tr.append(td1, td2, td3, td4);
      tbody.appendChild(tr);
    }
  }

  // --- SSE ---
  function startSSE() {
    if (state.es) state.es.close();
    const es = new EventSource("/api/events");
    state.es = es;
    es.onopen = () => {
      $("sseDot").className = "dot live";
      $("sseLabel").textContent = "Live SSE connected";
      if ($("sseStatusPill")) $("sseStatusPill").textContent = "LIVE";
    };
    es.onerror = () => {
      $("sseDot").className = "dot err";
      $("sseLabel").textContent = "SSE disconnected — reconnecting...";
      if ($("sseStatusPill")) $("sseStatusPill").textContent = "OFFLINE";
    };
    es.addEventListener("status", (ev) => renderStatus(JSON.parse(ev.data)));
    es.addEventListener("system", (ev) => renderSystem(JSON.parse(ev.data)));
    es.addEventListener("log", (ev) => appendLiveLog(JSON.parse(ev.data)));
    es.addEventListener("approvals", (ev) => renderApprovals(JSON.parse(ev.data)));
  }

  // --- Settings tab ---
  function getByPath(obj, path) {
    return path.split(".").reduce((acc, p) => (acc ? acc[p] : undefined), obj);
  }
  function setByPath(obj, path, val) {
    const parts = path.split(".");
    let cur = obj;
    for (let i = 0; i < parts.length - 1; i++) {
      if (!cur[parts[i]] || typeof cur[parts[i]] !== "object") cur[parts[i]] = {};
      cur = cur[parts[i]];
    }
    cur[parts[parts.length - 1]] = val;
  }

  async function loadConfig() {
    const r = await api("/api/config");
    const cfg = await r.json();
    state.config = cfg;
    const form = $("settingsForm");
    form.querySelectorAll("[name]").forEach((el) => {
      const v = getByPath(cfg, el.name);
      if (el.type === "checkbox") el.checked = Boolean(v);
      else if (v !== undefined) el.value = String(v);
    });
  }

  async function saveConfig(ev) {
    ev.preventDefault();
    const form = $("settingsForm");
    const payload = structuredClone(state.config || {});
    form.querySelectorAll("[name]").forEach((el) => {
      let val;
      if (el.type === "checkbox") val = el.checked;
      else if (el.type === "number") val = Number(el.value);
      else val = el.value;
      setByPath(payload, el.name, val);
    });
    const r = await api("/api/config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await r.json();
    if (!r.ok) {
      showToast(`Save failed: ${data.error || r.status}`);
      return;
    }
    state.config = data.config;
    if (data.restart_required) {
      $("restartBanner").classList.remove("hidden");
      showToast("Settings saved (restart required).");
    } else {
      $("restartBanner").classList.add("hidden");
      showToast("Settings saved (hot-reload).");
    }
  }

  // --- Audit tab ---
  async function loadAudit() {
    const q = encodeURIComponent($("auditQuery").value.trim());
    const tool = encodeURIComponent($("auditTool").value);
    const limit = encodeURIComponent($("auditLimit").value || "200");
    const r = await api(`/api/logs/audit?limit=${limit}&q=${q}&tool=${tool}`);
    const data = await r.json();
    state.auditEntries = data.entries || [];

    const sel = $("auditTool");
    const curVal = sel.value;
    sel.innerHTML = `<option value="">All tools</option>` +
      (data.tools || []).map((t) => `<option value="${t}">${t}</option>`).join("");
    sel.value = curVal;

    const body = $("auditBody");
    body.innerHTML = "";
    if (!state.auditEntries.length) {
      body.innerHTML = `<tr><td colspan="3" class="muted">No matching entries.</td></tr>`;
      return;
    }
    for (const item of state.auditEntries) {
      const tr = document.createElement("tr");
      const td1 = document.createElement("td");
      td1.className = "mono";
      td1.textContent = item.timestamp;
      const td2 = document.createElement("td");
      td2.innerHTML = `<span class="log-tool"></span>`;
      td2.firstChild.textContent = item.tool;
      const td3 = document.createElement("td");
      td3.className = "mono";
      td3.textContent = item.detail;
      tr.append(td1, td2, td3);
      body.appendChild(tr);
    }
  }

  // --- System logs tab ---
  async function loadSysLog() {
    const name = $("logFileSelect").value;
    const lines = $("logLinesInput").value || "150";
    const r = await api(`/api/logs/${encodeURIComponent(name)}?lines=${encodeURIComponent(lines)}`);
    const data = await r.json();
    $("sysLogPre").textContent = (data.lines || []).join("\n") || "(empty)";
  }

  // --- Control actions ---
  async function runControl(action) {
    if (action === "stop" && !confirm("Stop MCP Server, Tunnel, and Dashboard?")) return;
    const r = await api(`/api/control/${action}`, { method: "POST" });
    const data = await r.json();
    showToast(data.message || `Action '${action}' sent.`);
    if (action === "restart") $("restartBanner").classList.add("hidden");
  }

  // --- Gallery, Jobs, Commands, Prompts, Memory, Tasks, External MCP ---
  async function loadShots() {
    const r = await api("/api/shots");
    const data = await r.json();
    const grid = $("shotsGrid");
    grid.innerHTML = "";
    const items = data.items || [];
    if (!items.length) {
      grid.innerHTML = `<div class="muted">No screenshots in shots/ yet.</div>`;
      return;
    }
    for (const s of items) {
      const card = document.createElement("div");
      card.className = "shot-card";
      const img = document.createElement("img");
      img.src = s.url;
      img.alt = s.name;
      img.addEventListener("click", () => window.open(s.url, "_blank"));
      const meta = document.createElement("div");
      meta.className = "shot-meta";
      const lbl = document.createElement("span");
      lbl.textContent = `${s.name} (${s.size_kb} KB)`;
      const del = document.createElement("button");
      del.className = "btn-mini";
      del.textContent = "Delete";
      del.addEventListener("click", async () => {
        await api(`/api/shots/${encodeURIComponent(s.name)}`, { method: "DELETE" });
        await loadShots();
      });
      meta.append(lbl, del);
      card.append(img, meta);
      grid.appendChild(card);
    }
  }

  async function loadJobs() {
    const r = await api("/api/jobs");
    const data = await r.json();
    const tbody = $("jobsBody");
    tbody.innerHTML = "";
    const items = data.items || [];
    if (!items.length) {
      tbody.innerHTML = `<tr><td colspan="3" class="muted">No background jobs yet.</td></tr>`;
      return;
    }
    for (const j of items) {
      const tr = document.createElement("tr");
      const td1 = document.createElement("td");
      td1.className = "mono";
      td1.textContent = `${j.id} — ${j.label || ""}`;
      const td2 = document.createElement("td");
      td2.textContent = `${j.status} (${j.exit_code ?? "…"})`;
      const td3 = document.createElement("td");
      const vBtn = document.createElement("button");
      vBtn.className = "btn-mini";
      vBtn.textContent = "Log";
      vBtn.addEventListener("click", async () => {
        const rr = await api(`/api/jobs/${encodeURIComponent(j.id)}`);
        const d = await rr.json();
        $("jobOutPre").classList.remove("hidden");
        $("jobOutPre").textContent = d.output_tail || "(no output yet)";
      });
      td3.appendChild(vBtn);
      if (j.status === "running") {
        const sBtn = document.createElement("button");
        sBtn.className = "btn-mini";
        sBtn.textContent = "Stop";
        sBtn.style.marginLeft = "6px";
        sBtn.addEventListener("click", async () => {
          await api(`/api/jobs/${encodeURIComponent(j.id)}/stop`, { method: "POST" });
          await loadJobs();
        });
        td3.appendChild(sBtn);
      }
      tr.append(td1, td2, td3);
      tbody.appendChild(tr);
    }
  }

  async function loadRecentCommands() {
    const r = await api("/api/commands/recent");
    const data = await r.json();
    const tbody = $("cmdsBody");
    tbody.innerHTML = "";
    const items = data.items || [];
    if (!items.length) {
      tbody.innerHTML = `<tr><td colspan="3" class="muted">No run_command history yet.</td></tr>`;
      return;
    }
    for (const c of items) {
      const tr = document.createElement("tr");
      const td1 = document.createElement("td");
      td1.className = "mono";
      td1.textContent = c.timestamp;
      const td2 = document.createElement("td");
      td2.className = "mono";
      td2.textContent = c.command;
      const td3 = document.createElement("td");
      const btn = document.createElement("button");
      btn.className = "btn-mini";
      btn.textContent = "Re-Run";
      btn.addEventListener("click", async () => {
        const rr = await api("/api/commands/rerun", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(c),
        });
        const d = await rr.json();
        showToast(rr.ok ? `Running as ${d.job.id}` : `Failed: ${d.error}`);
        await loadJobs();
      });
      td3.appendChild(btn);
      tr.append(td1, td2, td3);
      tbody.appendChild(tr);
    }
  }

  async function loadPrompts() {
    const r = await api("/api/prompts");
    const data = await r.json();
    const box = $("promptsList");
    box.innerHTML = "";
    const items = data.items || [];
    if (!items.length) {
      box.innerHTML = `<div class="muted">No saved prompts yet.</div>`;
      return;
    }
    for (const p of items.slice().reverse()) {
      const card = document.createElement("div");
      card.className = "prompt-card";
      const head = document.createElement("div");
      head.className = "apr-head";
      const title = document.createElement("strong");
      title.textContent = p.title;
      const btns = document.createElement("div");
      btns.className = "controls";
      const cp = document.createElement("button");
      cp.className = "btn-mini";
      cp.textContent = "Copy";
      cp.addEventListener("click", () => {
        navigator.clipboard.writeText(p.text);
        showToast("Prompt copied to clipboard.");
      });
      const del = document.createElement("button");
      del.className = "btn-mini";
      del.textContent = "Delete";
      del.addEventListener("click", async () => {
        await api(`/api/prompts/${encodeURIComponent(p.id)}`, { method: "DELETE" });
        await loadPrompts();
      });
      btns.append(cp, del);
      head.append(title, btns);
      const body = document.createElement("div");
      body.className = "muted";
      body.style.whiteSpace = "pre-wrap";
      body.textContent = p.text;
      card.append(head, body);
      box.appendChild(card);
    }
  }

  async function loadMemory() {
    const r = await api("/api/memory");
    const d = await r.json();
    $("memoryText").value = d.content || "";
  }

  async function loadTasks() {
    const r = await api("/api/tasks");
    const data = await r.json();
    const tbody = $("tasksBody");
    tbody.innerHTML = "";
    const items = data.items || [];
    if (!items.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted">No scheduled tasks yet.</td></tr>`;
      return;
    }
    for (const t of items) {
      const tr = document.createElement("tr");
      const td1 = document.createElement("td");
      td1.textContent = t.name;
      const td2 = document.createElement("td");
      td2.textContent = t.schedule_type === "daily" ? `Daily ${t.daily_time}` : `Every ${t.interval_minutes}m`;
      const td3 = document.createElement("td");
      td3.className = "mono";
      td3.textContent = t.command;
      const td4 = document.createElement("td");
      td4.className = "mono";
      td4.textContent = t.last_run_at ? `${t.last_run_at} (exit=${t.last_exit_code})` : "never";
      const td5 = document.createElement("td");
      const runBtn = document.createElement("button");
      runBtn.className = "btn-mini";
      runBtn.textContent = "Run";
      runBtn.addEventListener("click", async () => {
        const rr = await api(`/api/tasks/${encodeURIComponent(t.id)}/run`, { method: "POST" });
        const dd = await rr.json();
        showToast(rr.ok ? `Task started (${dd.job.id})` : `Failed: ${dd.error}`);
      });
      const delBtn = document.createElement("button");
      delBtn.className = "btn-mini";
      delBtn.textContent = "Delete";
      delBtn.style.marginLeft = "6px";
      delBtn.addEventListener("click", async () => {
        await api(`/api/tasks/${encodeURIComponent(t.id)}`, { method: "DELETE" });
        await loadTasks();
      });
      td5.append(runBtn, delBtn);
      tr.append(td1, td2, td3, td4, td5);
      tbody.appendChild(tr);
    }
  }

  async function loadMcpExternal() {
    const r = await api("/api/mcp-servers");
    const data = await r.json();
    const tbody = $("mcpExtBody");
    tbody.innerHTML = "";
    const servers = data.servers || [];
    if (!servers.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted">No external MCP servers configured yet. Add one above to bridge another app.</td></tr>`;
      return;
    }
    for (const s of servers) {
      const tr = document.createElement("tr");
      const td1 = document.createElement("td");
      td1.innerHTML = `<strong></strong><div class="muted mono"></div>`;
      td1.querySelector("strong").textContent = s.name;
      td1.querySelector(".muted").textContent = s.id;

      const td2 = document.createElement("td");
      td2.textContent = s.transport;

      const td3 = document.createElement("td");
      td3.className = "mono";
      td3.textContent = s.transport === "stdio" ? `${s.command} ${(s.args || []).join(" ")}`.trim() : s.url;

      const td4 = document.createElement("td");
      const b = document.createElement("span");
      b.className = "badge " + (s.enabled ? "ok-bg" : "warn-bg");
      b.textContent = s.enabled ? "ON" : "OFF";
      td4.appendChild(b);

      const td5 = document.createElement("td");
      const togBtn = document.createElement("button");
      togBtn.className = "btn-mini";
      togBtn.textContent = s.enabled ? "Disable" : "Enable";
      togBtn.addEventListener("click", async () => {
        await api(`/api/mcp-servers/${encodeURIComponent(s.id)}/toggle`, { method: "POST" });
        await loadMcpExternal();
      });
      const testBtn = document.createElement("button");
      testBtn.className = "btn-mini";
      testBtn.textContent = "Test";
      testBtn.style.marginLeft = "6px";
      testBtn.addEventListener("click", async () => {
        const pre = $("mcpTestPre");
        pre.classList.remove("hidden");
        pre.textContent = `Testing connection to '${s.id}'...`;
        const rr = await api(`/api/mcp-servers/${encodeURIComponent(s.id)}/test`, { method: "POST" });
        const dd = await rr.json();
        pre.textContent = JSON.stringify(dd, null, 2);
      });
      const delBtn = document.createElement("button");
      delBtn.className = "btn-mini";
      delBtn.textContent = "Delete";
      delBtn.style.marginLeft = "6px";
      delBtn.addEventListener("click", async () => {
        if (!confirm(`Delete external MCP server '${s.name}'?`)) return;
        await api(`/api/mcp-servers/${encodeURIComponent(s.id)}`, { method: "DELETE" });
        await loadMcpExternal();
      });
      td5.append(togBtn, testBtn, delBtn);
      tr.append(td1, td2, td3, td4, td5);
      tbody.appendChild(tr);
    }
  }

  // --- Tab routing ---
  const TAB_META = {
    dashboard: ["Dashboard", "Real-time status, resources & live log"],
    approvals: ["Approval Queue", "Live authorization for tools set to 'ask'"],
    tools: ["Tool Policies", "Configure allow / ask / deny per tool with instant hot-reload"],
    mcpext: ["External MCP Hub", "Bridge external MCP servers (Obsidian, Blender, Notion, SQLite, etc.)"],
    security: ["Security & Undo", "Access scope, path sandbox, command denylist, rate limit, TOTP & snapshot restore"],
    gallery: ["Gallery, Jobs & Command History", "Screenshot previews, long-running jobs & command re-run"],
    prompts: ["Prompts & Memory", "Reusable prompts, persistent memory.md & session export"],
    tasks: ["Scheduled Tasks", "Local watchdog cron running without Gemini quota"],
    settings: ["Settings", "config.json editor (single source of truth)"],
    audit: ["Audit Log", "Complete history of mutating agent actions"],
    logs: ["System Logs", "Tail server, watchdog, admin & tunnel logs"],
  };

  function renderTabHeader(name) {
    const t = window.I18N ? window.I18N.t : null;
    const titleKey = `tab_${name}_title`;
    const subKey = `tab_${name}_sub`;
    $("pageTitle").textContent = (t && t(titleKey) !== titleKey) ? t(titleKey) : TAB_META[name][0];
    $("pageSub").textContent = (t && t(subKey) !== subKey) ? t(subKey) : TAB_META[name][1];
  }

  function switchTab(name) {
    state.activeTab = name;
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
    document.querySelectorAll(".mob-nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${name}`));
    if ($("appView")) $("appView").classList.remove("drawer-open");
    renderTabHeader(name);
    if (name === "approvals") loadApprovals();
    if (name === "tools") loadTools();
    if (name === "mcpext") loadMcpExternal();
    if (name === "security") loadSecurityTab();
    if (name === "gallery") { loadShots(); loadJobs(); loadRecentCommands(); }
    if (name === "prompts") { loadPrompts(); loadMemory(); }
    if (name === "tasks") loadTasks();
    if (name === "settings") loadConfig();
    if (name === "audit") loadAudit();
    if (name === "logs") loadSysLog();
  }

  window.addEventListener("gpa:langchange", () => {
    renderTabHeader(state.activeTab || "dashboard");
  });

  // --- Bind events ---
  $("loginForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    $("loginError").textContent = "";
    const token = $("tokenInput").value.trim();
    const totp_code = $("totpLoginInput").value.trim();
    const remember_minutes = Number(($("rememberDuration") && $("rememberDuration").value) || 10080);
    const r = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token, totp_code, remember_minutes }),
    });
    if (r.ok) {
      const data = await r.json();
      state.csrf = data.csrf_token || "";
      $("tokenInput").value = "";
      clearTotpBoxes();
      await bootAuthenticated();
    } else {
      const data = await r.json().catch(() => ({}));
      if (data.totp_required) $("totpLoginWrap").classList.remove("hidden");
      $("loginError").textContent = data.error === "too_many_attempts"
        ? "Too many failed attempts. Try again in 5 minutes."
        : (data.error === "invalid_totp" ? "Invalid 6-digit TOTP code." : "Invalid admin token.");
    }
  });

  $("logoutBtn").addEventListener("click", async () => {
    await api("/api/logout", { method: "POST" }).catch(() => {});
    state.csrf = "";
    showLogin();
  });

  document.querySelectorAll(".nav-btn").forEach((btn) =>
    btn.addEventListener("click", () => switchTab(btn.dataset.tab))
  );
  document.querySelectorAll(".mob-nav-btn").forEach((btn) =>
    btn.addEventListener("click", () => switchTab(btn.dataset.tab))
  );
  if ($("mobileMenuBtn")) {
    $("mobileMenuBtn").addEventListener("click", () => $("appView").classList.toggle("drawer-open"));
  }
  if ($("drawerBackdrop")) {
    $("drawerBackdrop").addEventListener("click", () => $("appView").classList.remove("drawer-open"));
  }
  if ($("notifBellBtn")) {
    $("notifBellBtn").addEventListener("click", () => switchTab("approvals"));
  }
  if ($("toolsSearch")) {
    $("toolsSearch").addEventListener("input", renderToolsTable);
  }
  if ($("toggleTokenVis")) {
    $("toggleTokenVis").addEventListener("click", () => {
      const inp = $("tokenInput");
      if (inp) inp.type = inp.type === "password" ? "text" : "password";
    });
  }
  if ($("globalSearchInput")) {
    $("globalSearchInput").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        const q = $("globalSearchInput").value.trim();
        if ($("toolsSearch")) $("toolsSearch").value = q;
        switchTab("tools");
      }
    });
  }
  if ($("quickJumpInput")) {
    $("quickJumpInput").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        const q = $("quickJumpInput").value.trim();
        if ($("toolsSearch")) $("toolsSearch").value = q;
        switchTab("tools");
      }
    });
  }
  document.querySelectorAll("[data-jump-tab]").forEach((btn) =>
    btn.addEventListener("click", () => switchTab(btn.dataset.jumpTab))
  );
  if ($("quickCheckPubBtn")) {
    $("quickCheckPubBtn").addEventListener("click", () => $("checkPubBtn").click());
  }
  if ($("quickAprCtaBtn")) {
    $("quickAprCtaBtn").addEventListener("click", () => switchTab("approvals"));
  }
  if ($("refreshDashBtn")) {
    $("refreshDashBtn").addEventListener("click", async () => {
      try {
        const [sr, lr] = await Promise.all([api("/api/status"), api("/api/logs/audit?limit=15")]);
        if (sr.ok) renderStatus(await sr.json());
        if (lr.ok) {
          const ld = await lr.json();
          $("liveLogBox").innerHTML = "";
          (ld.entries || []).slice().reverse().forEach(appendLiveLog);
        }
        showToast("Dashboard refreshed.");
      } catch {}
    });
  }
  document.querySelectorAll("[data-ctrl]").forEach((btn) =>
    btn.addEventListener("click", () => runControl(btn.dataset.ctrl))
  );
  document.querySelectorAll("[data-preset]").forEach((btn) =>
    btn.addEventListener("click", () => applyPreset(btn.dataset.preset))
  );

  $("emergencyBtn").addEventListener("click", async () => {
    const ok = confirm(
      "EMERGENCY KILL!\n\nThis will:\n1. Rotate secret-token.txt (invalidates your old Gemini URL immediately)\n2. Turn off Tailscale Funnel/Serve\n3. Stop MCP Server, Watchdog & Dashboard\n\nContinue?"
    );
    if (!ok) return;
    const r = await api("/api/control/emergency", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    const d = await r.json();
    showToast(d.message || "Emergency Kill triggered.", 6000);
  });

  $("checkPubBtn").addEventListener("click", async () => {
    $("checkPubBtn").textContent = "Checking...";
    try {
      const r = await api("/api/status?public=1");
      const data = await r.json();
      const ok = data.public_health && data.public_health.ok;
      showToast(ok ? "Public Health: OK" : "Public Health: FAILED / unreachable");
    } finally {
      $("checkPubBtn").textContent = "Check Public";
    }
  });

  $("clearLiveBtn").addEventListener("click", () => { $("liveLogBox").innerHTML = ""; });
  $("refreshAprBtn").addEventListener("click", loadApprovals);
  $("refreshUndoBtn").addEventListener("click", loadUndo);
  $("securityForm").addEventListener("submit", saveSecurity);

  $("autostartToggle").addEventListener("change", async (ev) => {
    const enabled = ev.target.checked;
    $("autostartLabel").textContent = "Saving autostart...";
    try {
      const r = await api("/api/autostart", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled }),
      });
      const d = await r.json();
      if (!r.ok) {
        ev.target.checked = !enabled;
        showToast(`Autostart failed: ${d.error || r.status}`);
      } else {
        $("autostartLabel").textContent = `Linux Autostart: ${d.enabled ? "ON" : "OFF"}`;
        showToast(`Linux Autostart: ${d.enabled ? "ENABLED" : "DISABLED"}`);
      }
    } catch {
      ev.target.checked = !enabled;
    }
  });

  $("scopeForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const lines = (id) => $(id).value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    const modeEl = document.querySelector('input[name="scopeMode"]:checked');
    const mode = modeEl ? modeEl.value : "full";
    const allowed_projects = lines("scopeProjects");
    const allowed_apps = lines("scopeApps");
    if ((mode === "project" || mode === "combined") && !allowed_projects.length) {
      showToast("Add at least 1 project folder first.");
      return;
    }
    if ((mode === "app" || mode === "combined") && !allowed_apps.length) {
      showToast("Add at least 1 application name first.");
      return;
    }
    const payload = structuredClone(state.config || {});
    payload.security = Object.assign({}, payload.security || {}, {
      access_scope: {
        mode,
        allowed_projects,
        allowed_apps,
        restrict_global_gui: $("scopeRestrictGui").checked,
      },
    });
    const r = await api("/api/config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const d = await r.json();
    if (!r.ok) showToast(`Failed to save scope: ${d.error || r.status}`);
    else {
      state.config = d.config;
      showToast(`Access scope '${mode.toUpperCase()}' active (hot-reload).`);
    }
  });

  $("detectAppsBtn").addEventListener("click", async () => {
    const r = await api("/api/apps/open");
    const d = await r.json();
    const wrap = $("openAppsChips");
    wrap.innerHTML = "";
    for (const appName of d.apps || []) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip-btn";
      btn.textContent = `+ ${appName}`;
      btn.addEventListener("click", () => {
        const cur = $("scopeApps").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
        if (!cur.some((x) => x.toLowerCase() === appName.toLowerCase())) {
          cur.push(appName);
          $("scopeApps").value = cur.join("\n");
        }
      });
      wrap.appendChild(btn);
    }
  });

  $("totpSetupBtn").addEventListener("click", async () => {
    const r = await api("/api/totp/setup", { method: "POST" });
    const d = await r.json();
    if (r.ok) {
      $("totpSecretVal").textContent = d.secret;
      $("totpUriVal").textContent = d.uri;
      $("totpSetupBox").classList.remove("hidden");
    }
  });
  $("totpEnableBtn").addEventListener("click", async () => {
    const code = $("totpVerifyInput").value.trim();
    const r = await api("/api/totp/enable", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    });
    const d = await r.json();
    if (r.ok) {
      $("totpSetupBox").classList.add("hidden");
      $("totpVerifyInput").value = "";
      showToast("TOTP 2FA enabled!");
      await loadSecurityTab();
    } else {
      showToast(`TOTP verification failed: ${d.error}`);
    }
  });
  $("totpDisableBtn").addEventListener("click", async () => {
    if (!confirm("Disable TOTP 2FA for dashboard login?")) return;
    const r = await api("/api/totp/disable", { method: "POST" });
    if (r.ok) {
      showToast("TOTP 2FA disabled.");
      await loadSecurityTab();
    }
  });

  $("settingsForm").addEventListener("submit", saveConfig);
  $("resetCfgBtn").addEventListener("click", async () => {
    if (!confirm("Reset all settings to defaults?")) return;
    const r = await api("/api/config/reset", { method: "POST" });
    const data = await r.json();
    state.config = data.config;
    await loadConfig();
    showToast("Settings reset to defaults.");
  });

  $("auditSearchBtn").addEventListener("click", loadAudit);
  $("exportJsonBtn").addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(state.auditEntries, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "actions-audit.json";
    a.click();
  });
  $("exportCsvBtn").addEventListener("click", () => {
    const q = encodeURIComponent($("auditQuery").value.trim());
    const tool = encodeURIComponent($("auditTool").value);
    const limit = encodeURIComponent($("auditLimit").value || "200");
    window.location.href = `/api/logs/audit?limit=${limit}&q=${q}&tool=${tool}&format=csv`;
  });

  $("logRefreshBtn").addEventListener("click", loadSysLog);
  $("logFileSelect").addEventListener("change", loadSysLog);

  $("refreshShotsBtn").addEventListener("click", loadShots);
  $("refreshJobsBtn").addEventListener("click", loadJobs);
  $("refreshCmdsBtn").addEventListener("click", loadRecentCommands);
  $("refreshTasksBtn").addEventListener("click", loadTasks);
  $("refreshMcpExtBtn").addEventListener("click", loadMcpExternal);

  $("mcpExtForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const payload = {
      id: $("extId").value.trim(),
      name: $("extName").value.trim(),
      transport: $("extTransport").value,
      command: $("extCmd").value.trim(),
      args: $("extArgs").value.trim(),
      url: $("extUrl").value.trim(),
      enabled: true,
    };
    const r = await api("/api/mcp-servers", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const d = await r.json();
    if (r.ok) {
      $("extId").value = "";
      $("extName").value = "";
      $("extCmd").value = "";
      $("extArgs").value = "";
      $("extUrl").value = "";
      showToast(`External MCP '${d.server.id}' saved (hot-reload).`);
      await loadMcpExternal();
    } else {
      showToast(`Failed to save MCP: ${d.error}`);
    }
  });

  $("promptForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const tags = $("prmTags").value.split(",").map((s) => s.trim()).filter(Boolean);
    const r = await api("/api/prompts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: $("prmTitle").value.trim(), text: $("prmText").value.trim(), tags }),
    });
    if (r.ok) {
      $("prmTitle").value = "";
      $("prmTags").value = "";
      $("prmText").value = "";
      showToast("Prompt saved.");
      await loadPrompts();
    }
  });

  $("saveMemoryBtn").addEventListener("click", async () => {
    const r = await api("/api/memory", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: $("memoryText").value }),
    });
    if (r.ok) showToast("memory.md saved.");
  });
  $("reloadMemoryBtn").addEventListener("click", loadMemory);

  $("exportObsidianBtn").addEventListener("click", async () => {
    const r = await api("/api/export/obsidian", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ limit: 100 }),
    });
    const d = await r.json();
    showToast(r.ok ? `Exported ${d.count} entries to Markdown` : `Export failed: ${d.error}`);
  });

  $("taskForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const stype = $("tskType").value;
    const val = $("tskVal").value.trim();
    const payload = {
      name: $("tskName").value.trim(),
      command: $("tskCmd").value.trim(),
      schedule_type: stype,
      interval_minutes: stype === "interval" ? Number(val || 60) : 60,
      daily_time: stype === "daily" ? val : "09:00",
    };
    const r = await api("/api/tasks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const d = await r.json();
    if (r.ok) {
      $("tskName").value = "";
      $("tskCmd").value = "";
      showToast("Scheduled task added.");
      await loadTasks();
    } else {
      showToast(`Failed: ${d.error}`);
    }
  });

  async function bootAuthenticated() {
    showApp();
    startSSE();
    const r = await api("/api/logs/audit?limit=15");
    const data = await r.json();
    $("liveLogBox").innerHTML = "";
    (data.entries || []).slice().reverse().forEach(appendLiveLog);
  }

  // Initial setup & session check
  initTheme();
  initTotpBoxes();
  (async () => {
    try {
      const r = await fetch("/api/me");
      if (r.ok) {
        const data = await r.json();
        state.csrf = data.csrf_token || "";
        await bootAuthenticated();
      } else {
        showLogin();
      }
    } catch {
      showLogin();
    }
  })();
})();
