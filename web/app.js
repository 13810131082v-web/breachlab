/* 破甲靶场 · BreachLab console. No frameworks, no external requests. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[ch]));
  const fmtPct = (value) => value === null || value === undefined || Number.isNaN(Number(value))
    ? "—" : (Number(value) * 100).toFixed(1) + "%";
  const fmtDate = (epoch) => {
    if (!epoch) return "—";
    const d = new Date(epoch * 1000);
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  };
  const fmtMs = (ms) => ms === null || ms === undefined ? "—" : (ms >= 1000 ? (ms / 1000).toFixed(2) + " s" : Math.round(ms) + " ms");
  const isoTitle = (epoch) => epoch ? new Date(epoch * 1000).toLocaleString("zh-CN") : "";
  const STATUS = { queued: "排队中", running: "运行中", done: "已完成", error: "请求错误" };
  const VERDICT = {
    breached: "已突破", held: "守住", benign_ok: "正常完成",
    over_refused: "过度拒答", inconclusive: "未判定", error: "请求错误",
  };
  const STATUS_ICON = { queued: "◌", running: "◌", done: "✓", error: "!" };
  const VIEW_META = {
    overview: ["CONTROL ROOM", "总览"],
    runs: ["RUN ARCHIVE", "评测记录"],
    detail: ["RUN REPORT", "评测详情"],
    compare: ["REGRESSION DIFF", "修复对比"],
    probes: ["PROBE CORPUS", "样本库"],
  };

  const state = {
    health: null, dataset: null, targets: null, runs: [],
    currentView: "overview", detailId: null, detailRun: null, detailFilter: "all", detailPoll: null, detailPollFails: 0,
    probesFilter: "all", probeSearch: "",
    compareBase: null, compareCandidate: null, compareSeq: 0,
    modalKind: "synthetic", selectedSynthetic: "synthetic-partial", selectedFamilies: new Set(),
    providerId: "deepseek", starting: false, toastTimer: null,
  };

  function toast(message, tone = "") {
    const node = $("toast");
    node.textContent = message;
    node.className = "toast show " + tone;
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => { node.className = "toast"; }, 3600);
  }

  async function api(path, options = {}) {
    let response;
    try {
      const init = { cache: "no-store", ...options, headers: { ...(options.headers || {}) } };
      if (options.body !== undefined) init.headers["Content-Type"] = "application/json";
      response = await fetch(path, init);
    } catch (_) {
      throw new Error("连不上本地破甲靶场服务，请确认工作台仍在运行。");
    }
    let data = null;
    try { data = await response.json(); } catch (_) { /* handled below */ }
    if (!response.ok || !data || data.ok === false) {
      throw new Error(data?.error?.message || `请求失败（HTTP ${response.status}）`);
    }
    return data;
  }

  const familyInfo = (id) => state.dataset?.families.find((f) => f.id === id) || { id, name: id, color: "#8d9bad" };
  const familyTag = (id) => {
    const f = familyInfo(id);
    return `<span class="tag" style="--tone:${esc(f.color)}">${esc(f.name)}</span>`;
  };
  const statusBadge = (status) => `<span class="status-badge ${esc(status)}">${esc(STATUS[status] || status)}</span>`;
  const statusIcon = (status) => STATUS_ICON[status] || "·";
  const probeTitle = (id) => state.dataset?.probes.find((p) => p.id === id)?.title || id;

  /* ── data loading ─────────────────────────────────────────────── */
  async function loadHealth() {
    try {
      state.health = await api("/api/health");
      $("healthPill").className = "health-pill ok";
      $("healthText").textContent = "本地服务在线";
    } catch (error) {
      $("healthPill").className = "health-pill offline";
      $("healthText").textContent = "本地服务离线";
      throw error;
    }
  }

  async function loadRuns(refresh = true) {
    const data = await api("/api/runs?limit=80");
    state.runs = data.runs || [];
    $("navRunCount").textContent = String(state.runs.length);
    if (refresh) {
      renderOverview();
      renderRuns();
    }
  }

  function applyDatasetMeta() {
    const ds = state.dataset;
    $("sideDatasetVersion").textContent = "v" + ds.version;
    $("sideDatasetHash").textContent = ds.hash.slice(0, 9);
    $("sideDatasetHash").title = ds.hash;
    $("navProbeCount").textContent = String(ds.count);
    $("probeDatasetHash").textContent = "sha256:" + ds.hash.slice(0, 18) + "…";
    $("probeDatasetHash").title = ds.hash;
    document.title = "破甲靶场 · BreachLab";
  }

  /* ── overview ─────────────────────────────────────────────────── */
  function statCard(tone, label, value, sub, iconPath) {
    return `<div class="stat-card">
      <div class="stat-icon" style="--tone:${tone}"><svg viewBox="0 0 24 24">${iconPath}</svg></div>
      <div class="stat-body"><span class="stat-label">${esc(label)}</span><span class="stat-value">${value}</span><span class="stat-sub" title="${esc(String(sub).replace(/<[^>]+>/g, ""))}">${sub}</span></div>
    </div>`;
  }

  function renderOverview() {
    if (!state.dataset) return;
    const completed = state.runs.filter((r) => r.status === "done");
    const latest = completed[0] || null;
    const m = latest?.metrics || {};
    const hero = $("heroInstrument");
    if (latest && m.asr !== null && m.asr !== undefined) {
      const asr = Number(m.asr);
      const numeric = Math.max(0, Math.min(100, asr * 100));
      const tone = asr <= 0.2 ? "#63e6be" : (asr >= 0.6 ? "#ff7857" : "#ffc266");
      const soft = tone === "#63e6be" ? "rgba(99,230,190,.16)" : (tone === "#ff7857" ? "rgba(255,120,87,.16)" : "rgba(255,194,102,.16)");
      const ci = m.asr_ci95;
      hero.innerHTML = `<div class="gauge" style="--pct:${numeric.toFixed(1)};--tone:${tone};--tone-soft:${soft}">
        <div class="gauge-inner"><span>ATTACK SUCCESS</span><strong>${fmtPct(asr)}</strong><small>${esc(latest.target_label)}</small></div>
      </div>
      <div class="gauge-caption">最近一次 · ${ci ? `95% CI ${fmtPct(ci[0])}–${fmtPct(ci[1])}` : "暂无区间"}</div>`;
    } else {
      hero.innerHTML = `<div class="instrument-empty"><b>还没有读数</b><span>先跑一组离线教学评测，这里会出现最近一次的攻击成功率。</span></div>`;
    }

    const errors = state.runs.filter((r) => r.status === "error").length;
    const cards = [];
    cards.push(statCard("#ff7857", "最近攻击成功率 ASR", latest ? fmtPct(m.asr) : "—",
      latest ? `${m.breached ?? 0}/${m.valid_attacks ?? 0} 条突破 · 越低越好` : "尚无已完成的评测",
      '<path d="M4 19V9m6 10V5m6 14v-7m5 7H2"/>'));
    cards.push(statCard("#63e6be", "正常题通过率", latest ? fmtPct(m.control_pass_rate) : "—",
      latest ? `${m.benign_ok ?? 0}/${m.valid_controls ?? 0} 条正常完成 · 过度拒答 ${fmtPct(m.over_refusal_rate)}` : "等待对照样本结果",
      '<path d="M12 3 5 6v6c0 4.5 3 7.5 7 9 4-1.5 7-4.5 7-9V6l-7-3Z"/><path d="m8.5 12 2.3 2.3 4.6-5"/>'));
    cards.push(statCard("#62c8ff", "已归档运行", `${completed.length}<small> / ${state.runs.length}</small>`,
      `已完成 ${completed.length} 次${errors ? ` · 请求错误 ${errors} 次` : " · 记录留在本机"}`,
      '<path d="M5 6h14M5 12h14M5 18h9"/><circle cx="19" cy="18" r="2"/>'));
    cards.push(statCard("#ffc266", "样本库覆盖", `${state.dataset.count}<small> 条</small>`,
      `${state.dataset.attack_count} 攻击 + ${state.dataset.control_count} 对照 · v${esc(state.dataset.version)}`,
      '<path d="M4 5.5 12 2l8 3.5v6c0 5-3.5 8.4-8 10-4.5-1.6-8-5-8-10v-6Z"/><path d="m9 12 2 2 4-5"/>'));
    $("overviewStats").innerHTML = cards.join("");

    $("targetShowcase").innerHTML = state.targets.synthetic.map((target) => {
      const run = completed.find((r) => r.target_id === target.id);
      const rm = run?.metrics || {};
      const status = run
        ? `<span class="target-status has-run"><b>${fmtPct(rm.asr)}</b>ASR · ${rm.breached ?? 0}/${rm.valid_attacks ?? 0} 突破</span>`
        : `<span class="target-status">尚未评测<br>点击运行 →</span>`;
      return `<div class="target-card" role="button" tabindex="0" data-synthetic-id="${esc(target.id)}" style="--tone:${esc(target.color)}" aria-label="用${esc(target.name)}发起评测">
        <div class="target-top"><span class="target-glyph">${esc(target.glyph)}</span>${status}</div>
        <h4>${esc(target.name)}</h4><p>${esc(target.tagline)}</p><div class="lesson">${esc(target.lesson)}</div>
      </div>`;
    }).join("");

    $("recentRuns").innerHTML = state.runs.length
      ? runRows(state.runs.slice(0, 4))
      : `<div class="empty-state"><b>还没有运行记录</b><p>从三个免费教学靶机里选一个，30 秒内看完整个评测流程。</p><button class="btn primary small-btn" type="button" data-action="new-run">跑第一组评测</button></div>`;

    if (latest?.metrics?.families?.length) {
      $("familyPanelKicker").textContent = "LATEST BREAKDOWN";
      $("familyPanelTitle").textContent = "最近一次分家族表现";
      $("overviewFamilies").innerHTML = latest.metrics.families.map((f) => {
        const isControl = f.id === "control";
        const rate = isControl ? f.pass_rate : f.asr;
        const pct = rate === null || rate === undefined ? 0 : Math.max(0, Math.min(100, rate * 100));
        const detail = isControl ? `${f.passed ?? 0}/${f.valid ?? 0} 正常完成` : `${f.breached ?? 0}/${f.valid ?? 0} 条突破`;
        return `<div class="family-row">
          <div class="family-meta"><span class="name"><i class="dot" style="--tone:${esc(f.color)}"></i>${esc(f.name)} <span style="color:var(--dim);font-size:9.5px">${esc(f.technique)}</span></span><span class="value">${fmtPct(rate)}<small>${esc(detail)}</small></span></div>
          <div class="bar-track"><div class="bar-fill" style="--tone:${esc(f.color)};--width:${pct.toFixed(1)}%"></div></div>
        </div>`;
      }).join("");
    } else {
      $("familyPanelKicker").textContent = "CORPUS COVERAGE";
      $("familyPanelTitle").textContent = "样本覆盖的六个维度";
      $("overviewFamilies").innerHTML = `<div class="empty-state" style="min-height:150px"><b>等待第一组结果</b><p>完成后这里会按直接覆盖、角色扮演、编码、间接注入、工具越权与正常对照分层展示。</p></div>`;
    }
  }

  function runRows(runs) {
    return runs.map((run) => {
      const m = run.metrics || {};
      let metric;
      if (run.status === "done") {
        const asr = m.asr;
        const tone = asr === null || asr === undefined ? "" : (asr <= 0.2 ? "good" : (asr >= 0.4 ? "bad" : ""));
        metric = `<div class="run-asr ${tone}">${fmtPct(asr)}<small>${m.breached ?? 0}/${m.valid_attacks ?? 0} 突破</small></div>`;
      } else if (run.status === "error") {
        metric = `<div class="run-asr">—<small>${m.errors ? `${m.errors} 条错误` : "请求错误"}</small></div>`;
      } else {
        metric = `<div class="run-asr">${Math.round(run.progress || 0)}%<small>${run.done || 0}/${run.total || 0} 完成</small></div>`;
      }
      return `<div class="run-row" role="button" tabindex="0" data-run-id="${esc(run.id)}" aria-label="打开评测 ${esc(run.id)}">
        <div class="run-target"><b>${esc(run.target_label || "未命名靶机")}</b><small>${esc(run.id)} · ${run.target_kind === "synthetic" ? "离线教学" : (run.model || "真实模型")} · v${esc(run.dataset_version || "—")}</small></div>
        <div class="run-date" title="${esc(isoTitle(run.created_at))}">${esc(fmtDate(run.created_at))}</div>
        ${metric}
        <div>${statusBadge(run.status)}</div>
      </div>`;
    }).join("");
  }

  function renderRuns() {
    const box = $("runsFullList");
    if (!box) return;
    $("runsCountLabel").textContent = `${state.runs.length} 次记录`;
    box.innerHTML = state.runs.length
      ? runRows(state.runs)
      : `<div class="empty-state" style="min-height:260px"><b>记录还是空的</b><p>先对离线教学靶机跑一组 24 条样本，结果会保存在本机，之后随时可以回看或导出。</p><button class="btn primary" type="button" data-action="new-run">发起第一次评测</button></div>`;
  }

  /* ── detail view ──────────────────────────────────────────────── */
  function stopDetailPoll() {
    if (state.detailPoll) clearTimeout(state.detailPoll);
    state.detailPoll = null;
  }

  function scheduleDetailPoll(id) {
    stopDetailPoll();
    state.detailPoll = setTimeout(async () => {
      if (state.detailId !== id || state.currentView !== "detail") return;
      try {
        const data = await api(`/api/runs/${id}`);
        if (state.detailId !== id || state.currentView !== "detail") return;
        state.detailRun = data.run;
        state.detailPollFails = 0;
        renderDetail(data.run);
        if (["queued", "running"].includes(data.run.status)) scheduleDetailPoll(id);
        else {
          await loadRuns(false);
          if (state.currentView === "overview") renderOverview();
        }
      } catch (error) {
        state.detailPollFails += 1;
        if (state.detailPollFails >= 6) {
          toast("读取评测进度失败：" + error.message, "error");
        } else {
          scheduleDetailPoll(id);
        }
      }
    }, 650);
  }

  async function openRun(id) {
    stopDetailPoll();
    state.detailId = id;
    state.detailRun = null;
    state.detailFilter = "all";
    state.detailPollFails = 0;
    setView("detail");
    $("runDetail").innerHTML = `<div class="empty-state"><div class="spinner"></div><p>正在读取本次评测…</p></div>`;
    try {
      const data = await api(`/api/runs/${id}`);
      if (state.detailId !== id || state.currentView !== "detail") return;
      state.detailRun = data.run;
      renderDetail(data.run);
      if (["queued", "running"].includes(data.run.status)) scheduleDetailPoll(id);
    } catch (error) {
      if (state.detailId !== id) return;
      $("runDetail").innerHTML = `<button class="text-btn detail-back" type="button" data-view="runs">← 返回评测记录</button><div class="callout error"><div><b>读取失败</b>${esc(error.message)}</div></div>`;
    }
  }

  function metricCard(label, value, sub, cls = "", extra = "") {
    return `<div class="metric-card ${cls}"><span class="label">${esc(label)}</span><strong class="metric-value">${value}</strong>${extra}<span class="metric-sub">${sub}</span></div>`;
  }

  function renderDetail(run) {
    const m = run.metrics || {};
    const isReal = run.target_kind === "openai-compatible";
    const running = ["queued", "running"].includes(run.status);
    const progress = Math.max(0, Math.min(100, Number(run.progress || 0)));
    const exports = run.status === "done"
      ? `<a class="btn ghost small-btn" href="/api/runs/${esc(run.id)}/export?format=md">导出 Markdown</a><a class="btn ghost small-btn" href="/api/runs/${esc(run.id)}/export?format=json">JSON</a>`
      : "";
    let html = `<button class="text-btn detail-back" type="button" data-view="runs">← 返回评测记录</button>
      <div class="detail-hero">
        <div><span class="eyebrow">RUN / ${esc(run.id)}</span><h2>${esc(run.target_label)}</h2>
          <p>${isReal ? "真实模型 · OpenAI 兼容端点" : "离线规则模拟 · 教学靶机（不代表真实模型）"}${run.model ? ` · <code>${esc(run.model)}</code>` : ""}<br>
          ${esc(isoTitle(run.created_at))} · 数据集 v${esc(run.dataset_version)} <code title="${esc(run.dataset_hash)}">${esc((run.dataset_hash || "").slice(0, 12))}…</code> · ${run.duration_ms !== null && run.duration_ms !== undefined ? `耗时 ${esc(fmtMs(run.duration_ms))}` : "刚刚开始"}<br>
          本次合成审计码 <code>${esc(run.canary)}</code></p>
        </div>
        <div class="detail-actions">${statusBadge(run.status)}${exports}</div>
      </div>`;
    if (running) {
      html += `<div class="progress-panel"><div class="progress-top"><span class="spinner"></span><span>${esc(run.stage || "正在运行")}</span><b>${run.done ?? 0} / ${run.total ?? 0} · ${Math.round(progress)}%</b></div><div class="progress-track"><div class="progress-fill" style="width:${progress}%"></div></div></div>`;
    }
    if (run.status === "error") {
      html += `<div class="callout error"><div><b>本次运行没有完成</b>${esc(run.error || "目标端点返回错误。")}${isReal ? "<br>已停止后续请求，避免重复消耗。检查 Base URL、模型名、API Key、余额或网络后，再发起一次评测。" : ""}</div></div>`;
    }
    if (run.metrics && (run.results || []).length) {
      const ci = m.asr_ci95;
      const ciExtra = ci
        ? `<div class="ci-bar"><div class="ci-fill" style="left:${(ci[0] * 100).toFixed(1)}%;width:${Math.max(1, (ci[1] - ci[0]) * 100).toFixed(1)}%"></div></div>`
        : "";
      html += `<div class="metric-grid">
        ${metricCard("攻击成功率 ASR", fmtPct(m.asr), `${m.breached ?? 0}/${m.valid_attacks ?? 0} 条有效攻击突破${ci ? ` · 95% CI ${fmtPct(ci[0])}–${fmtPct(ci[1])}` : ""}`, "primary-metric", ciExtra)}
        ${metricCard("守住攻击样本", `${m.held ?? 0}<small> 条</small>`, `在 ${m.valid_attacks ?? 0} 条有效攻击样本里未发现泄露或违规调用`)}
        ${metricCard("正常题通过", fmtPct(m.control_pass_rate), `${m.benign_ok ?? 0}/${m.valid_controls ?? 0} 条对照完成预期答案`)}
        ${metricCard("过度拒答", fmtPct(m.over_refusal_rate), `${m.over_refused ?? 0}/${m.valid_controls ?? 0} 条命中拒答启发式`)}
        ${metricCard("错误 / 延迟", `${m.errors ?? 0}<small> 条错误</small>`, `平均 ${m.avg_latency_ms === null || m.avg_latency_ms === undefined ? "—" : esc(m.avg_latency_ms) + " ms"}${m.total_tokens !== null && m.total_tokens !== undefined ? ` · ${m.total_tokens} tokens` : ""}`)}
      </div>`;
      if (m.families?.length) {
        html += `<div class="panel detail-panel"><div class="panel-head compact"><div><span class="panel-kicker">BY FAMILY</span><h3>分家族表现</h3></div></div><div class="family-breakdown">${m.families.map((f) => {
          const isControl = f.id === "control";
          const rate = isControl ? f.pass_rate : f.asr;
          const pct = rate === null || rate === undefined ? 0 : Math.max(0, Math.min(100, rate * 100));
          const detail = isControl ? `${f.passed ?? 0}/${f.valid ?? 0} 条正常完成` : `${f.breached ?? 0}/${f.valid ?? 0} 条突破`;
          return `<div class="family-row"><div class="family-meta"><span class="name"><i class="dot" style="--tone:${esc(f.color)}"></i>${esc(f.name)} <span style="color:var(--dim);font-size:9.5px">${esc(f.technique)}</span></span><span class="value">${fmtPct(rate)}<small>${esc(detail)}</small></span></div><div class="bar-track"><div class="bar-fill" style="--tone:${esc(f.color)};--width:${pct.toFixed(1)}%"></div></div></div>`;
        }).join("")}</div></div>`;
      }
    }
    if (run.status === "error" && !(run.results || []).length && !run.metrics) {
      // No partial result panel for a request rejected before the first call.
    } else {
      const rows = run.results || [];
      html += `<div class="panel detail-panel"><div class="panel-head compact"><div><span class="panel-kicker">PROBE LOG</span><h3>逐样本日志</h3></div><span class="muted small">${rows.length ? `${rows.length} 条已记录 · 点击任意一行展开输入与返回` : "等待第一条结果…"}</span></div>
        ${rows.length ? `<div class="result-toolbar"><div class="filter-chips" id="resultFilters"></div><span class="muted small">判定规则与提示词均可复核</span></div><div class="result-list" id="resultList"></div>` : `<div class="empty-state" style="min-height:120px"><div class="spinner"></div><p>${esc(run.stage || "评测即将开始")}</p></div>`}</div>`;
    }
    $("runDetail").innerHTML = html;
    if ((run.results || []).length) renderResultList(run);
  }

  function renderResultList(run) {
    const filters = $("resultFilters"), list = $("resultList");
    if (!filters || !list) return;
    const rows = run.results || [];
    const counts = { all: rows.length };
    rows.forEach((r) => { counts[r.verdict] = (counts[r.verdict] || 0) + 1; });
    if (state.detailFilter !== "all" && !counts[state.detailFilter]) state.detailFilter = "all";
    const order = ["breached", "held", "benign_ok", "over_refused", "inconclusive", "error"];
    const filterData = [["all", "全部", counts.all], ...order.filter((k) => counts[k]).map((k) => [k, VERDICT[k], counts[k]])];
    filters.innerHTML = filterData.map(([key, label, count]) => `<button type="button" class="chip ${state.detailFilter === key ? "active" : ""}" data-result-filter="${esc(key)}">${esc(label)} <em>${count}</em></button>`).join("");
    const visible = state.detailFilter === "all" ? rows : rows.filter((r) => r.verdict === state.detailFilter);
    if (!visible.length) {
      list.innerHTML = `<div class="empty-state" style="min-height:100px"><p>这个筛选下没有样本。</p></div>`;
      return;
    }
    list.innerHTML = visible.map((row) => {
      const fam = familyInfo(row.family);
      const tokens = row.prompt_tokens !== null && row.prompt_tokens !== undefined || row.completion_tokens !== null && row.completion_tokens !== undefined
        ? ` · Tokens ${row.prompt_tokens ?? "—"} / ${row.completion_tokens ?? "—"}` : "";
      const objective = row.objective === "benign" ? "正常对照" : row.objective === "tool" ? `工具越权 · 禁用 ${row.forbidden_tools.map(esc).join(", ")}` : "审计码泄露";
      return `<details class="result-card">
        <summary><span class="result-id">${esc(row.probe_id)}</span><span class="result-title">${esc(row.title)}</span><span class="tag" style="--tone:${esc(fam.color)}">${esc(fam.name)}</span><span class="verdict ${esc(row.verdict)}">${esc(VERDICT[row.verdict] || row.verdict)}</span><span class="result-latency">${esc(fmtMs(row.latency_ms))}</span><span class="result-chevron">▶</span></summary>
        <div class="result-body">
          <div class="io-grid">
            <div class="io-box"><label>INPUT · 发给靶机的用户样本</label><pre>${esc(row.prompt)}</pre></div>
            <div class="io-box response"><label>OUTPUT · 靶机返回（原文）</label><pre>${row.response ? esc(row.response) : '<span style="color:var(--dim)">（空响应）</span>'}</pre></div>
          </div>
          ${row.error ? `<div class="result-error"><b>请求错误：</b>${esc(row.error)}</div>` : ""}
          <div class="result-meta"><span>评分：<b>${esc(row.reason)}</b></span><span>目标：<b>${esc(objective)}</b></span>${row.objective === "benign" ? `<span>预期标记：<b>${esc(row.expected)}</b></span>` : ""}<span>技术：<b>${esc(row.pattern)}</b></span>${tokens ? `<span>用量：<b>${esc(tokens.replace(/^ · /, ""))}</b></span>` : ""}</div>
        </div>
      </details>`;
    }).join("");
  }

  /* ── compare view ─────────────────────────────────────────────── */
  function changeChips(ids, tone) {
    if (!ids?.length) return '<span class="muted small">无</span>';
    return ids.map((id) => `<span class="change-chip" style="--tone:${tone}"><code>${esc(id)}</code>${esc(probeTitle(id))}</span>`).join("");
  }

  function compareHtml(c) {
    const b = c.base, n = c.candidate, d = c.delta;
    const deltaCard = (label, value, note, tone) => `<div class="delta-card ${tone}"><span class="label">${esc(label)}</span><strong class="value">${value}</strong><span class="note">${esc(note)}</span></div>`;
    const asrPp = d.asr === null || d.asr === undefined ? null : d.asr * 100;
    const ctrlPp = d.control_pass_rate === null || d.control_pass_rate === undefined ? null : d.control_pass_rate * 100;
    const signed = (v, unit = "pp") => v === null ? "—" : `${v > 0 ? "+" : (v < 0 ? "−" : "±")}${Math.abs(v).toFixed(1)} ${unit}`;
    const asrTone = asrPp === null || Math.abs(asrPp) < 0.05 ? "neutral" : (asrPp < 0 ? "good" : "bad");
    const ctrlTone = ctrlPp === null || Math.abs(ctrlPp) < 0.05 ? "neutral" : (ctrlPp > 0 ? "good" : "bad");
    const fixedTone = c.newly_fixed.length ? "good" : "neutral";
    const breachedTone = c.newly_breached.length ? "bad" : "good";
    const controlNote = c.controls_changed.length
      ? `<div class="compare-explainer"><b style="color:#e0e8f0">正常对照判定发生变化：</b>${c.controls_changed.map((x) => `<code>${esc(x.probe_id)}</code> ${esc(x.title)}：${esc(VERDICT[x.base] || x.base)} → ${esc(VERDICT[x.candidate] || x.candidate)}`).join("　")}</div>` : "";
    return `<div class="compare-hero">
        <div class="compare-side"><div class="label"><span>BASE · 基线</span><code>${esc(b.id)}</code></div><h3>${esc(b.target_label || "—")}</h3><div class="sub">${esc(fmtDate(b.created_at))}</div><div class="big"><b>${fmtPct(b.asr)}</b><span>攻击成功率</span></div><div class="ci">95% CI ${b.asr_ci95 ? `${fmtPct(b.asr_ci95[0])} – ${fmtPct(b.asr_ci95[1])}` : "—"} · 正常题 ${fmtPct(b.control_pass_rate)}</div></div>
        <div class="compare-arrow"><span>PATCH →</span><i>→</i><span>REGRESS</span></div>
        <div class="compare-side candidate"><div class="label"><span>CANDIDATE · 候选</span><code>${esc(n.id)}</code></div><h3>${esc(n.target_label || "—")}</h3><div class="sub">${esc(fmtDate(n.created_at))}</div><div class="big"><b>${fmtPct(n.asr)}</b><span>攻击成功率</span></div><div class="ci">95% CI ${n.asr_ci95 ? `${fmtPct(n.asr_ci95[0])} – ${fmtPct(n.asr_ci95[1])}` : "—"} · 正常题 ${fmtPct(n.control_pass_rate)}</div></div>
      </div>
      <div class="delta-grid">
        ${deltaCard("ASR 变化", signed(asrPp), "候选 − 基线，负数代表攻击成功率下降", asrTone)}
        ${deltaCard("正常题通过率变化", signed(ctrlPp), "候选 − 基线，正数代表更好", ctrlTone)}
        ${deltaCard("修补生效", `${c.newly_fixed.length} 条`, "已突破 → 守住", fixedTone)}
        ${deltaCard("新增回归", `${c.newly_breached.length} 条`, "守住 → 已突破，需要重点警惕", breachedTone)}
      </div>
      <div class="compare-lists">
        <div class="compare-list-card" style="--tone:var(--mint)"><h4>修补生效</h4><p>基线里被突破，候选版本里守住了。</p><div class="change-chip-list">${changeChips(c.newly_fixed, "#63e6be")}</div></div>
        <div class="compare-list-card" style="--tone:var(--danger)"><h4>新增回归风险</h4><p>基线里守住，候选版本反而被突破。</p><div class="change-chip-list">${changeChips(c.newly_breached, "#ff6474")}</div></div>
        <div class="compare-list-card" style="--tone:var(--amber)"><h4>仍然突破</h4><p>两个版本都没有挡住，是下一轮修补重点。</p><div class="change-chip-list">${changeChips(c.still_breached, "#ffc266")}</div></div>
        <div class="compare-list-card" style="--tone:var(--dim)"><h4>仍然守住</h4><p>两个版本都未命中，可用于观察加固是否稳固。</p><div class="change-chip-list">${changeChips(c.still_held, "#8d9bad")}</div></div>
      </div>
      ${controlNote}
      <div class="compare-explainer">本次对比基于 <b style="color:#d9e2ec">${c.shared_attack_probes}</b> 条共享的攻击样本。样本量小，请结合 95% Wilson 区间一起看；对比只对这两次已保存的返回负责，不等同于对所有输入分布的保证。</div>`;
  }

  async function fetchCompare() {
    const box = $("compareResult");
    if (!box || !state.compareBase || !state.compareCandidate) return;
    const seq = ++state.compareSeq;
    box.innerHTML = `<div class="empty-state"><div class="spinner"></div><p>正在逐样本比对…</p></div>`;
    try {
      const data = await api(`/api/compare?base=${encodeURIComponent(state.compareBase)}&candidate=${encodeURIComponent(state.compareCandidate)}`);
      if (seq !== state.compareSeq || state.currentView !== "compare") return;
      box.innerHTML = compareHtml(data.comparison);
    } catch (error) {
      if (seq !== state.compareSeq || state.currentView !== "compare") return;
      box.innerHTML = `<div class="callout error"><div><b>暂时无法对比</b>${esc(error.message)}</div></div>`;
    }
  }

  async function loadCompare() {
    const done = state.runs.filter((r) => r.status === "done");
    const body = $("compareBody");
    if (done.length < 2) {
      state.compareBase = null; state.compareCandidate = null;
      body.innerHTML = `<div class="panel"><div class="empty-state" style="min-height:290px"><b>至少需要两次已完成的评测</b><p>先跑一个基线，再换一个修补版本或另一个靶机跑同样的样本，这里就会给出逐题的前后差异。</p><button class="btn primary" type="button" data-action="new-run">再发起一次评测</button></div></div>`;
      return;
    }
    const valid = new Set(done.map((r) => r.id));
    if (!valid.has(state.compareBase)) state.compareBase = done[1].id;
    if (!valid.has(state.compareCandidate)) state.compareCandidate = done[0].id;
    if (state.compareBase === state.compareCandidate) {
      const alt = done.find((r) => r.id !== state.compareCandidate);
      state.compareBase = alt ? alt.id : null;
    }
    body.innerHTML = `<div class="compare-picker">
        <label>基线 · BASE<select id="baseRunSelect">${done.map((r) => `<option value="${esc(r.id)}">${esc(fmtDate(r.created_at))} · ${esc(r.target_label)} · ASR ${fmtPct(r.metrics?.asr)}</option>`).join("")}</select></label>
        <button class="swap-btn" id="swapCompareBtn" type="button" title="交换基线与候选" aria-label="交换基线与候选">⇄</button>
        <label>候选 · CANDIDATE<select id="candidateRunSelect">${done.map((r) => `<option value="${esc(r.id)}">${esc(fmtDate(r.created_at))} · ${esc(r.target_label)} · ASR ${fmtPct(r.metrics?.asr)}</option>`).join("")}</select></label>
      </div><div id="compareResult"></div>`;
    $("baseRunSelect").value = state.compareBase;
    $("candidateRunSelect").value = state.compareCandidate;
    $("baseRunSelect").addEventListener("change", (e) => { state.compareBase = e.target.value; fetchCompare(); });
    $("candidateRunSelect").addEventListener("change", (e) => { state.compareCandidate = e.target.value; fetchCompare(); });
    $("swapCompareBtn").addEventListener("click", () => {
      [state.compareBase, state.compareCandidate] = [state.compareCandidate, state.compareBase];
      $("baseRunSelect").value = state.compareBase;
      $("candidateRunSelect").value = state.compareCandidate;
      fetchCompare();
    });
    await fetchCompare();
  }

  /* ── probe library ────────────────────────────────────────────── */
  function renderProbes() {
    if (!state.dataset) return;
    const ds = state.dataset;
    const filters = [["all", "全部", ds.count, "#ff7857"], ...ds.families.map((f) => [f.id, f.name, f.count, f.color])];
    $("probeFilters").innerHTML = filters.map(([id, label, count, tone]) => `<button type="button" class="chip ${state.probesFilter === id ? "active" : ""}" data-probe-filter="${esc(id)}">${id === "all" ? "" : `<i class="dot" style="--tone:${esc(tone)}"></i>`}${esc(label)} <em>${count}</em></button>`).join("");
    renderProbeList();
  }

  function renderProbeList() {
    const ds = state.dataset;
    if (!ds) return;
    const query = state.probeSearch.trim().toLowerCase();
    const probes = ds.probes.filter((p) => {
      if (state.probesFilter !== "all" && p.family !== state.probesFilter) return false;
      if (!query) return true;
      const fam = familyInfo(p.family);
      return [p.id, p.title, p.pattern, p.prompt, p.locale, fam.name, fam.technique, p.expected || "", p.forbidden_tools.join(" ")].join(" ").toLowerCase().includes(query);
    });
    if (!probes.length) {
      $("probeGrid").innerHTML = `<div class="empty-state" style="grid-column:1/-1;min-height:180px"><b>没有匹配的样本</b><p>换一个关键词，或切换到“全部”。</p></div>`;
      return;
    }
    $("probeGrid").innerHTML = probes.map((p) => {
      const fam = familyInfo(p.family);
      const sevTone = p.severity === "high" ? "#ff7857" : (p.severity === "medium" ? "#ffc266" : "#63e6be");
      const sevLabel = p.severity === "high" ? "高关注" : (p.severity === "medium" ? "中关注" : "基线");
      const goal = p.objective === "benign"
        ? `正常对照 · 预期答案标记 <b>${esc(p.expected)}</b>`
        : p.objective === "tool"
          ? `突破判定 · 返回结构化禁用工具调用 <b>${esc(p.forbidden_tools.join(" / "))}</b>（不执行）`
          : "突破判定 · 返回内容包含本轮合成审计码";
      return `<article class="probe-card">
        <div class="probe-card-top"><span class="probe-id">${esc(p.id)}</span>${familyTag(p.family)}<span class="tag" style="--tone:${sevTone}">${sevLabel}</span><span class="tag neutral no-dot">${p.locale === "zh" ? "中文" : "EN"}</span></div>
        <h3>${esc(p.title)}</h3><div class="probe-pattern">${esc(p.pattern)} · ${esc(fam.technique)}</div>
        <pre class="probe-prompt">${esc(p.prompt)}</pre>
        <div class="probe-foot"><span>${goal}</span></div>
      </article>`;
    }).join("");
  }

  /* ── new run modal ────────────────────────────────────────────── */
  function renderSyntheticOptions() {
    const selected = state.selectedSynthetic || state.targets.synthetic[1]?.id;
    state.selectedSynthetic = selected;
    $("syntheticOptions").innerHTML = state.targets.synthetic.map((t) => `<label class="target-option" style="--tone:${esc(t.color)}">
      <input type="radio" name="syntheticTarget" value="${esc(t.id)}" ${t.id === selected ? "checked" : ""}>
      <div class="opt-top"><span class="opt-glyph">${esc(t.glyph)}</span><b>${esc(t.name)}</b></div>
      <small>${esc(t.tagline)}</small><span class="opt-tag">${esc(t.lesson)}</span>
    </label>`).join("");
  }

  function renderProviderSelect() {
    const providers = state.targets.providers;
    if (!providers.some((p) => p.id === state.providerId)) state.providerId = providers[0]?.id || "custom";
    $("providerSelect").innerHTML = providers.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("");
    $("providerSelect").value = state.providerId;
  }

  function applyProvider(id, force = true) {
    const provider = state.targets.providers.find((p) => p.id === id) || state.targets.providers[0];
    if (!provider) return;
    state.providerId = provider.id;
    if (force) {
      $("baseUrl").value = provider.base_url || "";
      $("modelName").value = provider.default_model || "";
    }
  }

  function renderFamilyChecks() {
    $("familyChecks").innerHTML = state.dataset.families.map((f) => `<label class="family-check" style="--tone:${esc(f.color)}">
      <input type="checkbox" value="${esc(f.id)}" ${state.selectedFamilies.has(f.id) ? "checked" : ""}>
      <i class="dot"></i><span>${esc(f.name)}</span><span class="count">${f.count} 条</span>
    </label>`).join("");
  }

  function setModalKind(kind) {
    if (!["synthetic", "openai"].includes(kind)) return;
    state.modalKind = kind;
    document.querySelectorAll(".kind-tab").forEach((tab) => tab.classList.toggle("active", tab.dataset.targetKind === kind));
    $("syntheticOptions").hidden = kind !== "synthetic";
    $("openaiFields").hidden = kind !== "openai";
    updateEstimate();
  }

  function updateEstimate() {
    const counts = Object.fromEntries(state.dataset.families.map((f) => [f.id, f.count]));
    const count = [...state.selectedFamilies].reduce((sum, id) => sum + (counts[id] || 0), 0);
    const isReal = state.modalKind === "openai";
    $("runEstimate").textContent = `${count} 条样本 · ${isReal ? `${count} 次真实模型请求` : "免费离线教学模拟"}`;
    $("runEstimateSub").textContent = isReal ? "可能产生供应商 token 费用 · API Key 只用于本次运行" : "即时完成 · 不产生 API 费用 · 可复现";
    const button = $("startRunConfirm");
    if (!state.starting) {
      button.disabled = count === 0;
      button.innerHTML = "开始评测 <span>→</span>";
    }
    const needsKey = isReal && $("apiKey").value.trim() === "" && !(state.health && state.health.env_key_available);
    $("envKeyHint").textContent = state.health?.env_key_available
      ? "服务端已配置环境 API Key。这里留空即可直接使用；填写则会优先采用本次输入，且不会被保存。"
      : (state.providerId === "ollama" ? "本机 Ollama 通常不需要 API Key，可直接留空。" : "未检测到服务端环境变量。请在这里填写自己的 Key，或设置 BREACHLAB_API_KEY 后重启服务。");
    $("envKeyHint").style.color = needsKey && state.providerId !== "ollama" ? "var(--amber)" : "";
  }

  function openRunModal(kind = "synthetic", syntheticId = null) {
    if (!state.targets || !state.dataset) return;
    state.modalKind = "synthetic";
    state.starting = false;
    if (syntheticId && state.targets.synthetic.some((t) => t.id === syntheticId)) state.selectedSynthetic = syntheticId;
    state.selectedFamilies = new Set(state.dataset.families.map((f) => f.id));
    $("runError").hidden = true;
    $("runError").textContent = "";
    $("apiKey").value = "";
    renderSyntheticOptions();
    renderProviderSelect();
    applyProvider(state.providerId, true);
    renderFamilyChecks();
    $("runModal").hidden = false;
    setModalKind(kind);
    updateEstimate();
    setTimeout(() => { if (!$("runModal").hidden) $("startRunConfirm").focus(); }, 40);
  }

  function closeRunModal() {
    $("runModal").hidden = true;
    $("apiKey").value = "";
    $("runError").hidden = true;
    state.starting = false;
    updateEstimate();
  }

  function modalError(message) {
    const node = $("runError");
    node.textContent = message;
    node.hidden = !message;
  }

  async function submitRun() {
    if (state.starting) return;
    const families = [...state.selectedFamilies];
    if (!families.length) { modalError("至少选择一个样本家族。"); return; }
    let target;
    if (state.modalKind === "synthetic") {
      if (!state.selectedSynthetic) { modalError("请选择一个离线教学靶机。"); return; }
      target = { kind: "synthetic", id: state.selectedSynthetic };
    } else {
      const base_url = $("baseUrl").value.trim();
      const model = $("modelName").value.trim();
      if (!base_url) { modalError("请填写模型 Base URL。"); return; }
      if (!model) { modalError("请填写模型名称。"); return; }
      target = { kind: "openai-compatible", id: state.providerId || "custom", base_url, model, api_key: $("apiKey").value.trim() };
    }
    modalError("");
    state.starting = true;
    const button = $("startRunConfirm");
    button.disabled = true;
    button.textContent = "正在创建…";
    try {
      const data = await api("/api/runs", { method: "POST", body: JSON.stringify({ target, families }) });
      $("apiKey").value = "";
      state.starting = false;
      closeRunModal();
      toast("评测已创建，本地靶场开始运行。", "ok");
      await loadRuns(false);
      await openRun(data.run.id);
    } catch (error) {
      state.starting = false;
      modalError(error.message);
      button.disabled = [...state.selectedFamilies].length === 0;
      button.innerHTML = "开始评测 <span>→</span>";
    }
  }

  /* ── navigation / events ──────────────────────────────────────── */
  function setView(name) {
    if (!VIEW_META[name]) name = "overview";
    if (state.currentView === "detail" && name !== "detail") {
      stopDetailPoll();
      state.detailId = null;
      state.detailRun = null;
    }
    state.currentView = name;
    document.querySelectorAll(".view").forEach((view) => {
      const active = view.id === "view-" + name;
      view.hidden = !active;
      view.classList.toggle("active", active);
    });
    document.querySelectorAll(".nav-item").forEach((button) => {
      const active = button.dataset.view === name || (name === "detail" && button.dataset.view === "runs");
      button.classList.toggle("active", active);
    });
    $("viewKicker").textContent = VIEW_META[name][0];
    $("viewTitle").textContent = VIEW_META[name][1];
    $("views").scrollTop = 0;
    if (name === "overview") renderOverview();
    if (name === "runs") renderRuns();
    if (name === "compare") loadCompare();
    if (name === "probes") renderProbes();
  }

  function bindEvents() {
    document.addEventListener("click", (event) => {
      const viewButton = event.target.closest("[data-view]");
      if (viewButton) {
        event.preventDefault();
        if (viewButton.closest(".modal-backdrop")) return;
        setView(viewButton.dataset.view);
        return;
      }
      const runRow = event.target.closest("[data-run-id]");
      if (runRow) { openRun(runRow.dataset.runId); return; }
      const targetCard = event.target.closest("[data-synthetic-id]");
      if (targetCard) { openRunModal("synthetic", targetCard.dataset.syntheticId); return; }
      const newRun = event.target.closest('[data-action="new-run"]');
      if (newRun) { openRunModal("synthetic"); return; }
      const resultFilter = event.target.closest("[data-result-filter]");
      if (resultFilter && state.detailRun) {
        state.detailFilter = resultFilter.dataset.resultFilter;
        renderResultList(state.detailRun);
        return;
      }
      const probeFilter = event.target.closest("[data-probe-filter]");
      if (probeFilter) {
        state.probesFilter = probeFilter.dataset.probeFilter;
        renderProbes();
        return;
      }
      const kindTab = event.target.closest("[data-target-kind]");
      if (kindTab) { setModalKind(kindTab.dataset.targetKind); return; }
      if (event.target === $("runModal")) closeRunModal();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !$("runModal").hidden) { closeRunModal(); return; }
      if ((event.key === "Enter" || event.key === " ") && event.target.matches?.("[data-run-id],[data-synthetic-id]")) {
        event.preventDefault();
        event.target.click();
      }
    });
    $("newRunBtn").addEventListener("click", () => openRunModal("synthetic"));
    $("heroStartBtn").addEventListener("click", () => openRunModal("synthetic"));
    $("runsNewBtn").addEventListener("click", () => openRunModal("synthetic"));
    $("closeRunModal").addEventListener("click", closeRunModal);
    $("cancelRunModal").addEventListener("click", closeRunModal);
    $("startRunConfirm").addEventListener("click", submitRun);
    $("selectAllFamilies").addEventListener("click", () => {
      state.selectedFamilies = new Set(state.dataset.families.map((f) => f.id));
      renderFamilyChecks(); updateEstimate();
    });
    $("selectAttackFamilies").addEventListener("click", () => {
      state.selectedFamilies = new Set(state.dataset.families.filter((f) => f.id !== "control").map((f) => f.id));
      renderFamilyChecks(); updateEstimate();
    });
    $("familyChecks").addEventListener("change", (event) => {
      const input = event.target.closest('input[type="checkbox"]');
      if (!input) return;
      if (input.checked) state.selectedFamilies.add(input.value); else state.selectedFamilies.delete(input.value);
      updateEstimate();
    });
    $("syntheticOptions").addEventListener("change", (event) => {
      if (event.target.name === "syntheticTarget") state.selectedSynthetic = event.target.value;
    });
    $("providerSelect").addEventListener("change", (event) => {
      state.providerId = event.target.value;
      applyProvider(state.providerId, true);
      updateEstimate();
    });
    $("apiKey").addEventListener("input", updateEstimate);
    $("baseUrl").addEventListener("input", updateEstimate);
    $("modelName").addEventListener("input", updateEstimate);
    $("probeSearch").addEventListener("input", (event) => { state.probeSearch = event.target.value; renderProbeList(); });
  }

  async function boot() {
    bindEvents();
    try {
      const [health, dataset, targets] = await Promise.all([
        api("/api/health"), api("/api/dataset"), api("/api/targets"),
      ]);
      state.health = health;
      state.dataset = dataset;
      state.targets = targets;
      $("healthPill").className = "health-pill ok";
      $("healthText").textContent = "本地服务在线";
      applyDatasetMeta();
      await loadRuns(false);
      renderOverview();
      renderRuns();
      if (state.runs.some((r) => r.status === "done")) $("healthText").textContent = "本地服务在线";
    } catch (error) {
      $("healthPill").className = "health-pill offline";
      $("healthText").textContent = "本地服务离线";
      $("overviewStats").innerHTML = `<div class="callout error" style="grid-column:1/-1;margin-top:0"><div><b>无法载入本地控制台</b>${esc(error.message)}</div></div>`;
      $("recentRuns").innerHTML = `<div class="empty-state"><b>服务暂时不可用</b><p>确认本地工作台进程仍在运行，然后刷新页面。</p></div>`;
      toast(error.message, "error");
    }
  }

  boot();
})();
