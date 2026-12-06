const DEFAULT_CONFIG = {
  localName: "Host",
  role: "host",
  localVip: "10.66.0.1",
  customVip: false,
  listenPort: 0,
  gameId: "war3_124e",
  bridgeMode: "auto",
  mtuMode: "auto",
  dryRun: false,
  genericAllPorts: true,
  genericPortsSpec: "6112, 7777, 2302-2400",
};

const GAME_MONOGRAMS = {
  war3_124e: "W3",
  cs16_p47: "CS",
  ron_tp: "RoN",
  open_world: "OW",
  generic_lan: "ALL",
};

const GAME_SHORT_NAMES = {
  war3_124e: "魔兽争霸 3",
  cs16_p47: "CS 1.6 (p47)",
  ron_tp: "国家的崛起",
  open_world: "开放世界 / 专服",
  generic_lan: "通用局域网",
};

const ROUTE_META = {
  direct: { label: "直连 P2P", cls: "badge-ok" },
  punched: { label: "SPI 打洞直连", cls: "badge-accent" },
  relayed: { label: "同房中继", cls: "badge-warn" },
  unreachable: { label: "已熔断休眠", cls: "badge-danger" },
  unknown: { label: "握手中", cls: "badge-neutral" },
};

const VIEW_TITLES = {
  lobby: "联机大厅",
  lab: "前置体检与连通测试",
  games: "游戏与通用规则库",
  network: "网络与冲突诊断",
  logs: "实时运行日志",
};

const state = {
  activeView: "lobby",
  config: loadConfig(),
  status: null,
  counters: {},
  testServer: null,
  games: [],
  logs: [],
  peerPings: {},
  preflight: null,
  levelFilter: "ALL",
  search: "",
  busyEngine: false,
  busyTestSrv: false,
  drawerOpen: false,
  syncedInitialRoom: false,
  lastSampleAt: 0,
  lastTxBytes: 0,
  lastRxBytes: 0,
  txHistory: new Array(30).fill(0),
  rxHistory: new Array(30).fill(0),
  es: null,
};

const $ = (id) => document.getElementById(id);

function detectMacOS() {
  const ua = navigator.userAgent || "";
  const plat = navigator.platform || "";
  return /Mac/i.test(plat) || /Macintosh|Mac OS X/i.test(ua);
}

const onMac = detectMacOS();

function realNicName() {
  return onMac ? "utun" : "WinTun";
}

function dryRunStandbyHint() {
  return onMac
    ? "演练模式 (内存 MockNIC，无需 root / utun)"
    : "演练模式 (内存模拟网卡，无需 WinTun)";
}

function applyPlatformCopy() {
  if (!onMac) return;
  const nonAdmin = $("nonAdminNoticeText");
  if (nonAdmin) {
    nonAdmin.innerHTML = "当前未以 root 运行：如未以 root 启动或暂不创建 utun，可先开启<strong>无驱动演练模式（Dry-Run）</strong>测试界面与信令。";
  }
  const dryDesc = $("dryRunToggleDesc");
  if (dryDesc) {
    dryDesc.textContent = "使用内存 MockNIC 模拟虚网，无需 root，也不创建 utun";
  }
  const bcast = $("adapterPanelDesc");
  if (bcast) {
    bcast.textContent = "macOS 上 255.255.255.255 有限广播是尽力路由进 utun，不等价于 WinTun 接口 Metric";
  }
  const vipLabel = $("chkTestSrvVIP") && $("chkTestSrvVIP").closest("label");
  if (vipLabel) {
    vipLabel.title = "联机启动后同时监听虚网 10.66.x.x，可直接测虚网隧道与 utun";
  }
  const nicBadge = $("diagNicBadge");
  if (nicBadge) nicBadge.textContent = "utun";
}

function loadConfig() {
  try {
    const raw = localStorage.getItem("v6_4each_cfg");
    if (!raw) return { ...DEFAULT_CONFIG };
    return { ...DEFAULT_CONFIG, ...JSON.parse(raw) };
  } catch {
    return { ...DEFAULT_CONFIG };
  }
}

function saveConfig() {
  try {
    localStorage.setItem("v6_4each_cfg", JSON.stringify(state.config));
  } catch {
    // ignore storage errors
  }
}

function showToast(msg, isError = false) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.toggle("is-error", !!isError);
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  const ttl = isError ? (String(msg).length > 48 ? 8500 : 4800) : 2600;
  showToast._timer = setTimeout(() => el.classList.add("hidden"), ttl);
}

async function copyText(text, successMsg) {
  if (!text) return false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    if (successMsg) showToast(successMsg);
    return true;
  } catch (err) {
    showToast("复制失败: " + err.message, true);
    return false;
  }
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    // ignore non-json
  }
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"]/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
  }[c]));
}

function formatBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  if (v < 1024 * 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(2)} MB`;
  return `${(v / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatRate(bps) {
  return `${formatBytes(Math.round(bps))}/s`;
}

function formatDuration(startedAt) {
  if (!startedAt) return "00:00:00";
  const t = new Date(startedAt).getTime();
  if (!Number.isFinite(t) || new Date(startedAt).getUTCFullYear() < 2000) return "00:00:00";
  const sec = Math.max(0, Math.floor((Date.now() - t) / 1000));
  const h = String(Math.floor(sec / 3600)).padStart(2, "0");
  const m = String(Math.floor((sec % 3600) / 60)).padStart(2, "0");
  const s = String(sec % 60).padStart(2, "0");
  return `${h}:${m}:${s}`;
}

function formatRelativeTime(iso) {
  if (!iso) return "尚未通信";
  const d = new Date(iso);
  if (d.getUTCFullYear() < 2000) return "尚未通信";
  const sec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  if (sec < 3) return "刚刚";
  if (sec < 60) return `${sec} 秒前`;
  if (sec < 3600) return `${Math.floor(sec / 60)} 分钟前`;
  return `${Math.floor(sec / 3600)} 小时前`;
}

function formatPortRanges(g) {
  if (g.broadcast_all_ports) return "全端口 (去噪)";
  const ranges = g.discovery_ports || [];
  if (!ranges.length) return "全端口";
  return ranges
    .map((r) => (r.start === r.end ? `${r.start}/${r.proto}` : `${r.start}-${r.end}/${r.proto}`))
    .join(", ");
}

function applyAppearance(theme, accent) {
  const html = document.documentElement;
  if (theme) {
    html.dataset.theme = theme;
    localStorage.setItem("v6_4each_theme", theme);
    $("iconSun").classList.toggle("hidden", theme !== "dark");
    $("iconMoon").classList.toggle("hidden", theme === "dark");
    document.querySelectorAll("#themeModeGroup [data-theme-choice]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.themeChoice === theme);
    });
  }
  if (accent) {
    html.dataset.accent = accent;
    localStorage.setItem("v6_4each_accent", accent);
    document.querySelectorAll("#accentGroup .swatch").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.accent === accent);
    });
  }
}

function initAppearance() {
  const savedTheme = localStorage.getItem("v6_4each_theme") || "light";
  const savedAccent = localStorage.getItem("v6_4each_accent") || "cobalt";
  applyAppearance(savedTheme, savedAccent);
}

function switchView(view) {
  state.activeView = view;
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === view);
  });
  document.querySelectorAll(".view-pane").forEach((p) => {
    p.classList.toggle("active", p.id === `view-${view}`);
  });
  $("viewTitle").textContent = VIEW_TITLES[view] || view;
}

function applyRoleChoice(role) {
  const running = !!(state.status && state.status.running);
  if (running) {
    showToast("引擎运行中不可切换房主/队友身份，请先停止联机", true);
    return;
  }
  state.config.role = role;
  if (!state.config.customVip) {
    state.config.localVip = role === "host" ? "10.66.0.1" : "10.66.0.2";
  }
  if (state.config.localName === "Host" && role === "peer") {
    state.config.localName = "Player";
  } else if (state.config.localName === "Player" && role === "host") {
    state.config.localName = "Host";
  }
  saveConfig();
  syncConfigInputs();
}

function resolvedStandbyMTU(c) {
  if (c.mtuMode === "1170") return 1170;
  if (c.mtuMode === "1500") return 1500;
  const g = (state.games || []).find((x) => x.id === c.gameId);
  if (g && g.requires_mtu_1500) return 1500;
  if (g && g.virtual_mtu >= 576) return g.virtual_mtu;
  return 1500;
}

function syncConfigInputs(forceDrawer = false) {
  const c = state.config;
  const running = !!(state.status && state.status.running);
  const liveDryRun = running ? !!(state.status?.nic?.mocked ?? state.status?.room?.dry_run) : !!c.dryRun;

  document.querySelectorAll(".role-tab").forEach((t) => {
    const active = t.dataset.role === c.role;
    t.classList.toggle("active", active);
    t.setAttribute("aria-selected", active ? "true" : "false");
  });
  $("inpQuickName").value = c.localName;
  $("lblQuickVIP").textContent = c.localVip;
  $("txtBridgeState").textContent = running && state.status?.active_bridge ? state.status.active_bridge : c.bridgeMode;
  $("badgeDryRun").classList.toggle("hidden", !liveDryRun);

  if (forceDrawer || !state.drawerOpen) {
    $("cfgLocalName").value = c.localName;
    $("cfgRole").value = c.role;
    $("cfgLocalVIP").value = c.localVip;
    $("cfgPort").value = String(c.listenPort || 0);
    $("cfgBridge").value = c.bridgeMode;
    if ($("cfgMTUMode")) $("cfgMTUMode").value = c.mtuMode || "auto";
    $("cfgDryRun").checked = !!c.dryRun;
  }

  if (!running) {
    const mtu = resolvedStandbyMTU(c);
    $("sidebarMeta").textContent = `${c.localVip}/16 · ${c.dryRun ? "演练模式" : `MTU ${mtu}`}`;
    $("engineBtnSub").textContent = c.dryRun
      ? dryRunStandbyHint()
      : `虚拟 IP ${c.localVip} · MTU ${mtu} · 桥接 ${c.bridgeMode}`;
  }
}

function openDrawer() {
  state.drawerOpen = true;
  syncConfigInputs(true);
  const running = !!(state.status && state.status.running);
  $("settingsStateHint").textContent = running
    ? "引擎当前正在运行：切换演练模式将自动重启生效，其余网络参数将在下次启动后生效"
    : "修改的网络参数将在点击启动联机时生效";
  $("drawerBackdrop").classList.remove("hidden");
  $("settingsDrawer").classList.remove("hidden");
}

function closeDrawer() {
  state.drawerOpen = false;
  $("drawerBackdrop").classList.add("hidden");
  $("settingsDrawer").classList.add("hidden");
}

function updateRateHistory(peers, counters) {
  let peerTx = 0;
  let peerRx = 0;
  for (const p of peers) {
    const t = p.telemetry || {};
    peerTx += Number(t.tx_bytes) || 0;
    peerRx += Number(t.rx_bytes) || 0;
  }
  const totalTx = Math.max(peerTx, Number(counters.bytes_tx) || 0);
  const totalRx = Math.max(peerRx, Number(counters.bytes_rx) || 0);
  const now = performance.now();

  if (state.lastSampleAt > 0) {
    const dt = (now - state.lastSampleAt) / 1000;
    if (dt >= 0.4) {
      const txRate = Math.max(0, (totalTx - state.lastTxBytes) / dt);
      const rxRate = Math.max(0, (totalRx - state.lastRxBytes) / dt);
      $("rateTx").textContent = formatRate(txRate);
      $("rateRx").textContent = formatRate(rxRate);
      state.txHistory.push(txRate);
      state.rxHistory.push(rxRate);
      if (state.txHistory.length > 30) state.txHistory.shift();
      if (state.rxHistory.length > 30) state.rxHistory.shift();
      renderSparkline();
      state.lastSampleAt = now;
      state.lastTxBytes = totalTx;
      state.lastRxBytes = totalRx;
    }
  } else {
    state.lastSampleAt = now;
    state.lastTxBytes = totalTx;
    state.lastRxBytes = totalRx;
  }
}

function renderSparkline() {
  const maxVal = Math.max(1024, ...state.txHistory, ...state.rxHistory);
  const w = 72;
  const h = 18;
  const toPoints = (arr) =>
    arr
      .map((v, i) => {
        const x = (i / Math.max(1, arr.length - 1)) * w;
        const y = h - (v / maxVal) * (h - 3) + 1;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  $("sparkTx").setAttribute("points", toPoints(state.txHistory));
  $("sparkRx").setAttribute("points", toPoints(state.rxHistory));
}

function renderStatus(payload) {
  const st = payload.status || payload;
  const tap = payload.counters || {};
  if (payload.test_server) {
    state.testServer = payload.test_server;
  }
  state.status = st;
  state.counters = tap;

  const running = !!st.running;
  const probe = st.self_probe || {};
  const conflicts = probe.conflicts || {};
  const peers = st.peers || [];

  if (running && st.room && !state.syncedInitialRoom) {
    state.syncedInitialRoom = true;
    const hasSaved = !!localStorage.getItem("v6_4each_cfg");
    if (!hasSaved) {
      if (st.room.local_name) state.config.localName = st.room.local_name;
      if (st.room.role) state.config.role = st.room.role;
      if (st.room.local_vip) state.config.localVip = st.room.local_vip;
      if (st.room.active_game_id) state.config.gameId = st.room.active_game_id;
      if (st.room.bridge_mode) state.config.bridgeMode = st.room.bridge_mode;
      if (st.room.mtu_mode) state.config.mtuMode = st.room.mtu_mode;
      state.config.dryRun = !!(st.nic?.mocked ?? st.room.dry_run);
    }
  }
  syncConfigInputs();

  const effectiveDryRun = running ? !!(st.nic?.mocked ?? st.room?.dry_run) : !!state.config.dryRun;

  // Sidebar Daemon Status
  $("sidebarLed").classList.toggle("online", running);
  $("sidebarStateText").textContent = running ? "运行中" : "待机";
  $("sidebarTimer").textContent = running ? formatDuration(st.started_at) : "00:00:00";

  const activeVip = (running && st.room && st.room.local_vip) || state.config.localVip;
  const mtu = (running && st.nic && st.nic.mtu) || resolvedStandbyMTU(state.config);
  const nicModeLabel = running ? (effectiveDryRun ? "演练模式" : `MTU ${mtu}`) : (state.config.dryRun ? "演练模式" : `MTU ${mtu}`);
  $("sidebarMeta").textContent = `${activeVip}/16 · ${nicModeLabel}`;

  // Toolbar Environment Badges
  const adminBadge = $("badgeAdmin");
  if (probe.is_admin) {
    adminBadge.textContent = onMac ? "root 就绪" : "管理员就绪";
    adminBadge.className = "badge badge-ok";
  } else {
    adminBadge.textContent = onMac ? "未以 root 运行" : "普通权限";
    adminBadge.className = "badge badge-warn";
  }

  const fw = st.firewall || {};
  const fwOn = !!(probe.firewall_enabled || fw.private_enabled || fw.public_enabled);
  const fwBadge = $("badgeFirewall");
  fwBadge.textContent = fwOn ? "防火墙已保护" : "防火墙未启用";
  fwBadge.className = "badge " + (fwOn ? "badge-ok" : "badge-neutral");

  $("badgeDryRun").classList.toggle("hidden", !effectiveDryRun);

  // Notices
  const hasConflict = !!conflicts.has_tun_conflict;
  const resolvedInFlight = running && st.active_bridge === "sendto_redirect";
  $("navConflictDot").classList.toggle("hidden", !hasConflict);
  if (hasConflict && state.config.bridgeMode !== "sendto_redirect" && !resolvedInFlight) {
    const proxy = conflicts.proxy_name || "低跃点虚拟网卡";
    $("conflictSummary").textContent = `「${proxy}」优先接管默认路由，局域网广播可能被拦截，建议切为 sendto_redirect。`;
    $("conflictNotice").title = (conflicts.recommendations || []).join(" ");
    $("conflictNotice").classList.remove("hidden");
  } else {
    $("conflictNotice").classList.add("hidden");
  }
  $("nonAdminNotice").classList.toggle("hidden", !!(probe.is_admin || effectiveDryRun || running));
  if ($("dryRunNotice")) {
    $("dryRunNotice").classList.toggle("hidden", !effectiveDryRun);
  }

  // Probe summary chips in Lobby
  const v6Chip = $("chipV6State");
  if (probe.has_global_v6 && probe.stable_v6) {
    v6Chip.className = "probe-chip ok";
    $("txtV6State").textContent = `${probe.carrier_hint || "IPv6"} 公网就绪`;
  } else {
    v6Chip.className = "probe-chip danger";
    $("txtV6State").textContent = "无全局 IPv6";
  }

  const stunChip = $("chipStunState");
  if (probe.port_preserved) {
    stunChip.className = "probe-chip ok";
    $("txtStunState").textContent = "STUN 保真 ✓";
  } else if (probe.outbound_ok) {
    stunChip.className = "probe-chip warn";
    $("txtStunState").textContent = "NAT 端口改写";
  } else {
    stunChip.className = "probe-chip";
    $("txtStunState").textContent = "STUN 未通";
  }

  $("txtBridgeState").textContent = (running && st.active_bridge) || state.config.bridgeMode;

  // Auto check loopback suggestion if no global IPv6
  if (!probe.has_global_v6 && !$("chkTestSrvLoopback").dataset.touched) {
    $("chkTestSrvLoopback").checked = true;
  }

  // Master Action Switch
  const btnEngine = $("btnToggleEngine");
  if (!state.busyEngine) {
    btnEngine.disabled = false;
    btnEngine.classList.toggle("running", running);
    if (running) {
      $("engineBtnIcon").innerHTML = '<svg viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>';
      $("engineBtnText").textContent = "联机运行中 · 点击停止";
      const listenPort = (st.room && st.room.listen_port) || 0;
      $("engineBtnSub").textContent = `${activeVip}/16 · UDP :${listenPort} · 桥接 ${st.active_bridge || state.config.bridgeMode}`;
    } else {
      $("engineBtnIcon").innerHTML = '<svg viewBox="0 0 24 24" fill="currentColor"><polygon points="6 4 20 12 6 20 6 4"/></svg>';
      $("engineBtnText").textContent = "启动纯 IPv6 联机";
      const previewMTU = resolvedStandbyMTU(state.config);
      $("engineBtnSub").textContent = state.config.dryRun
        ? dryRunStandbyHint()
        : `虚拟 IP ${state.config.localVip} · MTU ${previewMTU} · 桥接 ${state.config.bridgeMode}`;
    }
  }

  // Share Join Code Card
  const activeCode = running ? (st.local_join_code || "") : "";
  $("txtJoinCode").value = activeCode;
  $("btnCopyCode").disabled = !activeCode;
  const epEl = $("localEndpointText");
  if (running && st.room && st.room.listen_port) {
    const epText = `监听 [${probe.stable_v6 || "::1"}]:${st.room.listen_port}`;
    epEl.textContent = epText;
    epEl.title = epText;
  } else {
    epEl.textContent = "等待引擎启动分配随机高位端口";
    epEl.title = "";
  }
  $("lblCarrierHint").textContent = probe.carrier_hint
    ? `${probe.carrier_hint}${probe.outbound_ok ? ` · 出站 ${probe.outbound_rtt_ms.toFixed(1)}ms` : ""}`
    : "--";

  // Telemetry & Squad Header
  $("navPeerCount").textContent = String(peers.length);
  $("lblSquadCount").textContent = `${peers.length} / 12`;
  $("btnPingAllLobby").disabled = !running || peers.length === 0;
  $("btnLabPingAll").disabled = !running || peers.length === 0;
  $("btnAutoVIP").disabled = !running || st.room?.role !== "host";
  $("btnRunMatrix").disabled = !running || peers.length === 0;
  $("btnPathTestAll").disabled = !running || peers.length === 0;
  $("lblCapOut").textContent = String(tap.captured_out || 0);
  $("lblInjIn").textContent = String(tap.injected_in || 0);
  updateRateHistory(peers, tap);

  if (state.testServer) {
    renderTestServer(state.testServer);
  }
  renderLobbyGames();
  renderGamesCatalog();
  renderPeers(peers, running);
  renderPeerPingTable(peers);
  renderMeshMatrix(st);
  renderPathTests(st);
  renderVIPSuggest(st);
  renderGameMismatch(st);
  renderNetworkDiagnostics(st, tap);
}

// --- Mesh (3+ player rooms) ---------------------------------------------------------------

function domEl(tag, opts = {}, ...children) {
  const node = document.createElement(tag);
  if (opts.className) node.className = opts.className;
  if (opts.text !== undefined) node.textContent = opts.text;
  if (opts.title) node.title = opts.title;
  if (opts.disabled !== undefined) node.disabled = !!opts.disabled;
  if (opts.attrs) {
    for (const [k, v] of Object.entries(opts.attrs)) {
      node.setAttribute(k, String(v));
    }
  }
  if (opts.onClick) node.addEventListener("click", opts.onClick);
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function clearNode(node) {
  node.replaceChildren();
}

function formatProbeAge(iso, shortSecLimit) {
  const sec = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  return sec < shortSecLimit ? `${sec}s 前` : formatRelativeTime(iso);
}

function syncMeshButtons(st) {
  const running = !!(st && st.running);
  const hasPeers = !!(st && st.peers && st.peers.length > 0);
  if ($("btnAutoVIP")) $("btnAutoVIP").disabled = !running || st?.room?.role !== "host";
  if ($("btnRunMatrix")) $("btnRunMatrix").disabled = !running || !hasPeers;
  if ($("btnPathTestAll")) $("btnPathTestAll").disabled = !running || !hasPeers;
}

async function withButtonBusy(btn, busyLabel, task) {
  const prevText = btn ? btn.textContent : "";
  const prevDisabled = btn ? btn.disabled : false;
  if (btn) {
    btn.disabled = true;
    btn.textContent = busyLabel;
  }
  try {
    return await task();
  } finally {
    if (btn) {
      btn.textContent = prevText;
      btn.disabled = prevDisabled;
    }
    syncMeshButtons(state.status);
  }
}

function collectMatrixColumns(rows, peers) {
  const cols = [];
  const seen = new Set();
  for (const r of rows) {
    if (!seen.has(r.from)) {
      seen.add(r.from);
      cols.push({ id: r.from, name: r.from_name || r.from, vip: r.from_vip || "" });
    }
  }
  for (const p of peers) {
    if (!seen.has(p.id)) {
      seen.add(p.id);
      cols.push({ id: p.id, name: p.name || p.id, vip: p.vip || "" });
    }
  }
  return cols;
}

function buildMatrixCell(rowCol, colPeer, report) {
  if (rowCol.id === colPeer.id) {
    return domEl("td", { className: "mesh-cell mesh-self", text: "—" });
  }
  if (!report) {
    return domEl("td", { className: "mesh-cell mesh-unknown", title: "该成员尚未上报", text: "?" });
  }
  const cell = (report.rows || []).find((x) => x.to === colPeer.id);
  if (!cell) {
    return domEl("td", { className: "mesh-cell mesh-unknown", title: "上报中无此目标", text: "?" });
  }
  if (cell.reason === "not_in_table") {
    return domEl("td", {
      className: "mesh-cell mesh-missing",
      title: "该成员表中没有对方：多因虚拟 IP 冲突被 PEX 跳过，或暂未完成介绍",
      text: "未建会话",
    });
  }
  if (cell.ok) {
    return domEl("td", {
      className: "mesh-cell mesh-ok",
      title: `丢包 ${cell.loss_pct.toFixed(0)}% · ${cell.route_mode || ""}`,
      text: `${cell.rtt_ms.toFixed(0)} ms`,
    });
  }
  return domEl("td", {
    className: "mesh-cell mesh-bad",
    title: cell.reason || "探针全丢",
    text: "不通",
  });
}

function renderMeshMatrix(st) {
  const box = $("meshMatrixBox");
  if (!box) return;
  clearNode(box);

  const rows = st.matrix || [];
  const peers = st.peers || [];
  if (!rows.length) {
    box.appendChild(
      domEl("span", {
        className: "micro-muted",
        text: peers.length
          ? "尚未生成矩阵。点击右上角「全员互通测试」，每个成员会实测自己到所有人的链路并上报（约 5-15 秒）。"
          : "启动组网并加入至少一位队友后，点击「全员互通测试」生成矩阵。",
      })
    );
    return;
  }

  const cols = collectMatrixColumns(rows, peers);
  const rowData = new Map(rows.map((r) => [r.from, r]));

  const headRow = domEl(
    "tr",
    {},
    domEl("th", { text: "发送 ↓ / 接收 →" }),
    ...cols.map((c) =>
      domEl(
        "th",
        { title: c.id },
        c.name,
        domEl("div", { className: "micro-muted mono", text: c.vip })
      )
    )
  );

  const bodyRows = cols.map((rc) => {
    const report = rowData.get(rc.id);
    const ageLabel = report ? formatProbeAge(report.at, 60) : "未上报";
    return domEl(
      "tr",
      {},
      domEl(
        "td",
        {},
        domEl("strong", { text: rc.name }),
        domEl("div", { className: "micro-muted", text: ageLabel })
      ),
      ...cols.map((cc) => buildMatrixCell(rc, cc, report))
    );
  });

  box.appendChild(
    domEl(
      "table",
      { className: "clean-table mesh-matrix" },
      domEl("thead", {}, headRow),
      domEl("tbody", {}, ...bodyRows)
    )
  );
  box.appendChild(
    domEl("div", {
      className: "micro-muted mesh-legend",
      text: "行 = 发起测速的成员，列 = 被测目标。全部绿格即表示全员两两互通。",
    })
  );
}

function renderPathTests(st) {
  const tbody = $("pathTestTableBody");
  if (!tbody) return;
  clearNode(tbody);

  const tests = st.path_tests || [];
  const peers = st.peers || [];
  if (!peers.length) {
    tbody.appendChild(
      domEl("tr", {}, domEl("td", { className: "micro-muted", attrs: { colspan: 4 }, text: "尚未加入队友" }))
    );
    return;
  }

  const byId = new Map(tests.map((t) => [t.peer_id, t]));
  for (const p of peers) {
    const t = byId.get(p.id);
    const conflict = !!(p.telemetry && p.telemetry.vip_conflict);
    const canProbe = !!(st.running && !conflict);
    const nameCell = domEl(
      "td",
      {},
      domEl("strong", { text: (t && t.peer_name) || p.name || p.id }),
      domEl("div", { className: "micro-muted mono", text: p.vip || "" })
    );

    if (!t) {
      tbody.appendChild(
        domEl(
          "tr",
          {},
          nameCell,
          domEl("td", { className: "micro-muted", text: conflict ? "VIP 冲突" : "未验证" }),
          domEl("td", { className: "mono micro-muted", text: "--" }),
          domEl(
            "td",
            {},
            domEl("button", {
              className: "btn btn-secondary btn-sm",
              disabled: !canProbe,
              text: "验证通路",
              onClick: (e) => runPathTest(p.id, e.currentTarget),
            })
          )
        )
      );
      continue;
    }

    tbody.appendChild(
      domEl(
        "tr",
        {},
        nameCell,
        domEl(
          "td",
          {},
          domEl("span", {
            className: `badge ${t.ok ? "badge-ok" : "badge-danger"}`,
            text: t.ok ? "✓ 通" : "✗ 不通",
          }),
          domEl("div", { className: "micro-muted", text: formatProbeAge(t.at, 120) })
        ),
        domEl("td", { className: "mono", text: t.ok ? `${t.rtt_ms.toFixed(1)} ms` : "--" }),
        domEl(
          "td",
          { className: "pathtest-verdict" },
          domEl(
            "div",
            { className: "pathtest-verdict-row" },
            domEl("span", { text: t.verdict }),
            domEl("button", {
              className: "btn btn-ghost btn-sm",
              disabled: !canProbe,
              text: "重测",
              onClick: (e) => runPathTest(p.id, e.currentTarget),
            })
          )
        )
      )
    );
  }
}

function renderVIPSuggest(st) {
  const notice = $("vipSuggestNotice");
  const textEl = $("vipSuggestText");
  if (!notice || !textEl) return;

  const s = st.vip_suggest;
  notice.classList.toggle("hidden", !s);
  clearNode(textEl);
  if (!s) return;

  textEl.append(
    "房主「",
    domEl("strong", { text: s.from_name || s.from_peer_id }),
    "」建议你将本机虚拟 IP 改为 ",
    domEl("strong", { className: "mono", text: s.suggested_vip }),
    `（原因：${s.reason || "避免虚拟 IP 冲突"}）。应用后会自动重启组网并自通告，好友无需重新导入你的加入码。`
  );
}

function gameTitle(id) {
  if (!id) return "";
  const found = (state.games || []).find((g) => g.id === id);
  if (found && found.name) {
    return found.name.split(" (")[0];
  }
  return id;
}

function renderGameMismatch(st) {
  const notice = $("gameMismatchNotice");
  const textEl = $("gameMismatchText");
  const btn = $("btnSyncHostGame");
  if (!notice || !textEl) return;

  const localGame = (st.room && st.room.active_game_id) || state.config.gameId || "generic_lan";
  const localRole = (st.room && st.room.role) || state.config.role || "host";
  const peers = (st.peers || []).filter((p) => !(p.telemetry && p.telemetry.vip_conflict) && p.game && p.game !== localGame);

  clearNode(textEl);
  if (!peers.length) {
    state.mismatchTargetGame = "";
    notice.classList.add("hidden");
    if (btn) btn.classList.add("hidden");
    return;
  }

  const hostPeer = peers.find((p) => p.role === "host");
  const target = hostPeer || peers[0];
  const targetTitle = gameTitle(target.game);
  const localTitle = gameTitle(localGame);
  state.mismatchTargetGame = target.game;

  if (target.role === "host" && localRole !== "host") {
    textEl.append(
      "规则不一致：房主「",
      domEl("strong", { text: target.name || target.id }),
      "」使用「",
      domEl("strong", { text: targetTitle }),
      "」，你当前为「",
      domEl("strong", { text: localTitle }),
      "」。规则不同可能导致广播/房间列表不可见，建议与房主保持一致。"
    );
    if (btn) {
      btn.textContent = `一键同步为「${targetTitle}」`;
      btn.classList.remove("hidden");
    }
  } else {
    textEl.append(
      "规则不一致：队友「",
      domEl("strong", { text: target.name || target.id }),
      "」使用「",
      domEl("strong", { text: targetTitle }),
      "」，本机为「",
      domEl("strong", { text: localTitle }),
      "」。建议统一游戏规则（或双方都切为「通用局域网模式」）。"
    );
    if (btn) {
      btn.textContent = `切换为「${targetTitle}」`;
      btn.classList.remove("hidden");
    }
  }
  notice.classList.remove("hidden");
}

async function waitForMatrixReports(startedAt) {
  const expectedIds = ((state.status && state.status.peers) || [])
    .filter((p) => !(p.telemetry && p.telemetry.vip_conflict) && p.telemetry && p.telemetry.route_mode !== "unreachable")
    .map((p) => p.id);
  if (!expectedIds.length) return;

  for (let i = 0; i < 8; i++) {
    const snap = state.status || {};
    if (!snap.running) return;
    const freshReports = new Set(
      (snap.matrix || [])
        .filter((r) => new Date(r.at).getTime() >= startedAt - 2000)
        .map((r) => r.from)
    );
    if (expectedIds.every((id) => freshReports.has(id))) return;
    await new Promise((r) => setTimeout(r, 1400));
    await refreshStatus();
  }
}

async function runMatrixTest(btn) {
  const startedAt = Date.now();
  await withButtonBusy(btn, "测试中...", async () => {
    try {
      const res = await api("/api/mesh/matrix", { method: "POST", body: JSON.stringify({ count: 4 }) });
      showToast(`本机行已测完（${(res.own_row || []).length} 个目标），正在收集队友上报...`);
      await refreshStatus();
      await waitForMatrixReports(startedAt);
      showToast("全员互通测试完成，矩阵已更新");
    } catch (err) {
      showToast("互通测试失败: " + err.message, true);
    }
  });
}

async function runPathTest(peerId, btn) {
  await withButtonBusy(btn, "验证中", async () => {
    try {
      const res = await api("/api/mesh/path-test", {
        method: "POST",
        body: JSON.stringify({ peer_id: peerId, attempts: 3 }),
      });
      if (res.result) showToast(res.result.verdict, !res.result.ok);
      await refreshStatus();
    } catch (err) {
      showToast("通路验证失败: " + err.message, true);
    }
  });
}

async function runPathTestAll(btn) {
  await withButtonBusy(btn, "全部验证中...", async () => {
    try {
      const res = await api("/api/mesh/path-test", {
        method: "POST",
        body: JSON.stringify({ peer_id: "all", attempts: 3 }),
      });
      const list = res.results || [];
      const okCount = list.filter((x) => x.ok).length;
      showToast(`虚网通路验证：${okCount} / ${list.length} 位队友可达`, okCount < list.length);
      await refreshStatus();
    } catch (err) {
      showToast("通路验证失败: " + err.message, true);
    }
  });
}

async function runAutoVIP(btn) {
  await withButtonBusy(btn, "分配中...", async () => {
    try {
      const res = await api("/api/mesh/auto-vip", { method: "POST", body: "{}" });
      const plan = res.plan || [];
      if (!plan.length) {
        showToast("当前没有虚拟 IP 冲突的队友，无需分配");
      } else {
        const lines = plan.map(
          (p) => `${p.peer_name}: ${p.current_vip} → ${p.suggested_vip}${p.sent ? "" : "（待打通后推送）"}`
        );
        showToast(`已生成自动分配方案：${lines.join("；")}`);
      }
      await refreshStatus();
    } catch (err) {
      showToast("自动分配失败: " + err.message, true);
    }
  });
}

function renderTestServer(ts) {
  const on = !!(ts && ts.running);
  $("navTestSrvDot").classList.toggle("hidden", !on);
  $("tsStateBadge").textContent = on ? `运行中 :${ts.port}` : "未开启";
  $("tsStateBadge").className = "badge " + (on ? "badge-ok" : "badge-neutral");

  if (!state.busyTestSrv) {
    $("btnToggleTestSrv").textContent = on ? "停止 IPv6 测试服务" : "开启 IPv6 测试服务";
    $("btnToggleTestSrv").className = "btn " + (on ? "btn-secondary" : "btn-primary");
  }
  $("btnCopyTestEndpoint").classList.toggle("hidden", !on);
  $("btnFillSelfTest").classList.toggle("hidden", !on);
  $("tsLiveBox").classList.toggle("hidden", !on);

  if (on) {
    const ep = `[${ts.listen_v6}]:${ts.port}`;
    $("tsListenAddr").textContent = ep;
    $("tsTcpHits").textContent = String(ts.tcp_hits || 0);
    $("tsUdpHits").textContent = String(ts.udp_hits || 0);
    $("tsLastClient").textContent = ts.last_client ? `最近: ${ts.last_client}` : "尚无来访";
    $("tsLastClient").title = ts.last_client || "";
    $("tsTNCCommand").textContent = ts.tnc_command || `Test-NetConnection -ComputerName ${ts.listen_v6} -Port ${ts.port}`;
    if (ts.vip_tnc_command) {
      $("tsVIPCmdRow").classList.remove("hidden");
      $("tsVIPCmd").textContent = ts.vip_tnc_command;
    } else {
      $("tsVIPCmdRow").classList.add("hidden");
    }
  }
}

function renderPreflightResult(data) {
  state.preflight = data;
  const badge = $("preflightVerdictBadge");
  if (data.overall_ready) {
    badge.textContent = "联机前提满足 ✓";
    badge.className = "badge badge-ok";
  } else {
    badge.textContent = "存在待处理项";
    badge.className = "badge badge-warn";
  }

  const grid = $("preflightList");
  const items = data.items || [];
  if (!items.length) {
    grid.innerHTML = '<div class="preflight-empty">未返回自检项目</div>';
    return;
  }
  const lvlText = { ok: "通过", warn: "提示", error: "阻断" };
  const lvlCls = { ok: "badge-ok", warn: "badge-warn", error: "badge-danger" };

  grid.innerHTML = "";
  for (const it of items) {
    const card = document.createElement("div");
    card.className = `preflight-item lvl-${it.level || "warn"}`;
    card.innerHTML = `
      <div class="pf-top">
        <span>${escapeHtml(it.name)}</span>
        <span class="badge ${lvlCls[it.level] || "badge-neutral"}">${lvlText[it.level] || it.level}</span>
      </div>
      <div class="pf-summary">${escapeHtml(it.summary)}</div>
      <div class="pf-detail mono">${escapeHtml(it.detail || "")}</div>
    `;
    grid.appendChild(card);
  }

  if (Array.isArray(data.peer_pings)) {
    for (const p of data.peer_pings) {
      state.peerPings[p.peer_id] = p;
    }
    if (state.status) {
      renderPeers(state.status.peers || [], !!state.status.running);
      renderPeerPingTable(state.status.peers || []);
    }
  }
}

function renderLobbyGames() {
  const container = $("lobbyGameList");
  const activeId = (state.status && state.status.active_game && state.status.active_game.id) || state.config.gameId;
  const activeGame = state.games.find((g) => g.id === activeId) || state.games[0];

  container.innerHTML = "";
  for (const g of state.games) {
    const isActive = activeGame && g.id === activeGame.id;
    const btn = document.createElement("button");
    btn.className = "game-tile" + (isActive ? " active" : "");
    btn.type = "button";
    btn.title = g.name;
    const shortName = GAME_SHORT_NAMES[g.id] || g.name;
    const ports = formatPortRanges(g);
    btn.innerHTML = `
      <span class="game-monogram mono">${escapeHtml(GAME_MONOGRAMS[g.id] || "LAN")}</span>
      <span class="game-tile-main">
        <div class="game-tile-name">${escapeHtml(shortName)}</div>
        <div class="game-tile-ports mono">${escapeHtml(ports)}</div>
      </span>
      <svg class="game-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
        <polyline points="20 6 9 17 4 12"/>
      </svg>
    `;
    btn.addEventListener("click", () => selectGame(g));
    container.appendChild(btn);
  }
  if (activeGame) {
    $("lobbyGameHint").textContent = `${activeGame.name}：${activeGame.pre_launch_hint}`;
  }
}

function renderGamesCatalog() {
  const container = $("gamesCatalog");
  const activeId = (state.status && state.status.active_game && state.status.active_game.id) || state.config.gameId;
  container.innerHTML = "";

  const dirLabels = {
    bidirectional: "双向广播 (房主/客户端互发)",
    client_to_host: "客户端查询 -> 房主应答",
    bidirectional_per_nic: "每网卡独立绑定广播",
  };

  for (const g of state.games) {
    const isActive = g.id === activeId;
    const card = document.createElement("div");
    card.className = "game-spec-card" + (isActive ? " active" : "");

    let customHtml = "";
    if (g.id === "generic_lan") {
      const customPortsStr = !g.broadcast_all_ports && (g.discovery_ports || []).length
        ? g.discovery_ports.map((r) => (r.start === r.end ? String(r.start) : `${r.start}-${r.end}`)).join(", ")
        : state.config.genericPortsSpec;
      customHtml = `
        <div class="generic-editor" id="genericEditor">
          <label class="switch-row">
            <input type="checkbox" id="chkGenericAllPorts" ${g.broadcast_all_ports ? "checked" : ""} />
            <span>放行全部非系统噪声 UDP 发现广播（免填端口）</span>
          </label>
          <div class="generic-port-row">
            <input class="mono" id="inpGenericPorts" value="${escapeHtml(customPortsStr)}" placeholder="自定义端口，如 6112, 7777, 2302-2400" ${g.broadcast_all_ports ? "disabled" : ""} />
            <button class="btn btn-primary btn-sm" id="btnApplyGenericPorts" type="button">应用规则</button>
          </div>
        </div>
      `;
    }

    const mtuBadge = g.requires_mtu_1500
      ? "强制 MTU 1500"
      : (g.virtual_mtu && g.virtual_mtu !== 1500 ? `预设 MTU ${g.virtual_mtu}` : "默认 MTU 1500");

    card.innerHTML = `
      <div class="spec-top">
        <div>
          <div class="spec-name">${escapeHtml(g.name)}</div>
          <div class="spec-ver mono">${escapeHtml(g.version_hint)}</div>
        </div>
        <span class="badge ${isActive ? "badge-accent" : "badge-neutral"}">${isActive ? "当前生效" : "点击启用"}</span>
      </div>
      <div class="spec-pills mono">
        <span class="badge badge-neutral">发现端口: ${escapeHtml(formatPortRanges(g))}</span>
        <span class="badge badge-neutral">网段: /${g.min_subnet_prefix}</span>
        <span class="badge badge-neutral">${mtuBadge}</span>
        ${g.allow_multicast ? '<span class="badge badge-neutral">MC 组播发现</span>' : ""}
        ${g.executable_hint ? `<span class="badge badge-neutral">进程: ${escapeHtml(g.executable_hint)}</span>` : ""}
      </div>
      <div class="micro-muted">广播模型：${escapeHtml(dirLabels[g.broadcast_direction] || g.broadcast_direction)} · Bind: ${escapeHtml(g.bind_mode)}</div>
      <div class="spec-hint">${escapeHtml(g.pre_launch_hint)}</div>
      ${customHtml}
    `;

    card.addEventListener("click", () => selectGame(g));
    container.appendChild(card);

    if (g.id === "generic_lan") {
      const editor = card.querySelector("#genericEditor");
      editor.addEventListener("click", (e) => e.stopPropagation());
      const chkAll = card.querySelector("#chkGenericAllPorts");
      const inpPorts = card.querySelector("#inpGenericPorts");
      const btnApply = card.querySelector("#btnApplyGenericPorts");
      chkAll.addEventListener("change", () => {
        inpPorts.disabled = chkAll.checked;
      });
      btnApply.addEventListener("click", async () => {
        try {
          const res = await api("/api/game/custom", {
            method: "POST",
            body: JSON.stringify({
              broadcast_all_ports: chkAll.checked,
              ports_spec: chkAll.checked ? "" : inpPorts.value.trim(),
            }),
          });
          state.config.genericAllPorts = chkAll.checked;
          if (!chkAll.checked && inpPorts.value.trim()) {
            state.config.genericPortsSpec = inpPorts.value.trim();
          }
          saveConfig();
          const idx = state.games.findIndex((x) => x.id === "generic_lan");
          if (idx >= 0 && res.game) state.games[idx] = res.game;
          await selectGame(res.game || g);
          showToast("已更新通用模式发现端口规则");
        } catch (err) {
          showToast("规则格式错误: " + err.message, true);
        }
      });
    }
  }
}

async function selectGame(game) {
  state.config.gameId = game.id;
  saveConfig();
  syncConfigInputs();
  try {
    await api("/api/game", {
      method: "POST",
      body: JSON.stringify({ game_id: game.id }),
    });
    await refreshStatus();
    showToast(`已切换游戏规则: ${game.name}`);
  } catch (err) {
    showToast("切换游戏失败: " + err.message, true);
  }
}

function renderPeers(peers, running) {
  const body = $("squadBody");
  if (!peers.length) {
    const vip = (running && state.status?.room?.local_vip) || state.config.localVip;
    body.innerHTML = `
      <div class="guide-board">
        <div class="guide-title">${running ? "虚拟局域网已启动，等待队友加入" : "三步开启纯 IPv6 局域网联机"}</div>
        <div class="guide-steps">
          <div class="guide-step">
            <span class="step-num">1</span>
            <div class="step-text">
              <strong>${running ? "✓ 本机虚拟网卡已就绪 (" + escapeHtml(vip) + ")" : "启动联机开关"}</strong>
              <span>${running ? "纯 IPv6 加密监听与虚拟网卡均已就绪，可直接在上方粘贴队友加入码。" : "左侧确认房主/队友身份并选择游戏或通用模式，点击「启动纯 IPv6 联机」。"}</span>
            </div>
          </div>
          <div class="guide-step">
            <span class="step-num">2</span>
            <div class="step-text">
              <strong>交换 v6e:// 加入码</strong>
              <span>复制左侧你的加入码发给好友；把好友发来的加入码粘贴到上方输入框加入队列。</span>
            </div>
          </div>
          <div class="guide-step">
            <span class="step-num">3</span>
            <div class="step-text">
              <strong>一键互测延迟后开玩</strong>
              <span>先点「全部测速」或到「连通测试」页用测试服务验通，确认队友绿灯后进游戏开房即可。</span>
            </div>
          </div>
        </div>
      </div>
    `;
    return;
  }

  body.innerHTML = "";
  for (const p of peers) {
    const t = p.telemetry || {};
    const route = ROUTE_META[t.route_mode] || ROUTE_META.unknown;
    const routeText = t.route_mode === "relayed" && t.relay_via
      ? `中继 (${escapeHtml(t.relay_via)})`
      : route.label;

    const ping = state.peerPings[p.id];
    const rttVal = (ping && ping.received > 0 ? ping.avg_ms : Number(t.rtt_ms)) || 0;
    const rttText = rttVal > 0 ? `${rttVal.toFixed(1)} ms` : "-- ms";
    const rttClass = rttVal <= 0 ? "rtt-none" : rttVal < 55 ? "rtt-good" : rttVal < 120 ? "rtt-mid" : "rtt-poor";

    const displayName = p.name || p.id;
    const initials = displayName.slice(0, 2).toUpperCase();
    const roleBadge = p.role === "host" ? '<span class="badge badge-accent">房主</span>' : "";
    const localGame = (state.status?.room?.active_game_id) || state.config.gameId || "generic_lan";
    const peerGameLabel = p.game ? gameTitle(p.game) : "";
    const peerGameMismatch = !!(p.game && p.game !== localGame);
    const gameBadge = peerGameLabel
      ? `<span class="badge ${peerGameMismatch ? "badge-warn" : "badge-neutral"}" title="${peerGameMismatch ? "对方与本机当前游戏规则不一致" : "对方当前游戏规则"}">${escapeHtml(peerGameLabel)}</span>`
      : "";
    const conflictBadge = t.vip_conflict
      ? `<span class="badge badge-warn" title="${escapeHtml(t.conflict_reason || "虚拟 IP 冲突")}">VIP冲突 · 建议 ${escapeHtml(t.suggested_vip || "更换")}</span>`
      : "";
    const endpoint = t.endpoint || `[${p.v6}]:${p.p}`;
    const loss = ping ? ping.loss_pct : (Number(t.loss_pct) || 0);

    const pingSummaryHtml = ping
      ? `<div class="peer-ping-pill mono">
           <span>测速 ${ping.received}/${ping.sent} · Min ${ping.min_ms.toFixed(1)} / Avg ${ping.avg_ms.toFixed(1)} / Max ${ping.max_ms.toFixed(1)} ms · 抖动 ${ping.jitter_ms.toFixed(1)} ms</span>
         </div>`
      : "";

    const card = document.createElement("div");
    card.className = "peer-card";
    card.innerHTML = `
      <div class="peer-main-row">
        <div class="peer-id-left">
          <div class="peer-avatar">${escapeHtml(initials)}</div>
          <div style="min-width:0">
            <div class="peer-title-row">
              <span class="peer-name">${escapeHtml(displayName)}</span>
              ${roleBadge}
              ${gameBadge}
              <button class="vip-tag mono" data-copy-vip="${escapeHtml(p.vip)}" title="点击复制虚拟 IP">${escapeHtml(p.vip)}</button>
              ${conflictBadge}
            </div>
            <div class="peer-ep mono" title="${escapeHtml(endpoint)}">${escapeHtml(endpoint)}</div>
          </div>
        </div>

        <div class="peer-metrics-right">
          <span class="badge ${route.cls}">${routeText}</span>
          <div class="rtt-readout mono ${rttClass}">${rttText}</div>
        </div>
      </div>

      ${pingSummaryHtml}

      <div class="peer-foot-row">
        <div class="peer-traffic mono">
          <span>↑ ${formatBytes(t.tx_bytes)} (${t.tx_packets || 0})</span>
          <span>↓ ${formatBytes(t.rx_bytes)} (${t.rx_packets || 0})</span>
          <span>丢包 ${loss.toFixed(1)}%</span>
          <span>最近通信 ${formatRelativeTime(t.last_seen)}</span>
        </div>
        <div class="peer-ops">
          <button class="btn btn-secondary btn-sm" data-ping="${escapeHtml(p.id)}" ${running ? "" : "disabled"}>测速</button>
          <button class="btn btn-secondary btn-sm" data-pathtest="${escapeHtml(p.id)}" ${running && !t.vip_conflict ? "" : "disabled"}>验证通路</button>
          <button class="btn btn-secondary btn-sm" data-punch="${escapeHtml(p.id)}">同步打洞</button>
          <button class="btn btn-ghost-danger" data-remove="${escapeHtml(p.id)}">移除</button>
        </div>
      </div>
    `;
    body.appendChild(card);
  }

  body.querySelectorAll("[data-copy-vip]").forEach((btn) => {
    btn.addEventListener("click", () => copyText(btn.dataset.copyVip, `已复制虚拟 IP: ${btn.dataset.copyVip}`));
  });

  body.querySelectorAll("[data-pathtest]").forEach((btn) => {
    btn.addEventListener("click", () => runPathTest(btn.dataset.pathtest, btn));
  });

  body.querySelectorAll("[data-ping]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "测速中";
      try {
        const res = await api("/api/peers/ping", {
          method: "POST",
          body: JSON.stringify({ peer_id: btn.dataset.ping, count: 5 }),
        });
        if (res.report) {
          state.peerPings[res.report.peer_id] = res.report;
          showToast(res.report.verdict, res.report.received === 0);
        }
        await refreshStatus();
      } catch (err) {
        showToast("测速失败: " + err.message, true);
        btn.disabled = false;
        btn.textContent = "测速";
      }
    });
  });

  body.querySelectorAll("[data-punch]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api("/api/peers/punch", {
          method: "POST",
          body: JSON.stringify({ peer_id: btn.dataset.punch }),
        });
        showToast("已触发 SPI 同步双向打洞脉冲");
      } catch (err) {
        showToast("打洞失败: " + err.message, true);
      }
    });
  });

  body.querySelectorAll("[data-remove]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api("/api/peers/remove", {
          method: "POST",
          body: JSON.stringify({ peer_id: btn.dataset.remove }),
        });
        delete state.peerPings[btn.dataset.remove];
        await refreshStatus();
        showToast("已移除该队友并收紧防火墙白名单");
      } catch (err) {
        showToast("移除失败: " + err.message, true);
      }
    });
  });
}

function renderPeerPingTable(peers) {
  const tbody = $("peerPingTableBody");
  if (!peers.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="micro-muted">尚未添加队友，请在「联机大厅」加入队友后测速</td></tr>';
    return;
  }
  tbody.innerHTML = "";
  for (const p of peers) {
    const rep = state.peerPings[p.id];
    const route = ROUTE_META[(rep && rep.route_mode) || p.telemetry?.route_mode || "unknown"] || ROUTE_META.unknown;
    const tr = document.createElement("tr");
    if (!rep) {
      tr.innerHTML = `
        <td><strong>${escapeHtml(p.name || p.id)}</strong><div class="micro-muted mono">${escapeHtml(p.vip)}</div></td>
        <td><span class="badge ${route.cls}">${route.label}</span></td>
        <td class="mono micro-muted">--</td>
        <td class="micro-muted">尚未测速</td>
      `;
    } else {
      const rttTxt = rep.received > 0
        ? `${rep.min_ms.toFixed(1)} / <strong>${rep.avg_ms.toFixed(1)}</strong> / ${rep.max_ms.toFixed(1)} ms`
        : "--";
      const jitterTxt = rep.received > 1 ? `抖动 ${rep.jitter_ms.toFixed(1)} ms` : "";
      tr.innerHTML = `
        <td><strong>${escapeHtml(rep.peer_name || p.name || p.id)}</strong><div class="micro-muted mono">${escapeHtml(rep.vip || p.vip)}</div></td>
        <td>
          <span class="badge ${route.cls}">${route.label}</span>
          <div class="micro-muted mono" style="margin-top:3px">${rep.received}/${rep.sent} · 丢包 ${rep.loss_pct.toFixed(0)}%</div>
        </td>
        <td class="mono">${rttTxt}${jitterTxt ? `<div class="micro-muted" style="margin-top:2px">${jitterTxt}</div>` : ""}</td>
        <td style="min-width:150px">${escapeHtml(rep.verdict)}</td>
      `;
    }
    tbody.appendChild(tr);
  }
}

function renderRemoteProbeResult(rep) {
  const box = $("remoteProbeResult");
  box.classList.remove("hidden");
  const tcpVal = rep.tcp_ok
    ? `✓ 成功 (${rep.tcp_rtt_ms.toFixed(1)} ms)${rep.tcp_banner_ok ? " · TestService" : ""}`
    : `✗ 失败 (${rep.tcp_error || "超时/拒绝"})`;
  const udpVal = rep.udp_received > 0
    ? `✓ ${rep.udp_received}/${rep.udp_sent} · 平均 ${rep.udp_avg_ms.toFixed(1)}ms · 抖动 ${rep.udp_jitter_ms.toFixed(1)}ms`
    : `✗ 0/${rep.udp_sent} 无回包 (100% 丢包)`;
  const suggHtml = (rep.suggestions || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("");

  box.innerHTML = `
    <div class="probe-verdict-line">${escapeHtml(rep.verdict)}</div>
    <div class="probe-metrics-row mono">
      <div class="probe-stat-cell">
        <span>TCP 连通 (等效 Test-NetConnection)</span>
        <strong>${escapeHtml(tcpVal)}</strong>
      </div>
      <div class="probe-stat-cell">
        <span>UDP 回声测速 (模拟游戏通道)</span>
        <strong>${escapeHtml(udpVal)}</strong>
      </div>
    </div>
    ${rep.observed_udp_endpoint || rep.observed_tcp_endpoint ? `
      <div class="micro-muted mono">对方观测到的本机出口: ${escapeHtml(rep.observed_udp_endpoint || rep.observed_tcp_endpoint)}</div>
    ` : ""}
    ${suggHtml ? `<ul class="probe-suggestions">${suggHtml}</ul>` : ""}
  `;
}

function renderNetworkDiagnostics(st, tap) {
  const probe = st.self_probe || {};
  const conflicts = probe.conflicts || {};
  const fw = st.firewall || {};
  const nic = st.nic || {};

  $("diagStableV6").textContent = probe.stable_v6 || "未检测到全局稳定 IPv6";
  $("diagCarrierBadge").textContent = probe.carrier_hint || "未识别";
  $("diagTempV6").textContent = probe.temp_v6 || "--";
  $("diagOutboundRtt").textContent = probe.outbound_ok ? `${probe.outbound_rtt_ms.toFixed(2)} ms` : "不可达";
  $("diagDnsStatus").textContent = conflicts.strips_aaaa ? "系统DNS剥离AAAA (已旁路)" : "正常";

  $("diagMappedEndpoint").textContent = probe.mapped_endpoint || "STUN 未获取到公网映射";
  const stunBadge = $("diagStunBadge");
  if (probe.port_preserved) {
    stunBadge.textContent = "端口保真 ✓";
    stunBadge.className = "badge badge-ok";
  } else if (probe.outbound_ok) {
    stunBadge.textContent = "存在改写";
    stunBadge.className = "badge badge-warn";
  } else {
    stunBadge.textContent = "未连通";
    stunBadge.className = "badge badge-neutral";
  }

  $("diagInbound").textContent = probe.inbound_udp ? "主动入站可达 ✓" : (probe.port_preserved ? "依赖 SPI 打洞" : "需同房中继");
  $("diagFwProfiles").textContent = `专用:${fw.private_enabled ? "开" : "关"} / 公用:${fw.public_enabled ? "开" : "关"}`;
  $("diagFwRules").textContent = `${(fw.active_rules || []).length} 条`;

  $("diagNicBadge").textContent = nic.mocked ? "MockNIC 演练" : (st.running ? `${realNicName()} 运行中` : `${realNicName()} 待机`);
  $("diagNicPrefix").textContent = `${(st.running && st.room?.local_vip) || state.config.localVip}/16 · MTU ${(st.running && nic.mtu) || resolvedStandbyMTU(state.config)}`;

  $("cntOut").textContent = String(tap.captured_out || 0);
  $("cntFan").textContent = String(tap.fanned_out || 0);
  $("cntIn").textContent = String(tap.injected_in || 0);
  $("cntDedup").textContent = String(tap.dropped_dedup || 0);
  $("cntUni").textContent = `${tap.unicast_tx || 0}/${tap.unicast_rx || 0}`;
  $("cntFrag").textContent = `${tap.fragments_sent || 0}/${tap.fragments_reassembled || 0}`;

  $("btnDiagUseRedirect").classList.toggle("hidden", !conflicts.has_tun_conflict);

  const tbody = $("adapterTableBody");
  const adapters = conflicts.adapters || [];
  if (!adapters.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="micro-muted">暂无 IPv4 网卡扫描数据，请点击「网络体检」</td></tr>';
  } else {
    tbody.innerHTML = "";
    for (const a of adapters) {
      const tr = document.createElement("tr");
      const status = a.is_proxy_conflict
        ? '<span class="badge badge-warn">TUN 广播冲突</span>'
        : a.is_tun
        ? '<span class="badge badge-neutral">TUN 接口</span>'
        : '<span class="badge badge-ok">物理/普通</span>';
      tr.innerHTML = `
        <td>${escapeHtml(a.interface_alias)}</td>
        <td class="mono">${escapeHtml(a.ipv4 || "-")}</td>
        <td class="mono">${a.metric}</td>
        <td>${a.has_default_route ? '<span class="badge badge-accent">0.0.0.0/0</span>' : "-"}</td>
        <td>${status}</td>
      `;
      tbody.appendChild(tr);
    }
  }

  const v6Body = $("v6AddrTableBody");
  const v6List = probe.addresses || [];
  if (!v6List.length) {
    v6Body.innerHTML = '<tr><td colspan="4" class="micro-muted">未检测到全局 IPv6 地址</td></tr>';
  } else {
    v6Body.innerHTML = "";
    for (const item of v6List) {
      const tr = document.createElement("tr");
      const stableTag = item.is_stable
        ? '<span class="badge badge-ok">稳定后缀 (首选)</span>'
        : '<span class="badge badge-neutral">临时隐私后缀</span>';
      tr.innerHTML = `
        <td>${escapeHtml(item.interface_alias)}</td>
        <td class="mono selectable" style="word-break:break-all">${escapeHtml(item.address)}</td>
        <td class="mono">${escapeHtml(item.suffix_origin || "-")}</td>
        <td>${stableTag}</td>
      `;
      v6Body.appendChild(tr);
    }
  }
}

function logMatchesFilter(rec) {
  if (state.levelFilter !== "ALL" && rec.level !== state.levelFilter) return false;
  if (!state.search) return true;
  const hay = `${rec.component || ""} ${rec.msg || ""} ${rec.attrs ? JSON.stringify(rec.attrs) : ""}`.toLowerCase();
  return hay.includes(state.search);
}

function createLogRow(rec) {
  const row = document.createElement("div");
  row.className = "log-row";
  const ts = rec.ts ? new Date(rec.ts).toTimeString().slice(0, 8) : "--:--:--";
  const attrStr = rec.attrs && Object.keys(rec.attrs).length ? " " + JSON.stringify(rec.attrs) : "";
  row.innerHTML = `
    <span class="log-ts">${escapeHtml(ts)}</span>
    <span class="log-lvl lvl-${escapeHtml(rec.level)}">${escapeHtml(rec.level)}</span>
    <span class="log-comp" title="${escapeHtml(rec.component || "core")}">${escapeHtml(rec.component || "core")}</span>
    <span class="log-msg">${escapeHtml((rec.msg || "") + attrStr)}</span>
  `;
  return row;
}

function renderLogs() {
  const box = $("logStream");
  const frag = document.createDocumentFragment();
  for (const rec of state.logs) {
    if (logMatchesFilter(rec)) {
      frag.appendChild(createLogRow(rec));
    }
  }
  box.innerHTML = "";
  box.appendChild(frag);
  if ($("chkAutoScroll").checked) {
    box.scrollTop = box.scrollHeight;
  }
}

function appendLiveLog(rec) {
  state.logs.push(rec);
  if (state.logs.length > 500) state.logs.shift();
  if (!logMatchesFilter(rec)) return;
  const box = $("logStream");
  box.appendChild(createLogRow(rec));
  while (box.childElementCount > 500) {
    box.removeChild(box.firstElementChild);
  }
  if ($("chkAutoScroll").checked) {
    box.scrollTop = box.scrollHeight;
  }
}

async function refreshStatus() {
  const data = await api("/api/status");
  renderStatus(data);
}

function connectSSE() {
  if (state.es) state.es.close();
  const es = new EventSource("/api/events");
  state.es = es;
  es.addEventListener("log", (ev) => {
    try {
      appendLiveLog(JSON.parse(ev.data));
    } catch {
      // ignore
    }
  });
  es.addEventListener("status", (ev) => {
    try {
      renderStatus(JSON.parse(ev.data));
    } catch {
      // ignore
    }
  });
}

function applyRedirectBypass() {
  state.config.bridgeMode = "sendto_redirect";
  saveConfig();
  syncConfigInputs();
  const running = !!(state.status && state.status.running);
  showToast(running ? "已切换为 sendto_redirect，请重启联机生效" : "已预设 sendto_redirect 兼容模式");
}

async function runPingAll(triggerBtn) {
  const oldText = triggerBtn.textContent;
  triggerBtn.disabled = true;
  triggerBtn.textContent = "测速中...";
  try {
    const res = await api("/api/peers/ping", {
      method: "POST",
      body: JSON.stringify({ peer_id: "all", count: 5 }),
    });
    const list = res.results || [];
    for (const r of list) {
      state.peerPings[r.peer_id] = r;
    }
    await refreshStatus();
    showToast(`已完成 ${list.length} 位队友延迟与抖动测试`);
  } catch (err) {
    showToast("全员测速失败: " + err.message, true);
  } finally {
    triggerBtn.textContent = oldText;
    triggerBtn.disabled = false;
  }
}

function wireEvents() {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  $("btnJumpGames").addEventListener("click", () => switchView("games"));

  document.querySelectorAll(".role-tab").forEach((btn) => {
    btn.addEventListener("click", () => applyRoleChoice(btn.dataset.role));
  });

  $("inpQuickName").addEventListener("input", (e) => {
    state.config.localName = e.target.value.trim() || "Player";
    $("cfgLocalName").value = state.config.localName;
    saveConfig();
  });

  // Settings drawer
  $("btnOpenSettings").addEventListener("click", openDrawer);
  $("btnPanelSettings").addEventListener("click", openDrawer);
  $("btnCloseSettings").addEventListener("click", closeDrawer);
  $("drawerBackdrop").addEventListener("click", closeDrawer);

  $("cfgRole").addEventListener("change", (e) => {
    const role = e.target.value;
    if (!state.config.customVip) {
      $("cfgLocalVIP").value = role === "host" ? "10.66.0.1" : "10.66.0.2";
    }
  });

  $("cfgLocalVIP").addEventListener("input", () => {
    state.config.customVip = true;
  });

  async function restartEngineWithCurrentConfig(successToast) {
    if (state.busyEngine) return;
    state.busyEngine = true;
    const btn = $("btnToggleEngine");
    if (btn) btn.disabled = true;
    try {
      await api("/api/stop", { method: "POST" });
      await api("/api/start", {
        method: "POST",
        body: JSON.stringify({
          local_name: state.config.localName || "Host",
          role: state.config.role || "host",
          local_vip: state.config.localVip || "10.66.0.1",
          listen_port: Number(state.config.listenPort) || 0,
          active_game_id: state.config.gameId || "war3_124e",
          bridge_mode: state.config.bridgeMode || "auto",
          mtu_mode: state.config.mtuMode || "auto",
          dry_run: !!state.config.dryRun,
        }),
      });
      await refreshStatus();
      showToast(successToast || "配置已应用并重启联机");
    } catch (err) {
      await refreshStatus().catch(() => {});
      showToast("重启切换失败: " + err.message, true);
    } finally {
      state.busyEngine = false;
      if (btn) btn.disabled = false;
      if (state.status) renderStatus({ status: state.status, counters: state.counters, test_server: state.testServer });
    }
  }

  $("cfgDryRun").addEventListener("change", () => {
    state.config.dryRun = $("cfgDryRun").checked;
    saveConfig();
    syncConfigInputs(true);
    if (state.status) renderStatus({ status: state.status, counters: state.counters, test_server: state.testServer });
  });

  $("btnSaveSettings").addEventListener("click", async () => {
    const vip = $("cfgLocalVIP").value.trim() || "10.66.0.1";
    const portNum = parseInt($("cfgPort").value, 10);
    if (Number.isNaN(portNum) || portNum < 0 || portNum > 65535) {
      return showToast("UDP 端口必须在 0 - 65535 之间", true);
    }
    state.config.localName = $("cfgLocalName").value.trim() || "Host";
    state.config.role = $("cfgRole").value;
    state.config.localVip = vip;
    state.config.listenPort = portNum;
    state.config.bridgeMode = $("cfgBridge").value;
    state.config.mtuMode = ($("cfgMTUMode") && $("cfgMTUMode").value) || "auto";
    state.config.dryRun = $("cfgDryRun").checked;
    saveConfig();
    syncConfigInputs(true);
    closeDrawer();

    const running = !!(state.status && state.status.running);
    const liveDry = !!(state.status?.nic?.mocked ?? state.status?.room?.dry_run);
    if (running && liveDry !== state.config.dryRun) {
      await restartEngineWithCurrentConfig(state.config.dryRun ? "已切回无驱动演练模式并重启" : `已关闭演练模式并切回 ${realNicName()} 真实网卡`);
      return;
    }
    showToast(running ? "配置已保存（将在下次重启联机后全部生效）" : "配置已保存");
  });

  $("btnResetCfg").addEventListener("click", () => {
    state.config = { ...DEFAULT_CONFIG };
    saveConfig();
    syncConfigInputs(true);
    if (state.status) renderStatus({ status: state.status, counters: state.counters, test_server: state.testServer });
    showToast("已恢复默认参数");
  });

  $("btnExitDryRun")?.addEventListener("click", () =>
    withButtonBusy($("btnExitDryRun"), "切换中...", async () => {
      state.config.dryRun = false;
      saveConfig();
      syncConfigInputs(true);
      if (state.status && state.status.running) {
        await restartEngineWithCurrentConfig(`已退出演练模式并切回真实 ${realNicName()} 网卡`);
        return;
      }
      if (state.status) renderStatus({ status: state.status, counters: state.counters, test_server: state.testServer });
      showToast(`已关闭演练模式，启动联机将使用真实 ${realNicName()} 网卡`);
    })
  );

  $("btnResetIdentity").addEventListener("click", async () => {
    try {
      await api("/api/identity/reset", { method: "POST" });
      state.peerPings = {};
      await refreshStatus();
      closeDrawer();
      showToast("已生成新身份密钥并清空缓存队友");
    } catch (err) {
      showToast("重置身份失败: " + err.message, true);
    }
  });

  // Theme & Accent
  $("btnThemeToggle").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    applyAppearance(next, null);
  });

  document.querySelectorAll("#themeModeGroup [data-theme-choice]").forEach((btn) => {
    btn.addEventListener("click", () => applyAppearance(btn.dataset.themeChoice, null));
  });

  document.querySelectorAll("#accentGroup .swatch").forEach((btn) => {
    btn.addEventListener("click", () => applyAppearance(null, btn.dataset.accent));
  });

  // Notice CTAs
  $("btnFixConflict").addEventListener("click", applyRedirectBypass);
  $("btnDiagUseRedirect").addEventListener("click", applyRedirectBypass);
  $("btnQuickDryRun").addEventListener("click", () => {
    state.config.dryRun = true;
    saveConfig();
    syncConfigInputs();
    if (state.status) renderStatus({ status: state.status, counters: state.counters, test_server: state.testServer });
    showToast("已开启无驱动演练模式 (Dry-Run)");
  });

  // Probe & Export Diagnostics
  $("btnProbe").addEventListener("click", async () => {
    try {
      const res = await api("/api/probe", {
        method: "POST",
        body: JSON.stringify({ port: Number(state.config.listenPort) || 0 }),
      });
      await refreshStatus();
      if (res.warning) {
        showToast("体检完成（含警告）: " + res.warning, true);
      } else {
        showToast("已完成本地 IPv6 与冲突体检");
      }
    } catch (err) {
      showToast("体检失败: " + err.message, true);
    }
  });

  $("btnDiagExport").addEventListener("click", async () => {
    try {
      const res = await api("/api/diag/export", { method: "POST" });
      showToast("诊断快照已导出: " + res.path);
    } catch (err) {
      showToast("导出失败: " + err.message, true);
    }
  });

  // Engine Start / Stop
  $("btnToggleEngine").addEventListener("click", async () => {
    if (state.busyEngine) return;
    state.busyEngine = true;
    const btn = $("btnToggleEngine");
    btn.disabled = true;

    try {
      if (state.status && state.status.running) {
        $("engineBtnText").textContent = "正在停止...";
        await api("/api/stop", { method: "POST" });
        showToast("已安全停止联机并回收网卡规则");
      } else {
        $("engineBtnText").textContent = "正在启动...";
        await api("/api/start", {
          method: "POST",
          body: JSON.stringify({
            local_name: state.config.localName || "Host",
            role: state.config.role || "host",
            local_vip: state.config.localVip || "10.66.0.1",
            listen_port: Number(state.config.listenPort) || 0,
            active_game_id: state.config.gameId || "war3_124e",
            bridge_mode: state.config.bridgeMode || "auto",
            mtu_mode: state.config.mtuMode || "auto",
            dry_run: !!state.config.dryRun,
          }),
        });
        showToast("纯 IPv6 虚拟局域网已启动");
      }
      await refreshStatus();
    } catch (err) {
      showToast("操作失败: " + err.message, true);
      if (/wintun|utun|administrator|root|access is denied|管理员|演练模式/i.test(err.message || "")) {
        $("nonAdminNotice").classList.remove("hidden");
      }
    } finally {
      state.busyEngine = false;
      btn.disabled = false;
      if (state.status) renderStatus({ status: state.status, counters: state.counters, test_server: state.testServer });
    }
  });

  // Copy local join code
  $("btnCopyCode").addEventListener("click", async () => {
    const val = $("txtJoinCode").value.trim();
    if (!val) return showToast("请先启动联机以生成加入码", true);
    const ok = await copyText(val, "已复制 v6e:// 加入码，可直接粘贴发给好友");
    if (ok) {
      const lbl = $("btnCopyLabel");
      lbl.textContent = "已复制 ✓";
      clearTimeout(lbl._t);
      lbl._t = setTimeout(() => {
        lbl.textContent = "复制加入码";
      }, 1800);
    }
  });

  // Add remote peer
  const submitJoinCode = async () => {
    const inp = $("inpJoinCode");
    const code = inp.value.trim();
    if (!code) return showToast("请先粘贴好友的 v6e:// 加入码", true);
    try {
      const res = await api("/api/peers/add", {
        method: "POST",
        body: JSON.stringify({ join_code: code }),
      });
      inp.value = "";
      await refreshStatus();
      const name = res.peer && (res.peer.name || res.peer.vip);
      if (res.warning) {
        showToast(res.warning, false);
      } else {
        showToast(`已添加队友 ${name || ""}，正在同步打洞`);
      }
    } catch (err) {
      showToast("加入码无效或添加失败: " + err.message, true);
    }
  };
  $("btnAddPeer").addEventListener("click", submitJoinCode);
  $("inpJoinCode").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      submitJoinCode();
    }
  });

  // Ping All peers & Mesh operations
  $("btnPingAllLobby").addEventListener("click", () => runPingAll($("btnPingAllLobby")));
  $("btnLabPingAll").addEventListener("click", () => runPingAll($("btnLabPingAll")));
  $("btnRunMatrix").addEventListener("click", () => runMatrixTest($("btnRunMatrix")));
  $("btnPathTestAll").addEventListener("click", () => runPathTestAll($("btnPathTestAll")));
  $("btnAutoVIP").addEventListener("click", () => runAutoVIP($("btnAutoVIP")));
  $("btnApplyVIPSuggest").addEventListener("click", () =>
    withButtonBusy($("btnApplyVIPSuggest"), "应用中...", async () => {
      try {
        const res = await api("/api/mesh/apply-vip", { method: "POST", body: "{}" });
        const nextVip = res?.status?.room?.local_vip;
        const nextRole = res?.status?.room?.role;
        if (nextVip) {
          state.config.localVip = nextVip;
          state.config.customVip = true;
        }
        if (nextRole) {
          state.config.role = nextRole;
        }
        saveConfig();
        showToast("已切换为房主建议虚拟 IP 并完成自通告");
        await refreshStatus();
      } catch (err) {
        showToast("应用失败: " + err.message, true);
      }
    })
  );
  $("btnSyncHostGame")?.addEventListener("click", () =>
    withButtonBusy($("btnSyncHostGame"), "同步中...", async () => {
      const targetId = state.mismatchTargetGame;
      if (!targetId) return;
      const g = (state.games || []).find((x) => x.id === targetId) || { id: targetId, name: gameTitle(targetId) };
      await selectGame(g);
    })
  );
  $("btnDismissVIPSuggest").addEventListener("click", async () => {
    try {
      await api("/api/mesh/dismiss-vip", { method: "POST", body: "{}" });
    } catch (err) {
      showToast("忽略建议失败: " + err.message, true);
    }
    await refreshStatus();
  });

  // Connectivity Lab: Preflight Auto Check
  $("btnRunPreflight").addEventListener("click", async () => {
    const btn = $("btnRunPreflight");
    btn.disabled = true;
    btn.textContent = "探测中...";
    try {
      const data = await api("/api/preflight", { method: "POST" });
      renderPreflightResult(data);
      await refreshStatus();
      showToast(data.overall_ready ? "前置体检全项就绪" : "前置体检完成，请查看注意点");
    } catch (err) {
      showToast("前置体检失败: " + err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "运行前置全项自检";
    }
  });

  // Connectivity Lab: Test Server start/stop
  $("chkTestSrvLoopback").addEventListener("change", () => {
    $("chkTestSrvLoopback").dataset.touched = "1";
  });

  $("btnToggleTestSrv").addEventListener("click", async () => {
    if (state.busyTestSrv) return;
    state.busyTestSrv = true;
    const btn = $("btnToggleTestSrv");
    btn.disabled = true;
    try {
      if (state.testServer && state.testServer.running) {
        const res = await api("/api/testserver/stop", { method: "POST" });
        state.testServer = res.test_server;
        showToast("已关闭 IPv6 测试服务");
      } else {
        const portVal = parseInt($("inpTestSrvPort").value, 10) || 0;
        const res = await api("/api/testserver/start", {
          method: "POST",
          body: JSON.stringify({
            port: portVal,
            bind_vip: $("chkTestSrvVIP").checked,
            loopback: $("chkTestSrvLoopback").checked,
          }),
        });
        state.testServer = res.test_server;
        showToast(`测试服务已开启，监听 :${res.test_server.port}`);
      }
      renderTestServer(state.testServer);
    } catch (err) {
      showToast("操作测试服务失败: " + err.message, true);
    } finally {
      state.busyTestSrv = false;
      btn.disabled = false;
      if (state.testServer) renderTestServer(state.testServer);
    }
  });

  $("btnCopyTestEndpoint").addEventListener("click", () => {
    if (!state.testServer || !state.testServer.running) return;
    const ep = `[${state.testServer.listen_v6}]:${state.testServer.port}`;
    copyText(ep, `已复制测试地址: ${ep}`);
  });

  $("btnCopyTNC").addEventListener("click", () => {
    const cmd = $("tsTNCCommand").textContent.trim();
    if (cmd && cmd !== "--") copyText(cmd, "已复制 PowerShell Test-NetConnection 命令");
  });

  $("btnFillSelfTest").addEventListener("click", () => {
    if (!state.testServer || !state.testServer.running) return;
    $("inpProbeTarget").value = `[${state.testServer.listen_v6}]:${state.testServer.port}`;
  });

  // Connectivity Lab: Remote Endpoint Probe
  const submitRemoteProbe = async () => {
    const target = $("inpProbeTarget").value.trim();
    if (!target) return showToast("请输入对方测试地址，格式如 [2408:...]:38800", true);
    const btn = $("btnRunRemoteProbe");
    btn.disabled = true;
    btn.textContent = "探测中...";
    try {
      const res = await api("/api/testserver/probe", {
        method: "POST",
        body: JSON.stringify({
          target,
          count: Number($("selProbeCount").value) || 6,
        }),
      });
      if (res.report) {
        renderRemoteProbeResult(res.report);
      }
      await refreshStatus();
    } catch (err) {
      showToast("探测失败: " + err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "发起探测";
    }
  };
  $("btnRunRemoteProbe").addEventListener("click", submitRemoteProbe);
  $("inpProbeTarget").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      submitRemoteProbe();
    }
  });

  // Packet Tap controls
  const syncTapSettings = async () => {
    try {
      await api("/api/tap", {
        method: "POST",
        body: JSON.stringify({
          enabled: $("chkTapEnabled").checked,
          hex: $("chkTapHex").checked,
        }),
      });
      showToast("已更新发现包抓包透视选项");
    } catch (err) {
      showToast("设置抓包失败: " + err.message, true);
    }
  };
  $("chkTapEnabled").addEventListener("change", syncTapSettings);
  $("chkTapHex").addEventListener("change", syncTapSettings);

  // Logs filter / search / clear
  document.querySelectorAll("#logLevelGroup .filter-chip").forEach((c) => {
    c.addEventListener("click", () => {
      document.querySelectorAll("#logLevelGroup .filter-chip").forEach((x) => x.classList.remove("active"));
      c.classList.add("active");
      state.levelFilter = c.dataset.level;
      renderLogs();
    });
  });

  $("inpLogSearch").addEventListener("input", (e) => {
    state.search = e.target.value.trim().toLowerCase();
    renderLogs();
  });

  $("btnClearLogs").addEventListener("click", () => {
    state.logs = [];
    renderLogs();
  });

  // Live uptime tick
  setInterval(() => {
    if (state.status && state.status.running) {
      $("sidebarTimer").textContent = formatDuration(state.status.started_at);
    }
  }, 1000);
}

async function boot() {
  applyPlatformCopy();
  initAppearance();
  syncConfigInputs();
  wireEvents();

  const [gamesRes, logsRes] = await Promise.all([
    api("/api/games"),
    api("/api/logs?limit=300"),
  ]);
  state.games = gamesRes.games || [];
  state.logs = logsRes.events || [];

  await refreshStatus();
  renderLogs();
  connectSSE();

  setInterval(() => {
    refreshStatus().catch(() => {});
  }, 4000);
}

boot().catch((e) => showToast("界面初始化失败: " + e.message, true));
