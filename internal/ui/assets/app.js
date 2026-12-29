(() => {
  "use strict";

  const VIEW_TITLES = {
    dashboard: "仪表盘",
    peers: "节点",
    files: "极速快传",
    logs: "请求",
    games: "配置",
    tools: "工具",
    about: "关于",
  };

  const DRAWER_META = {
    diag: { title: "体检与测试台", act: "preflight", actTitle: "立即运行一键体检" },
    theme: { title: "主题" },
    routing: { title: "去中心化 Mesh 路由" },
    network: { title: "进阶配置" },
    system: { title: "常规与进程控制" },
    disclaimer: { title: "免责声明" },
  };

  const GAME_BADGES = {
    war3_124e: "W3",
    cs16_p47: "CS",
    ron_tp: "RoN",
    open_world: "MC",
    generic_lan: "LAN",
  };

  const state = {
    view: "dashboard",
    dashTab: "peers",
    peersSub: "cards",
    status: null,
    counters: null,
    testServer: null,
    games: [],
    logs: [],
    logLevel: "ALL",
    logComp: "",
    logSearch: "",
    selectedTopoPeer: "",
    configHydrated: false,
    userRole: localStorage.getItem("v6_role") || "host",
    userVIPCustomized: localStorage.getItem("v6_vip_custom") === "1",
    dryRunPref: localStorage.getItem("v6_dry_run"),
    prevBytes: null,
    peakTx: 0,
    peakRx: 0,
    txHist: Array(24).fill(0),
    rxHist: Array(24).fill(0),
    txDisp: Array(24).fill(0),
    rxDisp: Array(24).fill(0),
    sparkRaf: 0,
    selectedHops: 2,
    routingDirty: false,
    activeDrawer: "",
    winPinned: false,
    fileDrop: null,
    fileMode: "auto",
    fileCfgHydrated: false,
    pendingBrowserFile: null,
    seenPendingFiles: new Set(),
    bannerPendingId: "",
  };

  const $ = (id) => document.getElementById(id);

  function pulseClass(el, cls, ms = 420) {
    if (!el) return;
    el.classList.remove(cls);
    void el.offsetWidth;
    el.classList.add(cls);
    if (ms > 0) setTimeout(() => el.classList.remove(cls), ms);
  }

  // Foolproof 3-layer clipboard copy: Native Win32 (Admin WebView2) -> Clipboard API -> off-screen textarea
  async function copyText(text, triggerEl = null, label = "内容") {
    const val = String(text || "").trim();
    if (!val || val === "-" || val === "未检测到") {
      toast(`暂无可复制的${label}`, "warn");
      return false;
    }
    let ok = false;
    if (typeof window.v6WinCopyText === "function") {
      try { ok = Boolean(await window.v6WinCopyText(val)); } catch (_) {}
    }
    if (!ok && navigator.clipboard?.writeText) {
      try { await navigator.clipboard.writeText(val); ok = true; } catch (_) {}
    }
    if (!ok) {
      try {
        const ta = document.createElement("textarea");
        ta.value = val;
        ta.setAttribute("readonly", "");
        ta.style.cssText = "position:fixed;left:-9999px;top:-9999px;opacity:0;";
        document.body.appendChild(ta);
        ta.select();
        ta.setSelectionRange(0, val.length);
        ok = document.execCommand("copy");
        ta.remove();
      } catch (_) {}
    }
    if (ok) {
      if (triggerEl) pulseClass(triggerEl, "copied", 1600);
      const preview = val.length > 36 ? val.slice(0, 36) + "..." : val;
      toast(`已复制${label}：${preview}`, "ok");
    } else {
      toast(`复制${label}失败，请手动选中复制`, "warn");
    }
    return ok;
  }

  function positionNavIndicator() {
    const nav = $("sideNav");
    const ind = $("navIndicator");
    if (!nav || !ind) return;
    const active = nav.querySelector(".nav-btn.active");
    if (!active) return;
    const y = active.offsetTop + Math.round((active.offsetHeight - 18) / 2);
    ind.style.transform = `translateY(${y}px)`;
  }

  function openDrawer(key) {
    const meta = DRAWER_META[key];
    if (!meta) return;
    state.activeDrawer = key;
    $("drawerTitle").textContent = meta.title;
    const actBtn = $("btnDrawerAct");
    if (actBtn) {
      if (meta.act) {
        actBtn.dataset.drawerAct = meta.act;
        actBtn.title = meta.actTitle || "刷新";
        actBtn.classList.remove("hidden");
      } else {
        actBtn.classList.add("hidden");
      }
    }
    document.querySelectorAll(".drawer-pane").forEach((p) => p.classList.toggle("active", p.id === "dp-" + key));
    const layer = $("drawerLayer");
    if (layer) {
      layer.classList.add("open");
      layer.setAttribute("aria-hidden", "false");
    }
  }

  function closeDrawer() {
    state.activeDrawer = "";
    const layer = $("drawerLayer");
    if (layer) {
      layer.classList.remove("open");
      layer.setAttribute("aria-hidden", "true");
    }
  }

  function positionTabSlider(container) {
    if (!container) return;
    const slider = container.querySelector(".tab-slider");
    const active = container.querySelector(".tab-pill.active");
    if (!slider || !active) return;
    const w = active.offsetWidth;
    if (w <= 0) return;
    slider.style.width = `${w}px`;
    slider.style.transform = `translateX(${active.offsetLeft}px)`;
  }

  function syncAllTabSliders() {
    positionTabSlider($("dashTableTabs"));
    positionTabSlider($("peersSubTabs"));
    positionTabSlider($("segLogLevel"));
  }

  function setModeSlider(mode) {
    const idx = mode === "bypass" ? 1 : (mode === "direct" ? 2 : 0);
    const wrap = $("modePills");
    if (wrap) wrap.style.setProperty("--idx", String(idx));
    document.querySelectorAll("#modePills .mode-pill").forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
  }

  function syncQuickToggleCard(cardId, active, pop = false) {
    const card = $(cardId);
    if (!card) return;
    const prev = card.classList.contains("active");
    card.classList.toggle("active", Boolean(active));
    if (pop && prev !== Boolean(active)) {
      pulseClass(card.querySelector(".tp-icon"), "pop", 380);
    }
  }

  function esc(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function toast(msg, kind = "info") {
    const host = $("toastStack");
    if (!host) return;
    const el = document.createElement("div");
    el.className = "toast " + kind;
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity .24s";
      setTimeout(() => el.remove(), 250);
    }, 3200);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      cache: "no-store",
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function splitBytes(n) {
    n = Math.max(0, Number(n || 0));
    if (n < 1024) return { num: String(Math.round(n)), unit: "B" };
    if (n < 1048576) return { num: (n / 1024).toFixed(1), unit: "KB" };
    if (n < 1073741824) return { num: (n / 1048576).toFixed(1), unit: "MB" };
    return { num: (n / 1073741824).toFixed(2), unit: "GB" };
  }

  function fmtBytes(n) {
    const p = splitBytes(n);
    return `${p.num} ${p.unit}`;
  }

  function fmtDuration(startIso) {
    if (!startIso) return "00:00:00";
    const sec = Math.floor(Math.max(0, Date.now() - new Date(startIso).getTime()) / 1000);
    const h = String(Math.floor(sec / 3600)).padStart(2, "0");
    const m = String(Math.floor((sec % 3600) / 60)).padStart(2, "0");
    const s = String(sec % 60).padStart(2, "0");
    return `${h}:${m}:${s}`;
  }

  function carrierShortCode(hint) {
    if (!hint) return "v6";
    if (hint.includes("电信")) return "电信";
    if (hint.includes("联通")) return "联通";
    if (hint.includes("移动")) return "移动";
    if (hint.includes("教育")) return "教育";
    return "v6";
  }

  // Native Frameless WebView2 Chrome (Slim Full-Width 34px Bar + Always-on-Top Pin)
  function initNativeChrome() {
    if (typeof window.v6WinDrag !== "function") return;
    $("winBar")?.classList.remove("hidden");
    document.querySelectorAll("[data-drag-region]").forEach((el) => {
      el.addEventListener("mousedown", (e) => {
        if (e.button !== 0 || e.target.closest("button, input, select, a, textarea")) return;
        window.v6WinDrag();
      });
      el.addEventListener("dblclick", (e) => {
        if (e.target.closest("button, input, select, a, textarea")) return;
        window.v6WinToggleMax?.();
      });
    });
    $("btnWinPin")?.addEventListener("click", async () => {
      state.winPinned = !state.winPinned;
      $("btnWinPin")?.classList.toggle("pinned", state.winPinned);
      await window.v6WinSetTopMost?.(state.winPinned);
      toast(state.winPinned ? "窗口已置顶" : "已取消窗口置顶", "info");
    });
    $("btnWinMin")?.addEventListener("click", () => window.v6WinMinimize?.());
    $("btnWinMax")?.addEventListener("click", () => window.v6WinToggleMax?.());
    $("btnWinClose")?.addEventListener("click", () => window.v6WinHide?.());
  }

  // Theme (Default Dark matching the Apple-clean reference screenshot)
  function applyTheme(theme) {
    const dark = theme !== "light";
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    localStorage.setItem("v6_theme", dark ? "dark" : "light");
    $("iconSun")?.classList.toggle("hidden", !dark);
    $("iconMoon")?.classList.toggle("hidden", dark);
    if ($("lblThemeText")) $("lblThemeText").textContent = dark ? "浅色外观" : "深色外观";
    if ($("menuThemeVal")) $("menuThemeVal").textContent = dark ? "深色" : "浅色";
    document.querySelectorAll("[data-theme-pick]").forEach((b) => {
      b.classList.toggle("active", (b.dataset.themePick === "dark") === dark);
    });
    window.v6WinSetTheme?.(dark);
  }

  // Navigation (Supports "about" inline sub-page under "tools" + gliding blue sidebar pill)
  function switchView(view) {
    if (!VIEW_TITLES[view]) return;
    closeDrawer();
    state.view = view;
    $("viewTitle").textContent = VIEW_TITLES[view];
    const navKey = view === "about" ? "tools" : view;
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === navKey));
    document.querySelectorAll(".view").forEach((p) => p.classList.toggle("active", p.id === "view-" + view));
    $("btnHeaderBack")?.classList.toggle("hidden", view !== "about");
    $("btnProbe")?.classList.toggle("hidden", view === "tools" || view === "about");
    requestAnimationFrame(() => {
      positionNavIndicator();
      syncAllTabSliders();
    });
    if (view === "peers" && state.status) {
      if (state.peersSub === "topo") renderTopologySVG($("topologySvg"), state.status, true);
      if (state.peersSub === "matrix") renderMatrix(state.status);
    }
    if (view === "logs") renderLogs();
  }

  function switchDashTab(tab) {
    state.dashTab = tab;
    document.querySelectorAll("#dashTableTabs .tab-pill").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    positionTabSlider($("dashTableTabs"));
    document.querySelectorAll(".dash-tab-pane").forEach((p) => p.classList.toggle("active", p.id === "dt-" + tab));
    if (tab === "topo" && state.status) renderTopologySVG($("miniTopologySvg"), state.status, false);
    if (tab === "events") renderDashEvents();
  }

  function switchPeersSub(sub) {
    state.peersSub = sub;
    document.querySelectorAll("#peersSubTabs .tab-pill").forEach((b) => b.classList.toggle("active", b.dataset.sub === sub));
    positionTabSlider($("peersSubTabs"));
    document.querySelectorAll("#view-peers .subpane").forEach((p) => p.classList.toggle("active", p.id === "ps-" + sub));
    if (sub === "topo" && state.status) renderTopologySVG($("topologySvg"), state.status, true);
    if (sub === "matrix" && state.status) renderMatrix(state.status);
  }

  function setRoleUI(role, applyDefaultVIP = false) {
    const r = role === "peer" ? "peer" : "host";
    state.userRole = r;
    localStorage.setItem("v6_role", r);
    $("chkHostRole").checked = r === "host";
    $("lblRoleSwitchTitle").textContent = r === "host" ? "房主模式" : "队友模式";
    $("lblRoleSwitchSub").textContent = r === "host" ? "默认 10.66.0.1" : "自动分配不冲突 IP";
    $("heroRoleTag").textContent = r === "host" ? "房主" : "队友";

    if (applyDefaultVIP && !state.userVIPCustomized) {
      const defPeer = state.status?.default_peer_vip || "10.66.0.2";
      const nextVIP = r === "host" ? "10.66.0.1" : defPeer;
      $("inpLocalVIP").value = nextVIP;
      $("lblQuickVIP").textContent = nextVIP;
      $("heroMainIP").textContent = nextVIP;
      pulseClass($("lblQuickVIP"), "val-pop", 300);
      pulseClass($("heroMainIP"), "val-pop", 300);
      if ($("inpQuickName").value === "Host" && r === "peer") $("inpQuickName").value = "Player";
      else if ($("inpQuickName").value === "Player" && r === "host") $("inpQuickName").value = "Host";
    }
  }

  function currentRoomPayload() {
    const gameId = state.status?.active_game?.id || state.status?.room?.active_game_id || "generic_lan";
    return {
      local_name: ($("inpQuickName").value || "Player").trim(),
      role: state.userRole,
      local_vip: ($("inpLocalVIP").value || "").trim(),
      listen_port: Number($("inpListenPort").value || 0),
      active_game_id: gameId,
      bridge_mode: $("selBridgeMode").value || "auto",
      transport_proto: $("selTransportProto")?.value || "auto",
      mtu_mode: $("selMTUMode").value || "auto",
      dry_run: $("inpDryRun").checked,
    };
  }

  async function restartEngineWithCurrentConfig() {
    try {
      if (state.status?.running) await api("/api/stop", { method: "POST" });
      const res = await api("/api/start", { method: "POST", body: JSON.stringify(currentRoomPayload()) });
      if (res.status) applySnapshot({ status: res.status, counters: state.counters, test_server: state.testServer });
      toast("已按当前配置重启联机引擎", "ok");
    } catch (err) {
      toast("重启失败: " + err.message, "err");
    }
  }

  function hydrateConfigOnce(st) {
    if (state.configHydrated || !st) return;
    state.configHydrated = true;
    const room = st.room || {};
    if (room.local_name) $("inpQuickName").value = room.local_name;
    if (room.role === "host" || room.role === "peer") setRoleUI(room.role, false);
    else setRoleUI(state.userRole, false);

    if (room.local_vip) {
      $("inpLocalVIP").value = room.local_vip;
      $("lblQuickVIP").textContent = room.local_vip;
      $("heroMainIP").textContent = room.local_vip;
    } else if (state.userRole === "peer" && st.default_peer_vip) {
      $("inpLocalVIP").value = st.default_peer_vip;
      $("lblQuickVIP").textContent = st.default_peer_vip;
      $("heroMainIP").textContent = st.default_peer_vip;
    }
    if (room.listen_port) $("inpListenPort").value = String(room.listen_port);
    if (room.bridge_mode) $("selBridgeMode").value = room.bridge_mode;
    if (room.transport_proto && $("selTransportProto")) $("selTransportProto").value = room.transport_proto;
    if (room.mtu_mode) $("selMTUMode").value = room.mtu_mode;

    // Safeguard: never overwrite user's explicit Dry-Run choice on subsequent SSE/polling frames.
    if (state.dryRunPref === "1") $("inpDryRun").checked = true;
    else if (state.dryRunPref === "0") $("inpDryRun").checked = false;
    else $("inpDryRun").checked = Boolean(room.dry_run);

    syncDryRunUI(st);
  }

  function syncDryRunUI(st, pop = false) {
    const activeDry = Boolean(st?.running && st?.room?.dry_run);
    const pendingDry = Boolean($("inpDryRun").checked);
    const isDry = activeDry || pendingDry;
    $("adminNotice")?.classList.toggle("hidden", !(state.canElevate && !isDry));
    $("chkQuickVNIC").checked = !isDry;
    syncQuickToggleCard("cardQuickVNIC", !isDry, pop);
    $("lblVnicSub").textContent = isDry ? "演练模式 (Mock)" : (st?.running ? "WinTun 已开启" : "WinTun 真实模式");
    const notice = $("dryRunNotice");
    if (isDry) {
      notice.classList.remove("hidden");
      $("dryRunNoticeText").textContent = activeDry
        ? "当前正运行无驱动演练模式 (Dry-Run)，仅使用内存模拟网卡；正式进游戏请开启虚拟网卡。"
        : "已切换至无驱动演练模式 (Dry-Run)；正式进游戏前请切回真实 WinTun 网卡。";
    } else {
      notice.classList.add("hidden");
    }
  }

  function renderGameMismatch(st) {
    const notice = $("gameMismatchNotice");
    const txt = $("gameMismatchText");
    const btn = $("btnSyncHostGame");
    if (!st || !st.running || !Array.isArray(st.peers) || st.peers.length === 0) {
      notice.classList.add("hidden");
      return;
    }
    const myGame = st.active_game?.id || st.room?.active_game_id || "";
    const myRole = st.room?.role || state.userRole;
    const gameName = (id) => state.games.find((g) => g.id === id)?.name || id;
    if (myRole !== "host") {
      const hostPeer = st.peers.find((p) => p.role === "host" && p.game_id && p.game_id !== myGame);
      if (hostPeer) {
        txt.textContent = `房主「${hostPeer.name || hostPeer.id}」正在使用「${gameName(hostPeer.game_id)}」，与本机「${gameName(myGame)}」不一致。`;
        btn.dataset.targetGame = hostPeer.game_id;
        btn.classList.remove("hidden");
        notice.classList.remove("hidden");
        return;
      }
    } else {
      const diffs = st.peers.filter((p) => p.game_id && p.game_id !== myGame);
      if (diffs.length > 0) {
        txt.textContent = `队友「${diffs.map((p) => p.name || p.id).join("、")}」游戏规则与房主不一致，请提醒对方同步。`;
        btn.classList.add("hidden");
        notice.classList.remove("hidden");
        return;
      }
    }
    notice.classList.add("hidden");
  }

  function drawSingleSpark(lineEl, areaEl, arr) {
    if (!lineEl || !areaEl) return;
    const w = 220, h = 76, padTop = 8, padBottom = 4;
    const maxVal = Math.max(512, ...arr);
    const step = w / Math.max(1, arr.length - 1);
    const pts = arr.map((v, i) => [i * step, h - padBottom - (v / maxVal) * (h - padTop - padBottom)]);
    let d = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
    for (let i = 1; i < pts.length; i++) {
      const [x0, y0] = pts[i - 1], [x1, y1] = pts[i];
      const cx = ((x0 + x1) / 2).toFixed(1);
      d += ` C ${cx} ${y0.toFixed(1)}, ${cx} ${y1.toFixed(1)}, ${x1.toFixed(1)} ${y1.toFixed(1)}`;
    }
    lineEl.setAttribute("d", d);
    areaEl.setAttribute("d", `${d} L ${w} ${h} L 0 ${h} Z`);
  }

  function animateSparklines() {
    if (state.sparkRaf) cancelAnimationFrame(state.sparkRaf);
    const fromTx = state.txDisp.slice();
    const fromRx = state.rxDisp.slice();
    const toTx = state.txHist.slice();
    const toRx = state.rxHist.slice();
    const t0 = performance.now();
    const dur = 420;
    const stepFrame = (now) => {
      const raw = Math.min(1, (now - t0) / dur);
      const ease = 1 - Math.pow(1 - raw, 3);
      for (let i = 0; i < toTx.length; i++) {
        state.txDisp[i] = fromTx[i] + (toTx[i] - fromTx[i]) * ease;
        state.rxDisp[i] = fromRx[i] + (toRx[i] - fromRx[i]) * ease;
      }
      drawSingleSpark($("sparkTxLine"), $("sparkTxArea"), state.txDisp);
      drawSingleSpark($("sparkRxLine"), $("sparkRxArea"), state.rxDisp);
      if (raw < 1) state.sparkRaf = requestAnimationFrame(stepFrame);
      else state.sparkRaf = 0;
    };
    state.sparkRaf = requestAnimationFrame(stepFrame);
  }

  function updateSpeeds(st, counters) {
    let totalTx = Number(counters?.unicast_tx_bytes || 0);
    let totalRx = Number(counters?.unicast_rx_bytes || 0);
    if (Array.isArray(st?.peers)) {
      let ptx = 0, prx = 0;
      for (const p of st.peers) {
        ptx += Number(p.telemetry?.tx_bytes || 0);
        prx += Number(p.telemetry?.rx_bytes || 0);
      }
      totalTx = Math.max(totalTx, ptx);
      totalRx = Math.max(totalRx, prx);
    }
    const now = Date.now();
    let txBps = 0, rxBps = 0;
    if (state.prevBytes && now > state.prevBytes.at) {
      const dt = Math.max(0.5, (now - state.prevBytes.at) / 1000);
      txBps = Math.max(0, (totalTx - state.prevBytes.tx) / dt);
      rxBps = Math.max(0, (totalRx - state.prevBytes.rx) / dt);
    }
    state.prevBytes = { tx: totalTx, rx: totalRx, at: now };
    state.peakTx = Math.max(state.peakTx, txBps);
    state.peakRx = Math.max(state.peakRx, rxBps);

    const txP = splitBytes(txBps);
    const rxP = splitBytes(rxBps);
    $("rateTxNum").textContent = txP.num;
    $("rateTxUnit").textContent = txP.unit + "/s";
    $("rateRxNum").textContent = rxP.num;
    $("rateRxUnit").textContent = rxP.unit + "/s";
    $("totalTx").textContent = "累计 " + fmtBytes(totalTx);
    $("totalRx").textContent = "累计 " + fmtBytes(totalRx);
    $("peakTx").textContent = "峰值 " + fmtBytes(state.peakTx) + "/s";
    $("peakRx").textContent = "峰值 " + fmtBytes(state.peakRx) + "/s";
    $("arrTx")?.classList.toggle("active", txBps > 32);
    $("arrRx")?.classList.toggle("active", rxBps > 32);

    state.txHist.push(txBps);
    state.rxHist.push(rxBps);
    if (state.txHist.length > 24) state.txHist.shift();
    if (state.rxHist.length > 24) state.rxHist.shift();
    animateSparklines();
  }

  function routeLabel(tel, nameMap) {
    const m = tel?.route_mode || "unknown";
    const tk = tel?.transport_kind || "";
    const dc = tel?.diag_code || "";
    if (m === "direct" || m === "punched") {
      if (tk === "lan_v4") return { text: "局域网直连", cls: "good" };
      if (tk === "ipv6_tcp") return { text: "TCP 加密直连", cls: "good" };
      return m === "direct" ? { text: "零跳直连", cls: "good" } : { text: "打洞直连", cls: "good" };
    }
    if (m === "relayed") {
      const hops = tel.relay_hops || 1;
      const via = Array.isArray(tel.relay_path) && tel.relay_path.length >= 3
        ? tel.relay_path.slice(1, -1).map((id) => nameMap[id] || id.slice(0, 5)).join("→")
        : (nameMap[tel.relay_via] || tel.relay_via || "节点");
      if (dc === "lan_single_egress") return { text: `同网单出口 · ${via}`, cls: "good" };
      if (dc === "same_carrier_pool_isolation") return { text: `同池绕行 · ${via}`, cls: "warn" };
      if (dc === "lan_ap_isolation") return { text: `AP隔离绕行 · ${via}`, cls: "warn" };
      return { text: tel.bypassed ? `绕堵 · ${via}` : `${hops}跳 · ${via}`, cls: "warn" };
    }
    if (dc === "same_carrier_pool_isolation") return { text: "同池隔离", cls: "warn" };
    if (dc === "lan_ap_isolation") return { text: "AP 隔离", cls: "warn" };
    if (dc === "asymmetric_direct_oneway") return { text: "单向受阻", cls: "warn" };
    if (m === "unreachable") return { text: "离线", cls: "" };
    return { text: "连接中", cls: "" };
  }

  function renderRoutingControls(rcfg) {
    if (!rcfg) return;
    $("chkQuickRelay").checked = Boolean(rcfg.allow_relay);
    if ($("chkAboutRelay")) $("chkAboutRelay").checked = Boolean(rcfg.allow_relay);
    syncQuickToggleCard("cardQuickRelay", Boolean(rcfg.allow_relay), false);
    const mode = !rcfg.allow_relay ? "direct" : (rcfg.auto_bypass_degraded ? "bypass" : "mesh");
    setModeSlider(mode);
    const tp = rcfg.transport_proto || "auto";
    if ($("selTransportProto") && document.activeElement !== $("selTransportProto")) {
      $("selTransportProto").value = tp;
    }
    document.querySelectorAll("#segTransportProto .seg-pill").forEach((b) => {
      b.classList.toggle("active", b.dataset.proto === tp);
    });
    if ($("lblTransportBadge") && $("lblTransportMode")) {
      if (tp === "tcp") {
        $("lblTransportBadge").textContent = "强制 TCP";
        $("lblTransportBadge").className = "micro-pill good";
        $("lblTransportMode").textContent = "已锁定 IPv6 TCP（传文件/抗限速）";
      } else if (tp === "udp") {
        $("lblTransportBadge").textContent = "强制 UDP";
        $("lblTransportBadge").className = "micro-pill";
        $("lblTransportMode").textContent = "已锁定仅走 UDP（最低游戏延迟）";
      } else {
        $("lblTransportBadge").textContent = "自动双模";
        $("lblTransportBadge").className = "micro-pill good";
        $("lblTransportMode").textContent = "UDP 优先 · 受阻自动切 TCP";
      }
    }
    $("statMaxHops").textContent = String(rcfg.max_relay_hops || 2);
    const rateTxt = rcfg.relay_rate_limit_kbps > 0 ? `${rcfg.relay_rate_limit_kbps} Kbps` : "不限速";
    $("lblMeshGroupSub").textContent = `${rcfg.allow_relay ? `全互联直连 + ≤${rcfg.max_relay_hops}跳中继` : "纯零跳直连"} · ${rateTxt}`;
    if ($("menuRoutingVal")) {
      $("menuRoutingVal").textContent = `${rcfg.allow_relay ? `≤${rcfg.max_relay_hops} 跳` : "纯直连"} · ${rateTxt}`;
    }

    if (state.routingDirty) return;
    $("chkAllowRelay").checked = Boolean(rcfg.allow_relay);
    $("chkAutoBypass").checked = Boolean(rcfg.auto_bypass_degraded);
    state.selectedHops = rcfg.max_relay_hops || 2;
    document.querySelectorAll("#segMaxHops .tab-pill").forEach((b) => b.classList.toggle("active", Number(b.dataset.hops) === state.selectedHops));
    const limOn = Number(rcfg.relay_rate_limit_kbps || 0) > 0;
    $("chkEnableRateLimit").checked = limOn;
    $("rateLimitBox").classList.toggle("hidden", !limOn);
    if (limOn) $("inpRelayRateKbps").value = String(rcfg.relay_rate_limit_kbps);
  }

  function renderPeers(st) {
    const peers = Array.isArray(st?.peers) ? st.peers : [];
    const nameMap = {};
    for (const p of peers) nameMap[p.id] = p.name || p.id;
    const pathMap = {};
    for (const pt of st?.path_tests || []) pathMap[pt.peer_id] = pt;

    const directCnt = peers.filter((p) => ["direct", "punched"].includes(p.telemetry?.route_mode)).length;
    const relayCnt = peers.filter((p) => p.telemetry?.route_mode === "relayed").length;
    const onlineCnt = directCnt + relayCnt;
    const offlineCnt = peers.length - onlineCnt;

    $("navPeerCount").textContent = String(peers.length);
    $("tabPeerNum").textContent = String(peers.length);
    $("lblDirectCnt").textContent = String(directCnt);
    $("lblRelayCnt").textContent = String(relayCnt);
    $("lblGroupOnline").textContent = String(onlineCnt);
    const ratio = peers.length > 0 ? Math.round((directCnt / peers.length) * 100) : 0;
    $("meshRatioFill").style.width = `${ratio}%`;

    const warnPill = $("lblGroupWarn");
    if (offlineCnt > 0) {
      warnPill.textContent = `${offlineCnt} 离线`;
      warnPill.classList.remove("hidden");
    } else {
      warnPill.classList.add("hidden");
    }

    const hasConflict = peers.some((p) => p.telemetry?.vip_conflict);
    const isHost = (st?.room?.role || state.userRole) === "host";
    $("btnAutoVIP").classList.toggle("hidden", !(isHost && hasConflict && st?.running));

    // Row 3 Card 3: Node Status Pills (show live peers if any, else IPv6/STUN probes)
    const pillsHost = $("dashProbePills");
    if (peers.length > 0) {
      pillsHost.innerHTML = "";
      peers.slice(0, 2).forEach((p) => {
        const tel = p.telemetry || {};
        const ok = ["direct", "punched", "relayed"].includes(tel.route_mode);
        const rtt = tel.rtt_ms > 0 ? `${tel.rtt_ms.toFixed(0)} ms` : (ok ? "已连通" : "探测中");
        const el = document.createElement("div");
        el.className = "probe-pill";
        el.innerHTML = `
          <span class="pp-badge">${esc((p.name || p.id).slice(0, 1).toUpperCase())}<i class="pdot ${ok ? "ok" : "warn"}"></i></span>
          <span class="tnum">${esc(p.name || p.id)} · ${esc(rtt)}</span>
        `;
        pillsHost.appendChild(el);
      });
    } else {
      const pr = st?.self_probe || {};
      const v6Txt = pr.outbound_ok ? `${Number(pr.outbound_rtt_ms || 0).toFixed(0)} ms` : (pr.has_global_v6 ? "就绪" : "无 IPv6");
      const stunTxt = pr.port_preserved ? "端口保真" : (pr.outbound_ok ? "中继可用" : "待检测");
      pillsHost.innerHTML = `
        <div class="probe-pill"><span class="pp-badge">v6<i class="pdot ${pr.has_global_v6 ? "ok" : "warn"}"></i></span><span class="tnum">${esc(v6Txt)}</span></div>
        <div class="probe-pill"><span class="pp-badge">ST<i class="pdot ${pr.port_preserved ? "ok" : "warn"}"></i></span><span class="tnum">${esc(stunTxt)}</span></div>
      `;
    }

    // Row 4 Left Table: Live Peers
    const tblHost = $("dashPeersTable");
    if (peers.length === 0) {
      tblHost.innerHTML = `<div class="empty-msg">尚未加入队友 · 点击右上蓝色按钮启动联机，复制本机加入码发给好友或直接粘贴好友的 v6e:// 加入码。</div>`;
    } else {
      const rowsHtml = peers.map((p) => {
        const tel = p.telemetry || {};
        const rl = routeLabel(tel, nameMap);
        const rtt = tel.rtt_ms > 0 ? `${tel.rtt_ms.toFixed(1)} ms` : "-";
        return `
          <tr>
            <td><span class="t-user"><span class="t-av">${esc((p.name || p.id).slice(0, 1).toUpperCase())}</span>${esc(p.name || p.id)}</span></td>
            <td class="tnum"><button class="ip-copy-chip" data-copy-ip="${esc(p.vip || "")}" title="点击复制队友虚拟 IP">${esc(p.vip || "-")}</button></td>
            <td><span class="micro-pill ${rl.cls}"${tel.diag_hint ? ` title="${esc(tel.diag_hint)}"` : ""}>${esc(rl.text)}</span></td>
            <td class="tnum t-num">${esc(rtt)}</td>
            <td class="tnum t-num">${esc(fmtBytes(tel.rx_bytes))} / ${esc(fmtBytes(tel.tx_bytes))}</td>
            <td class="t-acts">
              <button class="tiny-txt-btn" data-act="ping" data-id="${esc(p.id)}">测速</button>
              &nbsp;<button class="tiny-txt-btn" data-act="punch" data-id="${esc(p.id)}">打洞</button>
              &nbsp;<button class="tiny-txt-btn" data-act="remove" data-id="${esc(p.id)}">✕</button>
            </td>
          </tr>
        `;
      }).join("");
      tblHost.innerHTML = `
        <table class="clean-table">
          <thead><tr><th>成员</th><th>虚拟 IP</th><th>出口路由</th><th class="t-num">延迟</th><th class="t-num">下载 / 上传</th><th class="t-acts">操作</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      `;
    }

    // View 2 Detailed Peer Cards
    const grid = $("peerGrid");
    if (peers.length === 0) {
      grid.innerHTML = `<div class="empty-msg">暂无房间成员，请在「仪表盘」粘贴好友的 v6e:// 加入码。</div>`;
      return;
    }
    grid.innerHTML = "";
    for (const p of peers) {
      const tel = p.telemetry || {};
      const rl = routeLabel(tel, nameMap);
      const pt = pathMap[p.id];
      const card = document.createElement("div");
      card.className = "pc-card";
      card.innerHTML = `
        <div class="sq-top">
          <div>
            <div class="set-t">${esc(p.name || p.id)} <span class="micro-pill">${p.role === "host" ? "房主" : "队友"}</span></div>
            <div class="set-d tnum"><button class="ip-copy-chip" data-copy-ip="${esc(p.vip || "")}" title="点击复制虚拟 IP">${esc(p.vip || "-")}</button> · ${esc(tel.endpoint || p.v6 || "-")}</div>
          </div>
          <span class="micro-pill ${rl.cls}">${esc(rl.text)}</span>
        </div>
        <div class="pc-metrics mono">
          <div><span class="hm-k">延迟</span><b>${tel.rtt_ms > 0 ? tel.rtt_ms.toFixed(1) + " ms" : "-"}</b></div>
          <div><span class="hm-k">丢包</span><b>${Number(tel.loss_pct || 0).toFixed(0)}%</b></div>
          <div><span class="hm-k">收发</span><b>${esc(fmtBytes(tel.rx_bytes))} / ${esc(fmtBytes(tel.tx_bytes))}</b></div>
        </div>
        ${tel.vip_conflict ? `<div class="pc-note">VIP 冲突 · 建议改为 <b class="mono">${esc(tel.suggested_vip || "待分配")}</b></div>` : ""}
        ${tel.diag_hint ? `<div class="pc-note${tel.diag_code === "same_carrier_pool_isolation" || tel.diag_code === "lan_ap_isolation" || tel.diag_code === "asymmetric_direct_oneway" ? " warn" : ""}">${esc(tel.diag_hint)}</div>` : ""}
        ${pt ? `<div class="pc-note">${esc(pt.verdict)}</div>` : ""}
        <div class="pc-acts">
          <button class="pill-btn ghost xs" data-act="ping" data-id="${esc(p.id)}">测速</button>
          <button class="pill-btn ghost xs" data-act="path" data-id="${esc(p.id)}">验证通路</button>
          <button class="pill-btn ghost xs" data-act="punch" data-id="${esc(p.id)}">同步打洞</button>
          <button class="pill-btn danger xs" data-act="remove" data-id="${esc(p.id)}">移除</button>
        </div>
      `;
      grid.appendChild(card);
    }
  }

  function renderDashEvents() {
    const host = $("dashEventsTable");
    if (!host) return;
    const recent = state.logs.slice(-6).reverse();
    $("tabEventNum").textContent = String(state.logs.length);
    if (recent.length === 0) {
      host.innerHTML = `<div class="empty-msg">暂无实时事件。</div>`;
      return;
    }
    const rows = recent.map((r) => {
      const d = r.ts ? new Date(r.ts) : new Date();
      const ts = `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}:${String(d.getSeconds()).padStart(2, "0")}`;
      return `<tr><td class="tnum">${esc(ts)}</td><td><span class="log-lv lv-${esc(r.level || "INFO")}">${esc(r.level || "INFO")}</span></td><td class="tnum">${esc(r.component || "core")}</td><td>${esc(r.msg || "")}</td></tr>`;
    }).join("");
    host.innerHTML = `<table class="clean-table"><thead><tr><th>时间</th><th>级别</th><th>模块</th><th>事件</th></tr></thead><tbody>${rows}</tbody></table>`;
    positionTabSlider($("dashTableTabs"));
  }

  function renderTopologySVG(svg, st, interactive) {
    if (!svg) return;
    const nodes = Array.isArray(st?.topology?.nodes) ? st.topology.nodes : [];
    const edges = Array.isArray(st?.topology?.edges) ? st.topology.edges : [];
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    const NS = "http://www.w3.org/2000/svg";
    const mk = (tag, attrs = {}) => {
      const el = document.createElementNS(NS, tag);
      for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
      return el;
    };
    const vb = (svg.getAttribute("viewBox") || "0 0 640 360").split(" ").map(Number);
    const cx = vb[2] / 2, cy = vb[3] / 2;
    const rx = vb[2] * 0.30, ry = vb[3] * 0.32;

    if (nodes.length === 0) {
      const t = mk("text", { x: cx, y: cy, "text-anchor": "middle", fill: "var(--text-3)", "font-size": 12.5 });
      t.textContent = "启动组网并加入队友后自动绘制网状拓扑";
      svg.appendChild(t);
      return;
    }

    const pos = {};
    const selfNode = nodes.find((n) => n.is_self) || nodes[0];
    const others = nodes.filter((n) => n.peer_id !== selfNode.peer_id);
    pos[selfNode.peer_id] = { x: cx, y: cy };
    others.forEach((n, idx) => {
      const a = (Math.PI * 2 * idx) / Math.max(1, others.length) - Math.PI / 2;
      pos[n.peer_id] = { x: cx + Math.cos(a) * rx, y: cy + Math.sin(a) * ry };
    });

    for (const e of edges) {
      const a = pos[e.from], b = pos[e.to];
      if (!a || !b) continue;
      const line = mk("line", {
        x1: a.x, y1: a.y, x2: b.x, y2: b.y,
        stroke: e.active && e.direct ? "var(--green)" : e.active ? "var(--amber)" : "var(--text-3)",
        "stroke-width": e.active ? 2.2 : 1.1,
        "stroke-opacity": e.active ? 0.85 : 0.3,
      });
      if (!e.active) line.setAttribute("stroke-dasharray", "3 4");
      svg.appendChild(line);
      if (interactive && e.rtt_ms > 0) {
        const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
        svg.appendChild(mk("rect", { x: mx - 20, y: my - 9, width: 40, height: 17, rx: 8, fill: "var(--card)", stroke: "var(--hairline)" }));
        const l = mk("text", { x: mx, y: my + 3, "text-anchor": "middle", fill: "var(--text-2)", "font-size": 10, class: "mono" });
        l.textContent = `${e.rtt_ms.toFixed(0)}ms`;
        svg.appendChild(l);
      }
    }

    for (const n of others) {
      if (n.route_mode === "relayed" && Array.isArray(n.relay_path) && n.relay_path.length >= 3) {
        const pts = n.relay_path.map((id) => pos[id]).filter(Boolean);
        if (pts.length >= 2) {
          svg.appendChild(mk("polyline", {
            points: pts.map((p) => `${p.x},${p.y}`).join(" "),
            fill: "none", stroke: "var(--amber)", "stroke-width": 2.6, class: "topo-edge-relay",
          }));
        }
      }
    }

    const r = interactive ? 20 : 15;
    for (const n of nodes) {
      const p = pos[n.peer_id];
      if (!p) continue;
      const g = mk("g", { class: "topo-node" });
      const col = n.is_self ? "var(--blue)" : (["direct", "punched"].includes(n.route_mode) ? "var(--green)" : n.route_mode === "relayed" ? "var(--amber)" : "var(--text-3)");
      g.appendChild(mk("circle", { cx: p.x, cy: p.y, r, fill: "var(--card)", stroke: col, "stroke-width": 2.6 }));
      const txt = mk("text", { x: p.x, y: p.y + 4, "text-anchor": "middle", fill: "var(--text)", "font-size": interactive ? 11 : 9.5, "font-weight": 700 });
      txt.textContent = (n.name || n.peer_id).slice(0, 5);
      g.appendChild(txt);
      if (interactive) {
        const sub = mk("text", { x: p.x, y: p.y + 33, "text-anchor": "middle", fill: "var(--text-3)", "font-size": 10, class: "mono" });
        sub.textContent = n.vip || "";
        g.appendChild(sub);
        g.addEventListener("click", () => {
          state.selectedTopoPeer = n.peer_id;
          renderTopoInspector(n);
        });
      }
      svg.appendChild(g);
    }
    if (interactive) {
      const active = nodes.find((n) => n.peer_id === state.selectedTopoPeer) || selfNode;
      if (active) renderTopoInspector(active);
    }
  }

  function renderTopoInspector(n) {
    const body = $("topoInspectorBody");
    if (!body || !n) return;
    const peerObj = (state.status?.peers || []).find((p) => p.id === n.peer_id);
    const tel = peerObj?.telemetry || {};
    const pathText = Array.isArray(n.relay_path) && n.relay_path.length >= 2 ? n.relay_path.join(" → ") : (n.is_self ? "本机节点" : "直连 / 探测中");
    const tkLabel = tel.transport_kind === "lan_v4" ? "局域网 IPv4 (<1ms)" : (tel.transport_kind === "mesh_relay" ? "去中心化中继" : (n.is_self ? (state.status?.lan_only_mode ? "仅局域网单出口" : state.status?.lan_anchor_active ? "局域网出口中枢" : "双栈 IPv6 + LAN") : "纯 IPv6"));
    body.innerHTML = `
      <div><b>${esc(n.name || n.peer_id)}</b> ${n.is_self ? "(本机)" : ""}</div>
      <div class="mono">VIP: ${esc(n.vip || "-")}</div>
      <div>通道: <b>${esc(tkLabel)}</b></div>
      <div>模式: <b>${esc(n.route_mode || "-")}</b> · 跳数: <b>${esc(n.relay_hops || 0)}</b></div>
      <div class="mono">路径: ${esc(pathText)}</div>
      <div class="mono">RTT: ${n.rtt_ms > 0 ? n.rtt_ms.toFixed(1) + " ms" : "-"} · 丢包: ${Number(n.loss_pct || 0).toFixed(0)}%</div>
      ${tel.diag_hint ? `<div class="pc-note${tel.diag_code === "same_carrier_pool_isolation" || tel.diag_code === "lan_ap_isolation" || tel.diag_code === "asymmetric_direct_oneway" ? " warn" : ""}" style="margin-top:6px">${esc(tel.diag_hint)}</div>` : ""}
    `;
  }

  function renderMatrix(st) {
    const wrap = $("matrixWrap");
    const rows = Array.isArray(st?.matrix) ? st.matrix : [];
    if (rows.length === 0) {
      wrap.innerHTML = `<div class="empty-msg">连接至少 1 位队友后点击右上角「运行全网互测」生成矩阵。</div>`;
      return;
    }
    const ids = new Map();
    for (const r of rows) {
      ids.set(r.from, r.from_name || r.from);
      for (const c of r.rows || []) ids.set(c.to, c.to_name || c.to);
    }
    const cols = Array.from(ids.entries());
    const rowByFrom = new Map(rows.map((r) => [r.from, r]));
    let html = `<table class="matrix-table mono"><thead><tr><th>源 \\ 目标</th>${cols.map(([, nm]) => `<th>${esc(nm)}</th>`).join("")}</tr></thead><tbody>`;
    for (const [fid, fname] of cols) {
      const cellMap = new Map((rowByFrom.get(fid)?.rows || []).map((c) => [c.to, c]));
      html += `<tr><th>${esc(fname)}</th>`;
      for (const [tid] of cols) {
        if (fid === tid) html += `<td class="matrix-cell mc-self">—</td>`;
        else {
          const c = cellMap.get(tid);
          if (!c) html += `<td class="matrix-cell mc-self">待测</td>`;
          else if (!c.ok) html += `<td class="matrix-cell mc-bad">${c.reason === "not_in_table" ? "未互加" : "丢包"}</td>`;
          else {
            const cls = c.rtt_ms < 45 ? "mc-good" : c.rtt_ms < 100 ? "mc-mid" : "mc-slow";
            html += `<td class="matrix-cell ${cls}" title="丢包 ${c.loss_pct.toFixed(0)}% · ${esc(c.route_mode)}">${c.rtt_ms.toFixed(0)}ms</td>`;
          }
        }
      }
      html += `</tr>`;
    }
    html += `</tbody></table>`;
    wrap.innerHTML = html;
  }

  function renderGames() {
    const grid = $("gameGrid");
    if (!grid) return;
    const activeID = state.status?.active_game?.id || state.status?.room?.active_game_id || "generic_lan";
    $("statGameCount").textContent = String(state.games.length || 5);
    grid.innerHTML = "";
    for (const g of state.games) {
      const btn = document.createElement("button");
      btn.className = "game-tile" + (g.id === activeID ? " active" : "");
      btn.innerHTML = `
        <span class="g-icon">${esc(GAME_BADGES[g.id] || "LAN")}</span>
        <div>
          <div class="g-name">${esc(g.name)}</div>
          <div class="g-desc">${esc(g.version_hint || g.pre_launch_hint || "")}</div>
        </div>
      `;
      btn.addEventListener("click", async () => {
        try {
          await api("/api/game", { method: "POST", body: JSON.stringify({ game_id: g.id }) });
          toast(`已切换游戏规则：${g.name}`, "ok");
          await refreshStatus();
        } catch (err) { toast(err.message, "err"); }
      });
      grid.appendChild(btn);
    }
    const gen = state.games.find((g) => g.id === "generic_lan");
    if (gen) {
      $("chkGenericAll").checked = Boolean(gen.broadcast_all_ports);
      if (Array.isArray(gen.discovery_ports) && gen.discovery_ports.length > 0 && !$("inpGenericPorts").value) {
        $("inpGenericPorts").value = gen.discovery_ports.map((p) => (p.start === p.end ? String(p.start) : `${p.start}-${p.end}`)).join(", ");
      }
    }
  }

  function renderLogs() {
    const host = $("logStream");
    if (!host) return;
    const q = state.logSearch.toLowerCase();
    const list = state.logs.filter((r) => {
      if (state.logLevel !== "ALL" && r.level !== state.logLevel) return false;
      if (state.logComp && r.component !== state.logComp) return false;
      if (q && !`${r.component || ""} ${r.msg || ""} ${JSON.stringify(r.attrs || {})}`.toLowerCase().includes(q)) return false;
      return true;
    }).slice(-180).reverse();

    host.innerHTML = "";
    if (list.length === 0) {
      host.innerHTML = `<div class="empty-msg">暂无匹配的日志记录</div>`;
      return;
    }
    for (const r of list) {
      const row = document.createElement("div");
      row.className = "log-row";
      const d = r.ts ? new Date(r.ts) : new Date();
      const ts = `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}:${String(d.getSeconds()).padStart(2, "0")}`;
      const attrs = r.attrs && Object.keys(r.attrs).length > 0
        ? Object.entries(r.attrs).map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`).join(" ")
        : "";
      row.innerHTML = `
        <span class="log-ts">${esc(ts)}</span>
        <span class="log-lv lv-${esc(r.level || "INFO")}">${esc(r.level || "INFO")}</span>
        <span class="log-comp">${esc(r.component || "core")}</span>
        <span class="log-msg">${esc(r.msg || "")}${attrs ? `<span class="log-attrs">${esc(attrs)}</span>` : ""}</span>
      `;
      host.appendChild(row);
    }
  }

  function applySnapshot(snap) {
    if (!snap) return;
    if (snap.status) state.status = snap.status;
    if (snap.counters) state.counters = snap.counters;
    if (snap.test_server) state.testServer = snap.test_server;
    if (snap.filedrop) state.fileDrop = snap.filedrop;
    if (typeof snap.can_elevate === "boolean") state.canElevate = snap.can_elevate;

    const st = state.status;
    if (!st) return;
    hydrateConfigOnce(st);

    const running = Boolean(st.running);
    const probe = st.self_probe || {};
    const fw = st.firewall || {};

    // Hero Card
    const heroCard = $("heroCard");
    const statePill = $("heroStatePill");
    if (heroCard) {
      heroCard.classList.toggle("running", running);
      if (running) heroCard.classList.remove("starting");
    }
    statePill?.classList.toggle("running", running);
    if (running) statePill?.classList.remove("starting");
    if (!heroCard?.classList.contains("starting")) {
      $("heroStateText").textContent = running ? "运行中" : "待机";
    }
    $("heroUptime").textContent = running ? fmtDuration(st.started_at) : "00:00:00";

    const vip = running ? (st.room?.local_vip || $("inpLocalVIP").value) : ($("inpLocalVIP").value || "10.66.0.1");
    $("heroMainIP").textContent = vip;
    $("lblQuickVIP").textContent = vip;
    const lanPrimary = Array.isArray(probe.lan_addrs) && probe.lan_addrs.length > 0 ? probe.lan_addrs[0] : "";
    $("heroCarrierCode").textContent = st.lan_only_mode ? "LAN" : carrierShortCode(probe.carrier_hint);
    $("heroCarrierName").textContent = st.lan_only_mode
      ? "同局域网单出口"
      : (probe.carrier_pool || probe.carrier_hint || (probe.lan_only_capable ? "局域网内网" : "IPv6 网络"));
    $("heroStableV6").textContent = probe.stable_v6 || (lanPrimary ? `LAN ${lanPrimary}` : "未检测到");
    let v6Title = probe.stable_v6 || (lanPrimary ? `局域网内网地址: ${lanPrimary}` : "");
    if (probe.temp_v6 && probe.temp_v6 !== probe.stable_v6) {
      v6Title += ` · 浏览器临时出口: ${probe.temp_v6}`;
    }
    $("heroStableV6").title = v6Title;

    const qTag = $("heroQualityTag");
    if (st.lan_only_mode) { qTag.textContent = "局域网单出口"; qTag.className = "micro-pill warn"; }
    else if (st.lan_anchor_active) { qTag.textContent = "出口中枢 · 优"; qTag.className = "micro-pill good"; }
    else if (probe.port_preserved) { qTag.textContent = "质量 优"; qTag.className = "micro-pill good"; }
    else if (probe.outbound_ok) { qTag.textContent = "中继就绪"; qTag.className = "micro-pill warn"; }
    else if (probe.lan_only_capable) { qTag.textContent = "局域网就绪"; qTag.className = "micro-pill warn"; }
    else { qTag.textContent = "待检测"; qTag.className = "micro-pill"; }

    // Top-right status check indicator
    const hasV4Conflict = Boolean(probe.conflicts?.has_tun_conflict);
    const hasV6Conflict = Boolean(probe.conflicts?.has_ipv6_tun_conflict);
    const hasConflict = hasV4Conflict || hasV6Conflict;
    const hasPoolAlert = Array.isArray(st.peers) && st.peers.some((p) => p.telemetry?.diag_code === "same_carrier_pool_isolation" && p.telemetry?.route_mode !== "relayed");
    $("btnProbe").classList.toggle("warn", hasConflict || hasPoolAlert || (!probe.has_global_v6 && !probe.lan_only_capable));
    $("conflictNotice").classList.toggle("hidden", !hasConflict);
    $("btnFixConflict")?.classList.toggle("hidden", !hasV4Conflict);
    if (hasConflict) {
      $("conflictSummary").textContent = (probe.conflicts.recommendations || [])[0] || `检测到 ${probe.conflicts.proxy_name || "代理"} 路由共存提示（可保持代理继续工作）`;
    }
    syncDryRunUI(st);

    const sugg = st.vip_suggest;
    $("vipSuggestNotice").classList.toggle("hidden", !sugg);
    if (sugg) $("vipSuggestText").textContent = `房主「${sugg.from_name || sugg.from_peer_id}」建议本机改用虚拟 IP ${sugg.suggested_vip}`;
    renderGameMismatch(st);

    // Row 2, Row 3 & Tools Menu Live Summaries
    $("lblRelayPortSub").textContent = st.room?.listen_port ? `UDP/TCP ${st.room.listen_port}` : "UDP/TCP 随机端口";
    $("lblActiveGame").textContent = st.active_game?.name || "通用局域网模式";
    $("lblActiveGameSub").textContent = `MTU ${st.nic?.mtu || 1500} · ${st.active_bridge || st.room?.bridge_mode || "auto"}`;
    const fwCnt = (fw.active_rules || []).length;
    $("statFwRules").textContent = String(fwCnt);
    if ($("drawerFwCount")) $("drawerFwCount").textContent = `${fwCnt} 条`;
    if ($("menuNetworkVal")) {
      const isDry = Boolean(st?.running ? st?.room?.dry_run : $("inpDryRun").checked);
      $("menuNetworkVal").textContent = `${vip} · ${isDry ? "Dry-Run" : "WinTun"}`;
    }
    if ($("menuDiagVal")) {
      $("menuDiagVal").textContent = hasPoolAlert
        ? "同池隔离提示"
        : (st.lan_only_mode ? "局域网单出口" : (probe.port_preserved ? "IPv6 优" : (probe.has_global_v6 ? "IPv6 就绪" : (probe.lan_only_capable ? "局域网就绪" : "一键核验"))));
    }
    $("txtJoinCode").value = st.local_join_code || "";

    renderRoutingControls(st.routing);
    updateSpeeds(st, state.counters);
    renderPeers(st);
    renderFileDrop(state.fileDrop, st.peers || []);
    renderGames();
    renderDashEvents();
    positionTabSlider($("dashTableTabs"));

    if (state.view === "dashboard" && state.dashTab === "topo") {
      renderTopologySVG($("miniTopologySvg"), st, false);
    }
    if (state.view === "peers") {
      if (state.peersSub === "topo") renderTopologySVG($("topologySvg"), st, true);
      if (state.peersSub === "matrix") renderMatrix(st);
    }

    const ts = state.testServer;
    if (ts) {
      $("btnToggleTestSrv").textContent = ts.running ? "停止测试服务" : "启动测试服务";
      $("lblTestSrvStatus").textContent = ts.running ? `监听中：[${ts.listen_v6}]:${ts.port}` : "测试服务未运行";
      $("testSrvCmdRow").classList.toggle("hidden", !ts.running);
      if (ts.running) $("txtTestSrvCmd").value = ts.tnc_command || "";
    }
  }

  function fmtSpeed(bps) {
    const v = Math.max(0, Number(bps || 0));
    if (v <= 0) return "0 B/s";
    return `${fmtBytes(v)}/s`;
  }

  function fileEngineLabel(engine) {
    if (!engine || engine === "negotiating") return "协商中";
    if (engine === "instant_dedup") return "秒传去重";
    if (engine.startsWith("multi_tcp")) return engine.replace("multi_tcp", "并发 TCP");
    if (engine.startsWith("bbr_udp")) return "BBR-UDP + FEC";
    return engine;
  }

  function fileStateMeta(st) {
    switch (st) {
      case "scanning": return { text: "FastCDC 扫描", cls: "" };
      case "offering": return { text: "握手中", cls: "" };
      case "waiting_accept": return { text: "等待对方确认", cls: "warn" };
      case "pending_accept": return { text: "待你确认接收", cls: "warn" };
      case "preparing": return { text: "校验去重块", cls: "" };
      case "transferring": return { text: "传输中", cls: "good" };
      case "verifying": return { text: "SHA-256 校验中", cls: "good" };
      case "completed": return { text: "已完成", cls: "good" };
      case "rejected": return { text: "已拒绝", cls: "warn" };
      case "canceled": return { text: "已取消", cls: "warn" };
      case "failed": return { text: "失败", cls: "warn" };
      default: return { text: st || "-", cls: "" };
    }
  }

  function setFileModeUI(mode) {
    const m = mode === "multi_tcp" || mode === "bbr_udp" ? mode : "auto";
    state.fileMode = m;
    document.querySelectorAll("#segFileMode .seg-pill").forEach((b) => {
      b.classList.toggle("active", b.dataset.fmode === m);
    });
  }

  async function acceptFileTransfer(tid) {
    if (!tid) return;
    try {
      await api("/api/files/accept", { method: "POST", body: JSON.stringify({ transfer_id: tid }) });
      toast("已确认接收，正在校验去重块并开始传输", "ok");
      await refreshStatus();
    } catch (err) { toast(err.message, "err"); }
  }

  async function rejectFileTransfer(tid) {
    if (!tid) return;
    try {
      await api("/api/files/reject", { method: "POST", body: JSON.stringify({ transfer_id: tid }) });
      toast("已拒绝该文件传输请求", "info");
      await refreshStatus();
    } catch (err) { toast(err.message, "err"); }
  }

  function createFileCardEl(tr) {
    const el = document.createElement("div");
    el.className = "fd-item is-new";
    el.dataset.fdId = tr.id;
    el.addEventListener("animationend", () => el.classList.remove("is-new"), { once: true });
    el.innerHTML = `
      <div class="fd-item-top">
        <div class="fd-item-title">
          <span class="fd-dir-pill"></span>
          <span class="fd-fname"></span>
          <span class="fd-peer-sub"></span>
        </div>
        <div class="fd-item-badges"></div>
      </div>
      <div class="fd-bar-track"><div class="fd-bar-fill"></div></div>
      <div class="fd-item-meta tnum">
        <div class="fd-metrics"></div>
        <div class="fd-item-actions"></div>
      </div>
      <div class="fd-err hidden"></div>
    `;
    return el;
  }

  function patchFileCardEl(el, tr) {
    const total = Math.max(1, Number(tr.total_bytes || 0));
    const done = Math.min(total, Number(tr.done_bytes || 0));
    const pct = tr.state === "completed" ? 100 : Math.min(99.9, (done / total) * 100);
    const st = fileStateMeta(tr.state);
    const isSend = tr.direction === "send";
    const isPending = !isSend && tr.state === "pending_accept";
    const isCancelable = ["scanning", "offering", "waiting_accept", "preparing", "transferring"].includes(tr.state);

    el.classList.toggle("fd-item-pending", isPending);

    // Static header fields (only set once or if peer name updates)
    const dirKey = `${isSend ? "send" : "recv"}|${tr.file_name}|${tr.peer_name || tr.peer_id}`;
    if (el.dataset.lastHead !== dirKey) {
      el.dataset.lastHead = dirKey;
      const dirEl = el.querySelector(".fd-dir-pill");
      dirEl.className = `fd-dir-pill ${isSend ? "send" : "recv"}`;
      dirEl.textContent = isSend ? "发送" : "接收";
      const fnameEl = el.querySelector(".fd-fname");
      fnameEl.textContent = tr.file_name || "";
      fnameEl.title = tr.file_name || "";
      el.querySelector(".fd-peer-sub").textContent = `${isSend ? "→" : "←"} ${tr.peer_name || tr.peer_id}`;
    }

    // Status & engine badges (patch only when changed)
    const throttlePill = tr.game_guard_throttled ? `<span class="micro-pill warn">游戏护航退避中</span>` : "";
    const verifyPill = (tr.verified && tr.state === "completed")
      ? `<span class="micro-pill good" title="整文件 SHA-256 已通过落盘校验：${esc(tr.file_sha256 || "")}">SHA-256 已校验 ✓</span>`
      : "";
    const badgesHtml = `<span class="micro-pill">${esc(fileEngineLabel(tr.active_engine))}</span>${throttlePill}${verifyPill}<span class="micro-pill ${st.cls}">${esc(st.text)}</span>`;
    if (el.dataset.lastBadges !== badgesHtml) {
      el.dataset.lastBadges = badgesHtml;
      el.querySelector(".fd-item-badges").innerHTML = badgesHtml;
    }

    // Smooth zero-flicker progress bar update in place
    const barEl = el.querySelector(".fd-bar-fill");
    const barCls = tr.state === "completed"
      ? "fd-bar-fill done"
      : (tr.state === "failed" || tr.state === "canceled" || tr.state === "rejected" ? "fd-bar-fill fail" : "fd-bar-fill");
    if (barEl.className !== barCls) barEl.className = barCls;
    const widthStr = `${pct.toFixed(1)}%`;
    if (barEl.style.width !== widthStr) barEl.style.width = widthStr;

    // Tabular metrics row (patch only when text changes)
    const dedupChip = tr.dedup_saved_bytes > 0 ? `<span>去重省 <b>${fmtBytes(tr.dedup_saved_bytes)}</b></span>` : "";
    const compChip = tr.compress_saved_bytes > 0 ? `<span>压缩省 <b>${fmtBytes(tr.compress_saved_bytes)}</b></span>` : "";
    const effChip = (tr.effective_speed_bps > tr.speed_bps * 1.12 && tr.effective_speed_bps > 0)
      ? `<span>等效 <b>${fmtSpeed(tr.effective_speed_bps)}</b></span>`
      : "";
    const speedPart = (tr.state === "pending_accept" || tr.state === "waiting_accept")
      ? `<span>大小 <b>${fmtBytes(total)}</b></span>`
      : `<span><b>${fmtBytes(done)}</b> / ${fmtBytes(total)} (${pct.toFixed(1)}%)</span><span>线速 <b>${fmtSpeed(tr.speed_bps)}</b></span>`;
    const metricsHtml = `${speedPart}${effChip}${dedupChip}${compChip}`;
    if (el.dataset.lastMetrics !== metricsHtml) {
      el.dataset.lastMetrics = metricsHtml;
      el.querySelector(".fd-metrics").innerHTML = metricsHtml;
    }

    // Action buttons / saved path (patch only when state/path changes)
    const isTerminal = ["completed", "failed", "canceled", "rejected"].includes(tr.state);
    let actionsHtml = "";
    if (isPending) {
      actionsHtml = `<button class="pill-btn primary xs" type="button" data-fd-accept="${esc(tr.id)}">接收文件</button><button class="pill-btn danger xs" type="button" data-fd-reject="${esc(tr.id)}">拒绝</button>`;
    } else if (isCancelable) {
      actionsHtml = `<button class="pill-btn danger xs" type="button" data-fd-cancel="${esc(tr.id)}">取消</button>`;
    } else if (isTerminal) {
      const savedSpan = (tr.file_path && !isSend && tr.state === "completed")
        ? `<span class="fd-saved-path mono" title="${esc(tr.file_path)}">已保存: ${esc(tr.file_path)}</span>`
        : "";
      actionsHtml = `${savedSpan}<button class="pill-btn ghost xs" type="button" data-fd-remove="${esc(tr.id)}" title="删除此条历史记录（不删除本地文件）">删除</button>`;
    }
    if (el.dataset.lastActions !== actionsHtml) {
      el.dataset.lastActions = actionsHtml;
      el.querySelector(".fd-item-actions").innerHTML = actionsHtml;
    }

    // Error / rejection reason
    const errText = tr.error || "";
    if (el.dataset.lastErr !== errText) {
      el.dataset.lastErr = errText;
      const errEl = el.querySelector(".fd-err");
      errEl.textContent = errText;
      errEl.classList.toggle("hidden", !errText);
    }
  }

  function renderFileDrop(fd, peers) {
    if (!fd) return;
    state.fileDrop = fd;

    // Populate target peer dropdown without clobbering user's active selection
    const sel = $("selFilePeer");
    if (sel) {
      const prevVal = sel.value;
      const list = Array.isArray(peers) ? peers : [];
      if (list.length === 0) {
        if (sel.options.length !== 1 || sel.options[0].value !== "") {
          sel.innerHTML = `<option value="">请先启动组网并添加队友</option>`;
          sel.dataset.lastHtml = "";
        }
      } else {
        const html = list.map((p) => {
          const rtt = p.telemetry?.rtt_ms > 0 ? ` · ${Math.round(p.telemetry.rtt_ms)}ms` : "";
          const mode = p.telemetry?.route_mode || "unknown";
          const ok = ["direct", "punched", "relayed"].includes(mode);
          const tag = ok ? "在线" : "连接中";
          return `<option value="${esc(p.id)}">${esc(p.name || p.id)} (${tag}${rtt})</option>`;
        }).join("");
        if (sel.dataset.lastHtml !== html) {
          sel.innerHTML = html;
          sel.dataset.lastHtml = html;
          if (prevVal && list.some((p) => p.id === prevVal)) sel.value = prevVal;
        }
      }
    }

    // Hydrate default config once
    const cfg = fd.config;
    if (cfg && !state.fileCfgHydrated) {
      state.fileCfgHydrated = true;
      setFileModeUI(cfg.mode || "auto");
      if ($("chkFileRequireConfirm")) $("chkFileRequireConfirm").checked = cfg.require_confirm !== false;
      if ($("chkFileGameGuard")) $("chkFileGameGuard").checked = cfg.game_guard !== false;
      if ($("chkFileDedup")) $("chkFileDedup").checked = cfg.enable_dedup !== false;
      if ($("chkFileCompress")) $("chkFileCompress").checked = cfg.enable_compress !== false;
      if ($("inpFileSaveDir")) $("inpFileSaveDir").value = cfg.save_dir || "";
    }

    const transfers = Array.isArray(fd.transfers) ? fd.transfers : [];
    const pendingList = [];
    let activeCnt = 0;
    let historyCnt = 0;
    let totalDedup = 0;
    let totalComp = 0;
    for (const tr of transfers) {
      if (tr.direction === "recv" && tr.state === "pending_accept") {
        pendingList.push(tr);
        if (!state.seenPendingFiles.has(tr.id)) {
          state.seenPendingFiles.add(tr.id);
          toast(`收到「${tr.peer_name || tr.peer_id}」的文件请求：${tr.file_name} (${fmtBytes(tr.total_bytes)})`, "info");
        }
      }
      if (["scanning", "offering", "waiting_accept", "preparing", "transferring", "verifying"].includes(tr.state)) activeCnt++;
      if (["completed", "failed", "canceled", "rejected"].includes(tr.state)) historyCnt++;
      totalDedup += Number(tr.dedup_saved_bytes || 0);
      totalComp += Number(tr.compress_saved_bytes || 0);
    }

    // Global Incoming File Confirmation Notice Bar (visible from ANY tab)
    const banner = $("incomingFileNotice");
    if (banner) {
      if (pendingList.length > 0) {
        const first = pendingList[0];
        state.bannerPendingId = first.id;
        const more = pendingList.length > 1 ? `（共 ${pendingList.length} 个待确认）` : "";
        const txt = `「${first.peer_name || first.peer_id}」请求向你发送文件：${first.file_name} (${fmtBytes(first.total_bytes)})${more}`;
        if ($("incomingFileText").textContent !== txt) $("incomingFileText").textContent = txt;
        banner.classList.remove("hidden");
      } else {
        state.bannerPendingId = "";
        banner.classList.add("hidden");
      }
    }

    const badge = $("navFileBadge");
    if (badge) {
      badge.classList.toggle("pending", pendingList.length > 0);
      if (pendingList.length > 0) badge.textContent = `待确认 ${pendingList.length}`;
      else if (activeCnt > 0) badge.textContent = `${activeCnt}`;
      else badge.textContent = "Beta";
    }
    if ($("lblFdActiveCount")) {
      const cntTxt = pendingList.length > 0 ? `${pendingList.length} 待确认 · ${activeCnt} 进行中` : `${activeCnt} 进行中`;
      if ($("lblFdActiveCount").textContent !== cntTxt) $("lblFdActiveCount").textContent = cntTxt;
    }
    if ($("lblFdTotalDedup")) {
      $("lblFdTotalDedup").classList.toggle("hidden", totalDedup <= 0);
      const dedupTxt = `块去重省 ${fmtBytes(totalDedup)}`;
      if ($("lblFdTotalDedup").textContent !== dedupTxt) $("lblFdTotalDedup").textContent = dedupTxt;
    }
    if ($("lblFdTotalComp")) {
      $("lblFdTotalComp").classList.toggle("hidden", totalComp <= 0);
      const compTxt = `压缩省 ${fmtBytes(totalComp)}`;
      if ($("lblFdTotalComp").textContent !== compTxt) $("lblFdTotalComp").textContent = compTxt;
    }
    if ($("btnClearFileHistory")) {
      $("btnClearFileHistory").classList.toggle("hidden", historyCnt === 0);
    }

    // In-place keyed DOM reconciliation (zero innerHTML nuke -> zero progress bar flicker!)
    const host = $("fdTransferList");
    if (!host) return;
    if (transfers.length === 0) {
      if (!host.querySelector(".empty-msg")) {
        host.innerHTML = `<div class="empty-msg">暂无文件传输任务。连接队友后，在此直接选择本地大文件即可高速直传，不影响局域网联机延迟。</div>`;
      }
      return;
    }

    const emptyEl = host.querySelector(".empty-msg");
    if (emptyEl) emptyEl.remove();

    const existing = new Map();
    for (const child of Array.from(host.children)) {
      if (child.dataset?.fdId) existing.set(child.dataset.fdId, child);
    }
    const wantedIds = new Set(transfers.map((tr) => tr.id));
    for (const [id, el] of existing) {
      if (!wantedIds.has(id)) el.remove();
    }

    transfers.forEach((tr, idx) => {
      let el = existing.get(tr.id);
      if (!el) {
        el = createFileCardEl(tr);
      }
      patchFileCardEl(el, tr);
      const curAtIdx = host.children[idx];
      if (curAtIdx !== el) {
        host.insertBefore(el, curAtIdx || null);
      }
    });
  }

  async function sendFileNow() {
    const peerId = $("selFilePeer")?.value?.trim() || "";
    const filePath = $("inpFilePath")?.value?.trim() || "";
    if (!peerId) return toast("请先选择在线接收队友", "warn");

    const mode = state.fileMode || "auto";
    const gameGuard = Boolean($("chkFileGameGuard")?.checked);
    const enableDedup = Boolean($("chkFileDedup")?.checked);
    const enableCompress = Boolean($("chkFileCompress")?.checked);

    const btn = $("btnSendFile");
    if (btn) btn.disabled = true;
    try {
      if (state.pendingBrowserFile && !filePath) {
        const form = new FormData();
        form.append("peer_id", peerId);
        form.append("mode", mode);
        form.append("streams", "4");
        form.append("game_guard", gameGuard ? "1" : "0");
        form.append("enable_dedup", enableDedup ? "1" : "0");
        form.append("enable_compress", enableCompress ? "1" : "0");
        form.append("file", state.pendingBrowserFile);
        const res = await fetch("/api/files/upload", { method: "POST", body: form });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        state.pendingBrowserFile = null;
        if ($("inpBrowserFile")) $("inpBrowserFile").value = "";
        if ($("inpFilePath")) $("inpFilePath").placeholder = "点击「选择文件」、粘贴完整本地路径，或将文件拖到此卡片...";
        toast("已开始极速直传", "ok");
      } else {
        if (!filePath) return toast("请选择本地文件或拖入文件", "warn");
        await api("/api/files/send", {
          method: "POST",
          body: JSON.stringify({
            peer_id: peerId,
            file_path: filePath,
            mode,
            streams: 4,
            game_guard: gameGuard,
            enable_dedup: enableDedup,
            enable_compress: enableCompress,
          }),
        });
        toast("已启动本地零拷贝直传", "ok");
      }
      await refreshStatus();
    } catch (err) {
      toast(err.message, "err");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function saveRoutingNow(patch = {}) {
    const cur = state.status?.routing || { allow_relay: true, auto_bypass_degraded: false, max_relay_hops: 2, relay_rate_limit_kbps: 0, transport_proto: $("selTransportProto")?.value || "auto" };
    const payload = { ...cur, ...patch };
    const res = await api("/api/routing/config", { method: "POST", body: JSON.stringify(payload) });
    state.routingDirty = false;
    return res.routing;
  }

  async function refreshStatus() {
    try { applySnapshot(await api("/api/status")); } catch (_) {}
  }
  async function loadGames() {
    try {
      const data = await api("/api/games");
      state.games = data.games || [];
      renderGames();
    } catch (_) {}
  }
  async function loadLogs() {
    try {
      const data = await api("/api/logs?limit=250");
      state.logs = data.events || [];
      renderDashEvents();
      if (state.view === "logs") renderLogs();
    } catch (_) {}
  }

  function connectSSE() {
    const es = new EventSource("/api/events");
    es.addEventListener("status", (ev) => { try { applySnapshot(JSON.parse(ev.data)); } catch (_) {} });
    es.addEventListener("log", (ev) => {
      try {
        state.logs.push(JSON.parse(ev.data));
        if (state.logs.length > 400) state.logs.shift();
        renderDashEvents();
        if (state.view === "logs") renderLogs();
      } catch (_) {}
    });
    es.addEventListener("ui_focus", () => { window.focus(); });
  }

  async function handlePeerAction(btn) {
    const act = btn.dataset.act, id = btn.dataset.id;
    btn.disabled = true;
    try {
      if (act === "ping") {
        const res = await api("/api/peers/ping", { method: "POST", body: JSON.stringify({ peer_id: id, count: 4 }) });
        toast(res.report?.verdict || "测速完成", res.report?.received > 0 ? "ok" : "warn");
      } else if (act === "path") {
        const res = await api("/api/mesh/path-test", { method: "POST", body: JSON.stringify({ peer_id: id, attempts: 3 }) });
        toast(res.result?.verdict || "验证完成", res.result?.ok ? "ok" : "warn");
      } else if (act === "punch") {
        await api("/api/peers/punch", { method: "POST", body: JSON.stringify({ peer_id: id }) });
        toast("已发送双向同步打洞脉冲", "info");
      } else if (act === "remove") {
        await api("/api/peers/remove", { method: "POST", body: JSON.stringify({ peer_id: id }) });
        toast("已移除队友", "info");
      }
      await refreshStatus();
    } catch (err) { toast(err.message, "err"); }
    finally { btn.disabled = false; }
  }

  function bindEvents() {
    $("btnToggleSidebar").addEventListener("click", () => {
      $("appShell").classList.toggle("collapsed");
      setTimeout(syncAllTabSliders, 260);
    });
    document.querySelectorAll(".nav-btn").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
    document.querySelectorAll("#dashTableTabs .tab-pill").forEach((b) => b.addEventListener("click", () => switchDashTab(b.dataset.tab)));
    document.querySelectorAll("#peersSubTabs .tab-pill").forEach((b) => b.addEventListener("click", () => switchPeersSub(b.dataset.sub)));
    $("cardJumpGames").addEventListener("click", () => switchView("games"));
    $("cardJumpPeers").addEventListener("click", () => switchView("peers"));
    $("btnJumpTools").addEventListener("click", () => switchView("tools"));
    $("groupMainTile")?.addEventListener("click", () => {
      switchView("tools");
      requestAnimationFrame(() => openDrawer("routing"));
    });
    $("btnThemeToggle").addEventListener("click", () => applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"));

    // Tools Grouped Menu -> Silky Right Slide-Over Drawers & About Sub-page
    document.querySelectorAll("[data-drawer]").forEach((btn) => {
      btn.addEventListener("click", () => openDrawer(btn.dataset.drawer));
    });
    $("btnCloseDrawer")?.addEventListener("click", closeDrawer);
    $("drawerScrim")?.addEventListener("click", closeDrawer);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && state.activeDrawer) closeDrawer();
    });
    $("btnDrawerAct")?.addEventListener("click", async () => {
      const act = $("btnDrawerAct").dataset.drawerAct;
      if (act === "preflight") $("btnRunPreflight")?.click();
    });
    document.querySelectorAll("[data-theme-pick]").forEach((btn) => {
      btn.addEventListener("click", () => applyTheme(btn.dataset.themePick));
    });
    $("btnOpenAbout")?.addEventListener("click", () => switchView("about"));
    $("btnHeaderBack")?.addEventListener("click", () => switchView("tools"));

    // About Sub-Page Actions
    $("btnAboutProbe")?.addEventListener("click", async () => {
      const btn = $("btnAboutProbe");
      btn.classList.add("spinning");
      try {
        await api("/api/probe", { method: "POST", body: JSON.stringify({ port: Number($("inpListenPort").value || 0) }) });
        await refreshStatus();
        const pr = state.status?.self_probe || {};
        toast(pr.port_preserved ? "环境检测完成：公网 IPv6 与端口保真正常" : (pr.has_global_v6 ? "环境检测完成：公网 IPv6 可用" : "未检测到公网 IPv6"), pr.has_global_v6 ? "ok" : "warn");
      } catch (err) { toast(err.message, "err"); }
      finally { btn.classList.remove("spinning"); }
    });
    $("chkAboutRelay")?.addEventListener("change", async () => {
      const on = $("chkAboutRelay").checked;
      try {
        await saveRoutingNow({ allow_relay: on });
        toast(on ? "已开启同房队友加密中转" : "已关闭中转（仅直连）", "ok");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });
    $("btnAboutCopyArch")?.addEventListener("click", () => {
      copyText("v6_4Each v2.0.0 (MIT) · 纯 Go 零 CGo 去中心化 IPv6 多跳 Mesh 局域网联机引擎", $("btnAboutCopyArch"), "项目信息");
    });
    $("btnAboutExportDiag")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/diag/export", { method: "POST" });
        toast(`诊断包已导出：${res.path}`, "ok");
      } catch (err) { toast(err.message, "err"); }
    });

    // Hero Scalloped Start/Stop CTA
    $("btnToggleEngine").addEventListener("click", async () => {
      const btn = $("btnToggleEngine");
      const heroCard = $("heroCard");
      const statePill = $("heroStatePill");
      const wasRunning = Boolean(state.status?.running);
      btn.disabled = true;
      try {
        if (wasRunning) {
          heroCard?.classList.remove("running", "starting");
          statePill?.classList.remove("running", "starting");
          $("heroStateText").textContent = "待机";
          await api("/api/stop", { method: "POST" });
          toast("已停止联机", "info");
        } else {
          pulseClass($("heroRipple"), "fire", 820);
          heroCard?.classList.add("starting");
          statePill?.classList.add("starting");
          $("heroStateText").textContent = "启动中";
          const res = await api("/api/start", { method: "POST", body: JSON.stringify(currentRoomPayload()) });
          heroCard?.classList.remove("starting");
          statePill?.classList.remove("starting");
          if (res.status) applySnapshot({ status: res.status, counters: state.counters, test_server: state.testServer });
          toast("去中心化 Mesh 已启动", "ok");
        }
        await refreshStatus();
      } catch (err) {
        heroCard?.classList.remove("starting");
        statePill?.classList.remove("starting");
        if (!state.status?.running) $("heroStateText").textContent = "待机";
        toast("操作失败: " + err.message, "err");
      } finally {
        btn.disabled = false;
      }
    });

    // Row 2 Mode Pills (智能网状 / 拥堵绕行 / 纯直连) with Spring-Gliding Blue Capsule
    document.querySelectorAll("#modePills .mode-pill").forEach((b) => {
      b.addEventListener("click", async () => {
        const m = b.dataset.mode;
        setModeSlider(m);
        try {
          if (m === "mesh") await saveRoutingNow({ allow_relay: true, auto_bypass_degraded: false });
          else if (m === "bypass") await saveRoutingNow({ allow_relay: true, auto_bypass_degraded: true });
          else await saveRoutingNow({ allow_relay: false, auto_bypass_degraded: false });
          toast(`路由模式已切换：${b.textContent.trim()}`, "ok");
          await refreshStatus();
        } catch (err) { toast(err.message, "err"); }
      });
    });

    // Row 2 Quick Relay Switch
    $("chkQuickRelay").addEventListener("change", async () => {
      const on = $("chkQuickRelay").checked;
      syncQuickToggleCard("cardQuickRelay", on, true);
      try {
        await saveRoutingNow({ allow_relay: on });
        toast(on ? "已开启队友中转" : "已关闭中转（仅直连）", "ok");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });

    // Row 2 Quick Virtual NIC Switch (ON = real WinTun, OFF = Dry-Run)
    $("chkQuickVNIC").addEventListener("change", async () => {
      const useReal = $("chkQuickVNIC").checked;
      $("inpDryRun").checked = !useReal;
      state.dryRunPref = useReal ? "0" : "1";
      localStorage.setItem("v6_dry_run", state.dryRunPref);
      syncDryRunUI(state.status, true);
      if (state.status?.running) await restartEngineWithCurrentConfig();
      else toast(useReal ? "已切回 WinTun 真实网卡" : "已切换至演练模式 (Dry-Run)", "info");
    });

    // Row 3 Card 1 Role Switch & One-Click Copy (Virtual IP + Public IPv6 + Large v6e:// Code)
    $("chkHostRole").addEventListener("change", () => setRoleUI($("chkHostRole").checked ? "host" : "peer", true));

    const doCopyVIP = async (triggerEl) => {
      const vip = ($("heroMainIP").textContent || $("inpLocalVIP").value || "").trim();
      await copyText(vip, triggerEl, "虚拟 IP");
    };
    $("btnCopyHeroVIP")?.addEventListener("click", () => doCopyVIP($("btnCopyHeroVIP")));
    $("btnCopyVIP")?.addEventListener("click", () => doCopyVIP($("btnCopyVIP")));
    $("lblQuickVIP")?.addEventListener("click", () => {
      doCopyVIP($("btnCopyVIP"));
      pulseClass($("lblQuickVIP"), "copied", 1200);
    });
    $("heroStableV6")?.addEventListener("click", () => {
      const v6 = state.status?.self_probe?.stable_v6 || "";
      copyText(v6, $("heroStableV6"), "公网 IPv6");
    });

    const doCopyJoinCode = async () => {
      const code = $("txtJoinCode").value.trim();
      if (!code) return toast("请先点击上方蓝色按钮启动组网，生成 v6e:// 加入码", "warn");
      const btn = $("btnCopyJoinCode");
      const ok = await copyText(code, btn, "v6e:// 加入码");
      if (ok && $("lblCopyJoinBtn")) {
        $("lblCopyJoinBtn").textContent = "已复制";
        setTimeout(() => {
          if ($("lblCopyJoinBtn")) $("lblCopyJoinBtn").textContent = "一键复制";
        }, 1600);
      }
    };
    $("btnCopyJoinCode")?.addEventListener("click", doCopyJoinCode);
    $("btnCopyCodeLink")?.addEventListener("click", doCopyJoinCode);
    $("btnPasteJoinCode")?.addEventListener("click", async () => {
      try {
        if (!navigator.clipboard?.readText) return toast("当前环境不支持读取剪贴板，请在输入框 Ctrl+V", "warn");
        const txt = (await navigator.clipboard.readText() || "").trim();
        if (!txt) return toast("剪贴板为空", "warn");
        $("inpPeerCode").value = txt;
        if (txt.startsWith("v6e://")) {
          await doAddPeer();
        } else {
          $("inpPeerCode").focus();
          toast("已粘贴内容，请确认格式后点击「加入」", "info");
        }
      } catch (_) {
        toast("剪贴板权限受限，请直接在下方输入框 Ctrl+V", "warn");
      }
    });
    const applyTransportProto = async (proto) => {
      const targetProto = proto || "auto";
      if ($("selTransportProto")) $("selTransportProto").value = targetProto;
      try {
        const updated = await saveRoutingNow({ transport_proto: targetProto });
        renderRoutingControls(updated || { ...(state.status?.routing || { allow_relay: true, max_relay_hops: 2, relay_rate_limit_kbps: 0 }), transport_proto: targetProto });
        toast(`传输协议已切换为：${targetProto === "tcp" ? "强制 TCP (IPv6 TCP)" : (targetProto === "udp" ? "强制 UDP" : "自动双模 (UDP优先/TCP兜底)")}`, "ok");
        await refreshStatus();
      } catch (err) {
        toast(err.message, "err");
      }
    };
    document.querySelectorAll("#segTransportProto .seg-pill").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        applyTransportProto(btn.dataset.proto);
      });
    });
    $("txtJoinCode")?.addEventListener("click", () => {
      const el = $("txtJoinCode");
      if (!el.value.trim()) return toast("请先启动组网生成 v6e:// 加入码", "warn");
      el.select();
      doCopyJoinCode();
    });

    // Quick Add Peer
    const doAddPeer = async () => {
      const code = $("inpPeerCode").value.trim();
      if (!code) return toast("请粘贴好友发来的 v6e:// 加入码", "warn");
      try {
        const res = await api("/api/peers/add", { method: "POST", body: JSON.stringify({ join_code: code }) });
        $("inpPeerCode").value = "";
        toast(res.warning || `已加入队友：${res.peer?.name || res.peer?.id || ""}`, res.warning ? "warn" : "ok");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    };
    $("btnAddPeer").addEventListener("click", doAddPeer);
    $("inpPeerCode").addEventListener("keydown", (e) => { if (e.key === "Enter") doAddPeer(); });

    // Delegated peer actions & one-click teammate IP copy
    ["dashPeersTable", "peerGrid"].forEach((id) => {
      $(id).addEventListener("click", (e) => {
        const ipBtn = e.target.closest("button[data-copy-ip]");
        if (ipBtn) {
          copyText(ipBtn.dataset.copyIp, ipBtn, "队友虚拟 IP");
          return;
        }
        const btn = e.target.closest("button[data-act]");
        if (btn) handlePeerAction(btn);
      });
    });

    $("btnPingAll").addEventListener("click", async () => {
      try {
        const res = await api("/api/peers/ping", { method: "POST", body: JSON.stringify({ peer_id: "all", count: 4 }) });
        const ok = (res.results || []).filter((r) => r.received > 0).length;
        toast(`全员测速：${ok}/${(res.results || []).length} 位互通正常`, ok > 0 ? "ok" : "warn");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });
    $("btnPathTestAll").addEventListener("click", async () => {
      try {
        const res = await api("/api/mesh/path-test", { method: "POST", body: JSON.stringify({ peer_id: "all", attempts: 3 }) });
        const ok = (res.results || []).filter((r) => r.ok).length;
        toast(`游戏通路验证：${ok}/${(res.results || []).length} 位正常`, ok > 0 ? "ok" : "warn");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });
    $("btnAutoVIP").addEventListener("click", async () => {
      try {
        const res = await api("/api/mesh/auto-vip", { method: "POST" });
        toast(`已向 ${(res.plan || []).length} 位冲突队友推送新地址建议`, "ok");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });

    // Notices
    $("btnElevateRestart")?.addEventListener("click", async () => {
      try {
        await api("/api/elevate", { method: "POST" });
        toast("请在系统 UAC 弹窗点击「是」，正在切换至管理员进程...", "info");
        setTimeout(() => { window.close(); }, 900);
      } catch (err) {
        toast("自动提权失败: " + err.message, "err");
      }
    });
    $("btnExitDryRun").addEventListener("click", async () => {
      $("inpDryRun").checked = false;
      state.dryRunPref = "0";
      localStorage.setItem("v6_dry_run", "0");
      syncDryRunUI(state.status);
      if (state.status?.running) await restartEngineWithCurrentConfig();
      else toast("已切回真实 WinTun 网卡", "ok");
    });
    $("btnCopyClashRule")?.addEventListener("click", async () => {
      const rule = "tun:\n  route-exclude-address:\n    - 10.66.0.0/16\n    - 224.0.0.0/4\n    - 255.255.255.255/32\n";
      await copyText(rule, $("btnCopyClashRule"), "Clash/Mihomo 共存绕过规则");
    });
    $("btnFixConflict").addEventListener("click", async () => {
      $("selBridgeMode").value = "sendto_redirect";
      if (state.status?.running) await restartEngineWithCurrentConfig();
      else toast("已切换广播桥接为 sendto_redirect", "ok");
    });
    $("selTransportProto")?.addEventListener("change", () => applyTransportProto($("selTransportProto").value));
    $("btnApplyVIPSuggest").addEventListener("click", async () => {
      try {
        const res = await api("/api/mesh/apply-vip", { method: "POST" });
        if (res.status?.room?.local_vip) {
          $("inpLocalVIP").value = res.status.room.local_vip;
          setRoleUI("peer", false);
        }
        toast("已采纳推荐虚拟 IP 并重启", "ok");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });
    $("btnDismissVIPSuggest").addEventListener("click", async () => {
      await api("/api/mesh/dismiss-vip", { method: "POST" }).catch(() => {});
      await refreshStatus();
    });
    $("btnSyncHostGame").addEventListener("click", async () => {
      const target = $("btnSyncHostGame").dataset.targetGame;
      if (!target) return;
      try {
        await api("/api/game", { method: "POST", body: JSON.stringify({ game_id: target }) });
        toast("已同步房主游戏规则", "ok");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });

    // Topbar Probe & Logs Export
    $("btnProbe").addEventListener("click", async () => {
      const btn = $("btnProbe");
      btn.classList.add("probing");
      try {
        await api("/api/probe", { method: "POST", body: JSON.stringify({ port: Number($("inpListenPort").value || 0) }) });
        toast("本机 IPv6 与环境检测已刷新", "ok");
        await refreshStatus();
        pulseClass(btn, "ok-pop", 400);
      } catch (err) { toast(err.message, "err"); }
      finally { btn.classList.remove("probing"); }
    });
    $("btnDiagExport").addEventListener("click", async () => {
      try {
        const res = await api("/api/diag/export", { method: "POST" });
        toast(`诊断包已导出：${res.path}`, "ok");
      } catch (err) { toast(err.message, "err"); }
    });

    // Matrix, Preflight, Test Lab
    $("btnRunMatrix").addEventListener("click", async () => {
      try {
        await api("/api/mesh/matrix", { method: "POST", body: JSON.stringify({ count: 4 }) });
        toast("已发起全网 N×N 互测", "ok");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });
    $("btnRunPreflight").addEventListener("click", async () => {
      const actBtn = $("btnDrawerAct");
      actBtn?.classList.add("spinning");
      try {
        const res = await api("/api/preflight", { method: "POST" });
        const host = $("preflightList");
        host.innerHTML = "";
        for (const it of res.items || []) {
          const el = document.createElement("div");
          el.className = "pf-row";
          const cls = it.level === "ok" ? "good" : it.level === "warn" ? "warn" : "";
          const sub = it.sub_detail ? `<div class="set-d">${esc(it.sub_detail)}</div>` : "";
          el.innerHTML = `<div><div class="set-t">${esc(it.name)}</div><div class="set-d">${esc(it.detail || "")}</div>${sub}</div><span class="micro-pill ${cls}">${esc(it.summary)}</span>`;
          host.appendChild(el);
        }
        toast(res.overall_ready ? "体检通过" : "体检存在提示项", res.overall_ready ? "ok" : "warn");
      } catch (err) { toast(err.message, "err"); }
      finally { actBtn?.classList.remove("spinning"); }
    });
    $("btnToggleTestSrv").addEventListener("click", async () => {
      try {
        if (state.testServer?.running) {
          await api("/api/testserver/stop", { method: "POST" });
          toast("测试服务已停止", "info");
        } else {
          await api("/api/testserver/start", { method: "POST", body: JSON.stringify({ port: 0, bind_vip: true }) });
          toast("测试服务已启动", "ok");
        }
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });
    $("btnCopyTestCmd").addEventListener("click", () => {
      copyText($("txtTestSrvCmd").value, $("btnCopyTestCmd"), "测试命令");
    });
    $("btnProbeTarget").addEventListener("click", async () => {
      const target = $("inpTestTarget").value.trim();
      if (!target) return toast("请输入对端地址", "warn");
      try {
        const res = await api("/api/testserver/probe", { method: "POST", body: JSON.stringify({ target, count: 5 }) });
        const r = res.report || {};
        const box = $("lblTestProbeResult");
        box.classList.remove("hidden");
        box.textContent = `TCP6: ${r.tcp_ok ? "通 (" + Number(r.tcp_rtt_ms || 0).toFixed(1) + "ms)" : "不通"} | UDP6: ${r.udp_received || 0}/${r.udp_sent || 0} (平均 ${Number(r.udp_avg_ms || 0).toFixed(1)}ms)\n${r.verdict || ""}`;
      } catch (err) { toast(err.message, "err"); }
    });

    // Games custom
    $("btnSaveGenericGame").addEventListener("click", async () => {
      try {
        await api("/api/game/custom", {
          method: "POST",
          body: JSON.stringify({ broadcast_all_ports: $("chkGenericAll").checked, ports_spec: $("inpGenericPorts").value.trim() }),
        });
        toast("自定义端口规则已生效", "ok");
        await loadGames();
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });

    // Logs filters
    document.querySelectorAll("#segLogLevel .tab-pill").forEach((b) => {
      b.addEventListener("click", () => {
        state.logLevel = b.dataset.lvl;
        document.querySelectorAll("#segLogLevel .tab-pill").forEach((x) => x.classList.toggle("active", x === b));
        positionTabSlider($("segLogLevel"));
        renderLogs();
      });
    });
    $("selLogComp").addEventListener("change", () => { state.logComp = $("selLogComp").value; renderLogs(); });
    $("inpLogSearch").addEventListener("input", () => { state.logSearch = $("inpLogSearch").value.trim(); renderLogs(); });
    $("btnClearLogs").addEventListener("click", () => { state.logs = []; renderLogs(); renderDashEvents(); });
    $("chkTapTrace").addEventListener("change", async () => {
      await api("/api/tap", { method: "POST", body: JSON.stringify({ enabled: $("chkTapTrace").checked, hex: false }) }).catch(() => {});
    });

    // Track-B FileDrop controls
    document.querySelectorAll("#segFileMode .seg-pill").forEach((b) => {
      b.addEventListener("click", () => setFileModeUI(b.dataset.fmode));
    });
    $("btnPickLocalFile")?.addEventListener("click", async () => {
      if (state.fileDrop?.can_pick) {
        try {
          const res = await api("/api/files/pick", { method: "POST" });
          if (res.path) {
            state.pendingBrowserFile = null;
            $("inpFilePath").value = res.path;
            toast(`已选择：${res.name || res.path} (${fmtBytes(res.size || 0)})`, "info");
          }
          return;
        } catch (err) {
          toast(err.message, "warn");
        }
      }
      $("inpBrowserFile")?.click();
    });
    $("inpBrowserFile")?.addEventListener("change", (e) => {
      const f = e.target.files?.[0];
      if (!f) return;
      state.pendingBrowserFile = f;
      $("inpFilePath").value = "";
      $("inpFilePath").placeholder = `已暂存待发：${f.name} (${fmtBytes(f.size)})`;
      toast(`已就绪：${f.name} (${fmtBytes(f.size)})`, "info");
    });
    $("inpFilePath")?.addEventListener("input", () => {
      if ($("inpFilePath").value.trim()) state.pendingBrowserFile = null;
    });
    const dropZone = $("fdDropZone");
    if (dropZone) {
      dropZone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropZone.classList.add("drag-over");
      });
      dropZone.addEventListener("dragleave", () => dropZone.classList.remove("drag-over"));
      dropZone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropZone.classList.remove("drag-over");
        const f = e.dataTransfer?.files?.[0];
        if (!f) return;
        state.pendingBrowserFile = f;
        $("inpFilePath").value = "";
        $("inpFilePath").placeholder = `已拖入待发：${f.name} (${fmtBytes(f.size)})`;
        toast(`已拖入：${f.name} (${fmtBytes(f.size)})，点击「极速发送」开始`, "info");
      });
    }
    $("btnSendFile")?.addEventListener("click", sendFileNow);
    $("btnBannerAcceptFile")?.addEventListener("click", () => acceptFileTransfer(state.bannerPendingId));
    $("btnBannerRejectFile")?.addEventListener("click", () => rejectFileTransfer(state.bannerPendingId));
    $("btnBannerViewFiles")?.addEventListener("click", () => switchView("files"));
    $("fdTransferList")?.addEventListener("click", async (e) => {
      const accBtn = e.target.closest("[data-fd-accept]");
      if (accBtn) {
        accBtn.disabled = true;
        await acceptFileTransfer(accBtn.dataset.fdAccept);
        return;
      }
      const rejBtn = e.target.closest("[data-fd-reject]");
      if (rejBtn) {
        rejBtn.disabled = true;
        await rejectFileTransfer(rejBtn.dataset.fdReject);
        return;
      }
      const canBtn = e.target.closest("[data-fd-cancel]");
      if (canBtn) {
        canBtn.disabled = true;
        try {
          await api("/api/files/cancel", { method: "POST", body: JSON.stringify({ transfer_id: canBtn.dataset.fdCancel }) });
          toast("已取消传输任务", "info");
          await refreshStatus();
        } catch (err) { toast(err.message, "err"); }
        return;
      }
      const remBtn = e.target.closest("[data-fd-remove]");
      if (remBtn) {
        remBtn.disabled = true;
        try {
          await api("/api/files/remove", { method: "POST", body: JSON.stringify({ transfer_id: remBtn.dataset.fdRemove }) });
          await refreshStatus();
        } catch (err) {
          remBtn.disabled = false;
          toast(err.message, "err");
        }
      }
    });
    $("btnClearFileHistory")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/files/clear", { method: "POST" });
        toast(`已清空 ${res.removed || 0} 条历史记录`, "info");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });
    $("chkFileRequireConfirm")?.addEventListener("change", async () => {
      try {
        await api("/api/files/config", {
          method: "POST",
          body: JSON.stringify({ require_confirm: Boolean($("chkFileRequireConfirm").checked) }),
        });
        toast($("chkFileRequireConfirm").checked ? "已开启接收前手动确认" : "已开启免确认自动接收", "info");
      } catch (err) { toast(err.message, "err"); }
    });
    $("btnSaveFileCfg")?.addEventListener("click", async () => {
      try {
        await api("/api/files/config", {
          method: "POST",
          body: JSON.stringify({
            save_dir: $("inpFileSaveDir")?.value?.trim() || "",
            mode: state.fileMode || "auto",
            streams: 4,
            require_confirm: Boolean($("chkFileRequireConfirm")?.checked),
            game_guard: Boolean($("chkFileGameGuard")?.checked),
            enable_dedup: Boolean($("chkFileDedup")?.checked),
            enable_compress: Boolean($("chkFileCompress")?.checked),
          }),
        });
        toast("快传默认配置已保存", "ok");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });

    // Tools: Routing & Settings
    document.querySelectorAll("#segMaxHops .tab-pill").forEach((b) => {
      b.addEventListener("click", () => {
        state.routingDirty = true;
        state.selectedHops = Number(b.dataset.hops);
        document.querySelectorAll("#segMaxHops .tab-pill").forEach((x) => x.classList.toggle("active", x === b));
      });
    });
    $("chkAllowRelay").addEventListener("change", () => { state.routingDirty = true; });
    $("chkAutoBypass").addEventListener("change", () => { state.routingDirty = true; });
    $("chkEnableRateLimit").addEventListener("change", () => {
      state.routingDirty = true;
      const on = $("chkEnableRateLimit").checked;
      $("rateLimitBox").classList.toggle("hidden", !on);
      if (on && Number($("inpRelayRateKbps").value || 0) <= 0) $("inpRelayRateKbps").value = "4096";
    });
    $("inpRelayRateKbps").addEventListener("input", () => { state.routingDirty = true; });

    $("btnSaveRouting").addEventListener("click", async () => {
      try {
        const limOn = $("chkEnableRateLimit").checked;
        const rate = limOn ? Math.max(256, Number($("inpRelayRateKbps").value || 4096)) : 0;
        await saveRoutingNow({
          allow_relay: $("chkAllowRelay").checked,
          auto_bypass_degraded: $("chkAutoBypass").checked,
          max_relay_hops: state.selectedHops,
          relay_rate_limit_kbps: rate,
          transport_proto: $("selTransportProto")?.value || "auto",
        });
        toast(limOn ? `路由策略已保存（限速 ${rate} Kbps）` : "路由策略已保存（不限速）", "ok");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });

    $("inpLocalVIP").addEventListener("input", () => {
      state.userVIPCustomized = true;
      localStorage.setItem("v6_vip_custom", "1");
      $("lblQuickVIP").textContent = $("inpLocalVIP").value.trim() || "-";
    });
    $("btnQuickSuggestVIP").addEventListener("click", async () => {
      try {
        const res = await api("/api/mesh/suggest-vip");
        if (res.suggested_vip) {
          $("inpLocalVIP").value = res.suggested_vip;
          $("lblQuickVIP").textContent = res.suggested_vip;
          state.userVIPCustomized = true;
          localStorage.setItem("v6_vip_custom", "1");
          toast(`已推荐空闲虚拟 IP：${res.suggested_vip}`, "ok");
        }
      } catch (err) { toast(err.message, "err"); }
    });
    $("inpDryRun").addEventListener("change", () => {
      state.dryRunPref = $("inpDryRun").checked ? "1" : "0";
      localStorage.setItem("v6_dry_run", state.dryRunPref);
      syncDryRunUI(state.status);
    });
    $("btnSaveSettings").addEventListener("click", async () => {
      if (state.status?.running) await restartEngineWithCurrentConfig();
      else toast("网络参数已保存", "ok");
    });
    $("btnResetIdentity").addEventListener("click", async () => {
      if (!confirm("确定重置本机 X25519 密钥并清空已缓存队友？")) return;
      try {
        await api("/api/identity/reset", { method: "POST" });
        toast("密钥与缓存已重置", "ok");
        await refreshStatus();
      } catch (err) { toast(err.message, "err"); }
    });
    $("btnShutdownApp").addEventListener("click", async () => {
      if (!confirm("确定彻底退出 v6_4Each？（将关闭虚拟网卡、清理本次防火墙规则并移除托盘图标）")) return;
      try {
        await api("/api/shutdown", { method: "POST" });
        $("shutdownOverlay").classList.remove("hidden");
        setTimeout(() => { window.close(); }, 600);
      } catch (err) { toast("退出失败: " + err.message, "err"); }
    });
  }

  // Boot
  initNativeChrome();
  applyTheme(localStorage.getItem("v6_theme") || "dark");
  bindEvents();
  drawSingleSpark($("sparkTxLine"), $("sparkTxArea"), state.txDisp);
  drawSingleSpark($("sparkRxLine"), $("sparkRxArea"), state.rxDisp);
  requestAnimationFrame(() => {
    positionNavIndicator();
    syncAllTabSliders();
  });
  window.addEventListener("resize", () => {
    positionNavIndicator();
    syncAllTabSliders();
  });
  loadGames();
  loadLogs();
  refreshStatus();
  connectSSE();

  setInterval(() => {
    if (state.status?.running) {
      $("heroUptime").textContent = fmtDuration(state.status.started_at);
    }
  }, 1000);
})();
