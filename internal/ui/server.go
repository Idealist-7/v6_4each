package ui

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/diagtest"
	"v6_4each/internal/obs"
)

//go:embed assets/*
var embeddedAssets embed.FS

// Server serves the desktop WebUI and JSON/SSE control plane on localhost.
type Server struct {
	engine *core.Engine
	hub    *obs.Hub
	games  core.GameRepo
	diag   *diagtest.Manager
	mux    *http.ServeMux
	srv    *http.Server

	mu         sync.RWMutex
	logDir     string
	onShutdown func()
	onElevate  func() error
	onFocus    func()
	focusSubs  map[chan struct{}]struct{}
}

// NewServer creates a local WebUI HTTP/SSE server bound only to 127.0.0.1.
func NewServer(engine *core.Engine, hub *obs.Hub, games core.GameRepo) *Server {
	s := &Server{
		engine:    engine,
		hub:       hub,
		games:     games,
		diag:      diagtest.NewManager(hub),
		mux:       http.NewServeMux(),
		logDir:    "logs",
		focusSubs: make(map[chan struct{}]struct{}),
	}
	s.routes()
	return s
}

// SetLogDir overrides the directory where diagnostic bundles are exported.
func (s *Server) SetLogDir(dir string) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	s.mu.Lock()
	s.logDir = dir
	s.mu.Unlock()
}

// SetOnShutdown registers a callback invoked when the user clicks "彻底退出" in WebUI.
func (s *Server) SetOnShutdown(fn func()) {
	s.mu.Lock()
	s.onShutdown = fn
	s.mu.Unlock()
}

// SetOnElevate registers a callback invoked when a non-admin WebUI session requests UAC relaunch.
func (s *Server) SetOnElevate(fn func() error) {
	s.mu.Lock()
	s.onElevate = fn
	s.mu.Unlock()
}

func (s *Server) hasElevate() bool {
	s.mu.RLock()
	ok := s.onElevate != nil
	s.mu.RUnlock()
	return ok
}

// SetOnFocus registers a callback invoked when a second instance or tray requests showing the native window.
func (s *Server) SetOnFocus(fn func()) {
	s.mu.Lock()
	s.onFocus = fn
	s.mu.Unlock()
}

// TriggerFocus broadcasts a ui_focus SSE notification to all open WebUI tabs.
func (s *Server) TriggerFocus() {
	s.mu.RLock()
	for ch := range s.focusSubs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	s.mu.RUnlock()
}

func (s *Server) routes() {
	sub, _ := fs.Sub(embeddedAssets, "assets")
	fileSrv := http.FileServer(http.FS(sub))

	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		if r.URL.Path == "/" {
			data, _ := fs.ReadFile(sub, "index.html")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(data)
			return
		}
		if r.URL.Path == "/favicon.ico" {
			data, _ := fs.ReadFile(sub, "logo.svg")
			w.Header().Set("Content-Type", "image/svg+xml")
			_, _ = w.Write(data)
			return
		}
		if len(r.URL.Path) > 8 && r.URL.Path[:8] == "/assets/" {
			r.URL.Path = r.URL.Path[7:]
			fileSrv.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})

	s.mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.statusSnapshot())
	})

	s.mux.HandleFunc("/api/games", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"games": s.games.List()})
	})

	handleSelectGame := func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			GameID string `json:"game_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := s.engine.SwitchGame(r.Context(), body.GameID); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
	s.mux.HandleFunc("/api/game", handleSelectGame)
	s.mux.HandleFunc("/api/games/select", handleSelectGame)

	handleCustomGame := func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			BroadcastAllPorts bool             `json:"broadcast_all_ports"`
			PortsSpec         string           `json:"ports_spec"`
			CustomPorts       []core.PortRange `json:"custom_ports"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		ports := body.CustomPorts
		if strings.TrimSpace(body.PortsSpec) != "" {
			parsed, err := parsePortSpec(body.PortsSpec)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			ports = parsed
		}
		if !body.BroadcastAllPorts && len(ports) == 0 {
			writeErr(w, http.StatusBadRequest, &errMsg{"关闭全端口放行时请至少填写一个有效 UDP 端口，例如 6112, 7777, 2302-2400"})
			return
		}
		g, err := s.engine.ConfigureGenericGame(r.Context(), body.BroadcastAllPorts, ports)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "game": g})
	}
	s.mux.HandleFunc("/api/game/custom", handleCustomGame)
	s.mux.HandleFunc("/api/games/generic", handleCustomGame)

	s.mux.HandleFunc("/api/probe", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Port uint16 `json:"port"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		rep, err := s.engine.RunProbe(r.Context(), body.Port)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"report": rep, "warning": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"report": rep})
	})

	s.mux.HandleFunc("/api/start", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			LocalName          string `json:"local_name"`
			Role               string `json:"role"`
			LocalVIP           string `json:"local_vip"`
			ListenPort         uint16 `json:"listen_port"`
			ActiveGameID       string `json:"active_game_id"`
			BridgeMode         string `json:"bridge_mode"`
			TransportProto     string `json:"transport_proto"`
			MTUMode            string `json:"mtu_mode"`
			DryRun             bool   `json:"dry_run"`
			AllowRelay         *bool  `json:"allow_relay,omitempty"`
			AutoBypassDegraded *bool  `json:"auto_bypass_degraded,omitempty"`
			MaxRelayHops       int    `json:"max_relay_hops,omitempty"`
			RelayRateLimitKbps *int   `json:"relay_rate_limit_kbps,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		var vip netip.Addr
		if strings.TrimSpace(body.LocalVIP) != "" {
			var err error
			vip, err = netip.ParseAddr(strings.TrimSpace(body.LocalVIP))
			if err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
		}
		prevRoom := s.engine.Status().Room
		cfg := core.RoomConfig{
			LocalName:          body.LocalName,
			Role:               body.Role,
			Subnet:             netip.MustParsePrefix("10.66.0.0/16"),
			LocalVIP:           vip,
			ListenPort:         body.ListenPort,
			ActiveGameID:       body.ActiveGameID,
			BridgeMode:         body.BridgeMode,
			TransportProto:     body.TransportProto,
			MTUMode:            body.MTUMode,
			DryRun:             body.DryRun,
			AllowRelay:         prevRoom.AllowRelay,
			AutoBypassDegraded: prevRoom.AutoBypassDegraded,
			MaxRelayHops:       prevRoom.MaxRelayHops,
			RelayRateLimitKbps: prevRoom.RelayRateLimitKbps,
		}
		if body.AllowRelay != nil {
			cfg.AllowRelay = body.AllowRelay
		}
		if body.AutoBypassDegraded != nil {
			cfg.AutoBypassDegraded = body.AutoBypassDegraded
		}
		if body.MaxRelayHops > 0 {
			cfg.MaxRelayHops = body.MaxRelayHops
		}
		if body.RelayRateLimitKbps != nil {
			cfg.RelayRateLimitKbps = body.RelayRateLimitKbps
		}
		if err := s.engine.Start(context.Background(), cfg); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.engine.Status()})
	})

	s.mux.HandleFunc("/api/stop", func(w http.ResponseWriter, r *http.Request) {
		if err := s.engine.Stop(r.Context()); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/peers/add", s.handleAddPeer)
	s.mux.HandleFunc("/api/mesh/matrix", s.handleMeshMatrix)
	s.mux.HandleFunc("/api/mesh/topology", s.handleMeshTopology)
	s.mux.HandleFunc("/api/mesh/path-test", s.handleMeshPathTest)
	s.mux.HandleFunc("/api/mesh/suggest-vip", s.handleMeshSuggestVIP)
	s.mux.HandleFunc("/api/mesh/auto-vip", s.handleMeshAutoVIP)
	s.mux.HandleFunc("/api/mesh/apply-vip", s.handleMeshApplyVIP)
	s.mux.HandleFunc("/api/mesh/dismiss-vip", s.handleMeshDismissVIP)
	s.mux.HandleFunc("/api/routing/config", s.handleRoutingConfig)
	s.mux.HandleFunc("/api/ui/focus", s.handleUIFocus)
	s.mux.HandleFunc("/api/elevate", s.handleElevate)
	s.mux.HandleFunc("/api/shutdown", s.handleShutdown)

	s.mux.HandleFunc("/api/peers/remove", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			PeerID string `json:"peer_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		_ = s.engine.RemovePeer(r.Context(), body.PeerID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/peers/punch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			PeerID string `json:"peer_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := s.engine.TriggerPunch(body.PeerID); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/peers/ping", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			PeerID string `json:"peer_id"`
			Count  int    `json:"count"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Count <= 0 {
			body.Count = 5
		}
		if body.PeerID == "" || body.PeerID == "all" {
			results, err := s.engine.PingAllPeers(r.Context(), body.Count)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"results": results})
			return
		}
		rep, err := s.engine.PingPeer(r.Context(), body.PeerID, body.Count)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"report": rep, "results": []core.PeerPingReport{rep}})
	})

	s.mux.HandleFunc("/api/identity/reset", func(w http.ResponseWriter, r *http.Request) {
		if err := s.engine.ResetIdentity(r.Context()); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.engine.Status()})
	})

	s.mux.HandleFunc("/api/preflight", func(w http.ResponseWriter, r *http.Request) {
		st := s.engine.Status()
		rep, probeErr := s.engine.RunProbe(r.Context(), st.Room.ListenPort)
		if probeErr != nil && st.SelfProbe.StableV6 != "" {
			rep = st.SelfProbe
		}
		var peerPings []core.PeerPingReport
		if st.Running && len(st.Peers) > 0 {
			peerPings, _ = s.engine.PingAllPeers(r.Context(), 4)
		}
		items, ready := buildPreflightItems(rep, st, peerPings, probeErr)
		if s.hasElevate() && !rep.IsAdmin && !(st.Running && st.Room.DryRun) {
			adminItem := preflightItem{
				ID:      "admin",
				Name:    "进程管理员令牌",
				Level:   "warn",
				Summary: "当前窗口运行在非管理员权限下",
				Detail:  "创建真实 WinTun 虚拟网卡需管理员权限；请点击界面上方「一键以管理员重启」自动关闭旧进程并提权",
			}
			items = append([]preflightItem{adminItem}, items...)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"probe":         rep,
			"items":         items,
			"peer_pings":    peerPings,
			"overall_ready": ready,
			"checked_at":    time.Now(),
		})
	})

	s.mux.HandleFunc("/api/testserver/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"test_server": s.diag.Status()})
	})

	s.mux.HandleFunc("/api/testserver/start", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Port     uint16 `json:"port"`
			BindVIP  bool   `json:"bind_vip"`
			BindV6   string `json:"bind_v6"`
			Loopback bool   `json:"loopback"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)

		st := s.engine.Status()
		var bindV6 netip.Addr
		if body.BindV6 != "" {
			var err error
			bindV6, err = netip.ParseAddr(strings.TrimSpace(body.BindV6))
			if err != nil || !bindV6.Is6() {
				writeErr(w, http.StatusBadRequest, &errMsg{"无效的 IPv6 绑定地址"})
				return
			}
		} else if body.Loopback {
			bindV6 = netip.IPv6Loopback()
		} else {
			v6Str := st.SelfProbe.StableV6
			if v6Str == "" {
				rep, _ := s.engine.RunProbe(r.Context(), 0)
				v6Str = rep.StableV6
			}
			bindV6, _ = netip.ParseAddr(v6Str)
			if !bindV6.IsValid() {
				if st.Room.DryRun {
					bindV6 = netip.IPv6Loopback()
				} else {
					writeErr(w, http.StatusBadRequest, &errMsg{"未检测到全局稳定 IPv6 地址（可勾选“仅本机回环演练”本地测试）"})
					return
				}
			}
		}

		var vipAddr netip.Addr
		if body.BindVIP && st.Running && st.Room.LocalVIP.IsValid() {
			vipAddr = st.Room.LocalVIP
		}

		tsStatus, err := s.diag.StartServer(context.Background(), bindV6, body.Port, vipAddr)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"test_server": tsStatus})
	})

	s.mux.HandleFunc("/api/testserver/stop", func(w http.ResponseWriter, r *http.Request) {
		_ = s.diag.StopServer()
		writeJSON(w, http.StatusOK, map[string]any{"test_server": s.diag.Status()})
	})

	s.mux.HandleFunc("/api/testserver/probe", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Target string `json:"target"`
			Count  int    `json:"count"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		st := s.engine.Status()
		localV6, _ := netip.ParseAddr(st.SelfProbe.StableV6)
		rep, err := s.diag.ProbeEndpoint(r.Context(), localV6, body.Target, body.Count)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"report": rep})
	})

	s.mux.HandleFunc("/api/logs", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 {
			limit = 200
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": s.hub.Recorder.Snapshot(limit)})
	})

	s.mux.HandleFunc("/api/tap", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Enabled bool `json:"enabled"`
			Hex     bool `json:"hex"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.hub.Tap.SetTrace(body.Enabled, body.Hex)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/diag/export", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		logDir := s.logDir
		s.mu.RUnlock()
		path, err := s.hub.ExportDiagnosticFile(logDir, 1500, map[string]obs.DiagnosticContributor{
			"engine_status": func() any { return s.engine.Status() },
			"games":         func() any { return s.games.List() },
			"test_server":   func() any { return s.diag.Status() },
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"path": path})
	})

	s.mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		logCh, unsubLog := s.hub.Recorder.Subscribe(128)
		defer unsubLog()
		statusCh := make(chan struct{}, 1)
		unsubBus := s.engine.SubscribeEvents(func(ev core.Event) {
			switch ev.Topic {
			case core.TopicStatusChanged, core.TopicPeersUpdated, core.TopicMatrixUpdated, core.TopicVIPSuggested, core.TopicV6PrefixChanged:
				select {
				case statusCh <- struct{}{}:
				default:
				}
			}
		})
		defer unsubBus()

		focusCh := make(chan struct{}, 2)
		s.mu.Lock()
		s.focusSubs[focusCh] = struct{}{}
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			delete(s.focusSubs, focusCh)
			s.mu.Unlock()
		}()

		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

		pushStatus := func() {
			b, _ := json.Marshal(s.statusSnapshot())
			_, _ = w.Write([]byte("event: status\ndata: "))
			_, _ = w.Write(b)
			_, _ = w.Write([]byte("\n\n"))
			flusher.Flush()
		}

		for {
			select {
			case <-r.Context().Done():
				return
			case rec, ok := <-logCh:
				if !ok {
					return
				}
				b, _ := json.Marshal(rec)
				_, _ = w.Write([]byte("event: log\ndata: "))
				_, _ = w.Write(b)
				_, _ = w.Write([]byte("\n\n"))
				flusher.Flush()
			case <-focusCh:
				_, _ = w.Write([]byte("event: ui_focus\ndata: {}\n\n"))
				flusher.Flush()
			case <-statusCh:
				pushStatus()
			case <-ticker.C:
				pushStatus()
			}
		}
	})
}

func (s *Server) handleAddPeer(w http.ResponseWriter, r *http.Request) {
	var body struct {
		JoinCode string `json:"join_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	desc, err := s.engine.AddJoinCode(r.Context(), body.JoinCode)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	resp := map[string]any{"peer": desc}
	for _, p := range s.engine.Status().Peers {
		if p.PeerID == desc.PeerID && p.Telemetry.VIPConflict {
			resp["peer"] = p
			resp["warning"] = "已接入「" + desc.Name + "」的加密隧道，但其虚拟 IP " + desc.VirtualIP.String() +
				" 冲突已暂挂，打通后将自动下发新地址建议 " + p.Telemetry.SuggestedVIP
			break
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleMeshMatrix(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Count int `json:"count"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	rows, err := s.engine.RunMatrixTest(r.Context(), body.Count)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"own_row": rows, "matrix": s.engine.MatrixSnapshot()})
}

func (s *Server) handleMeshPathTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PeerID   string `json:"peer_id"`
		Attempts int    `json:"attempts"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.PeerID == "" || body.PeerID == "all" {
		results, err := s.engine.VnicEchoTestAll(r.Context(), body.Attempts)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"results": results})
		return
	}
	rep, err := s.engine.VnicEchoTest(r.Context(), body.PeerID, body.Attempts)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": rep, "results": []core.PathTestResult{rep}})
}

func (s *Server) handleMeshSuggestVIP(w http.ResponseWriter, _ *http.Request) {
	vip, taken, err := s.engine.SuggestVIP()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"suggested_vip": vip.String(), "taken": taken})
}

func (s *Server) handleMeshAutoVIP(w http.ResponseWriter, r *http.Request) {
	plan, err := s.engine.AutoAssignVIPs(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plan": plan, "status": s.engine.Status()})
}

func (s *Server) handleMeshApplyVIP(w http.ResponseWriter, r *http.Request) {
	st, err := s.engine.ApplyVIPSuggestion(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": st})
}

func (s *Server) handleMeshDismissVIP(w http.ResponseWriter, _ *http.Request) {
	s.engine.DismissVIPSuggestion()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMeshTopology(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"topology": s.engine.Topology()})
}

func (s *Server) handleRoutingConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"routing": s.engine.Status().Routing})
		return
	}
	var body core.ResolvedRoutingConfig
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	resolved := s.engine.UpdateRoutingConfig(r.Context(), body)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "routing": resolved})
}

func (s *Server) handleUIFocus(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	fn := s.onFocus
	s.mu.RUnlock()
	focusedNative := false
	if fn != nil {
		focusedNative = true
		go fn()
	}
	s.TriggerFocus()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "focused_native": focusedNative})
}

func (s *Server) handleElevate(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	fn := s.onElevate
	s.mu.RUnlock()
	if fn == nil {
		writeErr(w, http.StatusBadRequest, &errMsg{"当前进程已具备管理员权限，或当前平台不支持自动提权"})
		return
	}
	if err := fn(); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "relaunching": true})
}

func (s *Server) handleShutdown(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	fn := s.onShutdown
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "stopping": true})
	if fn != nil {
		go func() {
			time.Sleep(60 * time.Millisecond)
			fn()
		}()
	}
}

func (s *Server) statusSnapshot() map[string]any {
	st := s.engine.Status()
	return map[string]any{
		"status":      st,
		"topology":    st.Topology,
		"counters":    s.hub.Tap.Snapshot(),
		"test_server": s.diag.Status(),
		"can_elevate": s.hasElevate(),
	}
}

type preflightItem struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Level     string `json:"level"` // "ok" | "warn" | "error"
	Summary   string `json:"summary"`
	Detail    string `json:"detail"`
	SubDetail string `json:"sub_detail,omitempty"`
}

func buildPreflightItems(rep core.SelfProbeReport, st core.EngineStatus, pings []core.PeerPingReport, probeErr error) ([]preflightItem, bool) {
	items := make([]preflightItem, 0, 7)
	ready := true

	if rep.HasGlobalV6 && rep.StableV6 != "" {
		rttText := "出站探测未响应"
		if rep.OutboundOK {
			rttText = "国内直连 RTT " + strconv.FormatFloat(rep.OutboundRTTMs, 'f', 1, 64) + " ms"
		}
		subDetail := ""
		if rep.TempV6 != "" && rep.TempV6 != rep.StableV6 {
			subDetail = "临时出口: " + rep.TempV6
		}
		items = append(items, preflightItem{
			ID:        "ipv6",
			Name:      "本机全局 IPv6 与线路",
			Level:     "ok",
			Summary:   rep.CarrierHint + " · " + rttText,
			Detail:    rep.StableV6,
			SubDetail: subDetail,
		})
	} else if rep.LANOnlyCapable && len(rep.LANAddrs) > 0 {
		items = append(items, preflightItem{
			ID:      "ipv6",
			Name:    "本机全局 IPv6 与线路",
			Level:   "warn",
			Summary: "无公网 IPv6 · 仅局域网单出口模式可用",
			Detail:  "已检测到本地内网地址 (" + strings.Join(rep.LANAddrs, ", ") + ")；启动后连接同局域网有 IPv6 的队友，即可借其单出口统一对外联机",
		})
	} else {
		ready = false
		msg := "未检测到全局稳定 IPv6 公网地址"
		if probeErr != nil {
			msg = probeErr.Error()
		}
		items = append(items, preflightItem{
			ID:      "ipv6",
			Name:    "本机全局 IPv6 与线路",
			Level:   "error",
			Summary: "IPv6 尚未就绪",
			Detail:  msg,
		})
	}

	// Same-carrier cellular pool isolation check (e.g. China Unicom 2408:8418::/32 UE-to-UE drop)
	samePoolNames := make([]string, 0, len(st.Peers))
	for _, p := range st.Peers {
		if p.Telemetry.SameCarrierPool {
			nm := p.Name
			if nm == "" {
				nm = p.PeerID
			}
			samePoolNames = append(samePoolNames, nm)
		}
	}
	if len(samePoolNames) > 0 {
		poolLabel := rep.CarrierPool
		if poolLabel == "" {
			poolLabel = rep.CarrierHint
		}
		items = append(items, preflightItem{
			ID:      "carrier_pool",
			Name:    "运营商蜂窝同池隔离检测",
			Level:   "warn",
			Summary: "与「" + strings.Join(samePoolNames, "、") + "」处于同一蜂窝地址池",
			Detail:  poolLabel + " 基站网关可能丢弃同池终端直连；已自动启用 2.5s 快速中继回退与 60s 探测退避，建议接入异网队友做跳板或任一方切至宽带/异网热点",
		})
	} else if rep.IsCellularV6 {
		items = append(items, preflightItem{
			ID:      "carrier_pool",
			Name:    "运营商蜂窝同池隔离检测",
			Level:   "ok",
			Summary: rep.CarrierPool + "（当前无同池冲突）",
			Detail:  "蜂窝移动网络跨网直连正常；若后续遇到同省同运营商热点队友受基站隔离，系统将自动识别并经异网队友绕行",
		})
	} else if rep.CarrierPool != "" {
		items = append(items, preflightItem{
			ID:      "carrier_pool",
			Name:    "运营商线路与地址池",
			Level:   "ok",
			Summary: rep.CarrierPool + "（无蜂窝同池隔离）",
			Detail:  "宽带或跨池线路支持全互联直连，并可自动担任同局域网出口中枢",
		})
	}

	// Same-LAN <1ms direct & single-egress anchor check
	switch {
	case st.LANAnchorActive:
		items = append(items, preflightItem{
			ID:      "lan_anchor",
			Name:    "同局域网直连与单出口",
			Level:   "ok",
			Summary: "已作为局域网出口中枢运行（同网 <1ms 直连）",
			Detail:  "本地局域网地址: " + strings.Join(rep.LANAddrs, ", ") + "；同局域网无 IPv6 队友将自动通过本机单一公网 IPv6 出口分发对外通信",
		})
	case st.LANOnlyMode:
		items = append(items, preflightItem{
			ID:      "lan_anchor",
			Name:    "同局域网直连与单出口",
			Level:   "warn",
			Summary: "当前运行于仅局域网单出口模式",
			Detail:  "本地局域网地址: " + strings.Join(rep.LANAddrs, ", ") + "；互加同局域网有 IPv6 队友后即可自动经其单出口连通全部外网队友",
		})
	case len(rep.LANAddrs) > 0:
		items = append(items, preflightItem{
			ID:      "lan_anchor",
			Name:    "同局域网直连与单出口",
			Level:   "ok",
			Summary: "双栈就绪 · 同局域网自动 <1ms 直连",
			Detail:  "本地局域网地址: " + strings.Join(rep.LANAddrs, ", ") + "（同路由器/热点队友自动走内网 IPv4 直连，不绕运营商公网）",
		})
	default:
		items = append(items, preflightItem{
			ID:      "lan_anchor",
			Name:    "同局域网直连与单出口",
			Level:   "warn",
			Summary: "未检测到私有局域网 IPv4 地址",
			Detail:  "当前仅使用纯 IPv6 隧道通信",
		})
	}

	switch {
	case rep.PortPreserved:
		items = append(items, preflightItem{
			ID:      "stun",
			Name:    "NAT 与 STUN 端口保真",
			Level:   "ok",
			Summary: "端到端端口保留 ✓（支持 SPI 同步双向打洞）",
			Detail:  rep.MappedEndpoint,
		})
	case rep.OutboundOK:
		items = append(items, preflightItem{
			ID:      "stun",
			Name:    "NAT 与 STUN 端口保真",
			Level:   "warn",
			Summary: "存在端口改写（需对方入站开放或同房节点中继）",
			Detail:  rep.MappedEndpoint,
		})
	default:
		items = append(items, preflightItem{
			ID:      "stun",
			Name:    "NAT 与 STUN 端口保真",
			Level:   "warn",
			Summary: "STUN 外网探测未通（可能仅可同房中继或局域回环测试）",
			Detail:  rep.MappedEndpoint,
		})
	}

	if rep.Conflicts.HasIPv6TunConflict {
		proxyName := rep.Conflicts.ProxyName
		if proxyName == "" {
			proxyName = "代理 TUN"
		}
		items = append(items, preflightItem{
			ID:      "proxy_v6",
			Name:    "IPv6 全局路由检查",
			Level:   "warn",
			Summary: "「" + proxyName + "」接管了默认 IPv6 路由 (::/0)",
			Detail:  "无需关闭代理（不影响正常工作与网页代理）；请在代理软件中仅关闭「IPv6 路由 / TUN IPv6」即可共存直连",
		})
	}

	if rep.Conflicts.HasTunConflict {
		mode := st.Room.BridgeMode
		if st.ActiveBridge != "" {
			mode = st.ActiveBridge
		}
		proxyName := rep.Conflicts.ProxyName
		if proxyName == "" {
			proxyName = "低跃点虚拟网卡"
		}
		if mode == "sendto_redirect" || mode == "auto" {
			items = append(items, preflightItem{
				ID:      "proxy",
				Name:    "局域网广播路由",
				Level:   "ok",
				Summary: "可与「" + proxyName + "」共存 ✓",
				Detail:  "无需关闭代理（不影响正常工作）；已启用定向广播兼容，也可一键复制 Clash 绕过规则",
			})
		} else {
			items = append(items, preflightItem{
				ID:      "proxy",
				Name:    "局域网广播路由",
				Level:   "warn",
				Summary: "「" + proxyName + "」抢占 IPv4 默认路由",
				Detail:  "无需关闭代理；建议切换 sendto_redirect，或在 Clash/Mihomo 配置中加入 route-exclude-address: [10.66.0.0/16, 224.0.0.0/4, 255.255.255.255/32]",
			})
		}
	} else {
		items = append(items, preflightItem{
			ID:      "proxy",
			Name:    "局域网广播路由",
			Level:   "ok",
			Summary: "广播路由无冲突 ✓",
			Detail:  "未检测到低跃点代理/加速器/VPN 虚拟网卡抢占广播",
		})
	}

	if !st.Running {
		items = append(items, preflightItem{
			ID:      "peers",
			Name:    "同房队友隧道互测",
			Level:   "warn",
			Summary: "联机引擎尚未启动",
			Detail:  "可先开启下方「连通性测试服务」直接互通测速，或在「联机大厅」启动组网后一键全员测速",
		})
	} else if len(pings) == 0 {
		items = append(items, preflightItem{
			ID:      "peers",
			Name:    "同房队友隧道互测",
			Level:   "warn",
			Summary: "当前房间暂未添加队友",
			Detail:  "互发 v6e:// 加入码后再次体检即可自动对每个队友执行多包 RTT/抖动测试",
		})
	} else {
		okCount := 0
		for _, p := range pings {
			if p.Received > 0 {
				okCount++
			}
		}
		lvl := "ok"
		if okCount == 0 {
			lvl = "error"
			ready = false
		} else if okCount < len(pings) {
			lvl = "warn"
		}
		items = append(items, preflightItem{
			ID:      "peers",
			Name:    "同房队友隧道互测",
			Level:   lvl,
			Summary: strconv.Itoa(okCount) + " / " + strconv.Itoa(len(pings)) + " 位队友隧道互通正常",
			Detail:  "详情见下方队友互测延迟明细表",
		})
	}
	return items, ready
}

type errMsg struct{ s string }

func (e *errMsg) Error() string { return e.s }

func parsePortSpec(spec string) ([]core.PortRange, error) {
	parts := strings.FieldsFunc(spec, func(r rune) bool {
		return r == ',' || r == '，' || r == ';' || r == ' '
	})
	var out []core.PortRange
	for _, raw := range parts {
		token := strings.TrimSpace(raw)
		if token == "" {
			continue
		}
		if strings.Contains(token, "-") {
			bounds := strings.SplitN(token, "-", 2)
			a, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			b, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
				return nil, &errMsg{"无效端口区间: " + token + "（有效范围 1-65535）"}
			}
			out = append(out, core.PortRange{Proto: "udp", Start: uint16(a), End: uint16(b)})
		} else {
			p, err := strconv.Atoi(token)
			if err != nil || p < 1 || p > 65535 {
				return nil, &errMsg{"无效端口号: " + token + "（有效范围 1-65535）"}
			}
			out = append(out, core.PortRange{Proto: "udp", Start: uint16(p), End: uint16(p)})
		}
	}
	if len(out) == 0 {
		return nil, &errMsg{"未解析到有效端口"}
	}
	return out, nil
}

// Start binds strictly to 127.0.0.1 and returns the actual URL.
func (s *Server) Start(addr string) (string, error) {
	if addr == "" {
		addr = "127.0.0.1:17640"
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return "", err
		}
	}
	s.srv = &http.Server{Handler: s.mux}
	go func() {
		_ = s.srv.Serve(ln)
	}()
	return "http://" + ln.Addr().String(), nil
}

func (s *Server) Close() error {
	if s.diag != nil {
		_ = s.diag.StopServer()
	}
	if s.srv != nil {
		return s.srv.Close()
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}
