package ui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/diagtest"
	"v6_4each/internal/filedrop"
	"v6_4each/internal/games"
	"v6_4each/internal/obs"
)

func TestUIServerRoutesAndEmbeddedAssets(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	repo, err := games.NewRepo()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := core.NewEngine(core.EngineDeps{Obs: hub, Games: repo})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(eng, hub, repo)
	defer srv.Close()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "v6_4Each") {
		t.Fatalf("unexpected index response: %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "gameMismatchNotice") || !strings.Contains(rec.Body.String(), "btnExitDryRun") {
		t.Fatalf("expected embedded index.html to expose rule-mismatch & exit-dry-run controls")
	}
	if !strings.Contains(rec.Body.String(), "topologySvg") || !strings.Contains(rec.Body.String(), "btnShutdownApp") || !strings.Contains(rec.Body.String(), "btnSaveRouting") || !strings.Contains(rec.Body.String(), "selTransportProto") || !strings.Contains(rec.Body.String(), "segTransportProto") || !strings.Contains(rec.Body.String(), "btnCopyClashRule") || !strings.Contains(rec.Body.String(), "view-files") || !strings.Contains(rec.Body.String(), "segFileMode") || !strings.Contains(rec.Body.String(), "incomingFileNotice") || !strings.Contains(rec.Body.String(), "chkFileRequireConfirm") || !strings.Contains(rec.Body.String(), "btnClearFileHistory") {
		t.Fatalf("expected embedded index.html to expose topologySvg, btnShutdownApp, btnSaveRouting, selTransportProto, segTransportProto, btnCopyClashRule, view-files, segFileMode, incomingFileNotice, chkFileRequireConfirm, and btnClearFileHistory")
	}
	if strings.Contains(rec.Body.String(), "https://") || strings.Contains(rec.Body.String(), "http://") {
		t.Fatalf("embedded index.html must have zero external CDN references")
	}

	jsReq := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	jsRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(jsRec, jsReq)
	if jsRec.Code != http.StatusOK || !strings.Contains(jsRec.Body.String(), "renderGameMismatch") || !strings.Contains(jsRec.Body.String(), "restartEngineWithCurrentConfig") {
		t.Fatalf("expected embedded app.js to include game mismatch sync and dry-run restart handlers")
	}

	reqGames := httptest.NewRequest(http.MethodGet, "/api/games", nil)
	recGames := httptest.NewRecorder()
	srv.mux.ServeHTTP(recGames, reqGames)
	var out struct {
		Games []core.GameProfile `json:"games"`
	}
	if err := json.Unmarshal(recGames.Body.Bytes(), &out); err != nil || len(out.Games) != 6 {
		t.Fatalf("expected 6 embedded games (including open_world, generic_lan, and file_transfer), got %d (err=%v)", len(out.Games), err)
	}

	// Custom generic game rule configuration
	customReq := httptest.NewRequest(http.MethodPost, "/api/game/custom", bytes.NewBufferString(`{"broadcast_all_ports":false,"ports_spec":"7777, 2302-2400"}`))
	customRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(customRec, customReq)
	if customRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on custom generic rule, got %d: %s", customRec.Code, customRec.Body.String())
	}

	// Start loopback connectivity test server -> probe -> stop
	tsReq := httptest.NewRequest(http.MethodPost, "/api/testserver/start", bytes.NewBufferString(`{"loopback":true,"port":0}`))
	tsRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(tsRec, tsReq)
	if tsRec.Code != http.StatusOK {
		t.Fatalf("testserver start failed: %d %s", tsRec.Code, tsRec.Body.String())
	}
	var tsResp struct {
		TestServer diagtest.ServerStatus `json:"test_server"`
	}
	if err := json.Unmarshal(tsRec.Body.Bytes(), &tsResp); err != nil || !tsResp.TestServer.Running {
		t.Fatalf("unexpected testserver response: %s", tsRec.Body.String())
	}

	probeBody := fmt.Sprintf(`{"target":"[::1]:%d","count":3}`, tsResp.TestServer.Port)
	prReq := httptest.NewRequest(http.MethodPost, "/api/testserver/probe", bytes.NewBufferString(probeBody))
	prRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(prRec, prReq)
	if prRec.Code != http.StatusOK {
		t.Fatalf("testserver probe failed: %d %s", prRec.Code, prRec.Body.String())
	}
	var prResp struct {
		Report diagtest.ProbeReport `json:"report"`
	}
	if err := json.Unmarshal(prRec.Body.Bytes(), &prResp); err != nil || !prResp.Report.TCPOK || prResp.Report.UDPReceived != 3 {
		t.Fatalf("expected loopback TCP+UDP probe pass, got %+v", prResp.Report)
	}

	// Verify default routing config has RelayRateLimitKbps == 0 (disabled/unlimited by default)
	if def := eng.Status().Routing; def.RelayRateLimitKbps != 0 || !def.AllowRelay || def.AutoBypassDegraded || def.MaxRelayHops != 2 {
		t.Fatalf("unexpected default routing config: %+v", def)
	}

	// Verify /api/mesh/topology
	topoReq := httptest.NewRequest(http.MethodGet, "/api/mesh/topology", nil)
	topoRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(topoRec, topoReq)
	if topoRec.Code != http.StatusOK || !strings.Contains(topoRec.Body.String(), `"topology"`) {
		t.Fatalf("unexpected /api/mesh/topology response: %d %s", topoRec.Code, topoRec.Body.String())
	}

	// Verify /api/routing/config update & readback (including transport_proto)
	rtReq := httptest.NewRequest(http.MethodPost, "/api/routing/config",
		bytes.NewBufferString(`{"allow_relay":true,"auto_bypass_degraded":true,"max_relay_hops":3,"relay_rate_limit_kbps":8192,"transport_proto":"tcp"}`))
	rtRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rtRec, rtReq)
	if rtRec.Code != http.StatusOK {
		t.Fatalf("routing config POST failed: %d %s", rtRec.Code, rtRec.Body.String())
	}
	var rtResp struct {
		OK      bool                       `json:"ok"`
		Routing core.ResolvedRoutingConfig `json:"routing"`
	}
	if err := json.Unmarshal(rtRec.Body.Bytes(), &rtResp); err != nil || !rtResp.OK || rtResp.Routing.MaxRelayHops != 3 || !rtResp.Routing.AutoBypassDegraded || rtResp.Routing.RelayRateLimitKbps != 8192 || rtResp.Routing.TransportProto != "tcp" {
		t.Fatalf("unexpected routing config response: %+v", rtResp)
	}

	// Verify /api/games/select alias
	aliasReq := httptest.NewRequest(http.MethodPost, "/api/games/select", bytes.NewBufferString(`{"game_id":"war3_124e"}`))
	aliasRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(aliasRec, aliasReq)
	if aliasRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/games/select alias, got %d %s", aliasRec.Code, aliasRec.Body.String())
	}

	// Verify /api/files/state & /api/files/config with attached Track-B filedrop manager
	fdMgr := filedrop.NewManager(hub, nil, filedrop.DefaultConfig(t.TempDir()))
	srv.SetFileDrop(fdMgr)
	fsReq := httptest.NewRequest(http.MethodGet, "/api/files/state", nil)
	fsRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(fsRec, fsReq)
	if fsRec.Code != http.StatusOK || !strings.Contains(fsRec.Body.String(), `"enabled":true`) {
		t.Fatalf("unexpected /api/files/state response: %d %s", fsRec.Code, fsRec.Body.String())
	}
	fcReq := httptest.NewRequest(http.MethodPost, "/api/files/config",
		bytes.NewBufferString(`{"mode":"bbr_udp","streams":4,"game_guard":true,"enable_dedup":true,"enable_compress":false}`))
	fcRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(fcRec, fcReq)
	if fcRec.Code != http.StatusOK || !strings.Contains(fcRec.Body.String(), `"bbr_udp"`) || !strings.Contains(fcRec.Body.String(), `"require_confirm":true`) {
		t.Fatalf("unexpected /api/files/config response (must preserve default require_confirm=true): %d %s", fcRec.Code, fcRec.Body.String())
	}
	faReq := httptest.NewRequest(http.MethodPost, "/api/files/accept", bytes.NewBufferString(`{"transfer_id":"missing"}`))
	faRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(faRec, faReq)
	if faRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown transfer accept, got %d", faRec.Code)
	}
	frReq := httptest.NewRequest(http.MethodPost, "/api/files/reject", bytes.NewBufferString(`{"transfer_id":"missing"}`))
	frRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(frRec, frReq)
	if frRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown transfer reject, got %d", frRec.Code)
	}
	fremReq := httptest.NewRequest(http.MethodPost, "/api/files/remove", bytes.NewBufferString(`{"transfer_id":"missing"}`))
	fremRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(fremRec, fremReq)
	if fremRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown transfer remove, got %d", fremRec.Code)
	}
	fclrReq := httptest.NewRequest(http.MethodPost, "/api/files/clear", nil)
	fclrRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(fclrRec, fclrReq)
	if fclrRec.Code != http.StatusOK || !strings.Contains(fclrRec.Body.String(), `"removed":0`) {
		t.Fatalf("unexpected /api/files/clear response: %d %s", fclrRec.Code, fclrRec.Body.String())
	}

	// Verify /api/ui/focus
	focReq := httptest.NewRequest(http.MethodPost, "/api/ui/focus", nil)
	focRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(focRec, focReq)
	if focRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/ui/focus, got %d", focRec.Code)
	}

	// Verify /api/shutdown invokes callback cleanly
	var elevFired atomic.Bool
	srv.SetOnElevate(func() error {
		elevFired.Store(true)
		return nil
	})
	elReq := httptest.NewRequest(http.MethodPost, "/api/elevate", nil)
	elRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(elRec, elReq)
	if elRec.Code != http.StatusOK || !elevFired.Load() {
		t.Fatalf("expected /api/elevate 200 and callback fired, got code=%d fired=%v", elRec.Code, elevFired.Load())
	}

	var shutFired atomic.Bool
	srv.SetOnShutdown(func() { shutFired.Store(true) })
	shReq := httptest.NewRequest(http.MethodPost, "/api/shutdown", nil)
	shRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(shRec, shReq)
	if shRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/shutdown, got %d", shRec.Code)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for !shutFired.Load() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !shutFired.Load() {
		t.Fatal("expected /api/shutdown to trigger onShutdown callback")
	}
}

func TestBuildPreflightItemsLANAndCarrierPool(t *testing.T) {
	// 1. LAN-only machine (no IPv6, valid LAN IPv4) should be warn (not blocking error)
	repLAN := core.SelfProbeReport{
		HasGlobalV6:    false,
		LANAddrs:       []string{"192.168.1.20"},
		LANOnlyCapable: true,
	}
	items, ready := buildPreflightItems(repLAN, core.EngineStatus{Running: true, LANOnlyMode: true}, nil, nil)
	if !ready {
		t.Fatalf("expected LAN-only capable host to remain ready for single-egress startup, items=%+v", items)
	}
	foundLAN := false
	for _, it := range items {
		if it.ID == "ipv6" && it.Level != "warn" {
			t.Fatalf("expected ipv6 preflight warn in LAN-only mode, got %+v", it)
		}
		if it.ID == "lan_anchor" {
			foundLAN = true
		}
	}
	if !foundLAN {
		t.Fatalf("expected lan_anchor item in preflight, got %+v", items)
	}

	// 2. Same-carrier cellular pool isolation warning + LAN Anchor active
	repPool := core.SelfProbeReport{
		HasGlobalV6:   true,
		StableV6:      "2408:8418:1060:368::2",
		CarrierHint:   "中国联通 4G/5G",
		CarrierPool:   "中国联通 4G/5G · 2408:8418::/32",
		IsCellularV6:  true,
		OutboundOK:    true,
		PortPreserved: true,
		LANAddrs:      []string{"192.168.1.10"},
	}
	stPool := core.EngineStatus{
		Running:         true,
		LANAnchorActive: true,
		Peers: []core.PeerInfo{
			{
				PeerDescriptor: core.PeerDescriptor{PeerID: "mac", Name: "macOS"},
				Telemetry:      core.PeerTelemetry{SameCarrierPool: true},
			},
		},
	}
	items2, _ := buildPreflightItems(repPool, stPool, nil, nil)
	foundPoolWarn, foundAnchorOK := false, false
	for _, it := range items2 {
		if it.ID == "carrier_pool" && it.Level == "warn" {
			foundPoolWarn = true
		}
		if it.ID == "lan_anchor" && it.Level == "ok" {
			foundAnchorOK = true
		}
	}
	if !foundPoolWarn || !foundAnchorOK {
		t.Fatalf("expected carrier_pool warn and lan_anchor ok, got %+v", items2)
	}

	// 3. Different TempV6 from StableV6 shows browser/speedtest temporary egress note in ipv6 detail
	repDualV6 := core.SelfProbeReport{
		HasGlobalV6: true,
		StableV6:    "2409:8a4c:c15:5d51:bec0:7605:d768:cc1a",
		TempV6:      "2409:8a4c:c15:5d51:7956:e1de:9ea2:ff38",
		CarrierHint: "中国移动宽带",
		OutboundOK:  true,
	}
	items3, _ := buildPreflightItems(repDualV6, core.EngineStatus{}, nil, nil)
	foundTempNote := false
	for _, it := range items3 {
		if it.ID == "ipv6" && it.Detail == repDualV6.StableV6 && strings.Contains(it.SubDetail, repDualV6.TempV6) {
			foundTempNote = true
		}
	}
	if !foundTempNote {
		t.Fatalf("expected ipv6 preflight Detail==StableV6 and SubDetail containing TempV6 (%s), got %+v", repDualV6.TempV6, items3)
	}

	// 4. Proxy TUN coexistence + IPv6 TUN route conflict preflight
	repProxy := core.SelfProbeReport{
		HasGlobalV6: true,
		StableV6:    "2409:8a4c:c15:5d51::2",
		CarrierHint: "中国移动宽带",
		OutboundOK:  true,
		Conflicts: core.ConflictReport{
			HasTunConflict:     true,
			HasIPv6TunConflict: true,
			ProxyName:          "FlClash",
		},
	}
	items4, ready4 := buildPreflightItems(repProxy, core.EngineStatus{ActiveBridge: "sendto_redirect"}, nil, nil)
	if !ready4 {
		t.Fatalf("expected coexistence mode to remain ready, items=%+v", items4)
	}
	foundV6ProxyWarn, foundV4CoexistOK := false, false
	for _, it := range items4 {
		if it.ID == "proxy_v6" && it.Level == "warn" && strings.Contains(it.Detail, "无需关闭代理") {
			foundV6ProxyWarn = true
		}
		if it.ID == "proxy" && it.Level == "ok" && strings.Contains(it.Summary, "共存") {
			foundV4CoexistOK = true
		}
	}
	if !foundV6ProxyWarn || !foundV4CoexistOK {
		t.Fatalf("expected proxy_v6 warn and proxy ok coexist notice, got %+v", items4)
	}
}
