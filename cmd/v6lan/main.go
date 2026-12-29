package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/diagtest"
	"v6_4each/internal/filedrop"
	"v6_4each/internal/firewall"
	"v6_4each/internal/games"
	"v6_4each/internal/obs"
	sigpkg "v6_4each/internal/signal"
	"v6_4each/internal/transport"
	"v6_4each/internal/ui"
	"v6_4each/internal/vnic"
	"v6_4each/internal/watcher"
)

func buildEngineWithDeps(hub *obs.Hub, prb core.AddressProbe, nic core.VirtualNIC) (*core.Engine, core.GameRepo, error) {
	return buildEngineWithStateAndDryRun(hub, prb, nic, nil, "")
}

func buildEngineWithState(hub *obs.Hub, prb core.AddressProbe, nic core.VirtualNIC, statePath string) (*core.Engine, core.GameRepo, error) {
	return buildEngineWithStateAndDryRun(hub, prb, nic, nil, statePath)
}

func buildEngineWithStateAndDryRun(hub *obs.Hub, prb core.AddressProbe, nic core.VirtualNIC, dryNIC core.VirtualNIC, statePath string) (*core.Engine, core.GameRepo, error) {
	return buildEngineFull(hub, prb, nic, dryNIC, firewall.NewStubFirewallProvider(hub), watcher.NewPollingNetWatcher(hub, prb), statePath)
}

func buildEngineFull(hub *obs.Hub, prb core.AddressProbe, nic core.VirtualNIC, dryNIC core.VirtualNIC, fw core.FirewallProvider, w core.NetWatcher, statePath string) (*core.Engine, core.GameRepo, error) {
	repo, err := games.NewRepo()
	if err != nil {
		return nil, nil, err
	}
	subnet := netip.MustParsePrefix("10.66.0.0/16")
	eng, err := core.NewEngine(core.EngineDeps{
		Obs:        hub,
		Bus:        core.NewEventBus(),
		Probe:      prb,
		Firewall:   fw,
		Signaler:   sigpkg.NewCompactSignaler(),
		Transport:  transport.NewPureIPv6Transport(hub),
		VNIC:       nic,
		DryRunVNIC: dryNIC,
		Bridges: map[string]core.BroadcastBridge{
			"metric":          vnic.NewMetricWinTunBridge(hub, subnet),
			"sendto_redirect": vnic.NewSendtoRedirectBridge(hub, subnet),
		},
		Watcher:   w,
		Games:     repo,
		StatePath: statePath,
	})
	return eng, repo, err
}

func defaultStatePath() string {
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "v6_4Each", "v6lan_state.json")
	}
	return "v6lan_state.json"
}

func defaultFileDropDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "Downloads", "v6_4Each")
	}
	return filepath.Join(exeDir(), "Downloads")
}

// platformFilePicker is an optional interface implemented by desktop OS backends
// to open a native zero-copy file dialog returning the exact on-disk path.
type platformFilePicker interface {
	PickFile() (string, error)
}

func attachFileDrop(hub *obs.Hub, eng *core.Engine, saveDir string, requireConfirm bool) *filedrop.Manager {
	if eng == nil {
		return nil
	}
	carrier, ok := eng.Transport().(filedrop.BulkCarrier)
	if !ok {
		return nil
	}
	if strings.TrimSpace(saveDir) == "" {
		saveDir = defaultFileDropDir()
	}
	cfg := filedrop.DefaultConfig(saveDir)
	cfg.RequireConfirm = requireConfirm
	return filedrop.NewManager(hub, carrier, cfg)
}

func buildEngineForState(hub *obs.Hub, dryRun bool, statePath string) (*core.Engine, core.GameRepo, error) {
	plat := currentPlatform()
	prb := plat.NewProbe(hub)
	mockNIC := vnic.NewMockNIC()
	var nic core.VirtualNIC = plat.NewNIC(hub)
	var fw core.FirewallProvider = plat.NewFirewall(hub)
	if dryRun {
		nic = mockNIC
		fw = firewall.NewStubFirewallProvider(hub)
	}
	w := plat.NewWatcher(hub, prb)
	return buildEngineFull(hub, prb, nic, mockNIC, fw, w, statePath)
}

func buildEngine(hub *obs.Hub, dryRun bool) (*core.Engine, core.GameRepo, error) {
	return buildEngineForState(hub, dryRun, defaultStatePath())
}

func main() {
	plat := currentPlatform()
	sub := "ui"
	if len(os.Args) > 1 {
		sub = os.Args[1]
	}
	plat.AttachConsole(sub)

	// In GUI mode (-H windowsgui), avoid console writes so logs live cleanly in exe-relative logs/*.jsonl + WebUI SSE.
	// In CLI mode (probe/host/join/test-*), send structured logs to stderr so stdout stays pure JSON/output for pipes.
	var consoleOut io.Writer
	if sub != "ui" {
		consoleOut = os.Stderr
	}
	logDir := exeLogDir()
	hub, err := obs.NewHub(obs.Config{
		LogDir:     logDir,
		ConsoleOut: consoleOut,
		MinLevel:   slog.LevelInfo,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "init obs failed: %v\n", err)
		os.Exit(1)
	}
	defer hub.Close()

	switch sub {
	case "probe":
		fs := flag.NewFlagSet("probe", flag.ExitOnError)
		port := fs.Uint("port", 0, "UDP port for STUN port-preservation probe (0 = random high port)")
		_ = fs.Parse(os.Args[2:])
		eng, _, err := buildEngineForState(hub, true, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "init engine: %v\n", err)
			os.Exit(1)
		}
		rep, err := eng.RunProbe(context.Background(), uint16(*port))
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
		if err != nil {
			os.Exit(1)
		}

	case "host", "join":
		fs := flag.NewFlagSet(sub, flag.ExitOnError)
		name := fs.String("name", sub, "player name")
		vipStr := fs.String("vip", "10.66.0.1", "virtual IP in 10.66.0.0/16")
		port := fs.Uint("port", 0, "UDP listen port (0 = random safe high port 32768-59999)")
		gameID := fs.String("game", "war3_124e", "game profile ID")
		bridge := fs.String("bridge", "auto", "auto|metric|sendto_redirect")
		proto := fs.String("proto", "auto", "overlay transport protocol: auto|udp|tcp")
		peerCode := fs.String("peer", "", "peer v6e:// join code")
		dryRun := fs.Bool("dry-run", false, "use in-memory mock NIC (no admin/wintun required)")
		statePath := fs.String("state", defaultStatePath(), "persistent identity/state file path")
		_ = fs.Parse(os.Args[2:])

		if sub == "join" && *vipStr == "10.66.0.1" {
			*vipStr = "10.66.0.2"
		}
		vip, err := netip.ParseAddr(*vipStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid vip %q: %v\n", *vipStr, err)
			os.Exit(1)
		}
		eng, _, err := buildEngineForState(hub, *dryRun, *statePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "init engine: %v\n", err)
			os.Exit(1)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		_ = attachFileDrop(hub, eng, defaultFileDropDir(), false)

		err = eng.Start(ctx, core.RoomConfig{
			LocalName:    *name,
			Role:         sub,
			Subnet:       netip.MustParsePrefix("10.66.0.0/16"),
			LocalVIP:     vip,
			ListenPort:   uint16(*port),
			ActiveGameID:   *gameID,
			BridgeMode:     *bridge,
			TransportProto: *proto,
			DryRun:         *dryRun,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "start failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("\n=== 你的纯 IPv6 加入码 ===")
		fmt.Println(eng.Status().LocalJoinCode)
		fmt.Println("==========================")
		if *peerCode != "" {
			if _, err := eng.AddJoinCode(ctx, *peerCode); err != nil {
				fmt.Fprintf(os.Stderr, "add peer failed: %v\n", err)
			}
		}
		<-ctx.Done()
		_ = eng.Stop(context.Background())

	case "ui":
		fs := flag.NewFlagSet("ui", flag.ExitOnError)
		addr := fs.String("addr", "127.0.0.1:17640", "WebUI listen address")
		dryRun := fs.Bool("dry-run", false, "use mock NIC instead of WinTun")
		noOpen := fs.Bool("no-open", false, "do not auto-open browser window")
		noElevate := fs.Bool("no-elevate", false, "skip automatic UAC elevation prompt")
		noTray := fs.Bool("no-tray", false, "disable Windows system tray icon")
		statePath := fs.String("state", defaultStatePath(), "persistent identity/state file path")
		if len(os.Args) > 1 && os.Args[1] == "ui" {
			_ = fs.Parse(os.Args[2:])
		}

		// Auto-elevate seamlessly via platform privilege prompt when running full virtual NIC UI as non-admin.
		if !*dryRun && !*noElevate && !plat.IsElevated() {
			if err := plat.RelaunchElevated(os.Args[1:]); err == nil {
				return
			} else {
				hub.Root.Warn("privilege elevation declined or unavailable; continuing in non-admin UI mode", "err", err)
			}
		}

		guard, alreadyRunning, guardErr := plat.AcquireUIInstance(*statePath, !*noOpen)
		if guardErr != nil {
			hub.Root.Warn("single-instance mutex check warning", "err", guardErr)
		}
		if alreadyRunning {
			return
		}
		defer guard.Release()

		eng, repo, err := buildEngineForState(hub, *dryRun, *statePath)
		if err != nil {
			if !*noOpen {
				plat.ShowError("v6_4Each 启动失败", err.Error())
			}
			fmt.Fprintf(os.Stderr, "init engine: %v\n", err)
			os.Exit(1)
		}
		_, _ = eng.RunProbe(context.Background(), 0)
		srv := ui.NewServer(eng, hub, repo)
		srv.SetLogDir(logDir)
		if fdMgr := attachFileDrop(hub, eng, defaultFileDropDir(), true); fdMgr != nil {
			srv.SetFileDrop(fdMgr)
		}
		if fp, ok := plat.(platformFilePicker); ok {
			srv.SetOnPickFile(fp.PickFile)
		}
		url, err := srv.Start(*addr)
		if err != nil {
			if !*noOpen {
				plat.ShowError("v6_4Each 界面服务启动失败", err.Error())
			}
			fmt.Fprintf(os.Stderr, "start ui server: %v\n", err)
			os.Exit(1)
		}
		guard.WriteURL(url)
		hub.Root.Info("v6_4Each UI started", "url", url, "log_dir", logDir, "elevated", plat.IsElevated(), "dry_run", *dryRun)

		sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		runCtx, shutdown := context.WithCancel(sigCtx)
		defer shutdown()

		srv.SetOnShutdown(func() {
			hub.Root.Info("graceful shutdown requested from WebUI")
			shutdown()
		})
		if !plat.IsElevated() && !*dryRun && !eng.Status().NIC.Mocked {
			srv.SetOnElevate(func() error {
				hub.Root.Info("UAC elevation relaunch requested from WebUI")
				if err := plat.RelaunchElevated(os.Args[1:]); err != nil {
					return err
				}
				go func() {
					time.Sleep(80 * time.Millisecond)
					shutdown()
				}()
				return nil
			})
		}

		var desktopWin platformDesktopWindow
		showPanel := func() {
			if desktopWin != nil {
				desktopWin.ShowAndFocus()
				srv.TriggerFocus()
				return
			}
			srv.TriggerFocus()
			plat.OpenAppWindow(url)
		}

		if !*noOpen {
			if win, ok := plat.StartDesktopWindow(url, !*noTray, shutdown); ok {
				desktopWin = win
				srv.SetOnFocus(win.ShowAndFocus)
				hub.Root.Info("native frameless desktop window initialized")
			} else {
				hub.Root.Warn("native desktop webview unavailable; falling back to browser app window")
				plat.OpenAppWindow(url)
			}
		}

		var tray platformTray
		if !*noTray {
			tray = plat.StartTray(platformTrayCallbacks{
				OpenPanel: showPanel,
				IsRunning: func() bool {
					return eng.Status().Running
				},
				ToggleEngine: func() {
					st := eng.Status()
					if st.Running {
						_ = eng.Stop(context.Background())
						return
					}
					cfg := st.Room
					if cfg.LocalName == "" {
						cfg.LocalName = "Player"
					}
					if cfg.Role == "" {
						cfg.Role = "host"
					}
					if !cfg.LocalVIP.IsValid() {
						if cfg.Role == "peer" {
							cfg.LocalVIP, _ = netip.ParseAddr(st.DefaultPeerIP)
						} else {
							cfg.LocalVIP = netip.MustParseAddr("10.66.0.1")
						}
					}
					if cfg.ActiveGameID == "" {
						cfg.ActiveGameID = "generic_lan"
					}
					cfg.DryRun = *dryRun || cfg.DryRun
					_ = eng.Start(context.Background(), cfg)
				},
				GetJoinCode: func() string {
					return eng.Status().LocalJoinCode
				},
				Quit: func() {
					hub.Root.Info("graceful shutdown requested from system tray")
					shutdown()
				},
			})
		}

		<-runCtx.Done()
		if desktopWin != nil {
			desktopWin.Close()
		}
		if tray != nil {
			tray.Close()
		}
		_ = eng.Stop(context.Background())
		_ = srv.Close()
		time.Sleep(150 * time.Millisecond)

	case "test-server":
		fs := flag.NewFlagSet("test-server", flag.ExitOnError)
		port := fs.Uint("port", 0, "TCP+UDP IPv6 port (0 = random safe high port)")
		bindVIP := fs.String("vip", "", "optional virtual IPv4 to also listen on (e.g. 10.66.0.1)")
		loopback := fs.Bool("loopback", false, "bind ::1 for local smoke test")
		_ = fs.Parse(os.Args[2:])

		eng, _, err := buildEngineForState(hub, true, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "init engine: %v\n", err)
			os.Exit(1)
		}
		var v6Addr netip.Addr
		if *loopback {
			v6Addr = netip.IPv6Loopback()
		} else {
			rep, _ := eng.RunProbe(context.Background(), 0)
			v6Addr, _ = netip.ParseAddr(rep.StableV6)
			if !v6Addr.IsValid() {
				fmt.Fprintln(os.Stderr, "未检测到全局稳定 IPv6 地址（可用 -loopback 本地验证）")
				os.Exit(1)
			}
		}
		var vipAddr netip.Addr
		if strings.TrimSpace(*bindVIP) != "" {
			vipAddr, _ = netip.ParseAddr(strings.TrimSpace(*bindVIP))
		}

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		mgr := diagtest.NewManager(hub)
		defer mgr.StopServer()
		st, err := mgr.StartServer(ctx, v6Addr, uint16(*port), vipAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "start test-server: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\n=== v6_4Each IPv6 连通性测试服务已启动 ===\n")
		fmt.Printf("监听地址 (TCP6 + UDP6): [%s]:%d\n", st.ListenV6, st.Port)
		fmt.Printf("队友 PowerShell 校验命令:\n  %s\n", st.TNCCommand)
		if st.VNCCommand != "" {
			fmt.Printf("虚拟网内 PowerShell 命令:\n  %s\n", st.VNCCommand)
		}
		fmt.Printf("按 Ctrl+C 停止测试服务。\n\n")
		<-ctx.Done()

	case "test-peer":
		fs := flag.NewFlagSet("test-peer", flag.ExitOnError)
		target := fs.String("target", "", "peer test endpoint, e.g. [2408:...]:38800 or 10.66.0.1:38800")
		count := fs.Int("count", 6, "UDP echo probe count (1..20)")
		_ = fs.Parse(os.Args[2:])
		if strings.TrimSpace(*target) == "" {
			fmt.Fprintln(os.Stderr, "请指定 -target，例如: v6lan test-peer -target [2408:...]:38800")
			os.Exit(1)
		}
		eng, _, err := buildEngineForState(hub, true, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "init engine: %v\n", err)
			os.Exit(1)
		}
		rep, _ := eng.RunProbe(context.Background(), 0)
		localV6, _ := netip.ParseAddr(rep.StableV6)
		mgr := diagtest.NewManager(hub)
		res, err := mgr.ProbeEndpoint(context.Background(), localV6, *target, *count)
		if err != nil {
			fmt.Fprintf(os.Stderr, "test-peer failed: %v\n", err)
			os.Exit(1)
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))

	default:
		fmt.Println("用法: v6lan [ui|probe|host|join|test-server|test-peer]")
		os.Exit(1)
	}
}
