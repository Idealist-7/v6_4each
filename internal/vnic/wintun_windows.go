//go:build windows

package vnic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"golang.zx2c4.com/wintun"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

const defaultRingCapacity = 0x400000 // 4 MiB ring buffer

var (
	// Deterministic GUIDs prevent Windows NLA from accumulating stale "网络 2..99" profiles
	// and allow clean reuse across restarts.
	primaryAdapterGUID = windows.GUID{
		Data1: 0x64ea4c60,
		Data2: 0x7b21,
		Data3: 0x4d8e,
		Data4: [8]byte{0x9a, 0x45, 0x10, 0x66, 0x00, 0x01, 0x4e, 0xac},
	}
	fallbackAdapterGUID = windows.GUID{
		Data1: 0x64ea4c61,
		Data2: 0x7b21,
		Data3: 0x4d8e,
		Data4: [8]byte{0x9a, 0x45, 0x10, 0x66, 0x00, 0x02, 0x4e, 0xac},
	}

	wintunLogOnce sync.Once
	wintunCapture = &nativeLogRing{}
)

type nativeLogRing struct {
	mu    sync.Mutex
	prev  io.Writer
	slogs []*slog.Logger
	lines []string
}

func (r *nativeLogRing) attachLogger(l *slog.Logger) {
	if l == nil {
		return
	}
	r.mu.Lock()
	r.slogs = append(r.slogs, l)
	r.mu.Unlock()
}

func (r *nativeLogRing) mark() int {
	r.mu.Lock()
	n := len(r.lines)
	r.mu.Unlock()
	return n
}

func (r *nativeLogRing) since(mark int) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if mark < 0 {
		mark = 0
	}
	if mark >= len(r.lines) {
		return ""
	}
	joined := strings.Join(r.lines[mark:], "; ")
	if len(joined) > 320 {
		joined = joined[len(joined)-320:]
	}
	return joined
}

func (r *nativeLogRing) Write(p []byte) (int, error) {
	if r.prev != nil {
		_, _ = r.prev.Write(p)
	}
	msg := strings.TrimSpace(string(bytes.TrimSpace(p)))
	if msg == "" {
		return len(p), nil
	}
	r.mu.Lock()
	if len(r.lines) >= 64 {
		copy(r.lines, r.lines[16:])
		r.lines = r.lines[:len(r.lines)-16]
	}
	r.lines = append(r.lines, msg)
	var latestLog *slog.Logger
	if len(r.slogs) > 0 {
		latestLog = r.slogs[len(r.slogs)-1]
	}
	r.mu.Unlock()

	if latestLog != nil {
		latestLog.Info("wintun native log", "detail", msg)
	}
	return len(p), nil
}

func ensureNativeLogHook(l *slog.Logger) {
	wintunLogOnce.Do(func() {
		wintunCapture.prev = log.Default().Writer()
		log.Default().SetOutput(wintunCapture)
	})
	wintunCapture.attachLogger(l)
}

// WinTunNIC wraps the official signed WinTun driver + winipcfg IPv4/MTU/Metric setup.
type WinTunNIC struct {
	hub *obs.Hub
	log *slog.Logger

	mu      sync.RWMutex
	adapter *wintun.Adapter
	session wintun.Session
	waitEvt windows.Handle
	info    core.NICInfo
	closed  bool
}

// NewWinTunNIC creates a Windows WinTun virtual NIC controller.
func NewWinTunNIC(hub *obs.Hub) *WinTunNIC {
	l := hub.Component("vnic.wintun")
	ensureNativeLogHook(l)
	return &WinTunNIC{
		hub: hub,
		log: l,
	}
}

func unblockMarkOfTheWeb(path string) {
	if path == "" {
		return
	}
	_ = os.Remove(path + ":Zone.Identifier")
}

func isAdminToken() bool {
	if windows.GetCurrentProcessToken().IsElevated() {
		return true
	}
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(&windows.SECURITY_NT_AUTHORITY, 2,
		windows.SECURITY_BUILTIN_DOMAIN_RID, windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0, &sid)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	member, err := windows.Token(0).IsMember(sid)
	return err == nil && member
}

func enableDriverPrivileges() {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return
	}
	defer tok.Close()

	for _, name := range []string{"SeLoadDriverPrivilege", "SeSecurityPrivilege"} {
		ptr, err := windows.UTF16PtrFromString(name)
		if err != nil {
			continue
		}
		var luid windows.LUID
		if err := windows.LookupPrivilegeValue(nil, ptr, &luid); err != nil {
			continue
		}
		tp := windows.Tokenprivileges{
			PrivilegeCount: 1,
			Privileges: [1]windows.LUIDAndAttributes{
				{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED},
			},
		}
		_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
	}
}

// ensureDeviceInstallServices recovers OEM/tweaked systems where "优化工具" disabled DeviceInstall or PlugPlay.
func ensureDeviceInstallServices(l *slog.Logger) {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()

	for _, svcName := range []string{"PlugPlay", "DeviceInstall"} {
		s, err := m.OpenService(svcName)
		if err != nil {
			continue
		}
		if cfg, cfgErr := s.Config(); cfgErr == nil && cfg.StartType == mgr.StartDisabled {
			cfg.StartType = mgr.StartManual
			if upErr := s.UpdateConfig(cfg); upErr == nil && l != nil {
				l.Info("re-enabled disabled Windows driver install service", "service", svcName)
			}
		}
		if st, qErr := s.Query(); qErr == nil && st.State == svc.Stopped {
			_ = s.Start()
		}
		_ = s.Close()
	}
}

func preloadWinTunDLL(l *slog.Logger) string {
	candidates := []string{"wintun.dll", filepath.Join("drivers", "wintun.dll")}
	if exe, err := os.Executable(); err == nil {
		unblockMarkOfTheWeb(exe)
		exeDir := filepath.Dir(exe)
		candidates = append([]string{
			filepath.Join(exeDir, "wintun.dll"),
			filepath.Join(exeDir, "drivers", "wintun.dll"),
		}, candidates...)
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			abs, err := filepath.Abs(p)
			if err != nil {
				abs = p
			}
			unblockMarkOfTheWeb(abs)
			if h, loadErr := windows.LoadLibraryEx(abs, 0, windows.LOAD_WITH_ALTERED_SEARCH_PATH); loadErr == nil && h != 0 {
				if l != nil {
					l.Info("preloaded bundled wintun.dll", "path", abs)
				}
				return abs
			} else if l != nil {
				l.Warn("LoadLibraryEx on bundled wintun.dll failed", "path", abs, "err", loadErr)
			}
		}
	}
	return ""
}

func formatWinTunOpenError(alias string, err error, elevated bool, nativeDetail string) error {
	msg := err.Error()
	isAccess := errors.Is(err, windows.ERROR_ACCESS_DENIED) || strings.Contains(msg, "Access is denied")
	isMissing := errors.Is(err, windows.ERROR_MOD_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || strings.Contains(msg, "could not be found")

	suffix := ""
	if strings.TrimSpace(nativeDetail) != "" {
		suffix = " [WinTun 底层详情: " + strings.TrimSpace(nativeDetail) + "]"
	}

	if isMissing {
		return fmt.Errorf("未找到或无法加载 wintun.dll：请先将压缩包完整解压到普通文件夹（切勿在压缩包内直接双击运行），确保官方 x64 wintun.dll 与 v6lan.exe 在同级目录；若暂不建虚拟网卡，可启用「演练模式 (Dry-Run)」(%w)%s", err, suffix)
	}
	if isAccess {
		if !elevated {
			return fmt.Errorf("创建 WinTun 虚拟网卡权限不足（当前窗口未获得管理员令牌）：若右下角托盘已有未提权的旧实例，请点击界面顶部「一键以管理员重启」或先彻底退出托盘图标，再右键「以管理员身份运行」v6lan.exe (%w)%s", err, suffix)
		}
		return fmt.Errorf("创建 WinTun 虚拟网卡被系统或安全软件拦截（当前已是管理员权限，但驱动安装仍返回 Access is denied）：联想等预装机型常见于「迈克菲 (McAfee) / 联想电脑管家 / 火绒 / 360」拦截虚拟网卡驱动安装，或系统开启了严苛驱动拦截 / 禁用了 DeviceInstall 服务。请确认已解压到非受控普通目录，并在安全软件中放行 v6lan.exe 与 wintun.dll（或暂关实时驱动防护）后重试 (%w)%s", err, suffix)
	}
	return fmt.Errorf("wintun.CreateAdapter(%s) 失败: %w%s", alias, err, suffix)
}

// Open creates or opens the WinTun adapter, configures /16 IPv4, MTU (>=1500), and interface metric.
func (w *WinTunNIC) Open(_ context.Context, alias string, localPrefix netip.Prefix, mtu int, metric int) error {
	logMark := wintunCapture.mark()
	loadedPath := preloadWinTunDLL(w.log)
	elevated := isAdminToken()
	if elevated {
		enableDriverPrivileges()
	}
	if mtu < 576 {
		mtu = 1500
	}
	if alias == "" {
		alias = "v6lan"
	}

	// Use WireGuard's standard "Wintun" tunnelType so we share cleanly with preloaded wintun.sys
	// (e.g. when FlClash / Mihomo / WireGuard is already active on the machine).
	activeAlias := alias
	adapter, err := wintun.CreateAdapter(activeAlias, "Wintun", &primaryAdapterGUID)
	if err != nil {
		msg := err.Error()
		isMissing := errors.Is(err, windows.ERROR_MOD_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || strings.Contains(msg, "could not be found")
		if !isMissing {
			w.log.Warn("initial WinTun CreateAdapter failed; attempting recovery",
				"alias", activeAlias, "elevated", elevated, "dll", loadedPath, "err", err)
			if elevated {
				ensureDeviceInstallServices(w.log)
				enableDriverPrivileges()
			}
			// 1. Clean up any orphaned adapter holding the same alias (even on ERROR_ACCESS_DENIED).
			if old, openErr := wintun.OpenAdapter(activeAlias); openErr == nil && old != nil {
				w.log.Warn("closing orphaned WinTun adapter before recreate", "alias", activeAlias)
				_ = old.Close()
			}
			adapter, err = wintun.CreateAdapter(activeAlias, "Wintun", &primaryAdapterGUID)

			// 2. If primary device node / NLA registry entry is locked by a 3rd-party filter, fall back to secondary alias.
			if err != nil && elevated {
				fallbackAlias := alias + "-nic"
				if fb, fbErr := wintun.CreateAdapter(fallbackAlias, "Wintun", &fallbackAdapterGUID); fbErr == nil && fb != nil {
					w.log.Info("created WinTun adapter using fallback alias after primary lock", "alias", fallbackAlias)
					adapter = fb
					activeAlias = fallbackAlias
					err = nil
				}
			}
		}
	}
	if err != nil {
		nativeDetail := wintunCapture.since(logMark)
		w.log.Error("WinTun adapter creation failed",
			"alias", activeAlias,
			"elevated", elevated,
			"dll_path", loadedPath,
			"wintun_ver", wintun.Version(),
			"native_detail", nativeDetail,
			"err", err,
		)
		return formatWinTunOpenError(activeAlias, err, elevated, nativeDetail)
	}

	luid := winipcfg.LUID(adapter.LUID())
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{localPrefix}); err != nil {
		_ = adapter.Close()
		return fmt.Errorf("set IPv4 %s failed: %w", localPrefix, err)
	}

	if ipif, err := luid.IPInterface(windows.AF_INET); err == nil {
		ipif.NLMTU = uint32(mtu)
		ipif.UseAutomaticMetric = false
		ipif.Metric = uint32(metric)
		// Never add a default gateway on the virtual LAN; keep internet & voice on physical NIC.
		ipif.DisableDefaultRoutes = true
		if setErr := ipif.Set(); setErr != nil {
			w.log.Warn("set interface MTU/metric failed", "err", setErr)
		}
	} else {
		w.log.Warn("query IPInterface failed", "err", err)
	}

	session, err := adapter.StartSession(defaultRingCapacity)
	if err != nil {
		_ = adapter.Close()
		return fmt.Errorf("wintun.StartSession failed: %w", err)
	}

	w.mu.Lock()
	w.adapter = adapter
	w.session = session
	w.waitEvt = session.ReadWaitEvent()
	w.closed = false
	w.info = core.NICInfo{
		Alias:  activeAlias,
		Prefix: localPrefix,
		MTU:    mtu,
		Metric: metric,
		Mocked: false,
	}
	w.mu.Unlock()

	w.log.Info("wintun adapter started", "alias", activeAlias, "prefix", localPrefix.String(), "mtu", mtu, "metric", metric, "wintun_ver", wintun.Version())
	return nil
}

// ReadPacket reads one raw IPv4 packet from the WinTun ring buffer, blocking cleanly on waitEvt.
func (w *WinTunNIC) ReadPacket(buf []byte) (int, error) {
	for {
		w.mu.RLock()
		if w.closed || w.adapter == nil {
			w.mu.RUnlock()
			return 0, errors.New("wintun closed")
		}
		pkt, err := w.session.ReceivePacket()
		if err == nil {
			n := copy(buf, pkt)
			w.session.ReleaseReceivePacket(pkt)
			w.mu.RUnlock()
			return n, nil
		}
		evt := w.waitEvt
		w.mu.RUnlock()

		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			_, _ = windows.WaitForSingleObject(evt, 50)
			continue
		}
		return 0, err
	}
}

// WritePacket injects one IPv4 packet into the Windows IP stack via WinTun.
// Holds RLock across AllocateSendPacket -> copy -> SendPacket so Close() cannot call sess.End() mid-write.
func (w *WinTunNIC) WritePacket(pkt []byte) error {
	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.adapter == nil {
		return errors.New("wintun closed")
	}
	dst, err := w.session.AllocateSendPacket(len(pkt))
	if err != nil {
		return err
	}
	copy(dst, pkt)
	w.session.SendPacket(dst)
	return nil
}

// Info returns the active adapter configuration.
func (w *WinTunNIC) Info() core.NICInfo {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.info
}

// Close stops the WinTun session and destroys the adapter cleanly.
func (w *WinTunNIC) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	sess := w.session
	adapter := w.adapter
	w.adapter = nil
	w.mu.Unlock()

	if adapter != nil {
		sess.End()
		return adapter.Close()
	}
	return nil
}
