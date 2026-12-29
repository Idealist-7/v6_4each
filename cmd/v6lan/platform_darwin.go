//go:build darwin

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"v6_4each/internal/core"
	"v6_4each/internal/firewall"
	"v6_4each/internal/obs"
	"v6_4each/internal/probe"
	"v6_4each/internal/vnic"
	"v6_4each/internal/watcher"
)

const (
	// The helper app is copied here, owned by root, and is the only command
	// sudo may run without a password. A user-writable copy must not be listed.
	privilegedAppRoot   = "/Library/PrivilegedHelperTools/v6_4Each.app"
	privilegedHelperBin = privilegedAppRoot + "/Contents/MacOS/v6lan"
	sudoersDropin       = "/etc/sudoers.d/v6_4each"
	elevatePrompt       = "v6_4Each 只需授权一次，用来创建虚拟网卡。之后打开应用不再询问密码。"
)

const fallbackInfoPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>v6_4Each</string>
	<key>CFBundleDisplayName</key>
	<string>v6_4Each</string>
	<key>CFBundleIdentifier</key>
	<string>app.v6each.v6lan</string>
	<key>CFBundleExecutable</key>
	<string>v6lan</string>
	<key>CFBundleIconFile</key>
	<string>AppIcon</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>LSMinimumSystemVersion</key>
	<string>12.0</string>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsLocalNetworking</key>
		<true/>
	</dict>
</dict>
</plist>
`

type darwinPlatform struct{}

var _ platformHost = darwinPlatform{}

func currentPlatform() platformHost { return darwinPlatform{} }

func (darwinPlatform) NewProbe(hub *obs.Hub) core.AddressProbe {
	return probe.NewDarwinProbe(hub)
}

func (darwinPlatform) NewNIC(hub *obs.Hub) core.VirtualNIC {
	return vnic.NewUtunNIC(hub)
}

func (darwinPlatform) NewFirewall(hub *obs.Hub) core.FirewallProvider {
	return firewall.NewStubFirewallProvider(hub)
}

func (darwinPlatform) NewWatcher(hub *obs.Hub, prb core.AddressProbe) core.NetWatcher {
	return watcher.NewPollingNetWatcher(hub, prb)
}

func (darwinPlatform) AttachConsole(string) {}

func (darwinPlatform) IsElevated() bool { return os.Geteuid() == 0 }

func (darwinPlatform) RelaunchElevated(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	args = prepareElevatedArgs(args, defaultStatePath())
	statePath := stateArg(args, defaultStatePath())
	if attachToRunningUI(statePath) {
		fmt.Fprintf(os.Stderr, "v6lan: already running, focusing the open window\n")
		return nil
	}
	if privilegedHelperReady(exe) {
		fmt.Fprintf(os.Stderr, "v6lan: opening with saved administrator permission\n")
		if err := startPrivileged(privilegedHelperBin, args); err != nil && !attachToRunningUI(statePath) {
			return err
		}
		return nil
	}
	plist, cleanup, err := helperInfoPlist(exe)
	if err != nil {
		return err
	}
	defer cleanup()
	fmt.Fprintf(os.Stderr, "v6lan: asking once to save administrator permission\n")
	if err := runAdmin(privilegedInstallScript(exe, plist)); err != nil {
		return err
	}
	if !privilegedHelperReady(exe) {
		return fmt.Errorf("administrator permission was not saved")
	}
	if err := startPrivileged(privilegedHelperBin, args); err != nil && !attachToRunningUI(statePath) {
		return err
	}
	return nil
}

func prepareElevatedArgs(args []string, statePath string) []string {
	kept := make([]string, 0, len(args)+3)
	for _, a := range normalizeUIArgs(args) {
		if a == "-no-elevate" || strings.HasPrefix(a, "-psn_") {
			continue
		}
		kept = append(kept, a)
	}
	kept = append(kept, "-no-elevate")
	if statePath != "" && !hasStateArg(kept) {
		kept = append(kept, "-state", statePath)
	}
	return kept
}

func hasStateArg(args []string) bool {
	return stateArg(args, "") != ""
}

func stateArg(args []string, fallback string) string {
	for i, a := range args {
		if a == "-state" && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, "-state=") {
			return strings.TrimPrefix(a, "-state=")
		}
	}
	return fallback
}

func instanceLockPath(statePath string) string {
	dir := filepath.Dir(statePath)
	if dir == "" || dir == "." {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "ui.lock")
}

// attachToRunningUI reports whether a window is already open. A second click
// must focus that window instead of starting another process.
func attachToRunningUI(statePath string) bool {
	held, url := runningUIURL(statePath)
	if focusRunningUI(url) || focusRunningUI("http://127.0.0.1:17640") {
		return true
	}
	return held
}

func runningUIURL(statePath string) (bool, string) {
	f, err := os.OpenFile(instanceLockPath(statePath), os.O_RDWR, 0)
	if err != nil {
		f, err = os.Open(instanceLockPath(statePath))
		if err != nil {
			return false, ""
		}
	}
	defer f.Close()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		b, _ := io.ReadAll(f)
		return true, strings.TrimSpace(string(b))
	}
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
	return false, ""
}

func focusRunningUI(base string) bool {
	base = strings.TrimSpace(base)
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/api/ui/focus", nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var body struct {
		OK bool `json:"ok"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil {
		return false
	}
	return body.OK
}

func sudoersRule() string {
	return "%admin ALL=(root) NOPASSWD: " + privilegedHelperBin + "\n"
}

func helperFileTrusted(uid uint32, mode os.FileMode, sameContent bool) bool {
	return uid == 0 && mode.Perm()&0o022 == 0 && sameContent
}

func privilegedHelperReady(exe string) bool {
	st, err := os.Stat(privilegedHelperBin)
	if err != nil {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !helperFileTrusted(sys.Uid, st.Mode(), filesMatch(exe, privilegedHelperBin)) {
		return false
	}
	cmd := exec.Command("sudo", "-n", "-l", privilegedHelperBin)
	cmd.Stdin = nil
	return cmd.Run() == nil
}

func filesMatch(a, b string) bool {
	if a == b {
		return true
	}
	ha, err := fileSHA256(a)
	if err != nil {
		return false
	}
	hb, err := fileSHA256(b)
	if err != nil {
		return false
	}
	return ha == hb
}

func fileSHA256(path string) ([sha256.Size]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [sha256.Size]byte{}, err
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func helperInfoPlist(exe string) (string, func(), error) {
	if app := appBundlePath(exe); app != "" {
		p := filepath.Join(app, "Contents", "Info.plist")
		if _, err := os.Stat(p); err == nil {
			return p, func() {}, nil
		}
	}
	f, err := os.CreateTemp("", "v6lan-info-*.plist")
	if err != nil {
		return "", nil, err
	}
	if _, err := f.WriteString(fallbackInfoPlist); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return "", nil, err
	}
	name := f.Name()
	return name, func() { _ = os.Remove(name) }, nil
}

func helperIconPath(exe string) string {
	app := appBundlePath(exe)
	if app == "" {
		return ""
	}
	icon := filepath.Join(app, "Contents", "Resources", "AppIcon.icns")
	if _, err := os.Stat(icon); err != nil {
		return ""
	}
	return icon
}

func privilegedInstallScript(exe, plist string) string {
	cmds := []string{
		"set -e",
		"umask 022",
		"dest=" + shellQuote(privilegedAppRoot),
		"rm -rf \"$dest\"",
		"mkdir -p \"$dest/Contents/MacOS\" \"$dest/Contents/Resources\"",
		"cp " + shellQuote(plist) + " \"$dest/Contents/Info.plist\"",
		"cp " + shellQuote(exe) + " \"$dest/Contents/MacOS/v6lan\"",
	}
	if icon := helperIconPath(exe); icon != "" {
		cmds = append(cmds, "cp "+shellQuote(icon)+" \"$dest/Contents/Resources/AppIcon.icns\"")
	}
	cmds = append(cmds,
		"chown -R root:wheel \"$dest\"",
		"chmod -R go-w \"$dest\"",
		"chmod 755 \"$dest\" \"$dest/Contents\" \"$dest/Contents/MacOS\" \"$dest/Contents/Resources\" \"$dest/Contents/MacOS/v6lan\"",
		"xattr -cr \"$dest\" 2>/dev/null || true",
		"rule="+shellQuote(sudoersDropin),
		"cat > \"$rule\" << 'EOF'",
		strings.TrimRight(sudoersRule(), "\n"),
		"EOF",
		"chown root:wheel \"$rule\"",
		"chmod 440 \"$rule\"",
		"if ! visudo -cf \"$rule\"; then rm -f \"$rule\"; exit 1; fi",
	)
	return strings.Join(cmds, "\n")
}

func runAdmin(script string) error {
	cmd := exec.Command("osascript", "-e", "do shell script "+appleQuote(script)+" with prompt "+appleQuote(elevatePrompt)+" with administrator privileges")
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return err
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}

func startPrivileged(bin string, args []string) error {
	cmd := exec.Command("sudo", append([]string{"-n", bin}, args...)...)
	cmd.Stdin = nil
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("saved administrator permission failed: %w", err)
		}
		return fmt.Errorf("privileged helper exited immediately")
	case <-time.After(500 * time.Millisecond):
		return nil
	}
}

func normalizeUIArgs(args []string) []string {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return append([]string{"ui"}, args...)
	}
	return append([]string(nil), args...)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func appleQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

type darwinInstanceGuard struct{ f *os.File }

func (darwinPlatform) AcquireUIInstance(statePath string, autoOpen bool) (platformInstanceGuard, bool, error) {
	dir := filepath.Dir(statePath)
	if dir == "" || dir == "." {
		dir = os.TempDir()
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return noopInstanceGuard{}, false, err
	}
	f, err := os.OpenFile(instanceLockPath(statePath), os.O_CREATE|os.O_RDWR, 0o666)
	if err != nil {
		return noopInstanceGuard{}, false, err
	}
	_ = f.Chmod(0o666)
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		b, _ := io.ReadAll(f)
		_ = f.Close()
		if autoOpen {
			activateExistingApp(strings.TrimSpace(string(b)))
		}
		return noopInstanceGuard{}, true, nil
	}
	return &darwinInstanceGuard{f: f}, false, nil
}

func (g *darwinInstanceGuard) WriteURL(url string) {
	if g == nil || g.f == nil {
		return
	}
	_ = g.f.Truncate(0)
	_, _ = g.f.Seek(0, io.SeekStart)
	_, _ = io.WriteString(g.f, url)
	_ = g.f.Sync()
}

func (g *darwinInstanceGuard) Release() {
	if g == nil || g.f == nil {
		return
	}
	_ = unix.Flock(int(g.f.Fd()), unix.LOCK_UN)
	_ = g.f.Close()
	g.f = nil
}

func activateExistingApp(url string) {
	// open -a starts a second copy. Ask the running window to come forward.
	if focusRunningUI(url) || focusRunningUI("http://127.0.0.1:17640") {
		return
	}
}

func (darwinPlatform) OpenAppWindow(url string) {
	_ = exec.Command("open", url).Start()
}

type darwinDesktop struct{}

func (darwinDesktop) ShowAndFocus() { focusNativeWindow() }

func (darwinDesktop) Close() { stopNativeWindow() }

func (darwinPlatform) StartDesktopWindow(url string, _ bool, onClose func()) (platformDesktopWindow, bool) {
	w := darwinDesktop{}
	activeDesktop = w
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-ctx.Done()
		stopNativeWindow()
	}()
	runNativeWindow(url, nil)
	stop()
	if onClose != nil {
		onClose()
	}
	return w, true
}

func (darwinPlatform) PickFile() (string, error) {
	return pickDarwinFile()
}

func (darwinPlatform) StartTray(platformTrayCallbacks) platformTray { return nil }

func (darwinPlatform) ShowError(title, body string) {
	cmd := exec.Command("osascript", "-e", "display alert "+appleQuote(title)+" message "+appleQuote(body))
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %s\n", title, body)
	}
}
