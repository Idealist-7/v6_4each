//go:build windows

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

var (
	user32Win = windows.NewLazySystemDLL("user32.dll")
	dwmapiWin = windows.NewLazySystemDLL("dwmapi.dll")

	procSetWindowLongPtrW     = user32Win.NewProc("SetWindowLongPtrW")
	procGetWindowLongPtrW     = user32Win.NewProc("GetWindowLongPtrW")
	procCallWindowProcW       = user32Win.NewProc("CallWindowProcW")
	procShowWindow            = user32Win.NewProc("ShowWindow")
	procIsZoomed              = user32Win.NewProc("IsZoomed")
	procIsIconic              = user32Win.NewProc("IsIconic")
	procReleaseCapture        = user32Win.NewProc("ReleaseCapture")
	procSendMessageW          = user32Win.NewProc("SendMessageW")
	procGetWindowRect         = user32Win.NewProc("GetWindowRect")
	procSetWindowPos          = user32Win.NewProc("SetWindowPos")
	procGetSystemMetrics      = user32Win.NewProc("GetSystemMetrics")
	procDwmSetWindowAttribute = dwmapiWin.NewProc("DwmSetWindowAttribute")
	procDwmExtendFrame        = dwmapiWin.NewProc("DwmExtendFrameIntoClientArea")
)

const (
	gwlpWndProc          = -4
	gwlStyle             = -16
	wsCaption            = 0x00C00000
	wsThickFrame         = 0x00040000
	wsMinimizeBox        = 0x00020000
	wsMaximizeBox        = 0x00010000
	wsSysMenu            = 0x00080000
	wmNCCalcSize         = 0x0083
	wmNCHitTest          = 0x0084
	wmNCLButtonDown      = 0x00A1
	wmSetIcon            = 0x0080
	iconSmall            = 0
	iconBig              = 1
	htClient             = 1
	htCaption            = 2
	htLeft               = 10
	htRight              = 11
	htTop                = 12
	htTopLeft            = 13
	htTopRight           = 14
	htBottom             = 15
	htBottomLeft         = 16
	htBottomRight        = 17
	swHide               = 0
	swShow               = 5
	swMinimize           = 6
	swMaximize           = 3
	swRestore            = 9
	swpFrameChanged      = 0x0020
	swpNoMove            = 0x0002
	swpNoSize            = 0x0001
	swpNoZOrder          = 0x0004
	smCxSizeFrame        = 32
	smCySizeFrame        = 33
	smCxPaddedBorder     = 92
	dwmwaDarkMode        = 20
	dwmwaCornerPref      = 33
	dwmwcpRound          = 2
)

type winRect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type dwmMargins struct {
	Left   int32
	Right  int32
	Top    int32
	Bottom int32
}

// DesktopWindow hosts an embedded zero-CGo WebView2 view inside a frameless,
// Windows 11 rounded-corner native Win32 window with zero browser chrome.
type DesktopWindow struct {
	mu          sync.Mutex
	wv          webview2.WebView
	hwnd        uintptr
	origWndProc uintptr
	hIconSmall  uintptr
	hIconBig    uintptr
	closing     atomic.Bool
	ready       chan bool
	done        chan struct{}
	hideToTray  bool
}

var (
	activeDesktopWinMu sync.RWMutex
	activeDesktopWin   *DesktopWindow
	framelessSubclass  = syscall.NewCallback(desktopWindowSubclassProc)
)

func webview2DataDir() string {
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		p := filepath.Join(dir, "v6_4Each", "webview2_profile")
		_ = os.MkdirAll(p, 0o755)
		return p
	}
	p := filepath.Join(exeDir(), "webview2_profile")
	_ = os.MkdirAll(p, 0o755)
	return p
}

func appendBrowserArgFlag(cur, flag string) string {
	for _, tok := range strings.Fields(cur) {
		if tok == flag {
			return strings.TrimSpace(cur)
		}
	}
	trimmed := strings.TrimSpace(cur)
	if trimmed == "" {
		return flag
	}
	return trimmed + " " + flag
}

func ensureWebView2NoProxyEnv() {
	// Ensure embedded WebView2 always talks directly to 127.0.0.1 and never hits
	// Windows system proxy / PAC / Clash/v2rayN errors (ERR_PROXY_CONNECTION_FAILED).
	cur := os.Getenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS")
	next := appendBrowserArgFlag(cur, "--no-proxy-server")
	if next != cur {
		_ = os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", next)
	}
}

// StartDesktopWindow initializes a frameless native WebView2 window on a dedicated OS thread.
// Returns (win, true) when WebView2 starts cleanly, or (nil, false) if WebView2 runtime is unavailable.
func StartDesktopWindow(url string, hideToTray bool, onFatalClose func()) (*DesktopWindow, bool) {
	ensureWebView2NoProxyEnv()
	dw := &DesktopWindow{
		ready:      make(chan bool, 1),
		done:       make(chan struct{}),
		hideToTray: hideToTray,
	}
	go dw.run(url, onFatalClose)

	select {
	case ok := <-dw.ready:
		if !ok {
			return nil, false
		}
		return dw, true
	case <-time.After(6 * time.Second):
		return nil, false
	}
}

func (dw *DesktopWindow) run(url string, onFatalClose func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(dw.done)

	ensureWebView2NoProxyEnv()
	wv := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  webview2DataDir(),
		WindowOptions: webview2.WindowOptions{
			Title:  "v6_4Each",
			Width:  1120,
			Height: 740,
			Center: true,
		},
	})
	if wv == nil {
		dw.ready <- false
		return
	}

	hwnd := uintptr(wv.Window())
	dw.mu.Lock()
	dw.wv = wv
	dw.hwnd = hwnd
	dw.mu.Unlock()

	activeDesktopWinMu.Lock()
	activeDesktopWin = dw
	activeDesktopWinMu.Unlock()

	dw.applyFramelessChrome(hwnd)
	wv.SetSize(920, 620, webview2.HintMin)

	// Bind native frameless window controls cleanly into JS.
	_ = wv.Bind("v6WinDrag", func() {
		wv.Dispatch(func() {
			_, _, _ = procReleaseCapture.Call()
			_, _, _ = procSendMessageW.Call(hwnd, wmNCLButtonDown, htCaption, 0)
		})
	})
	_ = wv.Bind("v6WinMinimize", func() {
		wv.Dispatch(func() {
			_, _, _ = procShowWindow.Call(hwnd, swMinimize)
		})
	})
	_ = wv.Bind("v6WinToggleMax", func() bool {
		zoomed, _, _ := procIsZoomed.Call(hwnd)
		next := zoomed == 0
		wv.Dispatch(func() {
			if next {
				_, _, _ = procShowWindow.Call(hwnd, swMaximize)
			} else {
				_, _, _ = procShowWindow.Call(hwnd, swRestore)
			}
		})
		return next
	})
	_ = wv.Bind("v6WinHide", func() {
		wv.Dispatch(func() {
			if dw.hideToTray {
				_, _, _ = procShowWindow.Call(hwnd, swHide)
			} else {
				dw.closing.Store(true)
				_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
			}
		})
	})
	_ = wv.Bind("v6WinSetTheme", func(dark bool) {
		wv.Dispatch(func() {
			var v int32
			if dark {
				v = 1
			}
			_, _, _ = procDwmSetWindowAttribute.Call(hwnd, dwmwaDarkMode, uintptr(unsafe.Pointer(&v)), unsafe.Sizeof(v))
		})
	})
	_ = wv.Bind("v6WinSetTopMost", func(on bool) bool {
		wv.Dispatch(func() {
			insertAfter := ^uintptr(1) // HWND_NOTOPMOST (-2)
			if on {
				insertAfter = ^uintptr(0) // HWND_TOPMOST (-1)
			}
			_, _, _ = procSetWindowPos.Call(hwnd, insertAfter, 0, 0, 0, 0, swpNoMove|swpNoSize)
		})
		return on
	})
	_ = wv.Bind("v6WinCopyText", func(text string) bool {
		return setWindowsClipboardText(text)
	})

	wv.Navigate(url)
	dw.ready <- true
	wv.Run()

	// Cleanup after message loop exits
	wv.Destroy()
	dw.mu.Lock()
	hSmall := dw.hIconSmall
	hBig := dw.hIconBig
	dw.hIconSmall = 0
	dw.hIconBig = 0
	dw.wv = nil
	dw.hwnd = 0
	dw.mu.Unlock()
	if hSmall != 0 {
		_, _, _ = procDestroyIcon.Call(hSmall)
	}
	if hBig != 0 && hBig != hSmall {
		_, _, _ = procDestroyIcon.Call(hBig)
	}
	activeDesktopWinMu.Lock()
	if activeDesktopWin == dw {
		activeDesktopWin = nil
	}
	activeDesktopWinMu.Unlock()

	if !dw.closing.Load() && !dw.hideToTray && onFatalClose != nil {
		onFatalClose()
	}
}

func (dw *DesktopWindow) applyFramelessChrome(hwnd uintptr) {
	// Keep WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU | WS_CAPTION
	// so Windows 11 Aero Snap, rounded corners, and animations keep working while WM_NCCALCSIZE removes the caption bar.
	styleIdx := int32(gwlStyle)
	style, _, _ := procGetWindowLongPtrW.Call(hwnd, uintptr(styleIdx))
	style |= wsCaption | wsThickFrame | wsMinimizeBox | wsMaximizeBox | wsSysMenu
	_, _, _ = procSetWindowLongPtrW.Call(hwnd, uintptr(styleIdx), style)

	// Subclass WndProc for frameless WM_NCCALCSIZE, 8-way resize WM_NCHITTEST, and close-to-tray WM_CLOSE.
	idx := int32(gwlpWndProc)
	orig, _, _ := procSetWindowLongPtrW.Call(hwnd, uintptr(idx), framelessSubclass)
	dw.mu.Lock()
	dw.origWndProc = orig
	dw.mu.Unlock()

	// Set DPI-matched C2 application icons for taskbar, Alt-Tab, and window chrome.
	hSmall := loadSmallAppIcon()
	hBig := loadBigAppIcon()
	dw.mu.Lock()
	dw.hIconSmall = hSmall
	dw.hIconBig = hBig
	dw.mu.Unlock()
	if hSmall != 0 {
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, hSmall)
	}
	if hBig != 0 {
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconBig, hBig)
	}

	// Enable Windows 11 native rounded corners and subtle DWM drop shadow.
	cornerPref := int32(dwmwcpRound)
	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, dwmwaCornerPref, uintptr(unsafe.Pointer(&cornerPref)), unsafe.Sizeof(cornerPref))
	margins := dwmMargins{Bottom: 1}
	_, _, _ = procDwmExtendFrame.Call(hwnd, uintptr(unsafe.Pointer(&margins)))

	// Recompute non-client frame immediately.
	_, _, _ = procSetWindowPos.Call(hwnd, 0, 0, 0, 0, 0, swpFrameChanged|swpNoMove|swpNoSize|swpNoZOrder)
}

// ShowAndFocus restores and foregrounds the native window cleanly from any goroutine.
func (dw *DesktopWindow) ShowAndFocus() {
	if dw == nil {
		return
	}
	dw.mu.Lock()
	wv := dw.wv
	hwnd := dw.hwnd
	dw.mu.Unlock()
	if wv == nil || hwnd == 0 {
		return
	}
	wv.Dispatch(func() {
		iconic, _, _ := procIsIconic.Call(hwnd)
		if iconic != 0 {
			_, _, _ = procShowWindow.Call(hwnd, swRestore)
		} else {
			_, _, _ = procShowWindow.Call(hwnd, swShow)
		}
		_, _, _ = procSetForegroundWindow.Call(hwnd)
	})
}

// Close destroys the native window and exits the WebView2 UI thread cleanly.
func (dw *DesktopWindow) Close() {
	if dw == nil {
		return
	}
	dw.closing.Store(true)
	dw.mu.Lock()
	wv := dw.wv
	hwnd := dw.hwnd
	dw.mu.Unlock()
	if wv != nil && hwnd != 0 {
		wv.Dispatch(func() {
			_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
		})
	}
	select {
	case <-dw.done:
	case <-time.After(2 * time.Second):
	}
}

func desktopWindowSubclassProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	activeDesktopWinMu.RLock()
	dw := activeDesktopWin
	activeDesktopWinMu.RUnlock()
	if dw == nil {
		ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
		return ret
	}
	dw.mu.Lock()
	orig := dw.origWndProc
	dw.mu.Unlock()

	switch msg {
	case wmNCCalcSize:
		if wParam != 0 {
			zoomed, _, _ := procIsZoomed.Call(hwnd)
			if zoomed != 0 && lParam != 0 {
				// Inset maximized frameless window by system frame thickness so edges stay strictly inside monitor bounds.
				fx, _, _ := procGetSystemMetrics.Call(smCxSizeFrame)
				fy, _, _ := procGetSystemMetrics.Call(smCySizeFrame)
				pad, _, _ := procGetSystemMetrics.Call(smCxPaddedBorder)
				insetX := int32(fx + pad)
				insetY := int32(fy + pad)
				var rc winRect
				_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&rc)), lParam, unsafe.Sizeof(rc))
				rc.Left += insetX
				rc.Top += insetY
				rc.Right -= insetX
				rc.Bottom -= insetY
				_, _, _ = procRtlMoveMemory.Call(lParam, uintptr(unsafe.Pointer(&rc)), unsafe.Sizeof(rc))
			}
			return 0
		}

	case wmNCHitTest:
		zoomed, _, _ := procIsZoomed.Call(hwnd)
		if zoomed == 0 {
			x := int32(int16(lParam & 0xFFFF))
			y := int32(int16((lParam >> 16) & 0xFFFF))
			var rc winRect
			_, _, _ = procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
			const border = int32(6)
			left := x >= rc.Left && x < rc.Left+border
			right := x < rc.Right && x >= rc.Right-border
			top := y >= rc.Top && y < rc.Top+border
			bottom := y < rc.Bottom && y >= rc.Bottom-border
			switch {
			case top && left:
				return htTopLeft
			case top && right:
				return htTopRight
			case bottom && left:
				return htBottomLeft
			case bottom && right:
				return htBottomRight
			case left:
				return htLeft
			case right:
				return htRight
			case top:
				return htTop
			case bottom:
				return htBottom
			}
		}
		return htClient

	case wmClose:
		if dw.hideToTray && !dw.closing.Load() {
			_, _, _ = procShowWindow.Call(hwnd, swHide)
			return 0
		}
	}

	if orig != 0 {
		ret, _, _ := procCallWindowProcW.Call(orig, hwnd, msg, wParam, lParam)
		return ret
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return ret
}

// setWindowsClipboardText writes UTF-16 text directly to the Win32 clipboard with brief retries
// so one-click copy works 100% reliably inside elevated Administrator WebView2 windows.
func setWindowsClipboardText(text string) bool {
	if text == "" {
		return false
	}
	for i := 0; i < 6; i++ {
		if copyToWindowsClipboard(text) == nil {
			return true
		}
		time.Sleep(15 * time.Millisecond)
	}
	return false
}
