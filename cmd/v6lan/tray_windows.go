//go:build windows

package main

import (
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32Tray  = windows.NewLazySystemDLL("user32.dll")
	shell32Tray = windows.NewLazySystemDLL("shell32.dll")
	kernel32Mod = windows.NewLazySystemDLL("kernel32.dll")

	procGetModuleHandleW       = kernel32Mod.NewProc("GetModuleHandleW")
	procRegisterClassExW       = user32Tray.NewProc("RegisterClassExW")
	procCreateWindowExW        = user32Tray.NewProc("CreateWindowExW")
	procDestroyWindow          = user32Tray.NewProc("DestroyWindow")
	procDefWindowProcW         = user32Tray.NewProc("DefWindowProcW")
	procGetMessageW            = user32Tray.NewProc("GetMessageW")
	procTranslateMessage       = user32Tray.NewProc("TranslateMessage")
	procDispatchMessageW       = user32Tray.NewProc("DispatchMessageW")
	procPostMessageW           = user32Tray.NewProc("PostMessageW")
	procPostQuitMessage        = user32Tray.NewProc("PostQuitMessage")
	procRegisterWindowMessageW = user32Tray.NewProc("RegisterWindowMessageW")
	procSetForegroundWindow    = user32Tray.NewProc("SetForegroundWindow")
	procGetCursorPos           = user32Tray.NewProc("GetCursorPos")
	procCreatePopupMenu        = user32Tray.NewProc("CreatePopupMenu")
	procAppendMenuW            = user32Tray.NewProc("AppendMenuW")
	procTrackPopupMenu         = user32Tray.NewProc("TrackPopupMenu")
	procDestroyMenu            = user32Tray.NewProc("DestroyMenu")
	procDestroyIcon            = user32Tray.NewProc("DestroyIcon")
	procShellNotifyIconW       = shell32Tray.NewProc("Shell_NotifyIconW")
)

const (
	wmNull           = 0x0000
	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmCommand        = 0x0111
	wmApp            = 0x8000
	wmTrayCallback   = wmApp + 1
	wmLButtonUp      = 0x0202
	wmLButtonDblClk  = 0x0203
	wmRButtonUp      = 0x0205
	nimAdd           = 0x00000000
	nimDelete        = 0x00000002
	nifMessage       = 0x00000001
	nifIcon          = 0x00000002
	nifTip           = 0x00000004
	mfString         = 0x00000000
	mfSeparator      = 0x00000800
	mfGrayed         = 0x00000001
	tpmRightAlign    = 0x0008
	tpmBottomAlign   = 0x0020
	tpmReturnCmd     = 0x0100
	tpmNonotify      = 0x0080
	biRGB            = 0
	dibRGBColors     = 0

	trayCmdOpenPanel  = 1001
	trayCmdToggleNet  = 1002
	trayCmdCopyJoin   = 1003
	trayCmdQuit       = 1004
)

type winPoint struct {
	X int32
	Y int32
}

type winMsg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     uintptr
}

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type iconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

// TrayCallbacks wires system tray menu actions into the running Engine & WebUI server.
type TrayCallbacks struct {
	OpenPanel    func()
	IsRunning    func() bool
	ToggleEngine func()
	GetJoinCode  func() string
	Quit         func()
}

// WindowsTray manages a native pure-Go Windows notification area icon and popup menu.
type WindowsTray struct {
	cb             TrayCallbacks
	mu             sync.Mutex
	hwnd           uintptr
	hIcon          uintptr
	taskbarCreated uint32
	done           chan struct{}
	closed         bool
}

var (
	activeTrayMu sync.RWMutex
	activeTray   *WindowsTray
	trayWndProc  = syscall.NewCallback(trayWindowProc)
)

// StartWindowsTray spawns a dedicated OS-thread Win32 message loop hosting the system tray icon.
func StartWindowsTray(cb TrayCallbacks) *WindowsTray {
	tr := &WindowsTray{
		cb:   cb,
		done: make(chan struct{}),
	}
	activeTrayMu.Lock()
	activeTray = tr
	activeTrayMu.Unlock()

	go tr.run()
	return tr
}

func (tr *WindowsTray) run() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(tr.done)

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := windows.UTF16PtrFromString("v6_4EachTrayWindowClass")
	winName, _ := windows.UTF16PtrFromString("v6_4Each")

	tbcStr, _ := windows.UTF16PtrFromString("TaskbarCreated")
	tbcMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbcStr)))
	tr.taskbarCreated = uint32(tbcMsg)

	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc:   trayWndProc,
		HInstance:     hInst,
		LpszClassName: className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winName)),
		0, 0, 0, 0, 0, 0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return
	}

	hIcon := loadSmallAppIcon()
	tr.mu.Lock()
	tr.hwnd = hwnd
	tr.hIcon = hIcon
	alreadyClosed := tr.closed
	tr.mu.Unlock()

	if alreadyClosed {
		_, _, _ = procDestroyWindow.Call(hwnd)
		if hIcon != 0 {
			_, _, _ = procDestroyIcon.Call(hIcon)
		}
		return
	}

	tr.addTrayIcon(hwnd, hIcon)

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}

	tr.removeTrayIcon(hwnd)
	if hIcon != 0 {
		_, _, _ = procDestroyIcon.Call(hIcon)
	}
}

func (tr *WindowsTray) addTrayIcon(hwnd, hIcon uintptr) {
	nid := notifyIconDataW{
		CbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		HWnd:             hwnd,
		UID:              1,
		UFlags:           nifMessage | nifIcon | nifTip,
		UCallbackMessage: wmTrayCallback,
		HIcon:            hIcon,
	}
	tip, _ := syscall.UTF16FromString("v6_4Each · 去中心化纯 IPv6 联机")
	copy(nid.SzTip[:], tip)
	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
}

func (tr *WindowsTray) removeTrayIcon(hwnd uintptr) {
	nid := notifyIconDataW{
		CbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
		HWnd:   hwnd,
		UID:    1,
	}
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (tr *WindowsTray) showContextMenu(hwnd uintptr) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	appendItem := func(flags uintptr, id uintptr, label string) {
		var ptr uintptr
		if label != "" {
			u16, _ := windows.UTF16PtrFromString(label)
			ptr = uintptr(unsafe.Pointer(u16))
		}
		_, _, _ = procAppendMenuW.Call(hMenu, flags, id, ptr)
	}

	running := tr.cb.IsRunning != nil && tr.cb.IsRunning()
	toggleText := "启动组网"
	if running {
		toggleText = "停止组网"
	}
	joinCode := ""
	if tr.cb.GetJoinCode != nil {
		joinCode = tr.cb.GetJoinCode()
	}

	appendItem(mfString, trayCmdOpenPanel, "打开控制面板")
	appendItem(mfString, trayCmdToggleNet, toggleText)
	if joinCode != "" {
		appendItem(mfString, trayCmdCopyJoin, "复制我的加入码")
	} else {
		appendItem(mfString|mfGrayed, trayCmdCopyJoin, "复制我的加入码（未启动）")
	}
	appendItem(mfSeparator, 0, "")
	appendItem(mfString, trayCmdQuit, "彻底退出 v6_4Each")

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(hwnd)

	cmd, _, _ := procTrackPopupMenu.Call(
		hMenu,
		tpmRightAlign|tpmBottomAlign|tpmReturnCmd|tpmNonotify,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		hwnd,
		0,
	)
	_, _, _ = procPostMessageW.Call(hwnd, wmNull, 0, 0)

	switch cmd {
	case trayCmdOpenPanel:
		if tr.cb.OpenPanel != nil {
			go tr.cb.OpenPanel()
		}
	case trayCmdToggleNet:
		if tr.cb.ToggleEngine != nil {
			go tr.cb.ToggleEngine()
		}
	case trayCmdCopyJoin:
		if joinCode != "" {
			go func(code string) { _ = copyToWindowsClipboard(code) }(joinCode)
		}
	case trayCmdQuit:
		if tr.cb.Quit != nil {
			go tr.cb.Quit()
		}
	}
}

// Close removes the system tray icon and exits the tray Win32 message loop cleanly.
func (tr *WindowsTray) Close() {
	if tr == nil {
		return
	}
	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		return
	}
	tr.closed = true
	hwnd := tr.hwnd
	tr.mu.Unlock()

	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
	select {
	case <-tr.done:
	case <-time.After(1500 * time.Millisecond):
	}
	activeTrayMu.Lock()
	if activeTray == tr {
		activeTray = nil
	}
	activeTrayMu.Unlock()
}

func trayWindowProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	activeTrayMu.RLock()
	tr := activeTray
	activeTrayMu.RUnlock()

	if tr != nil && tr.taskbarCreated != 0 && msg == tr.taskbarCreated {
		tr.mu.Lock()
		hIcon := tr.hIcon
		tr.mu.Unlock()
		tr.addTrayIcon(hwnd, hIcon)
		return 0
	}

	switch msg {
	case wmTrayCallback:
		ev := uint32(lParam & 0xffff)
		switch ev {
		case wmLButtonUp, wmLButtonDblClk:
			if tr != nil && tr.cb.OpenPanel != nil {
				go tr.cb.OpenPanel()
			}
		case wmRButtonUp:
			if tr != nil {
				tr.showContextMenu(hwnd)
			}
		}
		return 0
	case wmClose:
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}
