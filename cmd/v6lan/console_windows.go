//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32Console = windows.NewLazySystemDLL("kernel32.dll")
	user32Console   = windows.NewLazySystemDLL("user32.dll")

	procAttachConsole  = kernel32Console.NewProc("AttachConsole")
	procGlobalAlloc    = kernel32Console.NewProc("GlobalAlloc")
	procGlobalLock     = kernel32Console.NewProc("GlobalLock")
	procGlobalUnlock   = kernel32Console.NewProc("GlobalUnlock")
	procGlobalFree     = kernel32Console.NewProc("GlobalFree")
	procRtlMoveMemory  = kernel32Console.NewProc("RtlMoveMemory")
	procMessageBoxW    = user32Console.NewProc("MessageBoxW")
	procOpenClipboard  = user32Console.NewProc("OpenClipboard")
	procEmptyClipboard = user32Console.NewProc("EmptyClipboard")
	procSetClipboard   = user32Console.NewProc("SetClipboardData")
	procCloseClipboard = user32Console.NewProc("CloseClipboard")
)

const (
	attachParentProcess = ^uintptr(0) // (DWORD)-1
	gmemMoveable        = 0x0002
	cfUnicodeText       = 13
	mbOK                = 0x00000000
	mbIconWarning       = 0x00000030
	mbIconError         = 0x00000010
)

// attachParentConsoleIfNeeded restores stdout/stderr when a -H windowsgui binary is invoked
// interactively from PowerShell or cmd.exe for CLI subcommands, WITHOUT clobbering redirected pipes/files.
func attachParentConsoleIfNeeded(sub string) {
	if sub == "ui" {
		return
	}
	hOut, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	if err == nil && hOut != 0 && hOut != windows.InvalidHandle {
		// Stdout is already connected (e.g. redirected pipe or file); do NOT overwrite os.Stdout.
		return
	}
	r, _, _ := procAttachConsole.Call(attachParentProcess)
	if r == 0 {
		return
	}
	if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
		os.Stdout = f
		os.Stderr = f
	}
}

func isProcessElevated() bool {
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

func quoteWinArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// relaunchElevated triggers a native Windows UAC prompt for the current executable
// with zero black console flash, appending -no-elevate to guarantee no infinite loop.
func relaunchElevated(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	hasNoElev := false
	for _, a := range args {
		if a == "-no-elevate" || a == "--no-elevate" {
			hasNoElev = true
			break
		}
	}
	finalArgs := make([]string, 0, len(args)+2)
	if len(args) == 0 {
		finalArgs = append(finalArgs, "ui")
	} else {
		finalArgs = append(finalArgs, args...)
	}
	if !hasNoElev {
		finalArgs = append(finalArgs, "-no-elevate")
	}
	quoted := make([]string, len(finalArgs))
	for i, a := range finalArgs {
		quoted[i] = quoteWinArg(a)
	}
	paramStr := strings.Join(quoted, " ")

	verbPtr, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	exePtr, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	paramPtr, err := windows.UTF16PtrFromString(paramStr)
	if err != nil {
		return err
	}
	dirPtr, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verbPtr, exePtr, paramPtr, dirPtr, windows.SW_SHOWNORMAL)
}

func showMessageBox(title, body string, flags uint32) {
	tPtr, _ := windows.UTF16PtrFromString(title)
	bPtr, _ := windows.UTF16PtrFromString(body)
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(bPtr)), uintptr(unsafe.Pointer(tPtr)), uintptr(flags))
}

func copyToWindowsClipboard(text string) error {
	if text == "" {
		return fmt.Errorf("nothing to copy")
	}
	utf16, err := syscall.UTF16FromString(text)
	if err != nil {
		return err
	}
	sizeBytes := uintptr(len(utf16) * 2)

	r, _, err := procOpenClipboard.Call(0)
	if r == 0 {
		return fmt.Errorf("OpenClipboard: %w", err)
	}
	defer procCloseClipboard.Call()
	_, _, _ = procEmptyClipboard.Call()

	hMem, _, err := procGlobalAlloc.Call(gmemMoveable, sizeBytes)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc: %w", err)
	}
	ptr, _, err := procGlobalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return fmt.Errorf("GlobalLock: %w", err)
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&utf16[0])), sizeBytes)
	_, _, _ = procGlobalUnlock.Call(hMem)

	res, _, err := procSetClipboard.Call(cfUnicodeText, hMem)
	if res == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return fmt.Errorf("SetClipboardData: %w", err)
	}
	return nil
}
