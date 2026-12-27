//go:build windows

package main

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modComdlg32              = windows.NewLazySystemDLL("comdlg32.dll")
	procGetOpenFileNameW     = modComdlg32.NewProc("GetOpenFileNameW")
	procCommDlgExtendedError = modComdlg32.NewProc("CommDlgExtendedError")
)

const (
	ofnNoChangeDir    = 0x00000008
	ofnPathMustExist  = 0x00000800
	ofnFileMustExist  = 0x00001000
	ofnExplorer       = 0x00080000
	ofnHideReadOnly   = 0x00000004
	maxFilePickerPath = 32768
)

// openFileNameW matches Win32 OPENFILENAMEW ABI layout (152 bytes on amd64).
type openFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

// PickFile opens the native Win32 Open File Dialog and returns the exact on-disk path
// so gigabyte-scale files transfer directly from disk with zero browser memory copy.
func (windowsPlatform) PickFile() (string, error) {
	type pickResult struct {
		path string
		err  error
	}
	ch := make(chan pickResult, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		buf := make([]uint16, maxFilePickerPath)
		title, _ := windows.UTF16PtrFromString("选择要通过 v6Drop 极速发送的本地文件")
		// Double-NUL terminated Win32 filter: "所有文件 (*.*)\0*.*\0\0"
		filterUTF16 := append(windows.StringToUTF16("所有文件 (*.*)"), windows.StringToUTF16("*.*")...)
		filterUTF16 = append(filterUTF16, 0)

		ofn := openFileNameW{
			lStructSize:  uint32(unsafe.Sizeof(openFileNameW{})),
			lpstrFilter:  &filterUTF16[0],
			nFilterIndex: 1,
			lpstrFile:    &buf[0],
			nMaxFile:     uint32(len(buf)),
			lpstrTitle:   title,
			flags:        ofnExplorer | ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir | ofnHideReadOnly,
		}

		r1, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
		if r1 == 0 {
			extErr, _, _ := procCommDlgExtendedError.Call()
			if extErr == 0 {
				ch <- pickResult{path: "", err: nil}
				return
			}
			ch <- pickResult{err: fmt.Errorf("GetOpenFileNameW failed (code=0x%x)", extErr)}
			return
		}
		ch <- pickResult{path: windows.UTF16ToString(buf)}
	}()
	res := <-ch
	return res.path, res.err
}
