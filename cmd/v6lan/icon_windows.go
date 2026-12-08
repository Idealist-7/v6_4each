//go:build windows

package main

import (
	_ "embed"
	"encoding/binary"
	"unsafe"
)

//go:embed app.ico
var embeddedAppICO []byte

var (
	procLoadImageW               = user32Win.NewProc("LoadImageW")
	procCreateIconFromResourceEx = user32Win.NewProc("CreateIconFromResourceEx")
)

const (
	smCxIcon       = 11
	smCxSmIcon     = 49
	imageIcon      = 1
	lrDefaultColor = 0x0000
	icoResVer      = 0x00030000
)

// loadAppIcon loads a DPI-matched HICON from the executable's PE RT_GROUP_ICON resource (ID 1),
// falling back seamlessly to the embedded multi-size app.ico payload via CreateIconFromResourceEx.
func loadAppIcon(targetPx int) uintptr {
	if targetPx <= 0 {
		targetPx = 32
	}
	hInst, _, _ := procGetModuleHandleW.Call(0)
	if hInst != 0 {
		hIcon, _, _ := procLoadImageW.Call(
			hInst,
			uintptr(1), // MAKEINTRESOURCEW(1)
			imageIcon,
			uintptr(targetPx),
			uintptr(targetPx),
			lrDefaultColor,
		)
		if hIcon != 0 {
			return hIcon
		}
	}
	return createIconFromEmbeddedICO(targetPx)
}

func loadSmallAppIcon() uintptr {
	sz, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
	if sz == 0 || sz > 128 {
		sz = 16
	}
	return loadAppIcon(int(sz))
}

func loadBigAppIcon() uintptr {
	sz, _, _ := procGetSystemMetrics.Call(smCxIcon)
	if sz == 0 || sz > 256 {
		sz = 32
	}
	return loadAppIcon(int(sz))
}

func createIconFromEmbeddedICO(targetPx int) uintptr {
	buf := embeddedAppICO
	if len(buf) < 6 {
		return 0
	}
	count := int(binary.LittleEndian.Uint16(buf[4:6]))
	if count <= 0 || len(buf) < 6+count*16 {
		return 0
	}

	bestIdx := -1
	bestDiff := 1 << 30
	bestGTE := false

	for i := 0; i < count; i++ {
		ent := buf[6+i*16 : 6+(i+1)*16]
		w := int(ent[0])
		if w == 0 {
			w = 256
		}
		gte := w >= targetPx
		diff := w - targetPx
		if diff < 0 {
			diff = -diff
		}
		if bestIdx < 0 || (gte && !bestGTE) || (gte == bestGTE && diff < bestDiff) {
			bestIdx = i
			bestDiff = diff
			bestGTE = gte
		}
	}
	if bestIdx < 0 {
		return 0
	}

	ent := buf[6+bestIdx*16 : 6+(bestIdx+1)*16]
	size := int(binary.LittleEndian.Uint32(ent[8:12]))
	off := int(binary.LittleEndian.Uint32(ent[12:16]))
	if size <= 0 || off < 0 || off+size > len(buf) {
		return 0
	}
	frame := buf[off : off+size]
	hIcon, _, _ := procCreateIconFromResourceEx.Call(
		uintptr(unsafe.Pointer(&frame[0])),
		uintptr(len(frame)),
		1, // fIcon = TRUE
		icoResVer,
		uintptr(targetPx),
		uintptr(targetPx),
		lrDefaultColor,
	)
	return hIcon
}
