//go:build windows

package main

import (
	"runtime"
	"testing"
	"unsafe"
)

func TestOpenFileNameWStructSize(t *testing.T) {
	got := unsafe.Sizeof(openFileNameW{})
	if runtime.GOARCH == "amd64" && got != 152 {
		t.Fatalf("expected OPENFILENAMEW sizeof == 152 on amd64, got %d", got)
	}
	if runtime.GOARCH == "386" && got != 88 {
		t.Fatalf("expected OPENFILENAMEW sizeof == 88 on 386, got %d", got)
	}
}
