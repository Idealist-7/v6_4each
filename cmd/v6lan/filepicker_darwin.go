//go:build darwin

package main

/*
#cgo darwin CFLAGS: -x objective-c
#cgo darwin LDFLAGS: -framework Cocoa
#include <stdlib.h>
#include <dispatch/dispatch.h>
#import <Cocoa/Cocoa.h>

static int v6CocoaAppReady(void) {
	return NSApp != nil && [NSApp isRunning];
}

static char *v6PickFileOnMain(void) {
	@autoreleasepool {
		if (NSApp == nil) {
			return NULL;
		}
		[NSApp activateIgnoringOtherApps:YES];
		NSOpenPanel *panel = [NSOpenPanel openPanel];
		[panel setCanChooseFiles:YES];
		[panel setCanChooseDirectories:NO];
		[panel setAllowsMultipleSelection:NO];
		[panel setCanCreateDirectories:NO];
		[panel setTitle:@"选择要发送的文件"];
		[panel setPrompt:@"选择"];
		NSInteger rc = [panel runModal];
		if (rc != NSModalResponseOK) {
			return NULL;
		}
		NSURL *url = [[panel URLs] firstObject];
		if (url == nil) {
			return NULL;
		}
		const char *path = [[url path] UTF8String];
		if (path == NULL) {
			return NULL;
		}
		return strdup(path);
	}
}

static char *v6PickFile(void) {
	if ([NSThread isMainThread]) {
		return v6PickFileOnMain();
	}
	__block char *picked = NULL;
	dispatch_sync(dispatch_get_main_queue(), ^{
		picked = v6PickFileOnMain();
	});
	return picked;
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

func pickDarwinFile() (string, error) {
	if C.v6CocoaAppReady() == 0 {
		return "", fmt.Errorf("当前未打开原生窗口，请粘贴本地路径或把文件拖进快传卡片")
	}
	picked := C.v6PickFile()
	if picked == nil {
		return "", nil
	}
	defer C.free(unsafe.Pointer(picked))
	return C.GoString(picked), nil
}
