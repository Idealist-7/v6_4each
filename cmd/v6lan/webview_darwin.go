//go:build darwin

package main

/*
#cgo darwin CFLAGS: -x objective-c
#cgo darwin LDFLAGS: -framework Cocoa -framework WebKit
#include <stdio.h>
#include <dispatch/dispatch.h>
#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>

static NSWindow *gWindow = nil;
static WKWebView *gWeb = nil;

@interface V6Host : NSObject <NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKScriptMessageHandler>
@end

static BOOL v6SystemIsDark(void) {
	if (NSApp == nil) {
		return NO;
	}
	NSAppearanceName match = [NSApp.effectiveAppearance bestMatchFromAppearancesWithNames:@[NSAppearanceNameAqua, NSAppearanceNameDarkAqua]];
	return [match isEqualToString:NSAppearanceNameDarkAqua];
}

static void v6PaintBackdrop(BOOL dark) {
	if (gWeb == nil) {
		return;
	}
	CGFloat r = dark ? (0x0E / 255.0) : (0xF3 / 255.0);
	CGFloat g = dark ? (0x0F / 255.0) : (0xF4 / 255.0);
	CGFloat b = dark ? (0x11 / 255.0) : (0xF6 / 255.0);
	[gWeb setUnderPageBackgroundColor:[NSColor colorWithCalibratedRed:r green:g blue:b alpha:1]];
}

static void v6FollowSystemTheme(void) {
	if (gWindow != nil) {
		[gWindow setAppearance:nil];
	}
	if (gWeb != nil) {
		[gWeb setAppearance:nil];
	}
	BOOL dark = v6SystemIsDark();
	v6PaintBackdrop(dark);
	fprintf(stderr, "v6lan: theme system %s\n", dark ? "dark" : "light");
	fflush(stderr);
}

static void v6ApplyTheme(BOOL dark) {
	if (gWindow == nil) {
		return;
	}
	NSAppearance *appearance = [NSAppearance appearanceNamed:(dark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua)];
	[gWindow setAppearance:appearance];
	if (gWeb != nil) {
		[gWeb setAppearance:appearance];
	}
	v6PaintBackdrop(dark);
	fprintf(stderr, "v6lan: theme %s\n", dark ? "dark" : "light");
	fflush(stderr);
}

static void v6StopRunLoop(void) {
	if (NSApp == nil) {
		return;
	}
	[NSApp stop:nil];
	// stop: waits for the next event. Post one so the run loop returns immediately.
	NSEvent *kick = [NSEvent otherEventWithType:NSEventTypeApplicationDefined
		location:NSZeroPoint
		modifierFlags:0
		timestamp:0
		windowNumber:0
		context:nil
		subtype:0
		data1:0
		data2:0];
	[NSApp postEvent:kick atStart:YES];
}

static void v6InstallMainMenu(void) {
	NSMenu *menubar = [[NSMenu alloc] init];

	NSMenuItem *appItem = [[NSMenuItem alloc] init];
	[menubar addItem:appItem];
	NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@"v6_4Each"];
	[appMenu addItem:[[NSMenuItem alloc] initWithTitle:@"隐藏 v6_4Each" action:@selector(hide:) keyEquivalent:@"h"]];
	NSMenuItem *hideOthers = [[NSMenuItem alloc] initWithTitle:@"隐藏其他" action:@selector(hideOtherApplications:) keyEquivalent:@"h"];
	[hideOthers setKeyEquivalentModifierMask:NSEventModifierFlagCommand | NSEventModifierFlagOption];
	[appMenu addItem:hideOthers];
	[appMenu addItem:[[NSMenuItem alloc] initWithTitle:@"显示全部" action:@selector(unhideAllApplications:) keyEquivalent:@""]];
	[appMenu addItem:[NSMenuItem separatorItem]];
	[appMenu addItem:[[NSMenuItem alloc] initWithTitle:@"退出 v6_4Each" action:@selector(terminate:) keyEquivalent:@"q"]];
	[appItem setSubmenu:appMenu];

	NSMenuItem *editItem = [[NSMenuItem alloc] init];
	[menubar addItem:editItem];
	NSMenu *editMenu = [[NSMenu alloc] initWithTitle:@"编辑"];
	[editMenu addItem:[[NSMenuItem alloc] initWithTitle:@"撤销" action:@selector(undo:) keyEquivalent:@"z"]];
	NSMenuItem *redo = [[NSMenuItem alloc] initWithTitle:@"重做" action:@selector(redo:) keyEquivalent:@"z"];
	[redo setKeyEquivalentModifierMask:NSEventModifierFlagCommand | NSEventModifierFlagShift];
	[editMenu addItem:redo];
	[editMenu addItem:[NSMenuItem separatorItem]];
	[editMenu addItem:[[NSMenuItem alloc] initWithTitle:@"剪切" action:@selector(cut:) keyEquivalent:@"x"]];
	[editMenu addItem:[[NSMenuItem alloc] initWithTitle:@"拷贝" action:@selector(copy:) keyEquivalent:@"c"]];
	[editMenu addItem:[[NSMenuItem alloc] initWithTitle:@"粘贴" action:@selector(paste:) keyEquivalent:@"v"]];
	[editMenu addItem:[[NSMenuItem alloc] initWithTitle:@"全选" action:@selector(selectAll:) keyEquivalent:@"a"]];
	[editItem setSubmenu:editMenu];

	NSMenuItem *windowItem = [[NSMenuItem alloc] init];
	[menubar addItem:windowItem];
	NSMenu *windowMenu = [[NSMenu alloc] initWithTitle:@"窗口"];
	[windowMenu addItem:[[NSMenuItem alloc] initWithTitle:@"最小化" action:@selector(performMiniaturize:) keyEquivalent:@"m"]];
	[windowMenu addItem:[[NSMenuItem alloc] initWithTitle:@"缩放" action:@selector(performZoom:) keyEquivalent:@""]];
	[windowMenu addItem:[NSMenuItem separatorItem]];
	[windowMenu addItem:[[NSMenuItem alloc] initWithTitle:@"关闭" action:@selector(performClose:) keyEquivalent:@"w"]];
	[windowItem setSubmenu:windowMenu];

	[NSApp setMainMenu:menubar];
	[NSApp setWindowsMenu:windowMenu];
}

@implementation V6Host
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
	(void)sender;
	return YES;
}
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)sender {
	(void)sender;
	// terminate: would exit() inside the run loop and skip utun cleanup.
	dispatch_async(dispatch_get_main_queue(), ^{
		fprintf(stderr, "v6lan: quit\n");
		fflush(stderr);
		v6StopRunLoop();
	});
	return NSTerminateCancel;
}
- (void)userContentController:(WKUserContentController *)userContentController didReceiveScriptMessage:(WKScriptMessage *)message {
	(void)userContentController;
	if (![message.name isEqualToString:@"v6theme"]) {
		return;
	}
	NSInteger code = 2;
	if ([message.body isKindOfClass:[NSNumber class]]) {
		code = [(NSNumber *)message.body integerValue];
	}
	if (code == 2) {
		v6FollowSystemTheme();
		return;
	}
	v6ApplyTheme(code != 0);
}
- (void)systemThemeChanged:(NSNotification *)note {
	(void)note;
	dispatch_async(dispatch_get_main_queue(), ^{
		if (gWeb == nil) {
			return;
		}
		[gWeb evaluateJavaScript:@"window.v6ApplySystemTheme && window.v6ApplySystemTheme()" completionHandler:nil];
	});
}
- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
	(void)webView;
	(void)navigation;
	fprintf(stderr, "v6lan: webview loaded\n");
	fflush(stderr);
}
- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error {
	(void)webView;
	(void)navigation;
	fprintf(stderr, "v6lan: webview failed: %s\n", error.localizedDescription.UTF8String);
	fflush(stderr);
}
- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error {
	(void)webView;
	(void)navigation;
	fprintf(stderr, "v6lan: webview failed: %s\n", error.localizedDescription.UTF8String);
	fflush(stderr);
}
@end

static V6Host *gHost = nil;

static void v6ConfigureApp(void) {
	[NSApplication sharedApplication];
	[NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
	if (gHost == nil) {
		gHost = [V6Host new];
		[NSApp setDelegate:gHost];
		[[NSDistributedNotificationCenter defaultCenter] addObserver:gHost selector:@selector(systemThemeChanged:) name:@"AppleInterfaceThemeChangedNotification" object:nil];
	}
	v6InstallMainMenu();
}

void v6RunWebView(const char *title, const char *urlC) {
	@autoreleasepool {
		v6ConfigureApp();
		NSRect frame = NSMakeRect(0, 0, 1220, 800);
		gWindow = [[NSWindow alloc] initWithContentRect:frame
			styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable)
			backing:NSBackingStoreBuffered
			defer:NO];
		[gWindow setTitle:[NSString stringWithUTF8String:title]];
		[gWindow setMinSize:NSMakeSize(960, 640)];
		[gWindow setReleasedWhenClosed:NO];
		[gWindow setDelegate:gHost];

		WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
		WKUserContentController *content = [[WKUserContentController alloc] init];
		[content addScriptMessageHandler:gHost name:@"v6theme"];
		NSString *bridge = @"window.v6WinSetTheme=function(dark){try{window.webkit.messageHandlers.v6theme.postMessage(dark?1:0);}catch(e){}};"
			"window.v6WinFollowSystem=function(){try{window.webkit.messageHandlers.v6theme.postMessage(2);}catch(e){}};"
			"(function(){var o=null;try{o=localStorage.getItem('v6_theme_override');}catch(e){}"
			"var dark=o==='dark'||(o!=='light'&&window.matchMedia('(prefers-color-scheme: dark)').matches);"
			"document.documentElement.dataset.theme=dark?'dark':'light';"
			"document.documentElement.style.colorScheme=dark?'dark':'light';})();";
		WKUserScript *script = [[WKUserScript alloc] initWithSource:bridge injectionTime:WKUserScriptInjectionTimeAtDocumentStart forMainFrameOnly:YES];
		[content addUserScript:script];
		[cfg setUserContentController:content];
		gWeb = [[WKWebView alloc] initWithFrame:frame configuration:cfg];
		[gWeb setNavigationDelegate:gHost];
		[gWindow setContentView:gWeb];
		v6FollowSystemTheme();

		NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:urlC]];
		if (url != nil) {
			[gWeb loadRequest:[NSURLRequest requestWithURL:url]];
		}
		[gWindow center];
		[gWindow makeKeyAndOrderFront:nil];
		[NSApp activateIgnoringOtherApps:YES];
		[NSApp run];
	}
}

void v6StopApp(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		v6StopRunLoop();
	});
}

void v6FocusApp(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		if (gWindow == nil) {
			return;
		}
		[NSApp activateIgnoringOtherApps:YES];
		[gWindow makeKeyAndOrderFront:nil];
	});
}
*/
import "C"
import (
	"runtime"
	"unsafe"
)

func init() {
	// AppKit creates windows only on the process's original thread.
	// Locking it here, before main migrates, keeps that thread for the window.
	runtime.LockOSThread()
}

func runNativeWindow(url string, done <-chan struct{}) {
	if done != nil {
		go func() {
			<-done
			C.v6StopApp()
		}()
	}
	title := C.CString("v6_4Each")
	raw := C.CString(url)
	defer C.free(unsafe.Pointer(title))
	defer C.free(unsafe.Pointer(raw))
	C.v6RunWebView(title, raw)
}

func focusNativeWindow() {
	C.v6FocusApp()
}

func stopNativeWindow() {
	C.v6StopApp()
}
