package gui

import (
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// After an install or an upgrade through the installer window, the control
// panel that was already open (the tray starts one at sign-in) is still the
// old version, and it holds the single-instance lock of the installed
// panel: the new one would find the lock, hand over to it and quit (EN-34,
// ADR-0010). The in-app update does not hit this, because the panel that
// raised the prompt is the one holding the lock and it exits. The installer
// window is a different program with its own lock, so it must close the
// other panel itself, here, in the user's session, unelevated.

// controlPanelInstance is the single-instance name of the installed panel
// (the setup windows use another name, so they never match).
const controlPanelInstance = "soireehost.controlpanel."

// panelWindowNames are the class and title of the hidden window that
// Wails' single-instance lock creates for uniqueID. It is the one place the
// running panel can be found by name; the names are Wails' own.
func panelWindowNames(userTag string) (class, title string) {
	id := "wails-app-" + controlPanelInstance + userTag
	return id + "-sic", id + "-siw"
}

// panelStopWait is the longest we wait for a closed panel to be gone, so
// that it has released its lock before the new one starts.
const panelStopWait = 5 * time.Second

const (
	hwndMessage         = ^uintptr(2) // HWND_MESSAGE (-3): message-only windows
	processTerminate    = 0x0001
	processQueryLimited = 0x1000
)

var (
	modUser32        = windows.NewLazySystemDLL("user32.dll")
	procFindWindowEx = modUser32.NewProc("FindWindowExW")
)

// findWindowOwner returns the process that owns the message-only window with
// this class and title, or 0 when there is none.
func findWindowOwner(class, title string) uint32 {
	c, err := windows.UTF16PtrFromString(class)
	if err != nil {
		return 0
	}
	t, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return 0
	}
	// #nosec G103 -- pointers to NUL-terminated strings, as the API expects
	hwnd, _, _ := procFindWindowEx.Call(hwndMessage, 0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(t)))
	if hwnd == 0 {
		return 0
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(windows.HWND(hwnd), &pid); err != nil {
		return 0
	}
	return pid
}

// stopWindowOwner ends the process behind a panel's lock window. The panel
// holds no secrets, opens no port and keeps nothing that is not on disk or
// in the services, so ending it loses nothing (ADR-0009); an old version
// has no other way to be told to quit. It never touches this process, a
// process of another user (the open fails) or one whose program is not
// SoiréeHost's. It reports whether a panel was closed.
func stopWindowOwner(class, title string, self uint32, imageOK func(string) bool) bool {
	pid := findWindowOwner(class, title)
	if pid == 0 || pid == self {
		return false
	}
	h, err := windows.OpenProcess(processTerminate|processQueryLimited|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h) //nolint:errcheck // nothing to do on failure
	if img, ok := imagePath(h); !ok || !imageOK(img) {
		return false
	}
	if windows.TerminateProcess(h, 0) != nil {
		return false
	}
	_, _ = windows.WaitForSingleObject(h, uint32(panelStopWait/time.Millisecond)) // #nosec G115 -- 5 s
	return true
}

// imagePath is the path of the program a process runs.
func imagePath(h windows.Handle) (string, bool) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(windows.MAX_LONG_PATH)
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return "", false
	}
	return windows.UTF16ToString(buf[:n]), true
}

// imageIsSoireeHost reports whether a program path is SoiréeHost's. The
// installed program may already have been moved aside by setup (renamed
// "soireehost.exe.old-..."), so the check is on the start of the name.
func imageIsSoireeHost(path string) bool {
	return strings.HasPrefix(strings.ToLower(filepath.Base(path)), "soireehost")
}

// stopRunningPanel closes this user's open control panel, if any, other than
// this process.
func (systemHost) stopRunningPanel() bool {
	class, title := panelWindowNames(currentUserTag())
	return stopWindowOwner(class, title, windows.GetCurrentProcessId(), imageIsSoireeHost)
}
