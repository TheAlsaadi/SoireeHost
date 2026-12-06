package gui

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/w32"
	"golang.org/x/sys/windows"
)

// TestRelaunchStopsOldPanelFirst: after an install or an upgrade the open
// control panel is closed before the new one starts, so the new one does not
// hand over to it and quit (EN-34).
func TestRelaunchStopsOldPanelFirst(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "soireehost.exe")
	if err := os.WriteFile(exe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name         string
		relaunch     bool
		exeExists    bool
		wantStopped  int
		wantStarts   int
		wantStopOnce bool
	}{
		{"after an install or update", true, true, 1, 1, true},
		{"nothing asked for a relaunch", false, true, 0, 0, false},
		{"the installed program is missing: the old panel stays", true, false, 0, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := &fakeHost{exe: exe}
			if !c.exeExists {
				h.exe = filepath.Join(t.TempDir(), "missing.exe")
			}
			s := NewSetup(h, false)
			s.relaunch = c.relaunch
			var order []string
			h2 := &orderHost{fakeHost: h, order: &order}
			s.host = h2
			s.relaunchPanel(func(string) { order = append(order, "start") })
			if h.stopped != c.wantStopped || countOf(order, "start") != c.wantStarts {
				t.Fatalf("stopped %d, starts %d; want %d and %d", h.stopped, countOf(order, "start"), c.wantStopped, c.wantStarts)
			}
			if c.wantStopOnce && strings.Join(order, ",") != "stop,start" {
				t.Fatalf("order %v: the old panel must be closed before the new one starts", order)
			}
		})
	}
}

type orderHost struct {
	*fakeHost
	order *[]string
}

func (o *orderHost) stopRunningPanel() bool {
	*o.order = append(*o.order, "stop")
	return o.fakeHost.stopRunningPanel()
}

func countOf(l []string, v string) int {
	n := 0
	for _, x := range l {
		if x == v {
			n++
		}
	}
	return n
}

func TestPanelWindowNames(t *testing.T) {
	class, title := panelWindowNames("S-1-5-21-1")
	// the names Wails builds for the single-instance UniqueID the panel uses
	if class != "wails-app-soireehost.controlpanel.S-1-5-21-1-sic" || title != "wails-app-soireehost.controlpanel.S-1-5-21-1-siw" {
		t.Fatalf("class %q, title %q", class, title)
	}
	if strings.Contains(class, "setup") {
		t.Fatal("the setup window's lock must never match")
	}
}

func TestImageIsSoireeHost(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\Program Files\SoireeHost\soireehost.exe`:                   true,
		`C:\Program Files\SoireeHost\SoireeHost.exe`:                   true,
		`C:\Program Files\SoireeHost\soireehost.exe.old-20261206T1010`: true,
		`C:\Windows\System32\notepad.exe`:                              false,
		`C:\Users\x\Downloads\evil.exe`:                                false,
	} {
		if got := imageIsSoireeHost(p); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}

const helperEnv = "SOIREEHOST_TEST_PANEL_WINDOW"

// TestHelperPanelWindow is not a test: re-run as a child, it plays an open
// control panel by owning the hidden window Wails' single-instance lock
// creates, then waits to be ended.
func TestHelperPanelWindow(t *testing.T) {
	tag := os.Getenv(helperEnv)
	if tag == "" {
		t.Skip("helper for TestStopWindowOwner")
	}
	runtime.LockOSThread()
	class, title := panelWindowNames(tag)
	var wc w32.WNDCLASSEX
	wc.Size = uint32(unsafe.Sizeof(wc))
	wc.WndProc = syscall.NewCallback(w32.DefWindowProc)
	wc.Instance = w32.GetModuleHandle("")
	wc.ClassName = w32.MustStringToUTF16Ptr(class)
	w32.RegisterClassEx(&wc)
	w32.CreateWindowEx(0, w32.MustStringToUTF16Ptr(class), w32.MustStringToUTF16Ptr(title),
		0, 0, 0, 0, 0, w32.HWND_MESSAGE, 0, w32.GetModuleHandle(""), nil)
	_, _ = os.Stdout.WriteString("ready\n")
	time.Sleep(time.Minute)
}

func startPanelStandIn(t *testing.T, tag string) (*exec.Cmd, chan struct{}) {
	t.Helper()
	// #nosec G204 G702 -- this test binary, re-run as the stand-in
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHelperPanelWindow$", "-test.v")
	cmd.Env = append(os.Environ(), helperEnv+"="+tag)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	ready := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		var seen strings.Builder
		for {
			n, err := out.Read(buf)
			seen.Write(buf[:n])
			if strings.Contains(seen.String(), "ready") {
				close(ready)
				return
			}
			if err != nil {
				return
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(20 * time.Second):
		t.Fatal("the stand-in panel did not start")
	}
	return cmd, exited
}

// TestStopWindowOwner: the process that owns the panel's lock window is
// found by the window's name and ended; this process, a program that is not
// SoiréeHost's and a name nobody owns are left alone.
func TestStopWindowOwner(t *testing.T) {
	tag := "testtag-" + strings.ReplaceAll(t.Name(), "/", "-")
	class, title := panelWindowNames(tag)
	if findWindowOwner(class, title) != 0 {
		t.Fatal("a window of that name exists before the test")
	}
	cmd, exited := startPanelStandIn(t, tag)
	if got := findWindowOwner(class, title); got != uint32(cmd.Process.Pid) { // #nosec G115 -- a process id
		t.Fatalf("window owner %d, want %d", got, cmd.Process.Pid)
	}
	self := windows.GetCurrentProcessId()
	always := func(string) bool { return true }
	if stopWindowOwner(class, title, uint32(cmd.Process.Pid), always) { // #nosec G115 -- a process id
		t.Fatal("stopped the process it was told is itself")
	}
	if stopWindowOwner(class, title, self, func(string) bool { return false }) {
		t.Fatal("stopped a program that is not SoiréeHost's")
	}
	select {
	case <-exited:
		t.Fatal("the stand-in ended without being stopped")
	default:
	}
	if !stopWindowOwner(class, title, self, always) {
		t.Fatal("did not stop the panel")
	}
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("the panel is still running")
	}
	if stopWindowOwner(class, title, self, always) {
		t.Fatal("reported a stop when no panel was open")
	}
}
