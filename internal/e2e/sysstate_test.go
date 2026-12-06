//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/setup"
	"github.com/TheAlsaadi/SoireeHost/internal/supervisor"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// sysState is what setup changes on the system (ADR-0010, "What setup
// changes on the system"), read back so a test can tell whether a failed or
// rolled-back setup left the system as it found it. Every value is text, so
// two states compare key by key.
type sysState map[string]string

// allServices are the three services setup installs.
var allServices = []string{winsec.SupervisorService, winsec.WebService, winsec.TunnelService}

// snapshotState reads the installed system: the program files and the
// program folder's entries, each service's configuration and descriptor,
// the data folders' owners and DACLs, the Apps entry, the event sources,
// both firewall rules, the settings store, and whether the update journal
// or its settings snapshot exist. It needs SeBackupPrivilege (enabled by
// setupPrivileges) to read the folders that grant Administrators nothing.
func snapshotState(t *testing.T) sysState {
	t.Helper()
	l := layout(t)
	s := sysState{}
	for _, f := range []string{l.Exe(), l.Cloudflared()} {
		s["file "+filepath.Base(f)] = fileHashOrErr(f)
	}
	for _, n := range programEntries(t, l) {
		s["program folder entry "+n] = "present"
	}
	for _, name := range allServices {
		serviceState(t, s, name)
	}
	p := supervisor.Paths{Root: l.DataRoot}
	for _, d := range []string{l.ProgramDir, p.Root, p.Config(), p.Secrets(), p.Logs(), p.Audit(), p.WebLogs(), p.TunnelLogs(), p.Updates(),
		ipc.PipeFileFolder(p.Root, ipc.ControlPipeFile), ipc.PipeFileFolder(p.Root, ipc.WebPipeFile), ipc.PipeFileFolder(p.Root, ipc.TunnelPipeFile)} {
		s["descriptor "+d] = descriptorOf(d)
	}
	appsState(s)
	for _, src := range append([]string{setup.EventSource}, allServices...) {
		s["event source "+src] = registryValues(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\EventLog\Application\`+src, nil)
	}
	for _, r := range []string{"SoireeHost block inbound soireehost.exe", "SoireeHost block inbound cloudflared.exe"} {
		s["firewall rule "+r] = firewallRule(t, r)
	}
	cfg := p.Config()
	for _, f := range []string{"current.json", "good"} {
		s["settings "+f] = backupHash(filepath.Join(cfg, f))
	}
	hist, _ := os.ReadDir(filepath.Join(cfg, "history"))
	for _, e := range hist {
		s["settings history "+e.Name()] = backupHash(filepath.Join(cfg, "history", e.Name()))
	}
	s["update journal"] = presence(l.JournalPath())
	s["settings snapshot"] = presence(l.RollbackDir())
	return s
}

// compareState reports every difference between two snapshots.
func compareState(t *testing.T, what string, want, got sysState) {
	t.Helper()
	keys := map[string]bool{}
	for k := range want {
		keys[k] = true
	}
	for k := range got {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		w, wok := want[k]
		g, gok := got[k]
		switch {
		case !wok:
			t.Errorf("%s: %s appeared: %s", what, k, g)
		case !gok:
			t.Errorf("%s: %s is gone (was %s)", what, k, w)
		case w != g:
			t.Errorf("%s: %s changed:\n  before: %s\n  after:  %s", what, k, w, g)
		}
	}
}

// programEntries lists the program folder, leaving out files that setup
// could not delete because they were in use and marked for deletion at the
// next restart (ADR-0010); a test checks that mark with pendingDelete.
func programEntries(t *testing.T, l setup.Layout) []string {
	t.Helper()
	es, err := os.ReadDir(l.ProgramDir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		if leftForRestart(e.Name()) {
			continue
		}
		out = append(out, e.Name())
	}
	return out
}

func leftForRestart(name string) bool {
	return strings.HasSuffix(name, ".failed") || strings.Contains(name, ".old-")
}

// checkLeftForRestart fails for any file in the program folder that setup
// left behind without marking it for deletion at the next restart.
func checkLeftForRestart(t *testing.T) {
	t.Helper()
	l := layout(t)
	es, err := os.ReadDir(l.ProgramDir)
	if err != nil {
		t.Fatal(err)
	}
	var pending []string
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager`, registry.QUERY_VALUE); err == nil {
		pending, _, _ = k.GetStringsValue("PendingFileRenameOperations")
		_ = k.Close()
	}
	for _, e := range es {
		if !leftForRestart(e.Name()) {
			continue
		}
		full := strings.ToLower(filepath.Join(l.ProgramDir, e.Name()))
		if !slices.ContainsFunc(pending, func(p string) bool { return strings.HasSuffix(strings.ToLower(p), full) }) {
			var ours []string
			for _, p := range pending {
				if strings.Contains(strings.ToLower(p), "soireehost") {
					ours = append(ours, p)
				}
			}
			t.Errorf("%s was left in the program folder and is not marked for deletion at the next restart; pending renames naming SoiréeHost: %q", full, ours)
		}
	}
}

func fileHashOrErr(p string) string {
	b, err := os.ReadFile(p) // #nosec G304 -- an installed program file
	if err != nil {
		return "error: " + err.Error()
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func backupHash(p string) string {
	b, err := backupRead(p)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return "absent"
	}
	if err != nil {
		return "error: " + err.Error()
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func presence(p string) string {
	if exists(p) {
		return "present"
	}
	return "absent"
}

// descriptorOf reads a folder's owner and DACL through a backup-semantics
// handle, so folders that grant Administrators nothing can be read too.
func descriptorOf(path string) string {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "error: " + err.Error()
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "error: " + err.Error()
	}
	defer windows.CloseHandle(h) //nolint:errcheck // read-only
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "error: " + err.Error()
	}
	return sd.String()
}

// serviceState records a service's configuration, required privileges,
// descriptor and, for the supervisor, its recovery actions.
func serviceState(t *testing.T, s sysState, name string) {
	t.Helper()
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect() //nolint:errcheck // read-only
	h, err := m.OpenService(name)
	if err != nil {
		s["service "+name] = "error: " + err.Error()
		return
	}
	defer h.Close() //nolint:errcheck // read-only
	c, err := h.Config()
	if err != nil {
		s["service "+name] = "error: " + err.Error()
		return
	}
	s["service "+name] = fmt.Sprintf("path=%s start=%d account=%s sid=%d error=%d display=%q description=%q delayed=%v",
		c.BinaryPathName, c.StartType, c.ServiceStartName, c.SidType, c.ErrorControl, c.DisplayName, c.Description, c.DelayedAutoStart)
	s["service "+name+" privileges"] = strings.Join(requiredPrivileges(t, h.Handle), ",")
	if sd, err := windows.GetSecurityInfo(h.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION); err == nil {
		s["service "+name+" descriptor"] = sd.String()
	} else {
		s["service "+name+" descriptor"] = "error: " + err.Error()
	}
	if name == winsec.SupervisorService {
		ra, err := h.RecoveryActions()
		s["service "+name+" recovery"] = fmt.Sprintf("%v %v", ra, err)
		flag, err := h.RecoveryActionsOnNonCrashFailures()
		s["service "+name+" recovery on non-crash failures"] = fmt.Sprintf("%v %v", flag, err)
	}
}

// appsState records the Apps entry. EstimatedSize is the program folder's
// size when setup last ran, which a kept .previous copy changes, so only
// its presence is compared.
func appsState(s sysState) {
	s["apps entry"] = registryValues(registry.LOCAL_MACHINE, setup.UninstallKey, map[string]bool{"EstimatedSize": true})
}

// registryValues lists a key's values as name=value lines; the names in
// skip are listed without their value.
func registryValues(root registry.Key, path string, skip map[string]bool) string {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "absent: " + err.Error()
	}
	defer k.Close() //nolint:errcheck // read-only
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return "error: " + err.Error()
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		if skip[n] {
			out = append(out, n+"=(present)")
			continue
		}
		if v, _, err := k.GetStringValue(n); err == nil {
			out = append(out, n+"="+v)
		} else if v, _, err := k.GetIntegerValue(n); err == nil {
			out = append(out, fmt.Sprintf("%s=%d", n, v))
		} else {
			out = append(out, n+"=(other)")
		}
	}
	return strings.Join(out, "; ")
}

// firewallRule is netsh's verbose description of one rule, its lines
// trimmed and joined.
func firewallRule(t *testing.T, name string) string {
	t.Helper()
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(sys, "netsh.exe")
	cmd := exec.CommandContext(t.Context(), exe) // #nosec G204 -- System32 netsh with a fixed rule name
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + exe + `" advfirewall firewall show rule name="` + name + `" verbose`}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Sprintf("error: %v: %s", err, strings.TrimSpace(string(out)))
	}
	var lines []string
	for l := range strings.SplitSeq(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "---") {
			lines = append(lines, strings.Join(strings.Fields(l), " "))
		}
	}
	return strings.Join(lines, " | ")
}

// setupPrivileges enables, for this test process, what the stop and state
// checks need: SeDebugPrivilege to open and suspend a service's process,
// SeBackupPrivilege to read every data folder's descriptor and the settings,
// and SeRestorePrivilege to plant a file owned by another account.
func setupPrivileges(t *testing.T) {
	t.Helper()
	if err := winsec.EnablePrivileges("SeDebugPrivilege", "SeBackupPrivilege", "SeRestorePrivilege"); err != nil {
		t.Fatal(err)
	}
}

// runExe runs exe with the given setup arguments and returns its exit code.
func runExe(t *testing.T, exe string, args ...string) setup.Code {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), exe, append([]string{"setup"}, args...)...) // #nosec G204 -- a test build with fixed test arguments
	start := time.Now()
	out, err := cmd.CombinedOutput()
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		t.Logf("%s setup %v exited %d after %v: %s", filepath.Base(exe), args, ee.ExitCode(), time.Since(start).Round(time.Second), out)
		return setup.Code(ee.ExitCode())
	}
	if err != nil {
		t.Fatalf("%s setup %v: %v", exe, args, err)
	}
	t.Logf("%s setup %v exited 0 after %v", filepath.Base(exe), args, time.Since(start).Round(time.Second))
	return setup.CodeOK
}

// lastSetupEvent is the newest entry setup wrote to the Application log.
func lastSetupEvent(t *testing.T) string {
	t.Helper()
	query := "*[System[Provider[@Name='" + setup.EventSource + "']]]"
	out, err := exec.CommandContext(t.Context(), `C:\Windows\System32\wevtutil.exe`, "qe", "Application", "/q:"+query, "/c:1", "/rd:true", "/f:text").CombinedOutput() // #nosec G204 -- a fixed query
	if err != nil {
		t.Fatalf("wevtutil: %v\n%s", err, out)
	}
	return string(out)
}

// fileID identifies a file on its volume, so a test can tell whether setup
// replaced it (a new file renamed into place) or left it.
func fileID(t *testing.T, path string) string {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer windows.CloseHandle(h) //nolint:errcheck // read-only
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x:%x%08x", fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow)
}

// holdOpen opens path for reading without delete sharing, as another
// program reading the file would, so Windows refuses to rename or delete it
// until close is called.
func holdOpen(t *testing.T, path string) (closeFn func()) {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatalf("holding %s open: %v", path, err)
	}
	closed := false
	closeFn = func() {
		if !closed {
			closed = true
			_ = windows.CloseHandle(h)
		}
	}
	t.Cleanup(closeFn)
	return closeFn
}

// denyStop makes a service one that setup cannot stop: a deny entry for
// Administrators placed first in its descriptor refuses the stop right, and
// with it setup's request for full access. Windows ends a service that
// hangs on a stop request (seen on the CI runner, 3 Dec 2026), so a
// refused right is the dependable way to get a service that stays up. The
// returned function puts the descriptor back; it also runs at cleanup.
func denyStop(t *testing.T, name string) (restore func()) {
	t.Helper()
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		t.Fatal(err)
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.OpenService(m, n, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		_ = windows.CloseServiceHandle(m)
		t.Fatalf("opening %s: %v", name, err)
	}
	orig, err := windows.GetSecurityInfo(h, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	set := func(sddl string) error {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return err
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			return err
		}
		return windows.SetSecurityInfo(h, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	}
	text := orig.String()
	i := strings.Index(text, "(")
	if i < 0 {
		t.Fatalf("%s has no access entries: %s", name, text)
	}
	if err := set(text[:i] + "(D;;WP;;;" + winsec.SIDAdministrators + ")" + text[i:]); err != nil {
		t.Fatalf("denying the stop of %s: %v", name, err)
	}
	done := false
	restore = func() {
		if done {
			return
		}
		done = true
		if err := set(text); err != nil {
			t.Errorf("restoring the descriptor of %s: %v", name, err)
		}
		_ = windows.CloseServiceHandle(h)
		_ = windows.CloseServiceHandle(m)
	}
	t.Cleanup(restore)
	return restore
}

// startAgain brings the services back after a test disturbed them: the
// supervisor is started again if it stopped, until it has stayed running
// for a while, and it starts the workers again itself.
func startAgain(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	steady := 0
	for steady < 5 {
		if time.Now().After(deadline) {
			t.Fatalf("the supervisor did not stay running (state %d)", state(t, winsec.SupervisorService).State)
		}
		switch st := state(t, winsec.SupervisorService); st.State {
		case svc.Running:
			steady++
		case svc.Stopped:
			steady = 0
			if err := service(t, winsec.SupervisorService).Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
				t.Logf("starting the supervisor: %v", err)
			}
		default:
			steady = 0
		}
		time.Sleep(2 * time.Second)
	}
	waitAllRunning(t)
}

// processGone reports whether process pid has ended within wait.
func processGone(pid uint32, wait time.Duration) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return errors.Is(err, windows.ERROR_INVALID_PARAMETER)
	}
	defer windows.CloseHandle(h)                                             //nolint:errcheck // read-only
	ev, err := windows.WaitForSingleObject(h, uint32(wait/time.Millisecond)) //nolint:gosec // G115: a few seconds
	return err == nil && ev == windows.WAIT_OBJECT_0
}
