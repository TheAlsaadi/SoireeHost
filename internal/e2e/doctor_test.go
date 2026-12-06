//go:build e2e

package e2e

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/TheAlsaadi/SoireeHost/internal/gui"
	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/setup"
	"github.com/TheAlsaadi/SoireeHost/internal/supervisor"
	"github.com/TheAlsaadi/SoireeHost/internal/svccheck"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// Doctor on an installed system (ADR-0012, "Installed system"; S-76 to
// S-78). The file sorts before the other e2e tests, so these run on a
// system as setup left it, apart from the first site the timed install
// step published.

// doctorCallerGap is longer than the supervisor's gap between two runs for
// one caller (5 s), so every doctor.run here is a new run, not the last one.
const doctorCallerGap = 6 * time.Second

// systemChecks are the checks that depend only on the install, not on the
// sites or the tunnel, so a clean install must show each of them as OK.
var systemChecks = []string{
	ipc.CheckSupervisor, ipc.CheckIdentity, ipc.CheckUnfinished, ipc.CheckWorkers,
	ipc.CheckFolderACL, ipc.CheckBinaries, ipc.CheckBlockRules,
	ipc.CheckAuditChain, ipc.CheckConfigValid, ipc.CheckDisk, ipc.CheckOutbound,
}

// doctorAll runs the panel's own checks against the installed program and
// a fresh doctor.run, as the Doctor screen does.
func doctorAll(t *testing.T, c *ipc.Client) []ipc.DoctorCheck {
	t.Helper()
	time.Sleep(doctorCallerGap)
	out := gui.DoctorLocalAt(t.Context(), c, layout(t).Exe())
	var res ipc.DoctorResult
	if err := call(t, c, ipc.MethodDoctorRun, nil, &res); err != nil {
		t.Fatalf("doctor.run: %v", err)
	}
	out = append(out, res.Checks...)
	for _, r := range out {
		t.Logf("%s %s/%s %v fix=%v", r.ID, r.State, r.Reason, r.Params, r.Fix)
	}
	return out
}

// doctorCheck returns the one result of a check that is not per site.
func doctorCheck(t *testing.T, all []ipc.DoctorCheck, id string) ipc.DoctorCheck {
	t.Helper()
	var found []ipc.DoctorCheck
	for _, r := range all {
		if r.ID == id {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: %d results, want 1", id, len(found))
	}
	return found[0]
}

// firewallOn reports whether Windows Firewall is on for every profile; the
// block rules count only then, and Doctor says so (firewall_off).
func firewallOn(t *testing.T) bool {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "powershell", "-NoProfile", "-NonInteractive", "-Command",
		"@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { -not $_.Enabled }).Count").CombinedOutput()
	if err != nil {
		t.Fatalf("reading the firewall profiles: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out)) == "0"
}

// wantOK fails unless every result of each named check is OK (svc.workers
// gives one per worker), or, for fw.block_rules on a runner with Windows
// Firewall off, reports exactly that.
func wantOK(t *testing.T, all []ipc.DoctorCheck, fwOn bool, ids ...string) {
	t.Helper()
	for _, id := range ids {
		n := 0
		for _, r := range all {
			if r.ID != id {
				continue
			}
			n++
			if id == ipc.CheckBlockRules && !fwOn {
				if r.State != ipc.DoctorProblem || r.Reason != ipc.ReasonFirewallOff {
					t.Errorf("%s with Windows Firewall off: %s/%s", id, r.State, r.Reason)
				}
				continue
			}
			if r.State != ipc.DoctorOK {
				t.Errorf("%s: %s/%s %v, want OK", id, r.State, r.Reason, r.Params)
			}
		}
		if n == 0 {
			t.Errorf("%s: no result", id)
		}
	}
}

// wantProblem fails unless the check is a Problem for the reason, with the
// parameters and Repair as its fix.
func wantProblem(t *testing.T, all []ipc.DoctorCheck, id, reason string, params map[string]string) {
	t.Helper()
	r := doctorCheck(t, all, id)
	if r.State != ipc.DoctorProblem || r.Reason != reason || r.Fix == nil || r.Fix.ID != ipc.FixRepair {
		t.Errorf("%s: %s/%s fix=%v, want a Problem %s with Repair", id, r.State, r.Reason, r.Fix, reason)
	}
	for k, v := range params {
		if !strings.EqualFold(filepath.Clean(r.Params[k]), filepath.Clean(v)) {
			t.Errorf("%s: %s = %q, want %q", id, k, r.Params[k], v)
		}
	}
}

// After install, every check that depends only on the install is OK. A
// per-site check that could not finish (a slow runner's exposure re-scan)
// is only logged: it says nothing about the install.
func TestDoctorCleanInstall(t *testing.T) {
	waitAllRunning(t)
	all := doctorAll(t, control(t))
	wantOK(t, all, firewallOn(t), systemChecks...)
	if r := doctorCheck(t, all, ipc.CheckIdentity); r.State != ipc.DoctorOK {
		// what the service manager reports, beside what setup applies
		for _, w := range svccheck.Expected() {
			g, err := svccheck.Read(w.Name)
			t.Logf("%s: descriptor %q (setup applies %q), err %v", w.Name, g.DACL, w.DACL, err)
		}
	}
	for _, r := range all {
		if r.State == ipc.DoctorUnknown && r.Group != ipc.GroupSites && r.Group != ipc.GroupProtection {
			t.Errorf("%s could not check (%s) on a clean install", r.ID, r.Reason)
		}
	}
}

// Drift after install: a block rule deleted, a folder descriptor and a
// service descriptor changed, and a file an update left. Doctor finds each
// with Repair as the fix, and "setup repair" puts each back (ADR-0012;
// EN-32 for the update file).
func TestDoctorFindsDriftAndRepairFixesIt(t *testing.T) {
	waitAllRunning(t)
	c := control(t)
	fwOn := firewallOn(t)
	l := layout(t)
	secrets := supervisor.Paths{Root: l.DataRoot}.Secrets()
	wantOK(t, doctorAll(t, c), fwOn, ipc.CheckBlockRules, ipc.CheckFolderACL, ipc.CheckIdentity, ipc.CheckUnfinished)
	if t.Failed() {
		t.FailNow()
	}

	// a block rule, deleted the way a user or another program would
	if fwOn {
		netshFirewall(t, "delete", "rule", "name="+supervisor.FirewallRuleSelf)
	}
	// the secrets folder writable by Users, put back by hand if Repair fails
	enablePrivilege(t, "SeRestorePrivilege")
	want := winsec.SecretsFolderSDDL(winsec.SupervisorAccount())
	setDACL(t, secrets, want+"(A;OICI;0x1301bf;;;"+winsec.SIDUsers+")")
	t.Cleanup(func() {
		if err := winsec.ForceSDDL(secrets, want); err != nil {
			t.Errorf("restoring the secrets folder: %v", err)
		}
	})
	// the web worker's service startable by Users
	restoreService := addServiceACE(t, winsec.WebService, "(A;;RPWP;;;"+winsec.SIDUsers+")")
	t.Cleanup(restoreService)
	// a staged program an update left behind (EN-32)
	stray := l.Exe() + setup.NewSuffix
	if err := os.WriteFile(stray, []byte("left by an update"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(stray) })

	all := doctorAll(t, c)
	if fwOn {
		wantProblem(t, all, ipc.CheckBlockRules, ipc.ReasonMissing, map[string]string{"rule": supervisor.FirewallRuleSelf})
	}
	wantProblem(t, all, ipc.CheckFolderACL, ipc.ReasonDiffers, map[string]string{"folder": secrets})
	wantProblem(t, all, ipc.CheckIdentity, ipc.ReasonDiffers, map[string]string{"service": winsec.WebService, "field": svccheck.FieldDACL})
	wantProblem(t, all, ipc.CheckUnfinished, ipc.ReasonLeftover, map[string]string{"count": "1"})

	if code := runSetup(t, nil, "repair"); code != setup.CodeOK {
		t.Fatalf("setup repair exited %d", code)
	}
	waitAllRunning(t)
	c = control(t)
	wantOK(t, doctorAll(t, c), fwOn, ipc.CheckBlockRules, ipc.CheckFolderACL, ipc.CheckIdentity, ipc.CheckUnfinished)
	if _, err := os.Lstat(stray); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Repair left %s: %v", stray, err)
	}
}

// The panel's own check reports a stopped supervisor, with Repair, when
// doctor.run cannot answer; the version comparison then says it could not
// check rather than OK.
func TestDoctorSupervisorStopped(t *testing.T) {
	waitAllRunning(t)
	c := control(t)
	sup := service(t, winsec.SupervisorService)
	if _, err := sup.Control(svc.Stop); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { startAgain(t) })
	waitState(t, winsec.SupervisorService, svc.Stopped, 60*time.Second)

	local := gui.DoctorLocalAt(t.Context(), c, layout(t).Exe())
	wantProblem(t, local, ipc.CheckSupervisor, ipc.ReasonNotRunning, nil)
	if r := doctorCheck(t, local, ipc.CheckUnfinished); r.State != ipc.DoctorUnknown || r.Reason != ipc.ReasonUnavailable {
		t.Errorf("upd.unfinished with the supervisor stopped: %s/%s", r.State, r.Reason)
	}
}

// S-76 and ADR-0012: a Doctor run opens no connection outside loopback. A
// Windows network trace records every send of the supervisor (doctor.run)
// and of this process (the panel's own checks) while both run; this
// process also talks to itself over loopback, so the trace is shown to
// work.
func TestDoctorMakesNoOutsideConnection(t *testing.T) {
	waitAllRunning(t)
	c := control(t)
	time.Sleep(doctorCallerGap)

	dir := t.TempDir()
	etl := filepath.Join(dir, "doctor.etl")
	netsh(t, "trace", "start", "capture=no", "provider=Microsoft-Windows-Kernel-Network", "keywords=0x30", "level=5",
		"tracefile="+etl, "maxsize=256", "overwrite=yes", "report=disabled", "correlation=disabled")
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			netsh(t, "trace", "stop")
		}
	}
	t.Cleanup(stop)

	loopbackProof(t)
	_ = gui.DoctorLocalAt(t.Context(), c, layout(t).Exe())
	var res ipc.DoctorResult
	if err := call(t, c, ipc.MethodDoctorRun, nil, &res); err != nil {
		t.Fatalf("doctor.run: %v", err)
	}
	time.Sleep(3 * time.Second)
	pids := ourProcesses(t)
	stop()

	xmlFile := filepath.Join(dir, "doctor.xml")
	//nolint:gosec // G204, G702: a System32 tool with this test's own file names
	out, err := exec.CommandContext(t.Context(), filepath.Join(os.Getenv("SystemRoot"), "System32", "tracerpt.exe"),
		etl, "-o", xmlFile, "-of", "XML", "-y").CombinedOutput()
	if err != nil {
		t.Fatalf("tracerpt: %v\n%s", err, out)
	}
	self := uint32(os.Getpid()) // #nosec G115 -- a Windows process id fits in 32 bits
	sawSelf := false
	for _, s := range readSends(t, xmlFile) {
		switch {
		case s.pid == self && s.addr.IsLoopback():
			sawSelf = true
		case s.addr.IsLoopback():
		case s.pid == self:
			t.Errorf("the panel's checks talked to %s port %d (S-76)", s.addr, s.port)
		case pids[s.pid] == winsec.SupervisorService:
			t.Errorf("the supervisor talked to %s port %d during doctor.run (S-76)", s.addr, s.port)
		}
	}
	if !sawSelf {
		t.Fatal("the trace recorded none of this process's loopback traffic: the capture did not work")
	}
	t.Logf("doctor.run: %d results in %d ms", len(res.Checks), res.DurationMs)
}

// loopbackProof sends a few bytes from this process to itself over
// loopback, which the trace must record.
func loopbackProof(t *testing.T) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck // test listener
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_, err = conn.Read(make([]byte, 16))
			_ = conn.Close()
		}
		done <- err
	}()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("doctor-trace")); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func netshFirewall(t *testing.T, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	//nolint:gosec // G204, G702: a System32 tool with fixed arguments
	out, err := exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "netsh.exe"),
		append([]string{"advfirewall", "firewall"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("netsh advfirewall firewall %v: %v\n%s", args, err, out)
	}
}

// addServiceACE adds an access entry to a service's descriptor and returns
// a function that puts the original back. A service has no children, so
// SetNamedSecurityInfo changes that one object only.
func addServiceACE(t *testing.T, name, ace string) (restore func()) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(name, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("reading the descriptor of %s: %v", name, err)
	}
	orig := sd.String()
	set := func(sddl string) error {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return err
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			return err
		}
		return windows.SetNamedSecurityInfo(name, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	}
	if err := set(orig + ace); err != nil {
		t.Fatalf("changing the descriptor of %s: %v", name, err)
	}
	return func() {
		if err := set(orig); err != nil {
			t.Errorf("restoring the descriptor of %s: %v", name, err)
		}
	}
}
