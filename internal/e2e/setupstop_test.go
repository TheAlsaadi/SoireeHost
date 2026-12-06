//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/setup"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// These tests stop, suspend and break the installed services, so the
// general e2e run skips them; the CI isolation job runs them in a step of
// their own (SOIREEHOST_SETUP_E2E=1), after the plain repair and before the
// update tests, against the release build installed from ciCopy.
func requireSetupE2E(t *testing.T) {
	t.Helper()
	if os.Getenv("SOIREEHOST_SETUP_E2E") != "1" {
		t.Skip("set SOIREEHOST_SETUP_E2E=1 to run the setup stop and failure tests")
	}
	if _, err := os.Stat(ciCopy); err != nil {
		t.Skipf("%s is not here: %v", ciCopy, err)
	}
	setupPrivileges(t)
	waitAllRunning(t)
}

// TestSetupStopCheck covers the stop check of install and repair
// (requireStopped, sharp-edges finding SE7-8): setup stops the running
// services before it replaces any program file, and when a service cannot
// be stopped it changes nothing, reports code 1 with the reason in the
// event log, and leaves SoiréeHost running (SF-2: a service setup cannot
// open counts as not stopped).
func TestSetupStopCheck(t *testing.T) {
	requireSetupE2E(t)
	l := layout(t)
	before := snapshotState(t)

	// Install over a running install: the services are stopped first, so
	// the program is replaced in place. Had the supervisor still been
	// running from it, Windows would have refused the replace and setup
	// would have moved the old file aside (replaceProgram), leaving a
	// .old- file marked for deletion at the next restart.
	oldPID := state(t, winsec.SupervisorService).ProcessId
	oldExe, oldCf := fileID(t, l.Exe()), fileID(t, l.Cloudflared())
	asideBefore, _ := filepath.Glob(filepath.Join(l.ProgramDir, "soireehost.exe.old-*"))
	if code := runExe(t, ciCopy, "install"); code != setup.CodeOK {
		t.Fatalf("install over a running install exited %d", code)
	}
	if !processGone(oldPID, 30*time.Second) {
		t.Error("the supervisor that was running before install is still running")
	}
	if fileID(t, l.Exe()) == oldExe || fileID(t, l.Cloudflared()) == oldCf {
		t.Error("install did not write the program files again")
	}
	if es, _ := filepath.Glob(filepath.Join(l.ProgramDir, "soireehost.exe.old-*")); len(es) != len(asideBefore) {
		t.Errorf("the program was moved aside, so it was still running when install replaced it: %v", es)
	}
	waitAllRunning(t)
	compareState(t, "install over a running install", before, snapshotState(t))

	// A supervisor that setup may not stop: install and repair must
	// refuse before changing any file.
	for _, tc := range []struct {
		name, exe, cmd string
	}{
		{"install", ciCopy, "install"},
		{"repair", l.Exe(), "repair"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := snapshotState(t)
			exe, cf := fileID(t, l.Exe()), fileID(t, l.Cloudflared())
			pid := state(t, winsec.SupervisorService).ProcessId
			allow := denyStop(t, winsec.SupervisorService)
			code := runExe(t, tc.exe, tc.cmd)
			// read the files before the supervisor runs again
			exeAfter, cfAfter := fileID(t, l.Exe()), fileID(t, l.Cloudflared())
			leftovers, _ := filepath.Glob(filepath.Join(l.ProgramDir, "*.new"))
			event := lastSetupEvent(t)
			// the deny entry refuses this test's full-access open too, so
			// the supervisor is read once it is lifted
			allow()
			still := state(t, winsec.SupervisorService)
			if still.ProcessId != pid {
				t.Errorf("the supervisor setup may not stop was restarted or stopped (process %d, then %d)", pid, still.ProcessId)
			}
			if code != setup.CodeFailed {
				t.Errorf("%s with a service that cannot be stopped exited %d, want %d", tc.cmd, code, setup.CodeFailed)
			}
			if exeAfter != exe || cfAfter != cf {
				t.Errorf("%s replaced a program file although a service was not stopped", tc.cmd)
			}
			if len(leftovers) != 0 {
				t.Errorf("%s left %v", tc.cmd, leftovers)
			}
			if !strings.Contains(event, "setup "+tc.cmd+" failed with code 1") || !strings.Contains(event, "did not stop") {
				t.Errorf("the event log does not report the refusal:\n%s", event)
			}
			startAgain(t)
			compareState(t, tc.cmd+" refused by the stop check", before, snapshotState(t))
		})
	}
}

// plantedName is a file the partway-failure test plants in the data root,
// owned by another account, which makes setup's DR-8 check refuse the
// install after the program files, cloudflared and the firewall rules were
// written again but before the folders, services, event sources and Apps
// entry.
const plantedName = "planted-by-e2e-test.txt"

// TestSetupFailurePartway forces install and repair to fail partway through
// their steps and checks what ADR-0010 promises: install and repair have no
// rollback of their own (only an update does), so a failure is reported
// with code 1 and its reason, nothing past the failing step changes, the
// services run again as they did before (SF-1), and running repair again
// once the cause is gone brings the install back to exactly its earlier
// state.
func TestSetupFailurePartway(t *testing.T) {
	requireSetupE2E(t)
	l := layout(t)
	planted := filepath.Join(l.DataRoot, plantedName)
	for _, tc := range []struct {
		name, exe, cmd string
	}{
		{"install", ciCopy, "install"},
		{"repair", l.Exe(), "repair"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := snapshotState(t)
			plant(t, planted)
			code := runExe(t, tc.exe, tc.cmd)
			event := lastSetupEvent(t)
			after := snapshotState(t)
			// SF-1: the services were running before, so setup started
			// them again after the failed step (the supervisor starts the
			// workers), and the planted file does not stop the supervisor
			// (its S-22 check reads the folders' own descriptors)
			waitAllRunning(t)
			if err := os.Remove(planted); err != nil {
				t.Fatalf("removing the planted file: %v", err)
			}
			if code != setup.CodeFailed {
				t.Errorf("%s with a planted file exited %d, want %d", tc.cmd, code, setup.CodeFailed)
			}
			if !strings.Contains(event, "setup "+tc.cmd+" failed with code 1") || !strings.Contains(event, plantedName) {
				t.Errorf("the event log does not name the planted file:\n%s", event)
			}
			// the failing step changed nothing, and nothing after it ran
			compareState(t, tc.cmd+" failed partway", before, after)

			if code := runExe(t, l.Exe(), "repair"); code != setup.CodeOK {
				t.Fatalf("repair after removing the planted file exited %d", code)
			}
			waitAllRunning(t)
			compareState(t, "repair after the failed "+tc.cmd, before, snapshotState(t))
		})
	}
}

// plant writes a file into the data root owned by the built-in Users group,
// as a standard user who created it before setup could have (DR-8). Naming
// another owner needs SeRestorePrivilege.
func plant(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("planted\n"), 0o600); err != nil {
		t.Fatalf("planting %s: %v", path, err)
	}
	t.Cleanup(func() { _ = os.Remove(path) })
	if err := winsec.ForceSDDL(path, "O:"+winsec.SIDUsers+"D:P(A;;FA;;;SY)(A;;FA;;;BA)"); err != nil {
		t.Fatalf("giving %s to Users: %v", path, err)
	}
}

// TestMCPSetupTurnsMCPOff is here, after the other setup tests, because it
// uninstalls and installs again (Go runs a package's tests in file order).
// The body is checkSetupTurnsMCPOff in mcp_test.go.
func TestMCPSetupTurnsMCPOff(t *testing.T) { checkSetupTurnsMCPOff(t) }
