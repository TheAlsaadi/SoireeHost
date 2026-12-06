//go:build e2e

package e2e

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/setup"
	"github.com/TheAlsaadi/SoireeHost/internal/update"
)

// TestUpdateRollbackRestoresSystem runs after TestApplyUpdate (same CI step,
// 1.1.0 installed) and checks that each way an update can fail partway
// leaves the whole system as it was before the update: program files and
// folder, services, data-folder descriptors, Apps entry, event sources,
// firewall rules and settings, with the journal and the settings snapshot
// handled as ADR-0010 and code review finding CR-7 describe.
//
//   - killed after the services stopped, before the swap: the next repair
//     removes the leftovers and runs as usual;
//   - a new version whose own repair ran (rewriting the Apps entry, the
//     services and the folders) but whose supervisor does not start: the
//     running setup puts everything back and exits with code 22;
//   - killed after the swap, then a rollback that cannot move a file because
//     another program holds it open: the journal stays at rolling_back with
//     the settings snapshot, setup exits with code 1, and the next repair,
//     once the file is free, finishes the rollback and puts back the
//     settings changed meanwhile;
//   - a rollback interrupted after the new version's own setup ran (its
//     Apps entry, services and folders in place), finished by the next
//     repair, which the new program runs: the restored version's own setup
//     runs too, so nothing of the new version's setup is left (PR3-2).
func TestUpdateRollbackRestoresSystem(t *testing.T) {
	if os.Getenv("SOIREEHOST_UPDATE_E2E") != "1" {
		t.Skip("set SOIREEHOST_UPDATE_E2E=1; runs after TestApplyUpdate")
	}
	setupPrivileges(t)
	l := layout(t)
	keyText, err := os.ReadFile(os.Getenv("SOIREEHOST_UPDATE_KEY")) //nolint:gosec // G703: the CI job names its own test key file
	if err != nil {
		t.Fatal(err)
	}
	priv, err := update.ParsePrivateKey(string(keyText))
	if err != nil {
		t.Fatal(err)
	}
	bin := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(updateBins, name)) // #nosec G304 -- test builds
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	v120fail, v120 := bin("1.2.0-fail.exe"), bin("1.2.0.exe")
	if got := runningVersion(t); got != "1.1.0" {
		t.Fatalf("installed version %s, want 1.1.0 from TestApplyUpdate", got)
	}
	waitAllRunning(t)
	before := snapshotState(t)
	t.Cleanup(func() { clearStaged(t) })

	back := func(what string) {
		t.Helper()
		waitAllRunning(t)
		if got := runningVersion(t); got != "1.1.0" {
			t.Fatalf("%s: the supervisor runs %s, want 1.1.0", what, got)
		}
		compareState(t, what, before, snapshotState(t))
		checkLeftForRestart(t)
	}

	t.Run("killed before the swap", func(t *testing.T) {
		stageUpdate(t, sign(t, "1.2.0", v120, priv), v120, "1.2.0")
		if code := runSetup(t, []string{"SOIREEHOST_TEST_KILL_AT=stopped"}, "apply-update"); code != 99 {
			t.Fatalf("apply-update exited %d, want the test kill code 99", code)
		}
		if !exists(l.JournalPath()) || !exists(l.Exe()+".new") {
			t.Fatal("no journal or staged program after the interruption")
		}
		if code := runSetup(t, nil, "repair"); code != setup.CodeOK {
			t.Fatalf("repair after the interruption exited %d", code)
		}
		clearStaged(t)
		back("killed before the swap, then repaired")
	})

	t.Run("new version fails after its own setup", func(t *testing.T) {
		stageUpdate(t, sign(t, "1.2.0", v120fail, priv), v120fail, "1.2.0")
		if code := runSetup(t, nil, "apply-update"); code != setup.CodeRolledBack {
			t.Fatalf("apply-update exited %d, want %d", code, setup.CodeRolledBack)
		}
		if ev := lastSetupEvent(t); !strings.Contains(ev, "update.rollback") {
			t.Errorf("no update.rollback warning in the event log:\n%s", ev)
		}
		clearStaged(t)
		back("rolled back after the new version's setup")
	})

	t.Run("rollback retried after a held file", func(t *testing.T) {
		stageUpdate(t, sign(t, "1.2.0", v120, priv), v120, "1.2.0")
		if code := runSetup(t, []string{"SOIREEHOST_TEST_KILL_AT=swapped"}, "apply-update"); code != 99 {
			t.Fatalf("apply-update exited %d, want the test kill code 99", code)
		}
		// another program reads the new soireehost.exe, so the rollback
		// cannot move it out of the way
		release := holdOpen(t, l.Exe())
		if code := runSetup(t, nil, "repair"); code != setup.CodeFailed {
			t.Fatalf("repair with the new program held open exited %d, want %d", code, setup.CodeFailed)
		}
		b, err := os.ReadFile(l.JournalPath())
		if err != nil {
			t.Fatalf("the journal is gone after a rollback that could not finish: %v", err)
		}
		if j, err := setup.DecodeJournal(b); err != nil || j.Step != setup.StepRollingBack {
			t.Fatalf("journal step %q (%v), want %q", j.Step, err, setup.StepRollingBack)
		}
		if !exists(l.RollbackDir()) {
			t.Fatal("the settings snapshot is gone although the files were not put back (CR-7)")
		}
		// The version being undone runs meanwhile; a setting changed now
		// is not kept, because the settings go back with the old files.
		if got := runningVersion(t); got != "1.2.0" {
			t.Fatalf("while the rollback waits the supervisor runs %s, want 1.2.0", got)
		}
		if err := call(t, control(t), ipc.MethodTunnelOffline, ipc.OfflineParams{Offline: true}, nil); err != nil {
			t.Fatalf("going offline: %v", err)
		}
		if snapshotState(t)["settings current.json"] == before["settings current.json"] {
			t.Fatal("going offline did not change the settings")
		}
		release()
		code, out := runSetupOut(t, []string{servicesAtHandover}, "repair")
		if code != setup.CodeRolledBack {
			t.Fatalf("repair once the file is free exited %d, want %d", code, setup.CodeRolledBack)
		}
		checkHandover(t, out)
		clearStaged(t)
		back("rollback finished by the next repair")
	})

	t.Run("recovery restart refused during the update and its rollback", func(t *testing.T) {
		// PR3-4: a recovery action that fires after the stop was checked,
		// while the settings are copied or put back, must not start the
		// supervisor
		stageUpdate(t, sign(t, "1.2.0", v120fail, priv), v120fail, "1.2.0")
		cmd := exec.CommandContext(t.Context(), l.Exe(), "setup", "apply-update") // #nosec G204 -- the installed program with fixed test arguments
		cmd.Env = append(os.Environ(), "SOIREEHOST_TEST_RESTART_AT=snapshot,rolling_back")
		out, err := cmd.CombinedOutput()
		code := setup.CodeOK
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			code = setup.Code(ee.ExitCode())
		} else if err != nil {
			t.Fatal(err)
		}
		if code != setup.CodeRolledBack {
			t.Fatalf("apply-update exited %d, want %d: %s", code, setup.CodeRolledBack, out)
		}
		for _, step := range []string{"snapshot", "rolling_back"} {
			if !strings.Contains(string(out), "test restart at "+step+": refused") {
				t.Errorf("the supervisor was not refused at %s: %s", step, out)
			}
		}
		clearStaged(t)
		back("recovery restarts refused during the update")
	})

	t.Run("rollback after the new version's setup, finished by the new program", func(t *testing.T) {
		stageUpdate(t, sign(t, "1.2.0", v120, priv), v120, "1.2.0")
		// stopped once 1.2.0's own repair has run and its supervisor
		// answers: the Apps entry now says 1.2.0
		if code := runSetup(t, []string{"SOIREEHOST_TEST_KILL_AT=finished"}, "apply-update"); code != 99 {
			t.Fatalf("apply-update exited %d, want the test kill code 99", code)
		}
		// A rollback writes rolling_back to the journal first; one stopped
		// right after that (a power cut) leaves the journal so. The next
		// repair is run by the installed program, which is still 1.2.0.
		b, err := os.ReadFile(l.JournalPath())
		if err != nil {
			t.Fatal(err)
		}
		j, err := setup.DecodeJournal(b)
		if err != nil || j.Step != setup.StepFinished {
			t.Fatalf("journal step %q (%v), want %q", j.Step, err, setup.StepFinished)
		}
		j.Step = setup.StepRollingBack
		if b, err = j.Encode(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(l.JournalPath(), b, 0o600); err != nil { //nolint:gosec // G703: the installed layout's own journal, on the CI runner
			t.Fatal(err)
		}
		code, out := runSetupOut(t, []string{servicesAtHandover}, "repair")
		if code != setup.CodeRolledBack {
			t.Fatalf("repair by the new program exited %d, want %d", code, setup.CodeRolledBack)
		}
		checkHandover(t, out)
		clearStaged(t)
		back("rollback after the new version's setup, finished by the new program")
	})
}

// servicesAtHandover asks a setuptesthooks build to print the services'
// state when a rollback finished by another version gives way to the
// restored program's own repair. That repair is run by 1.2.0, so CI builds
// 1.2.0.exe with the tag too; setup strips SOIREEHOST_TEST_ variables from
// every child it starts, so no other hook reaches it.
const servicesAtHandover = "SOIREEHOST_TEST_SERVICES_AT=handover"

// checkHandover fails unless the restored program's repair was handed
// stopped services. It stops every service first; a supervisor started
// just before is still starting its workers and can outlast that stop's
// deadline, which failed the repair (CI runs 47564744060 and 47567883944,
// 5 Dec 2026).
func checkHandover(t *testing.T, out string) {
	t.Helper()
	if !strings.Contains(out, "test services at handover: stopped") {
		t.Errorf("the restored program's repair was not handed stopped services:\n%s", out)
	}
}
