package setup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		return "<missing>"
	}
	return string(b)
}

// S-63: a rollback restores only the copy kept by this update. A stale
// .previous from an earlier update leaves the files as they are.
func TestRestoreFilesChecksKeptCopy(t *testing.T) {
	l := Layout{ProgramDir: t.TempDir()}
	writeFile(t, l.Exe(), "running")
	writeFile(t, l.Exe()+PreviousSuffix, "version before last")
	writeFile(t, l.Cloudflared(), "cf")
	running, err := fileHash(l.Exe())
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreFiles(l, running); err == nil {
		t.Fatal("a stale kept copy was accepted")
	}
	if readFile(t, l.Exe()) != "running" || readFile(t, l.Exe()+PreviousSuffix) != "version before last" || readFile(t, l.Cloudflared()) != "cf" {
		t.Fatal("files moved although the kept copy was not this update's")
	}

	// the kept copy is the version that was running: it goes back
	writeFile(t, l.Exe()+PreviousSuffix, "running")
	writeFile(t, l.Exe(), "new")
	if err := restoreFiles(l, running); err != nil {
		t.Fatal(err)
	}
	if readFile(t, l.Exe()) != "running" || readFile(t, l.Exe()+PreviousSuffix) != "<missing>" {
		t.Fatalf("not restored: %q", readFile(t, l.Exe()))
	}
}

// Code review finding CR-7: a kept copy that cannot be checked now is worth
// another try, so the journal stays; one that is the wrong version is not.
func TestRetryRestore(t *testing.T) {
	l := Layout{ProgramDir: t.TempDir()}
	writeFile(t, l.Exe(), "new")
	prev := l.Exe() + PreviousSuffix
	writeFile(t, prev, "old")
	if err := restoreFiles(l, strings.Repeat("0", 64)); err == nil || retryRestore(err) {
		t.Fatalf("a kept copy of another version: %v", err)
	}
	old, err := fileHash(prev)
	if err != nil {
		t.Fatal(err)
	}
	p, err := windows.UTF16PtrFromString(prev)
	if err != nil {
		t.Fatal(err)
	}
	// held open with no sharing, as a virus scanner may hold it
	h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = restoreFiles(l, old)
	_ = windows.CloseHandle(h)
	if !retryRestore(err) {
		t.Fatalf("a held kept copy: %v", err)
	}
	if err := restoreFiles(l, old); err != nil || retryRestore(err) {
		t.Fatalf("the next try: %v", err)
	}
}

// S-63: a .previous that can be neither deleted nor moved stops the update
// before the journal is written.
func TestRemovePreviousFailsOnLockedCopy(t *testing.T) {
	l := Layout{ProgramDir: t.TempDir()}
	prev := l.Exe() + PreviousSuffix
	writeFile(t, prev, "old")
	writeFile(t, l.Cloudflared()+PreviousSuffix, "old cf")
	p, err := windows.UTF16PtrFromString(prev)
	if err != nil {
		t.Fatal(err)
	}
	// held open with no sharing: it can be neither deleted nor renamed
	h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := removePrevious(l); err == nil {
		t.Fatal("a locked kept copy was ignored")
	}
	if err := windows.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	if err := removePrevious(l); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{prev, l.Cloudflared() + PreviousSuffix} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("%s still there", filepath.Base(f))
		}
	}
}

// A program file held open for a moment, as an antivirus scan does, is
// still put back by the rollback; one held open for good fails it after
// programMoveWait, naming the file, so the journal stays for Repair (CR-7).
func TestRestoreFilesWaitsForHeldFile(t *testing.T) {
	old := programMoveWait
	programMoveWait = 3 * time.Second
	t.Cleanup(func() { programMoveWait = old })
	hold := func(p string) func() {
		t.Helper()
		u, err := windows.UTF16PtrFromString(p)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return func() { _ = windows.CloseHandle(h) }
	}
	l := Layout{ProgramDir: t.TempDir()}
	writeFile(t, l.Exe()+PreviousSuffix, "running")
	writeFile(t, l.Exe(), "new")
	running, err := fileHash(l.Exe() + PreviousSuffix)
	if err != nil {
		t.Fatal(err)
	}

	release := hold(l.Exe())
	go func() {
		time.Sleep(time.Second)
		release()
	}()
	if err := restoreFiles(l, running); err != nil {
		t.Fatalf("a file held for a moment failed the restore: %v", err)
	}
	if readFile(t, l.Exe()) != "running" {
		t.Fatalf("not restored: %q", readFile(t, l.Exe()))
	}

	writeFile(t, l.Exe()+PreviousSuffix, "running")
	writeFile(t, l.Exe(), "new")
	release = hold(l.Exe())
	defer release()
	start := time.Now()
	err = restoreFiles(l, running)
	if err == nil || !retryRestore(err) || !strings.Contains(err.Error(), "soireehost.exe") {
		t.Fatalf("a file held for good: %v", err)
	}
	if time.Since(start) < programMoveWait {
		t.Fatalf("gave up after %v, before programMoveWait", time.Since(start))
	}
	if readFile(t, l.Exe()) != "new" || readFile(t, l.Exe()+PreviousSuffix) != "running" {
		t.Fatal("files changed although the restore failed")
	}
}

// PR3-1: a restore that moved the program aside but cannot move the kept
// copy back (another program took hold of it between the two moves) puts
// the program it moved aside back, so the install is never left without a
// soireehost.exe or a cloudflared.exe, and the error keeps the journal for
// Repair (CR-7). The next try, once the file is free, restores as usual.
func TestRestoreFilesKeepsProgramWhenKeptCopyHeld(t *testing.T) {
	old := programMoveWait
	programMoveWait = 500 * time.Millisecond
	t.Cleanup(func() { programMoveWait = old })
	l := Layout{ProgramDir: t.TempDir()}
	for _, f := range programFiles(l) {
		writeFile(t, f, "new "+filepath.Base(f))
		writeFile(t, f+PreviousSuffix, "running "+filepath.Base(f))
	}
	running, err := fileHash(l.Exe() + PreviousSuffix)
	if err != nil {
		t.Fatal(err)
	}
	var held []windows.Handle
	t.Cleanup(func() {
		for _, h := range held {
			_ = windows.CloseHandle(h)
		}
	})
	realMove := moveProgram
	t.Cleanup(func() { moveProgram = realMove })
	moveProgram = func(src, dst string) error {
		if strings.HasSuffix(src, PreviousSuffix) {
			// held with no sharing after the program was moved aside, as a
			// virus scanner reading the kept copy would hold it
			p, err := windows.UTF16PtrFromString(src)
			if err != nil {
				t.Fatal(err)
			}
			h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
			if err != nil {
				t.Fatal(err)
			}
			held = append(held, h)
		}
		return realMove(src, dst)
	}
	err = restoreFiles(l, running)
	if err == nil || !retryRestore(err) {
		t.Fatalf("a kept copy held between the moves: %v", err)
	}
	for _, f := range programFiles(l) {
		if got := readFile(t, f); got != "new "+filepath.Base(f) {
			t.Fatalf("%s after the failed restore: %q, want the program that was there", filepath.Base(f), got)
		}
		if !exists(f + PreviousSuffix) {
			// still held, so it cannot be read here; it is checked below
			t.Fatalf("%s is gone after the failed restore", filepath.Base(f)+PreviousSuffix)
		}
		if exists(f + FailedSuffix) {
			t.Fatalf("%s left behind", filepath.Base(f)+FailedSuffix)
		}
	}

	for _, h := range held {
		_ = windows.CloseHandle(h)
	}
	held = nil
	moveProgram = realMove
	if err := restoreFiles(l, running); err != nil {
		t.Fatalf("the next try: %v", err)
	}
	for _, f := range programFiles(l) {
		if got := readFile(t, f); got != "running "+filepath.Base(f) {
			t.Fatalf("%s not restored on the next try: %q", filepath.Base(f), got)
		}
	}
}

// PR3-2: a rollback that another version finished is reported as done only
// once the restored version's own setup has run. When the restored program
// cannot be checked against the journal (a damaged journal, or another
// file in place), the result says Repair is needed, and the setup lock is
// kept: no other program runs.
func TestFinishRestoredReportsPendingSteps(t *testing.T) {
	l := Layout{ProgramDir: t.TempDir()}
	writeFile(t, l.Exe(), "restored")
	restoredHash, err := fileHash(l.Exe())
	if err != nil {
		t.Fatal(err)
	}
	done := fail(CodeRolledBack, errors.New("rolled back"))
	var unlocked, started, repaired bool
	var repairErr error
	unlock := func() { unlocked = true }
	oldStart, oldRepair := startRestored, runRestoredRepair
	t.Cleanup(func() { startRestored, runRestoredRepair = oldStart, oldRepair })
	startRestored = func() error { started = true; return nil }
	runRestoredRepair = func(Layout) error { repaired = true; return repairErr }
	reset := func() { unlocked, started, repaired, repairErr = false, false, false, nil }

	if err := finishRestored(l, recovered{rolledBack: true}, unlock, done); !errors.Is(err, done) || unlocked || started || repaired {
		t.Fatalf("steps already run: %v, unlocked %v, started %v, repaired %v", err, unlocked, started, repaired)
	}
	for name, rec := range map[string]recovered{
		"damaged journal": {rolledBack: true, stepsPending: true},
		"another program": {rolledBack: true, stepsPending: true, oldHash: strings.Repeat("0", 64)},
	} {
		reset()
		err := finishRestored(l, rec, unlock, done)
		if ExitCode(err) != CodeFailed || !strings.Contains(err.Error(), "run Repair once more") {
			t.Errorf("%s: %v (code %d), want CodeFailed asking for Repair", name, err, ExitCode(err))
		}
		if unlocked || repaired {
			t.Errorf("%s: unlocked %v, repaired %v; the restored program must not run", name, unlocked, repaired)
		}
		if !started {
			t.Errorf("%s: the supervisor was left stopped", name)
		}
	}

	// The rollback left the services stopped for the restored program's
	// repair, which starts them; this process must not start them first,
	// or that repair has to stop a supervisor that is still starting.
	rec := recovered{rolledBack: true, stepsPending: true, oldHash: restoredHash}
	reset()
	if err := finishRestored(l, rec, unlock, done); !errors.Is(err, done) {
		t.Fatalf("restored program's repair passed: %v, want %v", err, done)
	}
	if !unlocked || !repaired || started {
		t.Errorf("restored program's repair passed: unlocked %v, repaired %v, started by this process %v", unlocked, repaired, started)
	}

	reset()
	repairErr = errors.New("exited with code 1: a SoiréeHost service did not stop")
	err = finishRestored(l, rec, unlock, done)
	if ExitCode(err) != CodeFailed || !strings.Contains(err.Error(), "did not stop") {
		t.Errorf("restored program's repair failed: %v (code %d), want CodeFailed naming its reason", err, ExitCode(err))
	}
	if !started {
		t.Error("restored program's repair failed: the supervisor was left stopped")
	}
}
