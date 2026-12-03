package setup

import (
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
	writeFile(t, l.Exe()+prevSuffix, "version before last")
	writeFile(t, l.Cloudflared(), "cf")
	running, err := fileHash(l.Exe())
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreFiles(l, running); err == nil {
		t.Fatal("a stale kept copy was accepted")
	}
	if readFile(t, l.Exe()) != "running" || readFile(t, l.Exe()+prevSuffix) != "version before last" || readFile(t, l.Cloudflared()) != "cf" {
		t.Fatal("files moved although the kept copy was not this update's")
	}

	// the kept copy is the version that was running: it goes back
	writeFile(t, l.Exe()+prevSuffix, "running")
	writeFile(t, l.Exe(), "new")
	if err := restoreFiles(l, running); err != nil {
		t.Fatal(err)
	}
	if readFile(t, l.Exe()) != "running" || readFile(t, l.Exe()+prevSuffix) != "<missing>" {
		t.Fatalf("not restored: %q", readFile(t, l.Exe()))
	}
}

// Code review finding CR-7: a kept copy that cannot be checked now is worth
// another try, so the journal stays; one that is the wrong version is not.
func TestRetryRestore(t *testing.T) {
	l := Layout{ProgramDir: t.TempDir()}
	writeFile(t, l.Exe(), "new")
	prev := l.Exe() + prevSuffix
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
	prev := l.Exe() + prevSuffix
	writeFile(t, prev, "old")
	writeFile(t, l.Cloudflared()+prevSuffix, "old cf")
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
	for _, f := range []string{prev, l.Cloudflared() + prevSuffix} {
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
	writeFile(t, l.Exe()+prevSuffix, "running")
	writeFile(t, l.Exe(), "new")
	running, err := fileHash(l.Exe() + prevSuffix)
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

	writeFile(t, l.Exe()+prevSuffix, "running")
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
	if readFile(t, l.Exe()) != "new" || readFile(t, l.Exe()+prevSuffix) != "running" {
		t.Fatal("files changed although the restore failed")
	}
}
