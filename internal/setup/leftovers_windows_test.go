package setup

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/supervisor"
)

// EN-32: Doctor finds what an unfinished update left in the program folder,
// from the names setup itself uses.
func TestFindUpdateLeftovers(t *testing.T) {
	now := time.Now()
	l := Layout{ProgramDir: t.TempDir()}
	writeFile(t, l.Exe(), "running")
	writeFile(t, l.Cloudflared(), "cf")

	got, err := FindUpdateLeftovers(l.ProgramDir, now)
	if err != nil || got != (UpdateLeftovers{}) {
		t.Fatalf("clean folder: %+v, %v", got, err)
	}

	// .previous files stay after every finished update (S-63): not counted
	writeFile(t, l.Exe()+PreviousSuffix, "old")
	writeFile(t, l.Cloudflared()+PreviousSuffix, "old cf")
	if got, _ := FindUpdateLeftovers(l.ProgramDir, now); got != (UpdateLeftovers{}) {
		t.Fatalf(".previous counted: %+v", got)
	}

	writeFile(t, l.Exe()+NewSuffix, "staged")
	writeFile(t, l.Cloudflared()+FailedSuffix, "set aside")
	if got, _ := FindUpdateLeftovers(l.ProgramDir, now); got != (UpdateLeftovers{Files: 2}) {
		t.Fatalf("leftover files: %+v", got)
	}

	// a journal written just now is an update that runs
	writeFile(t, l.JournalPath(), "{}")
	if got, _ := FindUpdateLeftovers(l.ProgramDir, now); got != (UpdateLeftovers{Journal: true, Files: 2}) {
		t.Fatalf("fresh journal: %+v", got)
	}
	// one left unchanged for longer than the supervisor waits has stopped
	old := now.Add(-supervisor.UpdateStalled - time.Minute)
	if err := os.Chtimes(l.JournalPath(), old, old); err != nil {
		t.Fatal(err)
	}
	if got, _ := FindUpdateLeftovers(l.ProgramDir, now); got != (UpdateLeftovers{Journal: true, Stalled: true, Files: 2}) {
		t.Fatalf("stalled journal: %+v", got)
	}
}

// A folder that cannot be read is an error, never a clean answer.
func TestFindUpdateLeftoversUnreadable(t *testing.T) {
	// a name Windows refuses makes Lstat fail with something other than
	// "not found"
	if _, err := FindUpdateLeftovers(filepath.Join(t.TempDir(), "bad\x00name"), time.Now()); err == nil {
		t.Fatal("an unreadable folder gave an answer")
	}
}

// EN-32: Repair removes .new and .failed program files when no update is
// under way, keeps a .failed file whose original is missing, keeps the
// .previous pair, and touches nothing while there is a journal.
func TestClearUpdateLeftovers(t *testing.T) {
	l := Layout{ProgramDir: t.TempDir()}
	writeFile(t, l.Exe(), "running")
	writeFile(t, l.Exe()+NewSuffix, "staged")
	writeFile(t, l.Exe()+FailedSuffix, "set aside")
	writeFile(t, l.Exe()+PreviousSuffix, "kept")
	// cloudflared.exe is missing, so its .failed copy is the only one there is
	writeFile(t, l.Cloudflared()+FailedSuffix, "only copy")

	writeFile(t, l.JournalPath(), "{}")
	clearUpdateLeftovers(l)
	if readFile(t, l.Exe()+NewSuffix) != "staged" || readFile(t, l.Exe()+FailedSuffix) != "set aside" {
		t.Fatal("files removed while an update journal is there")
	}

	if err := os.Remove(l.JournalPath()); err != nil {
		t.Fatal(err)
	}
	clearUpdateLeftovers(l)
	if readFile(t, l.Exe()+NewSuffix) != "<missing>" || readFile(t, l.Exe()+FailedSuffix) != "<missing>" {
		t.Fatal("leftover files not removed")
	}
	if readFile(t, l.Exe()) != "running" || readFile(t, l.Exe()+PreviousSuffix) != "kept" {
		t.Fatal("the program or its kept copy was touched")
	}
	if readFile(t, l.Cloudflared()+FailedSuffix) != "only copy" {
		t.Fatal("a .failed file was removed while its original name is empty")
	}
}
