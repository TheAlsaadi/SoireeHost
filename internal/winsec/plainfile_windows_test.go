package winsec

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/TheAlsaadi/SoireeHost/internal/testutil"
)

// Sharp-edges finding S12V-2: a log file is read only if it is a plain file
// with one name.
func TestOpenPlainFile(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.log")
	if err := os.WriteFile(plain, []byte("line"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenPlainFile(plain)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(b) != "line" {
		t.Fatalf("read %q, %v", b, err)
	}
	if _, err := OpenPlainFile(filepath.Join(dir, "none.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}

	junction := filepath.Join(dir, "junction.log")
	testutil.Junction(t, junction, t.TempDir())
	if f, err := OpenPlainFile(junction); err == nil {
		_ = f.Close()
		t.Fatal("a junction was opened")
	}

	second := filepath.Join(dir, "second.log")
	if err := os.Link(plain, second); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPlainFile(second); !errors.Is(err, ErrNotPlainFile) {
		t.Fatalf("a hard link: %v", err)
	}
}

// Sharp-edges finding SE7-8: permissions are not set on a link, whatever the
// caller saw before.
func TestForceSDDLRefusesLinks(t *testing.T) {
	link := filepath.Join(t.TempDir(), "link")
	testutil.Junction(t, link, t.TempDir())
	user, err := CurrentCaller()
	if err != nil {
		t.Fatal(err)
	}
	if err := ForceSDDL(link, "D:P(A;OICI;FA;;;"+user.SID+")"); err == nil {
		t.Fatal("a junction was re-permissioned")
	}
}

// Sharp-edges finding SE7-7: a relative path is not "absolute" because it
// holds a backslash.
func TestStartConfinedNeedsAbsolutePath(t *testing.T) {
	for _, p := range []string{`tools\x.exe`, `\tools\x.exe`, `C:tools\x.exe`, "x.exe"} {
		proc, err := StartConfined(ProcessSpec{Path: p, Limits: Limits{ActiveProcesses: 1, MemoryBytes: 1 << 20}})
		if err == nil {
			_ = proc.Close()
			t.Fatalf("%s: started", p)
		}
		if err.Error() != "start confined: the program path must be absolute" {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// Sharp-edges finding S12V-3: the signer is read from the file the handle
// holds, whatever the path says.
func TestFileSignatureFollowsTheHandle(t *testing.T) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	// a Windows component with an embedded signature
	path := filepath.Join(sys, "ntoskrnl.exe")
	f, err := os.Open(path) // #nosec G304 -- a system file
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read-only
	want, err := FileSignature(path, windows.Handle(f.Fd()))
	if err != nil || !want.Valid {
		t.Skipf("no embedded signature to read here: %+v %v", want, err)
	}
	got, err := FileSignature(filepath.Join(t.TempDir(), "elsewhere.exe"), windows.Handle(f.Fd()))
	if err != nil || got != want {
		t.Fatalf("by handle: %+v %v, want %+v", got, err, want)
	}
}
