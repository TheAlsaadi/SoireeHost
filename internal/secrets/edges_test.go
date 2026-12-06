package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenRefusesAFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f); err == nil {
		t.Fatal("a file was accepted as the secrets folder")
	}
}

// Every method refuses a bad name before touching the disk.
func TestBadNamesRefusedEverywhere(t *testing.T) {
	s := newStore(t)
	for _, name := range []string{"", `..\x`, "A", strings.Repeat("a", 33)} {
		if _, err := s.Get(name); err == nil {
			t.Errorf("Get(%q) accepted", name)
		}
		if _, err := s.Status(name); err == nil {
			t.Errorf("Status(%q) accepted", name)
		}
		if err := s.Remove(name); err == nil {
			t.Errorf("Remove(%q) accepted", name)
		}
	}
}

// Boundary sizes: 1 byte and MaxValueLen bytes are accepted and round-trip.
func TestValueSizeBoundaries(t *testing.T) {
	s := newStore(t)
	for _, n := range []int{1, MaxValueLen} {
		v := make([]byte, n)
		for i := range v {
			v[i] = byte(i%250 + 1)
		}
		if err := s.Set("edge", v); err != nil {
			t.Fatalf("size %d: %v", n, err)
		}
		got, err := s.Get("edge")
		if err != nil || len(got) != n || string(got) != string(v) {
			t.Fatalf("size %d: round trip failed: %v", n, err)
		}
	}
}

func TestGetUnsetAndGarbageBlob(t *testing.T) {
	s := newStore(t)
	if _, err := s.Get(TunnelToken); err == nil || !os.IsNotExist(unwrapAll(err)) {
		t.Errorf("unset secret: %v", err)
	}
	if err := os.WriteFile(s.blobPath(TunnelToken), []byte("not a dpapi blob"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(TunnelToken); err == nil {
		t.Fatal("garbage blob decrypted")
	}
	if _, err := s.Get("other"); err == nil {
		t.Fatal("unset secret read")
	}
	if _, err := unprotect(nil); err == nil {
		t.Fatal("empty blob decrypted")
	}
}

func unwrapAll(err error) error {
	for {
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return err
		}
		err = u.Unwrap()
	}
}

// A damaged metadata file does not hide that the secret is set.
func TestStatusSurvivesBadMeta(t *testing.T) {
	s := newStore(t)
	if err := s.Set(TunnelToken, []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.metaPath(TunnelToken), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := s.Status(TunnelToken)
	if err != nil || !st.Set || !st.SetAt.IsZero() {
		t.Fatalf("status %+v, %v", st, err)
	}
	if err := os.Remove(s.metaPath(TunnelToken)); err != nil {
		t.Fatal(err)
	}
	if st, err = s.Status(TunnelToken); err != nil || !st.Set || !st.SetAt.IsZero() {
		t.Fatalf("no meta: %+v, %v", st, err)
	}
}

// Failures of the disk are reported, not swallowed.
func TestDiskFailuresReported(t *testing.T) {
	s := newStore(t)
	// A non-empty folder where the blob should be: Remove and Set both fail.
	if err := os.MkdirAll(filepath.Join(s.blobPath("blocked"), "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove("blocked"); err == nil {
		t.Error("Remove of an undeletable blob reported success")
	}
	if err := s.Set("blocked", []byte("v")); err == nil {
		t.Error("Set over a folder reported success")
	}
	if _, err := s.Get("blocked"); err == nil {
		t.Error("Get of a folder succeeded")
	}
	// Meta path blocked: Set fails at the second write.
	if err := os.MkdirAll(filepath.Join(s.metaPath("nometa"), "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("nometa", []byte("v")); err == nil {
		t.Error("Set with an unwritable metadata path reported success")
	}
}

func TestBlobOfEmpty(t *testing.T) {
	if b := blobOf(nil); b.Size != 0 || b.Data != nil {
		t.Fatalf("%+v", b)
	}
}
