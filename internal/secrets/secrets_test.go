package secrets

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/testutil"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// S-40: the value round-trips, and what lands on disk is not the value.
func TestSetGetEncrypted(t *testing.T) {
	s := newStore(t)
	value := []byte("CANARY-eyJhIjoiIn0-tunnel-token")
	fixed := time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return fixed }
	if err := s.Set(TunnelToken, value); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(TunnelToken)
	if err != nil || !bytes.Equal(got, value) {
		t.Fatalf("Get = %q, %v", got, err)
	}
	// canary sweep: errors fail the test and the blob must have been read
	// (review finding GOE-12)
	seen := testutil.SweepFiles(t, s.dir, value, nil)
	if !slices.Contains(seen, s.blobPath(TunnelToken)) {
		t.Errorf("the sweep did not read the secret's blob; it read %v", seen)
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("temporary file left: %s", e.Name())
		}
	}
	st, err := s.Status(TunnelToken)
	if err != nil || !st.Set || !st.SetAt.Equal(fixed) {
		t.Fatalf("status %+v, %v", st, err)
	}
}

// S-35: status never carries the value.
func TestStatusHasNoValue(t *testing.T) {
	s := newStore(t)
	st, err := s.Status(TunnelToken)
	if err != nil || st.Set {
		t.Fatalf("unset status %+v, %v", st, err)
	}
	if err := s.Set(TunnelToken, []byte("CANARY-x")); err != nil {
		t.Fatal(err)
	}
	st, _ = s.Status(TunnelToken)
	if strings.Contains(strings.ToLower(st.Name+st.SetAt.String()), "canary") {
		t.Fatal("status leaks the value")
	}
}

func TestTamperedBlobRefused(t *testing.T) {
	s := newStore(t)
	if err := s.Set(TunnelToken, []byte("value")); err != nil {
		t.Fatal(err)
	}
	p := s.blobPath(TunnelToken)
	b, _ := os.ReadFile(p) //nolint:gosec // G304: the test store's own file
	b[len(b)-1] ^= 0xff
	if err := os.WriteFile(p, b, 0o600); err != nil { //nolint:gosec // G703: the test store's own file
		t.Fatal(err)
	}
	if _, err := s.Get(TunnelToken); err == nil {
		t.Fatal("tampered blob decrypted")
	}
}

func TestReplaceAndRemove(t *testing.T) {
	s := newStore(t)
	_ = s.Set(TunnelToken, []byte("one"))
	_ = s.Set(TunnelToken, []byte("two"))
	if got, _ := s.Get(TunnelToken); string(got) != "two" {
		t.Fatalf("got %q", got)
	}
	if err := s.Remove(TunnelToken); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(TunnelToken); err != nil {
		t.Fatalf("second remove: %v", err)
	}
	if _, err := s.Get(TunnelToken); err == nil {
		t.Fatal("removed secret still readable")
	}
}

// EN-28, S-40: removing the tunnel token deletes both files of its pair, a
// leftover half is removed too, and the store's other secrets (the audit
// anchor) are left alone.
func TestRemoveDeletesThePair(t *testing.T) {
	s := newStore(t)
	value := []byte("CANARY-remove-eyJhIjoiIn0")
	if err := s.Set(TunnelToken, value); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("audit_anchor", []byte("anchor")); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(TunnelToken); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{s.blobPath(TunnelToken), s.metaPath(TunnelToken)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s still there after Remove: %v", filepath.Base(p), err)
		}
	}
	if st, err := s.Status(TunnelToken); err != nil || st.Set || !st.SetAt.IsZero() {
		t.Fatalf("status after Remove %+v, %v", st, err)
	}
	if got, err := s.Get("audit_anchor"); err != nil || string(got) != "anchor" {
		t.Fatalf("another secret was touched: %q %v", got, err)
	}
	testutil.SweepFiles(t, s.dir, value, nil)

	// a time file left without its blob (an earlier Remove that stopped
	// half way) is removed as well
	if err := os.WriteFile(s.metaPath(TunnelToken), []byte(`{"set_at":"2026-12-06T10:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(TunnelToken); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.metaPath(TunnelToken)); !os.IsNotExist(err) {
		t.Errorf("leftover time file kept: %v", err)
	}
}

func TestRejectsBadInput(t *testing.T) {
	s := newStore(t)
	for _, name := range []string{"", `..\x`, "a/b", "Tunnel", "x.bin", strings.Repeat("a", 40)} {
		if err := s.Set(name, []byte("v")); err == nil {
			t.Errorf("name %q accepted", name)
		}
	}
	if err := s.Set(TunnelToken, nil); err == nil {
		t.Error("empty value accepted")
	}
	if err := s.Set(TunnelToken, make([]byte, MaxValueLen+1)); err == nil {
		t.Error("oversized value accepted")
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing folder accepted")
	}
}
