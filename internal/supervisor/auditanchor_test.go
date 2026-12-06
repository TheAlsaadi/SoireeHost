package supervisor

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/TheAlsaadi/SoireeHost/internal/audit"
)

// newBare is a supervisor that is never run: enough to open its stores.
func newBare(t *testing.T, root string) *Supervisor {
	t.Helper()
	return newBareJournal(t, root, "")
}

// newBareJournal is newBare with setup's update journal at journal.
func newBareJournal(t *testing.T, root, journal string) *Supervisor {
	t.Helper()
	p := Paths{Root: root}
	for _, d := range []string{p.Config(), p.Secrets(), p.Audit()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s, err := New(Options{SkipACLCheck: true, Paths: p, UpdateJournal: journal})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

// SE-13: the anchor lives in the DPAPI secrets store, and a deleted or cut
// audit log is reported at start (audit_ok false) without stopping the
// supervisor.
func TestAuditAnchorInSecretsStore(t *testing.T) {
	root := filepath.Join(dataRoot, "anchor-"+randHex())
	s := newBare(t, root)
	if !s.auditOK() {
		t.Fatal("new log not OK")
	}
	for range 3 {
		if err := s.record(audit.System, audit.SupervisorStart, map[string]string{"version": "test"}); err != nil {
			t.Fatal(err)
		}
	}
	a, ok, err := secretAnchor{s.secrets}.LoadAnchor()
	if err != nil || !ok || a.Seq != 3 {
		t.Fatalf("anchor %+v %v %v", a, ok, err)
	}
	if st, err := s.secrets.Status(auditAnchorName); err != nil || !st.Set {
		t.Fatalf("anchor not in the secrets store: %+v %v", st, err)
	}
	log := filepath.Join(s.opts.Paths.Audit(), "audit.log")
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	s2 := newBare(t, root)
	if s2.auditOK() {
		t.Fatal("deleted audit log not reported at start")
	}
	if rep, err := s2.audit.Verify(); err != nil || rep.OK() {
		t.Fatalf("audit.list check: %+v %v", rep, err)
	}
	// a damaged anchor is reported too, and the supervisor still starts
	if err := s2.secrets.Set(auditAnchorName, []byte(`{"seq":1,"hash":"x","extra":1}`)); err != nil {
		t.Fatal(err)
	}
	if s3 := newBare(t, root); s3.auditOK() {
		t.Fatal("damaged anchor not reported")
	}
}

// SE-15: a caller whose SID is not shaped like one cannot be audited, so a
// weakening change by it is refused.
func TestActorOf(t *testing.T) {
	if actorOf("S-1-5-21-1-2-3-1001").String() != "S-1-5-21-1-2-3-1001" {
		t.Fatal("valid SID lost")
	}
	s := newBare(t, filepath.Join(dataRoot, "actor-"+randHex()))
	if err := s.record(actorOf("not a sid"), audit.SitePut, nil); err == nil {
		t.Fatal("entry written for a malformed actor")
	}
}

// frozenAnchor is how a version without the audit anchor (1.0.0-rc.1)
// treats the log: it appends, chaining from the file, and never moves the
// anchor.
type frozenAnchor struct{ a audit.Anchor }

func (f frozenAnchor) LoadAnchor() (audit.Anchor, bool, error) { return f.a, true, nil }
func (frozenAnchor) SaveAnchor(audit.Anchor) error             { return nil }

// PR3-3: an update from 1.0.0-rc.1 that rolled back ran rc.1 on a log the
// newer version had anchored, and rc.1 appended without moving the anchor.
// When the update is applied again, setup's journal names rc.1, so those
// entries are accepted once and the log is anchored again; no break stays.
// Without such a journal, or with one naming a version that keeps the
// anchor, the same entries are still reported as added (SE-13).
func TestAuditAfterRollbackToOlderVersion(t *testing.T) {
	root := filepath.Join(dataRoot, "older-"+randHex())
	s := newBare(t, root)
	for range 2 {
		if err := s.record(audit.System, audit.SupervisorStart, map[string]string{"version": "1.0.1"}); err != nil {
			t.Fatal(err)
		}
	}
	anchor, ok, err := secretAnchor{s.secrets}.LoadAnchor()
	if err != nil || !ok {
		t.Fatalf("anchor %+v %v %v", anchor, ok, err)
	}
	log := filepath.Join(s.opts.Paths.Audit(), "audit.log")
	old, rep, err := audit.Open(log, frozenAnchor{anchor})
	if err != nil || !rep.OK() {
		t.Fatalf("the older version's open: %v %+v", err, rep)
	}
	for range 3 {
		if _, err := old.Append(audit.System, audit.SupervisorStart, map[string]string{"version": "1.0.0-rc.1"}); err != nil {
			t.Fatal(err)
		}
	}

	dir := t.TempDir()
	journal := func(name, from string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(`{"from":"`+from+`","to":"1.0.1","step":"swapped"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, j := range map[string]string{
		"no journal":                        "",
		"an update from a version with it":  journal("from-anchored.json", "1.0.0"),
		"a journal with an invalid version": journal("invalid.json", "rc.1"),
		"a journal that is not one":         filepath.Join(dir, "missing.json"),
	} {
		if newBareJournal(t, root, j).auditOK() {
			t.Fatalf("%s: entries added after the anchor were accepted", name)
		}
	}

	s2 := newBareJournal(t, root, journal("from-rc1.json", "1.0.0-rc.1"))
	if !s2.auditOK() {
		t.Fatalf("after a rollback to 1.0.0-rc.1 the log is reported broken: %+v", s2.auditRep)
	}
	all, err := audit.List(log, 0, 100)
	if err != nil || len(all) == 0 {
		t.Fatal(err)
	}
	last := all[len(all)-1]
	if last.Action != "audit.anchored" || last.Detail["reason"] != "older_version" || last.Detail["version"] != "1.0.0-rc.1" ||
		last.Detail["from_seq"] != "2" {
		t.Fatalf("no audit.anchored entry for the older version: %+v", last)
	}
	// the update finished: no journal, and the log stays clean
	s3 := newBare(t, root)
	if !s3.auditOK() {
		t.Fatalf("the break came back after the update: %+v", s3.auditRep)
	}
	if err := s3.record(audit.System, audit.SupervisorStart, nil); err != nil {
		t.Fatal(err)
	}
	if rep, err := s3.audit.Verify(); err != nil || !rep.OK() {
		t.Fatalf("verify after a new entry: %+v %v", rep, err)
	}
}
