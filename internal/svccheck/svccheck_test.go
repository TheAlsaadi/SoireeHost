package svccheck

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

func good(w Want, exe string) Got {
	return Got{Account: `NT SERVICE\` + w.Name, SidType: SidRestricted, Privileges: []string{Privilege},
		BinaryPath: `"` + exe + `" ` + w.Role, Start: w.Start, DACL: canon(w.DACL)}
}

// defaultDACL is the descriptor Windows gives a new service, which the
// supervisor keeps.
const defaultDACL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"

func canon(s string) string {
	if s == "" {
		s = defaultDACL
	}
	c, err := CanonDACL(s)
	if err != nil {
		panic(err)
	}
	return c
}

// svc.identity: each field setup applies is compared (S-20, S-21).
func TestCompare(t *testing.T) {
	exe := `C:\Program Files\SoireeHost\soireehost.exe`
	ws := Expected()
	if len(ws) != 3 || ws[0].Name != winsec.SupervisorService || ws[1].DACL == "" || ws[0].DACL != "" {
		t.Fatalf("expected services: %+v", ws)
	}
	for _, w := range ws {
		if f := Compare(w, exe, good(w, exe), CanonDACL); f != "" {
			t.Fatalf("%s as setup leaves it differs in %s", w.Name, f)
		}
	}
	w := ws[1]
	// setup applies the list without the protected flag, so a real worker
	// service reads back as "D:(...)" (installed-system test, 6 Dec 2026)
	unprotected := good(w, exe)
	unprotected.DACL = strings.Replace(w.DACL, "D:P(", "D:(", 1)
	if f := Compare(w, exe, unprotected, CanonDACL); f != "" {
		t.Fatalf("the worker descriptor as setup applies it differs in %s", f)
	}
	// but an extra entry still differs, protected or not
	for _, extra := range []string{w.DACL, unprotected.DACL} {
		g := good(w, exe)
		g.DACL = extra + "(A;;RPWP;;;BU)"
		if f := Compare(w, exe, g, CanonDACL); f != FieldDACL {
			t.Fatalf("an extra entry passed: %q", f)
		}
	}
	tests := []struct {
		field string
		bend  func(*Got)
	}{
		{FieldAccount, func(g *Got) { g.Account = "LocalSystem" }},
		{FieldSidType, func(g *Got) { g.SidType = 1 }},
		{FieldPrivileges, func(g *Got) { g.Privileges = []string{Privilege, "SeDebugPrivilege"} }},
		{FieldPrivileges, func(g *Got) { g.Privileges = nil }},
		{FieldBinaryPath, func(g *Got) { g.BinaryPath = exe + " worker" }},
		{FieldBinaryPath, func(g *Got) { g.BinaryPath = `"C:\Users\Public\soireehost.exe" worker` }},
		{FieldStart, func(g *Got) { g.Start = StartAuto }},
		{FieldDACL, func(g *Got) { g.DACL = canon("D:P(A;;GA;;;WD)") }},
	}
	for _, tc := range tests {
		g := good(w, exe)
		tc.bend(&g)
		if f := Compare(w, exe, g, CanonDACL); f != tc.field {
			t.Errorf("want %s, got %q", tc.field, f)
		}
	}
	sup := ws[0]
	g := good(sup, exe)
	g.DACL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)"
	if f := Compare(sup, exe, g, CanonDACL); f != "" {
		t.Fatalf("the default supervisor descriptor differs in %q", f)
	}
	for _, bad := range []string{"D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;DC;;;IU)", "D:(A;;WD;;;WD)", "D:(A;;GA;;;AU)", "D:NO_ACCESS_CONTROL",
		// a callback ACE granting Everyone WRITE_DAC (code review)
		"D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(XA;;WD;;;WD;(Member_of {SID(BA)}))"} {
		// each must parse, so the check fails on its ACEs, not on the text
		if _, err := CanonDACL(bad); err != nil {
			t.Fatalf("%s: %v", bad, err)
		}
		g.DACL = bad
		if f := Compare(sup, exe, g, CanonDACL); f != FieldDACL {
			t.Errorf("%s passed for the supervisor", bad)
		}
	}
	// a deny ACE takes rights away: the supervisor's descriptor still passes
	g.DACL = "D:(D;;WD;;;WD)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)"
	if f := Compare(sup, exe, g, CanonDACL); f != "" {
		t.Errorf("a deny ACE failed the supervisor's descriptor: %q", f)
	}
	if f := Compare(w, exe, good(w, exe), func(string) (string, error) { return "", errors.New("bad") }); f != FieldDACL {
		t.Fatalf("an SDDL that does not parse matched: %q", f)
	}
}

func multi(ss ...string) []byte {
	var b []byte
	for _, s := range append(ss, "") {
		for _, c := range append(utf16.Encode([]rune(s)), 0) {
			b = append(b, byte(c&0xff), byte(c>>8)) // #nosec G115 -- the low and high byte of a UTF-16 unit
		}
	}
	return b
}

func TestParseMultiString(t *testing.T) {
	if got := ParseMultiString(multi("SeChangeNotifyPrivilege", "SeDebugPrivilege")); !slices.Equal(got, []string{"SeChangeNotifyPrivilege", "SeDebugPrivilege"}) {
		t.Fatalf("%q", got)
	}
	// no terminator, odd length: stops at the end of the buffer
	b := multi("Abc")
	if got := ParseMultiString(b[:5]); len(got) != 0 {
		t.Fatalf("%q", got)
	}
	if got := ParseMultiString(nil); got != nil {
		t.Fatalf("%q", got)
	}
}

func FuzzParseMultiString(f *testing.F) {
	f.Add(multi("SeChangeNotifyPrivilege"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, s := range ParseMultiString(b) {
			if s == "" || len(s) > len(b) {
				t.Fatalf("bad string %q from %d bytes", s, len(b))
			}
		}
	})
}

// Read refuses nothing it needs as a standard user: a service that is not
// installed is reported as such, not as access denied.
func TestReadNotInstalled(t *testing.T) {
	if _, err := Read("SoireeHostDoesNotExist"); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("%v", err)
	}
	if _, err := Running("SoireeHostDoesNotExist"); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("%v", err)
	}
	// a service every Windows has: readable without administrator rights
	if g, err := Read("EventLog"); err != nil || g.BinaryPath == "" {
		t.Fatalf("EventLog: %+v %v", g, err)
	}
}
