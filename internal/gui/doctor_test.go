package gui

import (
	"errors"
	"testing"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/setup"
	"github.com/TheAlsaadi/SoireeHost/internal/svccheck"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

const (
	testExe     = `C:\Program Files\SoireeHost\soireehost.exe`
	testVersion = "1.1.0"
)

func healthy(name string) (svccheck.Got, error) {
	for _, w := range svccheck.Expected() {
		if w.Name != name {
			continue
		}
		src := w.DACL
		if src == "" {
			// the descriptor Windows gives a new service, which the supervisor keeps
			src = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
		}
		dacl, err := svccheck.CanonDACL(src)
		if err != nil {
			return svccheck.Got{}, err
		}
		return svccheck.Got{Account: `NT SERVICE\` + name, SidType: svccheck.SidRestricted, Privileges: []string{svccheck.Privilege},
			BinaryPath: `"` + testExe + `" ` + w.Role, Start: w.Start, DACL: dacl}, nil
	}
	return svccheck.Got{}, svccheck.ErrNotInstalled
}

func okLocal() doctorLocal {
	return doctorLocal{
		running: func(string) (bool, error) { return true, nil },
		read:    healthy,
		exe:     func() (string, error) { return testExe, nil },
		leftovers: func(string, time.Time) (setup.UpdateLeftovers, error) {
			return setup.UpdateLeftovers{}, nil
		},
		appsVersion: func() (string, error) { return testVersion, nil },
	}
}

// The panel's own checks: svc.supervisor reports a stopped or silent
// supervisor with Repair, and svc.identity a service that differs.
func TestDoctorLocal(t *testing.T) {
	answer := func(string, any) (any, error) { return ipc.StatusResult{State: "running", Version: testVersion}, nil }
	silent := func(string, any) (any, error) { return nil, errors.New("pipe busy") }
	tests := []struct {
		name          string
		local         func(*doctorLocal)
		answer        func(string, any) (any, error)
		sup, identity [2]string // state, reason
		field         string
	}{
		{"healthy", nil, answer, [2]string{ipc.DoctorOK, ipc.ReasonOK}, [2]string{ipc.DoctorOK, ipc.ReasonOK}, ""},
		{"supervisor stopped", func(l *doctorLocal) { l.running = func(string) (bool, error) { return false, nil } }, answer,
			[2]string{ipc.DoctorProblem, ipc.ReasonNotRunning}, [2]string{ipc.DoctorOK, ipc.ReasonOK}, ""},
		{"pipe silent", nil, silent, [2]string{ipc.DoctorProblem, ipc.ReasonNoAnswer}, [2]string{ipc.DoctorOK, ipc.ReasonOK}, ""},
		{"not installed", func(l *doctorLocal) {
			l.running = func(string) (bool, error) { return false, svccheck.ErrNotInstalled }
			l.read = func(string) (svccheck.Got, error) { return svccheck.Got{}, svccheck.ErrNotInstalled }
		}, answer, [2]string{ipc.DoctorProblem, ipc.ReasonMissing}, [2]string{ipc.DoctorProblem, ipc.ReasonMissing}, ""},
		{"service manager refuses", func(l *doctorLocal) {
			l.running = func(string) (bool, error) { return false, errors.New("access denied") }
			l.read = func(string) (svccheck.Got, error) { return svccheck.Got{}, errors.New("access denied") }
		}, answer, [2]string{ipc.DoctorUnknown, ipc.ReasonUnreadable}, [2]string{ipc.DoctorUnknown, ipc.ReasonUnreadable}, ""},
		{"web service runs as SYSTEM", func(l *doctorLocal) {
			l.read = func(n string) (svccheck.Got, error) {
				g, err := healthy(n)
				if n == winsec.WebService {
					g.Account = "LocalSystem"
				}
				return g, err
			}
		}, answer, [2]string{ipc.DoctorOK, ipc.ReasonOK}, [2]string{ipc.DoctorProblem, ipc.ReasonDiffers}, svccheck.FieldAccount},
		{"not the installed copy", func(l *doctorLocal) { l.exe = func() (string, error) { return "", errNotInstalled } }, answer,
			[2]string{ipc.DoctorOK, ipc.ReasonOK}, [2]string{ipc.DoctorUnknown, ipc.ReasonUnreadable}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := NewControl(&fakeSupervisor{answer: tc.answer})
			c.doctor = okLocal()
			if tc.local != nil {
				tc.local(&c.doctor)
			}
			r := c.DoctorLocal(t.Context())
			if len(r) != 3 || r[0].ID != ipc.CheckSupervisor || r[1].ID != ipc.CheckIdentity || r[0].Group != ipc.GroupServices ||
				r[2].ID != ipc.CheckUnfinished || r[2].Group != ipc.GroupUpdates {
				t.Fatalf("%+v", r)
			}
			if r[0].State != tc.sup[0] || r[0].Reason != tc.sup[1] {
				t.Errorf("svc.supervisor %s/%s", r[0].State, r[0].Reason)
			}
			if r[1].State != tc.identity[0] || r[1].Reason != tc.identity[1] || r[1].Params["field"] != tc.field {
				t.Errorf("svc.identity %+v", r[1])
			}
			for _, x := range r {
				if x.State == ipc.DoctorProblem && x.Reason != ipc.ReasonMissing && (x.Fix == nil || x.Fix.ID != ipc.FixRepair) {
					t.Errorf("%s: a problem without Repair", x.ID)
				}
			}
		})
	}
}

// EN-32: upd.unfinished reports an update that did not finish, with Repair,
// from setup's own names, and never reports OK when it could not look.
func TestDoctorUnfinished(t *testing.T) {
	now := time.Now()
	left := func(u setup.UpdateLeftovers, err error) func(*doctorLocal) {
		return func(l *doctorLocal) {
			l.leftovers = func(dir string, at time.Time) (setup.UpdateLeftovers, error) {
				if dir != `C:\Program Files\SoireeHost` || !at.Equal(now) {
					t.Errorf("looked in %q at %v", dir, at)
				}
				return u, err
			}
		}
	}
	apps := func(v string, err error) func(*doctorLocal) {
		return func(l *doctorLocal) { l.appsVersion = func() (string, error) { return v, err } }
	}
	tests := []struct {
		name    string
		local   func(*doctorLocal)
		running string
		state   string
		reason  string
		params  map[string]string
	}{
		{"clean", nil, testVersion, ipc.DoctorOK, ipc.ReasonOK, nil},
		{"update running", left(setup.UpdateLeftovers{Journal: true, Files: 1}, nil), "1.0.2", ipc.DoctorNote, ipc.ReasonUpdating, nil},
		{"update stopped", left(setup.UpdateLeftovers{Journal: true, Stalled: true}, nil), testVersion, ipc.DoctorProblem, ipc.ReasonJournal, nil},
		{"files left", left(setup.UpdateLeftovers{Files: 2}, nil), testVersion, ipc.DoctorProblem, ipc.ReasonLeftover, map[string]string{"count": "2"}},
		{"folder unreadable", left(setup.UpdateLeftovers{}, errors.New("access denied")), testVersion, ipc.DoctorUnknown, ipc.ReasonUnreadable, nil},
		{"not the installed copy", func(l *doctorLocal) { l.exe = func() (string, error) { return "", errNotInstalled } }, testVersion,
			ipc.DoctorUnknown, ipc.ReasonUnreadable, nil},
		{"no Apps entry", apps("", setup.ErrNoAppsEntry), testVersion, ipc.DoctorProblem, ipc.ReasonMissing, nil},
		{"Apps entry unreadable", apps("", errors.New("access denied")), testVersion, ipc.DoctorUnknown, ipc.ReasonUnreadable, nil},
		{"Apps entry older", apps("1.0.2", nil), testVersion, ipc.DoctorProblem, ipc.ReasonVersion,
			map[string]string{"installed": "1.0.2", "running": testVersion}},
		{"Apps entry newer", apps("1.2.0", nil), testVersion, ipc.DoctorProblem, ipc.ReasonVersion,
			map[string]string{"installed": "1.2.0", "running": testVersion}},
		{"Apps entry not a version", apps("<b>1</b>", nil), testVersion, ipc.DoctorUnknown, ipc.ReasonUnreadable, nil},
		{"supervisor silent", nil, "", ipc.DoctorUnknown, ipc.ReasonUnavailable, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := okLocal()
			if tc.local != nil {
				tc.local(&l)
			}
			var st *ipc.StatusResult
			if tc.running != "" {
				st = &ipc.StatusResult{Version: tc.running}
			}
			r, ok := checkUnfinished(l, st, now)
			if !ok || r.ID != ipc.CheckUnfinished || r.Group != ipc.GroupUpdates || r.State != tc.state || r.Reason != tc.reason {
				t.Fatalf("%+v", r)
			}
			if len(r.Params) != len(tc.params) {
				t.Fatalf("params %v", r.Params)
			}
			for k, v := range tc.params {
				if r.Params[k] != v {
					t.Fatalf("params %v", r.Params)
				}
			}
			wantFix := r.State == ipc.DoctorProblem
			if (r.Fix != nil) != wantFix || (wantFix && r.Fix.ID != ipc.FixRepair) {
				t.Fatalf("fix %+v", r.Fix)
			}
		})
	}
}

// A stopped update the supervisor already reports as interrupted
// (upd.health) gives no second result here: one cause, one Problem.
func TestDoctorUnfinishedDefersToUpdateHealth(t *testing.T) {
	l := okLocal()
	stalled := setup.UpdateLeftovers{Journal: true, Stalled: true, Files: 1}
	l.leftovers = func(string, time.Time) (setup.UpdateLeftovers, error) { return stalled, nil }
	st := &ipc.StatusResult{Version: testVersion, Update: ipc.UpdateStatus{State: ipc.UpdateInterrupted}}
	if r, ok := checkUnfinished(l, st, time.Now()); ok {
		t.Fatalf("a second result for an update upd.health reports: %+v", r)
	}
	c := NewControl(&fakeSupervisor{answer: func(string, any) (any, error) { return *st, nil }})
	c.doctor = l
	for _, r := range c.DoctorLocal(t.Context()) {
		if r.ID == ipc.CheckUnfinished {
			t.Fatalf("DoctorLocal kept the row: %+v", r)
		}
	}
	// the supervisor does not report it (it did not answer): the row stays
	if r, ok := checkUnfinished(l, nil, time.Now()); !ok || r.Reason != ipc.ReasonJournal {
		t.Fatalf("%+v %v", r, ok)
	}
}

// DoctorRun is a plain pass-through of doctor.run.
func TestDoctorRunPassesThrough(t *testing.T) {
	f := &fakeSupervisor{answer: func(string, any) (any, error) {
		return ipc.DoctorResult{Checks: []ipc.DoctorCheck{{ID: ipc.CheckDisk, State: ipc.DoctorOK}}}, nil
	}}
	res, err := NewControl(f).DoctorRun(t.Context())
	if err != nil || len(res.Checks) != 1 || f.calls[0] != ipc.MethodDoctorRun {
		t.Fatalf("%+v %v %v", res, err, f.calls)
	}
}
