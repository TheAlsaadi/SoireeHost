package gui

import (
	"errors"
	"testing"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/svccheck"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

const testExe = `C:\Program Files\SoireeHost\soireehost.exe`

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
	}
}

// The panel's own checks: svc.supervisor reports a stopped or silent
// supervisor with Repair, and svc.identity a service that differs.
func TestDoctorLocal(t *testing.T) {
	answer := func(string, any) (any, error) { return ipc.StatusResult{State: "running"}, nil }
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
			if len(r) != 2 || r[0].ID != ipc.CheckSupervisor || r[1].ID != ipc.CheckIdentity || r[0].Group != ipc.GroupServices {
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
