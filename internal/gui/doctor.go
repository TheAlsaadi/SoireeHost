package gui

import (
	"context"
	"errors"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/svccheck"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// doctorPing bounds the panel's own check that the control pipe answers.
const doctorPing = 5 * time.Second

// DoctorRun runs the supervisor's Doctor checks (ADR-0012). It is a read.
func (s *Control) DoctorRun(ctx context.Context) (ipc.DoctorResult, error) {
	return call[ipc.DoctorResult](ctx, s.c, ipc.MethodDoctorRun, ipc.None{})
}

// doctorLocal are the readers of the panel's own checks; tests replace them.
type doctorLocal struct {
	running func(name string) (bool, error)
	read    func(name string) (svccheck.Got, error)
	exe     func() (string, error)
}

var defaultDoctorLocal = doctorLocal{running: svccheck.Running, read: svccheck.Read, exe: installedExe}

// DoctorLocal runs the checks that belong to the control panel: whether the
// supervisor service runs and answers (svc.supervisor), which must work when
// it does not, and the three services' configuration (svc.identity), which
// interactive users may read and the supervisor may not. Both only read, as
// the signed-in user, without elevation (S-76).
func (s *Control) DoctorLocal(ctx context.Context) []ipc.DoctorCheck {
	l := s.doctor
	if l.running == nil {
		l = defaultDoctorLocal
	}
	return []ipc.DoctorCheck{s.checkSupervisor(ctx, l), checkIdentity(l)}
}

func repairFix() *ipc.DoctorFix { return &ipc.DoctorFix{ID: ipc.FixRepair} }

func (s *Control) checkSupervisor(ctx context.Context, l doctorLocal) ipc.DoctorCheck {
	r := ipc.DoctorCheck{ID: ipc.CheckSupervisor, Group: ipc.GroupServices}
	up, err := l.running(winsec.SupervisorService)
	switch {
	case errors.Is(err, svccheck.ErrNotInstalled):
		r.State, r.Reason = ipc.DoctorProblem, ipc.ReasonMissing
		return r
	case err != nil:
		r.State, r.Reason = ipc.DoctorUnknown, ipc.ReasonUnreadable
		return r
	case !up:
		r.State, r.Reason, r.Fix = ipc.DoctorProblem, ipc.ReasonNotRunning, repairFix()
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, doctorPing)
	defer cancel()
	var st ipc.StatusResult
	if err := s.c.Call(ctx, ipc.MethodStatus, ipc.None{}, &st); err != nil {
		r.State, r.Reason, r.Fix = ipc.DoctorProblem, ipc.ReasonNoAnswer, repairFix()
		return r
	}
	r.State, r.Reason = ipc.DoctorOK, ipc.ReasonOK
	return r
}

func checkIdentity(l doctorLocal) ipc.DoctorCheck {
	r := ipc.DoctorCheck{ID: ipc.CheckIdentity, Group: ipc.GroupServices}
	exe, err := l.exe()
	if err != nil {
		// not the installed copy: there is nothing to compare with
		r.State, r.Reason = ipc.DoctorUnknown, ipc.ReasonUnreadable
		return r
	}
	for _, w := range svccheck.Expected() {
		g, err := l.read(w.Name)
		switch {
		case errors.Is(err, svccheck.ErrNotInstalled):
			r.State, r.Reason, r.Fix = ipc.DoctorProblem, ipc.ReasonMissing, repairFix()
			r.Params = map[string]string{"service": w.Name}
			return r
		case err != nil:
			r.State, r.Reason = ipc.DoctorUnknown, ipc.ReasonUnreadable
			r.Params = map[string]string{"service": w.Name}
			return r
		}
		if f := svccheck.Compare(w, exe, g, svccheck.CanonDACL); f != "" {
			r.State, r.Reason, r.Fix = ipc.DoctorProblem, ipc.ReasonDiffers, repairFix()
			r.Params = map[string]string{"service": w.Name, "field": f}
			return r
		}
	}
	r.State, r.Reason = ipc.DoctorOK, ipc.ReasonOK
	return r
}
