package gui

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/setup"
	"github.com/TheAlsaadi/SoireeHost/internal/svccheck"
	"github.com/TheAlsaadi/SoireeHost/internal/version"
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
	running     func(name string) (bool, error)
	read        func(name string) (svccheck.Got, error)
	exe         func() (string, error)
	leftovers   func(dir string, now time.Time) (setup.UpdateLeftovers, error)
	appsVersion func() (string, error)
}

var defaultDoctorLocal = doctorLocal{running: svccheck.Running, read: svccheck.Read, exe: installedExe,
	leftovers: setup.FindUpdateLeftovers, appsVersion: setup.AppsEntryVersion}

// DoctorLocal runs the checks that belong to the control panel: whether the
// supervisor service runs and answers (svc.supervisor), which must work when
// it does not; the three services' configuration (svc.identity), which
// interactive users may read and the supervisor may not; and what an
// unfinished update left (upd.unfinished, EN-32), from the program folder
// and the Settings > Apps entry, which setup owns and the supervisor cannot
// name (setup imports it). All only read, as the signed-in user, without
// elevation (S-76).
func (s *Control) DoctorLocal(ctx context.Context) []ipc.DoctorCheck {
	l := s.doctor
	if l.running == nil {
		l = defaultDoctorLocal
	}
	return runDoctorLocal(ctx, s.c, l)
}

// DoctorLocalAt runs the same checks for the program at exe instead of the
// running one, with the same readers. The installed-system tests use it,
// because the test binary is not the installed program. It is a function,
// not a Control method, so Wails does not bind it: no panel call takes a
// path (S-31).
func DoctorLocalAt(ctx context.Context, c caller, exe string) []ipc.DoctorCheck {
	l := defaultDoctorLocal
	l.exe = func() (string, error) { return exe, nil }
	return runDoctorLocal(ctx, c, l)
}

func runDoctorLocal(ctx context.Context, c caller, l doctorLocal) []ipc.DoctorCheck {
	sup, st := checkSupervisor(ctx, c, l)
	out := []ipc.DoctorCheck{sup, checkIdentity(l)}
	if r, ok := checkUnfinished(l, st, time.Now()); ok {
		out = append(out, r)
	}
	return out
}

func repairFix() *ipc.DoctorFix { return &ipc.DoctorFix{ID: ipc.FixRepair} }

// checkSupervisor also returns the supervisor's status, or nil when it did
// not answer.
func checkSupervisor(ctx context.Context, c caller, l doctorLocal) (ipc.DoctorCheck, *ipc.StatusResult) {
	r := ipc.DoctorCheck{ID: ipc.CheckSupervisor, Group: ipc.GroupServices}
	up, err := l.running(winsec.SupervisorService)
	switch {
	case errors.Is(err, svccheck.ErrNotInstalled):
		r.State, r.Reason = ipc.DoctorProblem, ipc.ReasonMissing
		return r, nil
	case err != nil:
		r.State, r.Reason = ipc.DoctorUnknown, ipc.ReasonUnreadable
		return r, nil
	case !up:
		r.State, r.Reason, r.Fix = ipc.DoctorProblem, ipc.ReasonNotRunning, repairFix()
		return r, nil
	}
	ctx, cancel := context.WithTimeout(ctx, doctorPing)
	defer cancel()
	var st ipc.StatusResult
	if err := c.Call(ctx, ipc.MethodStatus, ipc.None{}, &st); err != nil {
		r.State, r.Reason, r.Fix = ipc.DoctorProblem, ipc.ReasonNoAnswer, repairFix()
		return r, nil
	}
	r.State, r.Reason = ipc.DoctorOK, ipc.ReasonOK
	return r, &st
}

// checkUnfinished reports an update that did not finish (EN-32): setup's
// journal still in the program folder, .new or .failed program files beside
// it, or a Settings > Apps entry naming another version than the running
// supervisor's. Repair finishes or undoes the update, removes the files and
// writes the entry again. A journal that is still changing is an update
// that runs now, a Note with no fix; the versions differ while it runs, so
// they are compared only when there is no journal. st is the supervisor's
// status, nil when it did not answer.
//
// A stopped update the supervisor already reports (upd.health,
// "interrupted") gives no result here, so one cause is one Problem with one
// Repair button; ok is false then.
func checkUnfinished(l doctorLocal, st *ipc.StatusResult, now time.Time) (_ ipc.DoctorCheck, ok bool) {
	r := ipc.DoctorCheck{ID: ipc.CheckUnfinished, Group: ipc.GroupUpdates}
	set := func(state, reason string, fix bool) (ipc.DoctorCheck, bool) {
		r.State, r.Reason = state, reason
		if fix {
			r.Fix = repairFix()
		}
		return r, true
	}
	running := ""
	if st != nil {
		running = st.Version
	}
	exe, err := l.exe()
	if err != nil {
		// not the installed copy: there is no program folder to look at
		return set(ipc.DoctorUnknown, ipc.ReasonUnreadable, false)
	}
	u, err := l.leftovers(filepath.Dir(exe), now)
	switch {
	case err != nil:
		return set(ipc.DoctorUnknown, ipc.ReasonUnreadable, false)
	case u.Journal && !u.Stalled:
		return set(ipc.DoctorNote, ipc.ReasonUpdating, false)
	case u.Journal && st != nil && st.Update.State == ipc.UpdateInterrupted:
		return r, false
	case u.Journal:
		return set(ipc.DoctorProblem, ipc.ReasonJournal, true)
	case u.Files > 0:
		r.Params = map[string]string{"count": strconv.Itoa(u.Files)}
		return set(ipc.DoctorProblem, ipc.ReasonLeftover, true)
	}
	apps, err := l.appsVersion()
	switch {
	case errors.Is(err, setup.ErrNoAppsEntry):
		return set(ipc.DoctorProblem, ipc.ReasonMissing, true)
	case err != nil:
		return set(ipc.DoctorUnknown, ipc.ReasonUnreadable, false)
	case running == "":
		return set(ipc.DoctorUnknown, ipc.ReasonUnavailable, false)
	}
	c, err := version.Compare(apps, running)
	switch {
	case err != nil || len(apps) > ipc.MaxDoctorParamLen || len(running) > ipc.MaxDoctorParamLen:
		return set(ipc.DoctorUnknown, ipc.ReasonUnreadable, false)
	case c != 0:
		r.Params = map[string]string{"installed": apps, "running": running}
		return set(ipc.DoctorProblem, ipc.ReasonVersion, true)
	}
	return set(ipc.DoctorOK, ipc.ReasonOK, false)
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
