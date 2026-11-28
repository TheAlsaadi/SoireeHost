package supervisor

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/TheAlsaadi/SoireeHost/internal/accesslog"
	"github.com/TheAlsaadi/SoireeHost/internal/config"
	"github.com/TheAlsaadi/SoireeHost/internal/fwevent"
	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/tunnel"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// Doctor's limits and thresholds (ADR-0012, "measured at build time"; the
// values and how they were chosen are recorded in the ADR).
const (
	// doctorRunLimit bounds a whole run; doctorCheckLimit each check but
	// the exposure re-scan, which gets what is left of the run.
	doctorRunLimit   = 10 * time.Second
	doctorCheckLimit = 3 * time.Second
	// doctorCallerGap is how often one caller may start a run; a call
	// sooner gets the last result.
	doctorCallerGap = 5 * time.Second
	// doctorRestartsPerHour: more worker restarts than this in the last
	// hour is a Problem. The back-off doubles from one second to a minute,
	// so a worker that keeps failing restarts far more often.
	doctorRestartsPerHour = 3
	// doctorTunnelGrace: a token tunnel with no connection for longer than
	// this is down. cloudflared reconnects within seconds normally.
	doctorTunnelGrace = 5 * time.Minute
	// doctorDiskLow: less free space than this is a Problem.
	doctorDiskLow uint64 = 1 << 30
	// doctorUpdateStale: no update check for this long while the daily
	// check is on is a Problem.
	doctorUpdateStale = 3 * 24 * time.Hour
	// own-traffic heuristic: one rule blocking at least ownTrafficMinBlocks
	// requests of one site, from at least ownTrafficMinClients different
	// addresses, and at least ownTrafficMinShare per cent of the site's
	// requests, in the last 24 hours.
	ownTrafficWindow     = 24 * time.Hour
	ownTrafficMinBlocks  = 20
	ownTrafficMinClients = 5
	ownTrafficMinShare   = 25
	// ownTrafficPages bounds how much of each log is read: this many pages
	// of the readers' own maximum size.
	ownTrafficPages = 4
	// doctorDialTimeout bounds one loopback port check.
	doctorDialTimeout = time.Second
)

// DoctorProbes read the facts Doctor needs that the supervisor does not
// already hold. Nil fields use the production readers; tests replace them.
// Every probe only reads (S-76).
type DoctorProbes struct {
	// Folder checks one data folder as the start check does (S-22).
	Folder func(f Folder) error
	// Program reports "", ipc.ReasonMissing or ipc.ReasonChanged for
	// soireehost.exe and cloudflared.exe, and which file.
	Program func() (reason, file string)
	// FirewallRules returns the Windows Firewall rules that carry one of
	// the names setup uses.
	FirewallRules func() ([]FirewallRule, error)
	// FirewallOff names a firewall profile that is off, or whose policy
	// ignores local rules, or "" when every profile enforces them.
	FirewallOff func() (string, error)
	// ProgramDir is the install folder the block rules must name.
	ProgramDir func() (string, error)
	// FreeBytes returns the free space on the volume holding path.
	FreeBytes func(path string) (uint64, error)
	// Dial checks that a loopback port answers.
	Dial func(ctx context.Context, addr string) error
}

func (p DoctorProbes) withDefaults(s *Supervisor) DoctorProbes {
	if p.Folder == nil {
		p.Folder = func(f Folder) error { return checkFolder(f, s.opts.Identity) }
	}
	if p.Program == nil {
		p.Program = checkInstalledFiles
	}
	if p.FirewallRules == nil {
		p.FirewallRules = readFirewallRules
	}
	if p.FirewallOff == nil {
		p.FirewallOff = firewallOff
	}
	if p.ProgramDir == nil {
		p.ProgramDir = installDir
	}
	if p.FreeBytes == nil {
		p.FreeBytes = freeBytes
	}
	if p.Dial == nil {
		p.Dial = dialLoopback
	}
	return p
}

func dialLoopback(ctx context.Context, addr string) error {
	d := net.Dialer{Timeout: doctorDialTimeout}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return c.Close()
}

// doctorRunner keeps doctor.run to one run at a time and limits how often
// each caller starts one (ADR-0012 section 4).
type doctorRunner struct {
	mu      sync.Mutex
	running chan struct{} // closed when the run in progress ends
	last    *ipc.DoctorResult
	callers map[string]time.Time // when each caller last started a run
	now     func() time.Time
}

// doctor answers doctor.run: a second call while a run is going waits for
// that run and gets its result; a caller who started a run less than
// doctorCallerGap ago gets the last result again.
func (s *Supervisor) doctor(ctx context.Context, c winsec.Caller) (any, *ipc.Error) {
	r := &s.doc
	r.mu.Lock()
	if r.now == nil {
		r.now = time.Now
	}
	if r.running != nil {
		// joining a run counts as this caller's run
		if r.callers == nil {
			r.callers = map[string]time.Time{}
		}
		r.callers[c.SID] = r.now()
		ch := r.running
		r.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ipc.Errorf(ipc.CodeUnavailable, "Doctor did not finish in time. Try again.")
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		return *r.last, nil
	}
	now := r.now()
	if at, ok := r.callers[c.SID]; ok && now.Sub(at) < doctorCallerGap && r.last != nil {
		res := *r.last
		r.mu.Unlock()
		return res, nil
	}
	if r.callers == nil {
		r.callers = map[string]time.Time{}
	}
	for sid, at := range r.callers {
		if now.Sub(at) >= doctorCallerGap {
			delete(r.callers, sid)
		}
	}
	r.callers[c.SID] = now
	ch := make(chan struct{})
	r.running = ch
	r.mu.Unlock()

	// the run does not depend on the caller's connection: others may be
	// waiting for it. Whatever happens, the run is cleared, so a panic in
	// it cannot leave every later call waiting.
	res := ipc.DoctorResult{Checks: []ipc.DoctorCheck{}}
	defer func() {
		r.mu.Lock()
		r.last, r.running = &res, nil
		// the gap counts from the end of the run, so one caller cannot keep
		// Doctor running back to back
		r.callers[c.SID] = r.now()
		close(ch)
		r.mu.Unlock()
	}()
	res = s.doctorRun(context.WithoutCancel(ctx))
	return res, nil
}

// doctorEnv is what every check reads: one snapshot of the settings and the
// status, taken at the start of the run.
type doctorEnv struct {
	s      *Supervisor
	rec    config.Record
	recErr error
	st     ipc.StatusResult
	probes DoctorProbes
	now    time.Time
	end    time.Time // the run's deadline
}

type doctorCheckFn struct {
	id, group string
	long      bool // gets the rest of the run instead of doctorCheckLimit
	run       func(ctx context.Context, e *doctorEnv) []ipc.DoctorCheck
}

// doctorChecks are the supervisor's checks, in the screen's order. svc.supervisor
// and svc.identity run in the control panel (ADR-0012 section 4, and the
// build-time note there on svc.identity).
var doctorChecks = []doctorCheckFn{
	{id: ipc.CheckWorkers, group: ipc.GroupServices, run: checkWorkers},
	{id: ipc.CheckFolderACL, group: ipc.GroupFolders, run: checkFolderACLs},
	{id: ipc.CheckBinaries, group: ipc.GroupFolders, run: checkBinaries},
	{id: ipc.CheckBlockRules, group: ipc.GroupFirewall, run: checkBlockRules},
	{id: ipc.CheckTunnelState, group: ipc.GroupTunnel, run: checkTunnelState},
	{id: ipc.CheckOffline, group: ipc.GroupTunnel, run: checkOffline},
	{id: ipc.CheckSiteHealth, group: ipc.GroupSites, run: checkSiteHealth},
	{id: ipc.CheckExposure, group: ipc.GroupSites, long: true, run: checkExposure},
	{id: ipc.CheckWAF, group: ipc.GroupProtection, run: checkWAF},
	{id: ipc.CheckOwnTraffic, group: ipc.GroupProtection, run: checkOwnTraffic},
	{id: ipc.CheckWeakened, group: ipc.GroupProtection, run: checkWeakened},
	{id: ipc.CheckUpdates, group: ipc.GroupUpdates, run: checkUpdates},
	{id: ipc.CheckAuditChain, group: ipc.GroupRecords, run: checkAuditChain},
	{id: ipc.CheckConfigValid, group: ipc.GroupRecords, run: checkConfigValid},
	{id: ipc.CheckDisk, group: ipc.GroupSystem, run: checkDisk},
	{id: ipc.CheckOutbound, group: ipc.GroupSystem, run: checkOutbound},
}

// doctorRun runs every check at once, each with its own time limit inside
// the run's. A check that does not answer in time is "could not check". A
// check blocked in a system call (a file or registry read) keeps its
// goroutine until the call returns; a run cannot start while another is
// going, so at most one run's worth can be outstanding.
func (s *Supervisor) doctorRun(ctx context.Context) ipc.DoctorResult {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, doctorRunLimit)
	defer cancel()
	end, _ := ctx.Deadline()
	e := &doctorEnv{s: s, probes: s.opts.DoctorProbes.withDefaults(s), now: start, end: end}
	e.rec, e.recErr = s.current()
	e.st = s.status()

	type running struct {
		out    chan []ipc.DoctorCheck
		ctx    context.Context
		cancel context.CancelFunc
	}
	runs := make([]running, len(doctorChecks))
	for i, c := range doctorChecks {
		limit := doctorCheckLimit
		if c.long {
			limit = time.Until(end) - 250*time.Millisecond
		}
		cctx, ccancel := context.WithTimeout(ctx, limit)
		out := make(chan []ipc.DoctorCheck, 1)
		runs[i] = running{out, cctx, ccancel}
		go func(c doctorCheckFn) {
			defer func() {
				// a check that panics is "could not check", not a dead
				// supervisor
				if recover() != nil {
					out <- couldNot(ipc.ReasonUnreadable)
				}
			}()
			out <- c.run(cctx, e)
		}(c)
	}
	// the checks run at once, so waiting for each in turn ends by the run's
	// own deadline at the latest
	results := make([][]ipc.DoctorCheck, len(doctorChecks))
	for i, r := range runs {
		select {
		case res := <-r.out:
			results[i] = res
		case <-r.ctx.Done():
			// a result that came in at the same moment still counts
			select {
			case res := <-r.out:
				results[i] = res
			default:
				results[i] = couldNot(ipc.ReasonTimeout)
			}
		}
		r.cancel()
	}
	var out []ipc.DoctorCheck
	for i, c := range doctorChecks {
		for _, r := range results[i] {
			r.ID, r.Group = c.id, c.group
			out = append(out, boundCheck(r))
		}
	}
	if len(out) > ipc.MaxDoctorChecks {
		// cannot happen with MaxSites sites; if it did, the checks that are
		// not per site still come through
		var kept []ipc.DoctorCheck
		for _, c := range out {
			if !slices.Contains(perSiteChecks, c.ID) || len(kept) < ipc.MaxDoctorChecks-len(doctorChecks) {
				kept = append(kept, c)
			}
		}
		out = kept
	}
	return ipc.DoctorResult{Checks: out, Started: start, DurationMs: time.Since(start).Milliseconds()}
}

// perSiteChecks give one result per site.
var perSiteChecks = []string{ipc.CheckSiteHealth, ipc.CheckExposure, ipc.CheckWAF, ipc.CheckOwnTraffic, ipc.CheckWeakened}

// boundCheck holds a result to S-78: a known state, at most MaxDoctorParams
// parameters of bounded length, and a fix only from Doctor's fix list, with
// its method taken from the list.
func boundCheck(r ipc.DoctorCheck) ipc.DoctorCheck {
	if !slices.Contains([]string{ipc.DoctorOK, ipc.DoctorNote, ipc.DoctorProblem, ipc.DoctorUnknown}, r.State) {
		r.State, r.Reason = ipc.DoctorUnknown, ipc.ReasonUnreadable
	}
	if len(r.Params) > ipc.MaxDoctorParams {
		keys := make([]string, 0, len(r.Params))
		for k := range r.Params {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys[ipc.MaxDoctorParams:] {
			delete(r.Params, k)
		}
	}
	for k, v := range r.Params {
		r.Params[k] = cutText(v, ipc.MaxDoctorParamLen)
	}
	if r.Fix != nil {
		m, ok := ipc.DoctorFixMethod(r.Fix.ID)
		if !ok {
			r.Fix = nil
		} else {
			r.Fix.Method = m
		}
	}
	return r
}

// cutText cuts s to at most n bytes without splitting a character.
func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func okResult() []ipc.DoctorCheck {
	return []ipc.DoctorCheck{{State: ipc.DoctorOK, Reason: ipc.ReasonOK}}
}

func couldNot(reason string) []ipc.DoctorCheck {
	return []ipc.DoctorCheck{{State: ipc.DoctorUnknown, Reason: reason}}
}

func repairFix() *ipc.DoctorFix { return &ipc.DoctorFix{ID: ipc.FixRepair} }

// timedOut reports whether a worker request ran out of time.
func timedOut(err error) bool {
	le, ok := errors.AsType[*loadError](err)
	return ok && le.timedOut
}

func siteParams(site config.Site) map[string]string {
	return map[string]string{"site": site.ID, "name": site.Name}
}

// checkWorkers: svc.workers. The tunnel launcher may be stopped while the
// offline switch is on.
func checkWorkers(_ context.Context, e *doctorEnv) []ipc.DoctorCheck {
	var out []ipc.DoctorCheck
	for _, w := range e.st.Workers {
		p := map[string]string{"role": w.Role}
		if w.LastErrorDetail != "" {
			// the worker's own cleaned words (DR-6), shown under Details
			p["detail"] = w.LastErrorDetail
		}
		mgr := e.s.web
		if w.Role == ipc.RoleTunnel {
			mgr = e.s.tunnel
		}
		switch {
		case (w.State == StateDown || w.State == StateStopped) && (w.Role != ipc.RoleTunnel || !e.rec.Config.Tunnel.Offline):
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorProblem, Reason: ipc.ReasonNotRunning, Params: p})
		case mgr.restartsSince(e.now.Add(-time.Hour)) > doctorRestartsPerHour:
			p["restarts"] = strconv.Itoa(mgr.restartsSince(e.now.Add(-time.Hour)))
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorProblem, Reason: ipc.ReasonRestarts, Params: p})
		default:
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorOK, Reason: ipc.ReasonOK, Params: map[string]string{"role": w.Role}})
		}
	}
	return out
}

// checkFolderACLs: fs.acl, every folder of the data folder table.
func checkFolderACLs(ctx context.Context, e *doctorEnv) []ipc.DoctorCheck {
	for _, f := range e.s.opts.Paths.Folders(e.s.opts.Identity, nil) {
		if ctx.Err() != nil {
			return couldNot(ipc.ReasonTimeout)
		}
		if err := e.probes.Folder(f); err != nil {
			reason := ipc.ReasonDiffers
			if errors.Is(err, os.ErrNotExist) {
				reason = ipc.ReasonMissing
			}
			return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: reason, Params: map[string]string{"folder": f.Path}, Fix: repairFix()}}
		}
	}
	return okResult()
}

// checkBinaries: fs.binaries.
func checkBinaries(_ context.Context, e *doctorEnv) []ipc.DoctorCheck {
	if reason, file := e.probes.Program(); reason != "" {
		return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: reason, Params: map[string]string{"file": file}, Fix: repairFix()}}
	}
	if e.st.Tunnel.RepairNeeded {
		return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: ipc.ReasonChanged, Params: map[string]string{"file": tunnel.ExeName}, Fix: repairFix()}}
	}
	return okResult()
}

// checkBlockRules: fw.block_rules (S-02).
func checkBlockRules(_ context.Context, e *doctorEnv) []ipc.DoctorCheck {
	dir, err := e.probes.ProgramDir()
	if err != nil {
		return couldNot(ipc.ReasonUnreadable)
	}
	// the rules count only while Windows Firewall is on and uses them
	off, err := e.probes.FirewallOff()
	if err != nil {
		return couldNot(ipc.ReasonUnreadable)
	}
	if off != "" {
		return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: ipc.ReasonFirewallOff, Params: map[string]string{"profile": off}}}
	}
	rules, err := e.probes.FirewallRules()
	if err != nil {
		return couldNot(ipc.ReasonUnreadable)
	}
	if reason, name := compareBlockRules(rules, dir); reason != "" {
		return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: reason, Params: map[string]string{"rule": name}, Fix: repairFix()}}
	}
	return okResult()
}

// tokenSites reports whether any enabled site is served through the token
// tunnel (it has hostnames of its own).
func tokenSites(cfg config.Config) bool {
	for _, site := range cfg.Sites {
		if site.Enabled && len(site.Hostnames) > 0 {
			return true
		}
	}
	return false
}

// checkTunnelState: tun.state.
func checkTunnelState(_ context.Context, e *doctorEnv) []ipc.DoctorCheck {
	cfg := e.rec.Config
	if cfg.Tunnel.Offline || !tokenSites(cfg) {
		return okResult()
	}
	if !e.st.Tunnel.TokenSet {
		return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: ipc.ReasonNoToken, Fix: &ipc.DoctorFix{ID: ipc.FixOpenToken}}}
	}
	for _, t := range e.st.Tunnel.Tunnels {
		if t.Kind != ipc.TunnelKindToken {
			continue
		}
		if t.Connections == 0 && !t.Since.IsZero() && e.now.Sub(t.Since) > doctorTunnelGrace {
			return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: ipc.ReasonDown, Params: map[string]string{"state": t.State}}}
		}
	}
	return okResult()
}

// checkOffline: tun.offline, a Note while the offline switch is on.
func checkOffline(_ context.Context, e *doctorEnv) []ipc.DoctorCheck {
	if e.rec.Config.Tunnel.Offline {
		return []ipc.DoctorCheck{{State: ipc.DoctorNote, Reason: ipc.ReasonOffline, Fix: &ipc.DoctorFix{ID: ipc.FixGoOnline}}}
	}
	return okResult()
}

// loopbackTarget returns a proxy target's address when it is on this PC. A
// LAN target is not dialled: Doctor connects to loopback only (S-76).
func loopbackTarget(target string) (string, bool) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", false
	}
	if host == "localhost" {
		return net.JoinHostPort("127.0.0.1", port), true
	}
	a, err := netip.ParseAddr(host)
	if err != nil || !a.IsLoopback() {
		return "", false
	}
	return target, true
}

// checkSiteHealth: site.health, each enabled site's own health line.
func checkSiteHealth(ctx context.Context, e *doctorEnv) []ipc.DoctorCheck {
	var out []ipc.DoctorCheck
	for _, site := range e.rec.Config.Sites {
		if !site.Enabled {
			continue
		}
		if ctx.Err() != nil {
			return append(out, ipc.DoctorCheck{State: ipc.DoctorUnknown, Reason: ipc.ReasonTimeout})
		}
		p := siteParams(site)
		switch {
		case site.Type == config.TypeProxy && site.Proxy != nil:
			addr, local := loopbackTarget(site.Proxy.Target)
			if !local {
				out = append(out, ipc.DoctorCheck{State: ipc.DoctorUnknown, Reason: ipc.ReasonLANTarget, Params: p})
				continue
			}
			_, port, _ := net.SplitHostPort(addr)
			p["port"] = port
			if err := e.probes.Dial(ctx, addr); err != nil {
				out = append(out, ipc.DoctorCheck{State: ipc.DoctorProblem, Reason: ipc.ReasonPortClosed, Params: p, Fix: &ipc.DoctorFix{ID: ipc.FixOpenSite, SiteID: site.ID}})
				continue
			}
		case site.Type == config.TypeStatic && site.Static != nil:
			// Lstat: a link is not followed, so a link to a network share
			// cannot make Doctor connect anywhere (S-76)
			fi, err := os.Lstat(site.Static.Root)
			switch {
			case err == nil && fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0:
				out = append(out, ipc.DoctorCheck{State: ipc.DoctorUnknown, Reason: ipc.ReasonNotChecked, Params: p})
				continue
			case errors.Is(err, os.ErrNotExist) || (err == nil && !fi.IsDir()):
				out = append(out, ipc.DoctorCheck{State: ipc.DoctorProblem, Reason: ipc.ReasonMissing, Params: p, Fix: &ipc.DoctorFix{ID: ipc.FixOpenSite, SiteID: site.ID}})
				continue
			case err != nil:
				out = append(out, ipc.DoctorCheck{State: ipc.DoctorUnknown, Reason: ipc.ReasonUnreadable, Params: p})
				continue
			}
		}
		out = append(out, ipc.DoctorCheck{State: ipc.DoctorOK, Reason: ipc.ReasonOK, Params: p})
	}
	if len(out) == 0 {
		return okResult()
	}
	return out
}

// checkExposure: site.exposure, the exposure check run again over each live
// static site, one site after another, within what is left of the run. A
// site the run has no time for is "could not check".
func checkExposure(ctx context.Context, e *doctorEnv) []ipc.DoctorCheck {
	var out []ipc.DoctorCheck
	for _, site := range e.rec.Config.Sites {
		if !site.Enabled || site.Type != config.TypeStatic || site.Static == nil {
			continue
		}
		p := siteParams(site)
		wait := scanWait
		if dl, ok := ctx.Deadline(); ok {
			wait = min(time.Until(dl), scanWait)
		}
		if ctx.Err() != nil || wait <= 0 {
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorUnknown, Reason: ipc.ReasonTimeout, Params: p})
			continue
		}
		m, err := e.s.web.scan(scanRequestFor(site), wait)
		switch {
		case errors.Is(err, errWorkerDown):
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorUnknown, Reason: ipc.ReasonUnavailable, Params: p})
		case timedOut(err):
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorUnknown, Reason: ipc.ReasonTimeout, Params: p})
		case err != nil:
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorUnknown, Reason: ipc.ReasonUnreadable, Params: p})
		case len(m.Exposure.Served()) > 0:
			// a count only: the file names stay on the site's own screen
			p["count"] = strconv.Itoa(len(m.Exposure.Served()))
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorProblem, Reason: ipc.ReasonExposed, Params: p, Fix: &ipc.DoctorFix{ID: ipc.FixStopServing, SiteID: site.ID}})
		case len(m.Exposure.Findings) > 0:
			// files such as .env that the path rules never serve: worth
			// moving out of the folder, but not exposed
			p["count"] = strconv.Itoa(len(m.Exposure.Findings))
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorNote, Reason: ipc.ReasonHeld, Params: p, Fix: &ipc.DoctorFix{ID: ipc.FixOpenSite, SiteID: site.ID}})
		case m.Exposure.Incomplete:
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorNote, Reason: ipc.ReasonIncomplete, Params: p, Fix: &ipc.DoctorFix{ID: ipc.FixOpenSite, SiteID: site.ID}})
		default:
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorOK, Reason: ipc.ReasonOK, Params: p})
		}
	}
	if len(out) == 0 {
		return okResult()
	}
	return out
}

// checkWAF: prot.waf, a Note for each site whose firewall is not blocking.
func checkWAF(_ context.Context, e *doctorEnv) []ipc.DoctorCheck {
	var out []ipc.DoctorCheck
	for _, site := range e.rec.Config.Sites {
		p := siteParams(site)
		switch site.Firewall.EffectiveMode() {
		case config.FirewallDetect:
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorNote, Reason: ipc.ReasonDetect, Params: p, Fix: &ipc.DoctorFix{ID: ipc.FixTurnOnBlocking, SiteID: site.ID}})
		case config.FirewallOff:
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorNote, Reason: ipc.ReasonOff, Params: p, Fix: &ipc.DoctorFix{ID: ipc.FixTurnOnBlocking, SiteID: site.ID}})
		default:
			out = append(out, ipc.DoctorCheck{State: ipc.DoctorOK, Reason: ipc.ReasonOK, Params: p})
		}
	}
	if len(out) == 0 {
		return okResult()
	}
	return out
}

// checkOwnTraffic: prot.own_traffic. It reads the firewall events and the
// access log of the last 24 hours through their existing readers, and
// reports a rule id and counts, never the requests themselves (S-78).
func checkOwnTraffic(ctx context.Context, e *doctorEnv) []ipc.DoctorCheck {
	since := e.now.Add(-ownTrafficWindow)
	type key struct {
		site string
		rule int
	}
	blocks := map[key]int{}
	clients := map[key]map[string]bool{}
	var before time.Time
	for range ownTrafficPages {
		if ctx.Err() != nil {
			return couldNot(ipc.ReasonTimeout)
		}
		page, err := fwevent.Read(e.s.opts.Paths.WebLogs(), fwevent.Query{Before: before, Limit: fwevent.MaxPage})
		if err != nil {
			return couldNot(ipc.ReasonUnreadable)
		}
		old := false
		for _, ev := range page.Events {
			if ev.Time.Before(since) {
				old = true
				break
			}
			// the next page starts before this time; the reader's Before is
			// strict, so events sharing the boundary's second may be missed.
			// That only lowers the counts, and Doctor stays quiet.
			before = ev.Time
			if ev.Action != fwevent.ActionBlocked {
				continue
			}
			for _, r := range ev.Rules {
				k := key{ev.Site, r.ID}
				blocks[k]++
				if clients[k] == nil {
					clients[k] = map[string]bool{}
				}
				if len(clients[k]) <= ownTrafficMinClients {
					clients[k][ev.ClientIP] = true
				}
			}
		}
		if old || !page.More {
			break
		}
	}
	var out []ipc.DoctorCheck
	hosts := e.s.siteHosts(e.rec.Config)
	for _, site := range e.rec.Config.Sites {
		var worst key
		for k, n := range blocks {
			if k.site == site.ID && n >= ownTrafficMinBlocks && len(clients[k]) >= ownTrafficMinClients && n > blocks[worst] {
				worst = k
			}
		}
		if worst.site == "" {
			continue
		}
		total, counted := e.siteRequests(ctx, site.ID, hosts, since)
		if !counted {
			// a site with no address of its own has no requests to share
			// the blocks with: no basis for "its own visitors"
			continue
		}
		total = max(total, blocks[worst])
		if blocks[worst]*100 < ownTrafficMinShare*total {
			continue
		}
		p := siteParams(site)
		p["rule"] = strconv.Itoa(worst.rule)
		p["blocked"] = strconv.Itoa(blocks[worst])
		p["requests"] = strconv.Itoa(total)
		// explain only: every cure weakens the site (owner decision 3)
		out = append(out, ipc.DoctorCheck{State: ipc.DoctorProblem, Reason: ipc.ReasonOwnTraffic, Params: p,
			Fix: &ipc.DoctorFix{ID: ipc.FixOpenActivity, SiteID: site.ID, RuleID: worst.rule}})
	}
	if len(out) == 0 {
		return okResult()
	}
	return out
}

// siteRequests counts a site's requests since a time, reading at most
// ownTrafficPages pages of the access log. It reports false when the site
// has no hostname or quick share link, so its requests cannot be counted.
func (e *doctorEnv) siteRequests(ctx context.Context, id string, hosts map[string]string, since time.Time) (int, bool) {
	want := map[string]bool{}
	for h, sid := range hosts {
		if sid == id {
			want[h] = true
		}
	}
	if len(want) == 0 {
		return 0, false
	}
	n := 0
	var before time.Time
	for range ownTrafficPages {
		if ctx.Err() != nil {
			break
		}
		page, err := accesslog.Read(e.s.opts.Paths.WebLogs(), accesslog.Query{Hosts: want, After: since, Before: before, Limit: accesslog.MaxPage})
		if err != nil || len(page.Entries) == 0 {
			break
		}
		n += len(page.Entries)
		before = page.Entries[len(page.Entries)-1].Time
		if !page.More {
			break
		}
	}
	return n, true
}

// checkWeakened: prot.weakened, a Note for each exception the Security
// screen lists.
func checkWeakened(_ context.Context, e *doctorEnv) []ipc.DoctorCheck {
	var out []ipc.DoctorCheck
	note := func(site config.Site, reason string) {
		out = append(out, ipc.DoctorCheck{State: ipc.DoctorNote, Reason: reason, Params: siteParams(site), Fix: &ipc.DoctorFix{ID: ipc.FixOpenSite, SiteID: site.ID}})
	}
	for _, site := range e.rec.Config.Sites {
		if site.Proxy != nil && site.Proxy.AllowLAN {
			note(site, ipc.ReasonLAN)
		}
		plain := site
		plain.ResponseHeaders, plain.RemoveHeaders = nil, nil
		if len(config.HeaderWeakenings(config.Config{Sites: []config.Site{plain}}, config.Config{Sites: []config.Site{site}})) > 0 {
			note(site, ipc.ReasonHeaders)
		}
		if site.Static != nil && site.Static.DirectoryListing {
			note(site, ipc.ReasonListing)
		}
		if site.AllowWellKnown {
			note(site, ipc.ReasonWellKnown)
		}
	}
	if len(out) == 0 {
		return okResult()
	}
	return out
}

// checkUpdates: upd.health.
func checkUpdates(_ context.Context, e *doctorEnv) []ipc.DoctorCheck {
	u := e.st.Update
	switch {
	case u.State == ipc.UpdateInterrupted:
		return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: ipc.ReasonInterrupted, Fix: repairFix()}}
	case e.rec.Config.Updates.Off:
		return []ipc.DoctorCheck{{State: ipc.DoctorNote, Reason: ipc.ReasonOff, Fix: &ipc.DoctorFix{ID: ipc.FixTurnOnUpdates}}}
	case u.State == ipc.UpdateOff:
		// not a release build: there is nothing to check against
		return okResult()
	case u.State == ipc.UpdateFailed:
		return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: ipc.ReasonFailed, Params: map[string]string{"problem": u.Problem}, Fix: &ipc.DoctorFix{ID: ipc.FixCheckUpdates}}}
	}
	last := u.LastCheck
	if last.IsZero() {
		last = e.s.started
	}
	if e.now.Sub(last) > doctorUpdateStale {
		return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: ipc.ReasonStale, Fix: &ipc.DoctorFix{ID: ipc.FixCheckUpdates}}}
	}
	return okResult()
}

// checkAuditChain: audit.chain. A broken chain is evidence and is never
// rewritten, so the fix is to explain only.
func checkAuditChain(_ context.Context, e *doctorEnv) []ipc.DoctorCheck {
	e.s.auditMu.Lock()
	rep := e.s.auditRep
	e.s.auditMu.Unlock()
	if !rep.OK() {
		return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: ipc.ReasonBroken, Params: map[string]string{"breaks": strconv.Itoa(len(rep.Breaks))}}}
	}
	return okResult()
}

// checkConfigValid: cfg.valid, the stored settings validated again (pure
// validation) and the note the supervisor writes when it restored the last
// good settings.
func checkConfigValid(_ context.Context, e *doctorEnv) []ipc.DoctorCheck {
	if e.recErr != nil {
		return couldNot(ipc.ReasonUnreadable)
	}
	if err := e.rec.Config.Validate(); err != nil {
		return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: ipc.ReasonInvalid, Fix: &ipc.DoctorFix{ID: ipc.FixOpenBackups}}}
	}
	if e.st.ConfigNote != "" {
		return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: ipc.ReasonRestored,
			Params: map[string]string{"revision": strconv.FormatUint(e.rec.Revision, 10)}, Fix: &ipc.DoctorFix{ID: ipc.FixOpenBackups}}}
	}
	return okResult()
}

// checkDisk: sys.disk.
func checkDisk(_ context.Context, e *doctorEnv) []ipc.DoctorCheck {
	free, err := e.probes.FreeBytes(e.s.opts.Paths.Root)
	if err != nil {
		return couldNot(ipc.ReasonUnreadable)
	}
	p := map[string]string{"free_mb": strconv.FormatUint(free>>20, 10)}
	if free < doctorDiskLow {
		return []ipc.DoctorCheck{{State: ipc.DoctorProblem, Reason: ipc.ReasonLow, Params: p}}
	}
	return []ipc.DoctorCheck{{State: ipc.DoctorOK, Reason: ipc.ReasonOK, Params: p}}
}

// checkOutbound: sys.outbound, never a Problem: the panel lists the
// connections S-42 allows, so the user sees Doctor added none.
func checkOutbound(_ context.Context, _ *doctorEnv) []ipc.DoctorCheck {
	return []ipc.DoctorCheck{{State: ipc.DoctorOK, Reason: ipc.ReasonListed}}
}
