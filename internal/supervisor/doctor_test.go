package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/accesslog"
	"github.com/TheAlsaadi/SoireeHost/internal/audit"
	"github.com/TheAlsaadi/SoireeHost/internal/config"
	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/secrets"
	"github.com/TheAlsaadi/SoireeHost/internal/testutil"
	"github.com/TheAlsaadi/SoireeHost/internal/tunnel"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// docEnv is a check's input without a running supervisor: cfg as the
// settings in force, healthy status, and probes that find nothing wrong.
func docEnv(t *testing.T, cfg config.Config) *doctorEnv {
	t.Helper()
	s := &Supervisor{opts: Options{Paths: Paths{Root: t.TempDir()}}, started: time.Now()}
	s.web = newWorkerMgr(s, ipc.RoleWeb, "", "")
	s.tunnel = newWorkerMgr(s, ipc.RoleTunnel, "", "")
	return &doctorEnv{
		s:   s,
		rec: config.Record{Revision: 1, Config: cfg},
		st: ipc.StatusResult{Workers: []ipc.WorkerStatus{{Role: ipc.RoleWeb, State: StateRunning}, {Role: ipc.RoleTunnel, State: StateRunning}},
			Tunnel: ipc.TunnelStatus{TokenSet: true}, Update: ipc.UpdateStatus{State: ipc.UpdateIdle, LastCheck: time.Now()}},
		probes: DoctorProbes{
			Folder:        func(Folder) error { return nil },
			Program:       func() (string, string) { return "", "" },
			FirewallRules: func() ([]FirewallRule, error) { return goodRules(`C:\SH`), nil },
			FirewallOff:   func() (string, error) { return "", nil },
			ProgramDir:    func() (string, error) { return `C:\SH`, nil },
			FreeBytes:     func(string) (uint64, error) { return 50 << 30, nil },
			Dial:          func(context.Context, string) error { return nil },
		},
		now: time.Now(),
		end: time.Now().Add(doctorRunLimit),
	}
}

func rule(t testing.TB, s string) FirewallRule {
	t.Helper()
	r, ok := ParseFirewallRule(s)
	if !ok {
		t.Fatalf("not a rule: %q", s)
	}
	return r
}

func goodRules(dir string) []FirewallRule {
	var out []FirewallRule
	for _, x := range [][2]string{{FirewallRuleSelf, "soireehost.exe"}, {FirewallRuleCloudflared, tunnel.ExeName}} {
		r, _ := ParseFirewallRule("v2.33|Action=Block|Active=TRUE|Dir=In|App=" + dir + `\` + x[1] + "|Name=" + x[0] + "|")
		out = append(out, r)
	}
	return out
}

// one runs a check and expects one result.
func one(t *testing.T, f func(context.Context, *doctorEnv) []ipc.DoctorCheck, e *doctorEnv) ipc.DoctorCheck {
	t.Helper()
	r := f(t.Context(), e)
	if len(r) != 1 {
		t.Fatalf("want one result, got %+v", r)
	}
	return r[0]
}

func want(t *testing.T, got ipc.DoctorCheck, state, reason, fix string) {
	t.Helper()
	if got.State != state || got.Reason != reason {
		t.Fatalf("got %s/%s, want %s/%s (%+v)", got.State, got.Reason, state, reason, got)
	}
	gotFix := ""
	if got.Fix != nil {
		gotFix = got.Fix.ID
	}
	if gotFix != fix {
		t.Fatalf("fix %q, want %q", gotFix, fix)
	}
}

func docStatic(id, root string) config.Site {
	return config.Site{ID: id, Name: id, Enabled: true, Hostnames: []string{id + ".example.com"}, Type: config.TypeStatic, Static: &config.Static{Root: root}}
}

func docProxy(id, target string) config.Site {
	return config.Site{ID: id, Name: id, Enabled: true, Hostnames: []string{id + ".example.com"}, Type: config.TypeProxy, Proxy: &config.Proxy{Target: target}}
}

func TestDoctorRunIsARead(t *testing.T) {
	if policies[ipc.MethodDoctorRun].kind != kindRead {
		t.Fatal("doctor.run must be a read (S-76)")
	}
	if _, _, err := ipc.DecodeRequest([]byte(`{"id":1,"method":"doctor.run","params":{"check":"fs.acl"}}`)); err == nil {
		t.Fatal("doctor.run accepted a parameter")
	}
	if _, _, err := ipc.DecodeRequest([]byte(`{"id":1,"method":"doctor.run"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorWorkers(t *testing.T) {
	e := docEnv(t, config.Default())
	for _, r := range checkWorkers(t.Context(), e) {
		want(t, r, ipc.DoctorOK, ipc.ReasonOK, "")
	}
	e.st.Workers[0] = ipc.WorkerStatus{Role: ipc.RoleWeb, State: StateDown, LastErrorDetail: "listen tcp: bind: in use"}
	r := checkWorkers(t.Context(), e)[0]
	want(t, r, ipc.DoctorProblem, ipc.ReasonNotRunning, "")
	if r.Params["detail"] != "listen tcp: bind: in use" {
		t.Fatalf("detail not quoted: %+v", r.Params)
	}
	// a stopped tunnel launcher is fine while offline
	e = docEnv(t, config.Default())
	e.rec.Config.Tunnel.Offline = true
	e.st.Workers[1].State = StateStopped
	want(t, checkWorkers(t.Context(), e)[1], ipc.DoctorOK, ipc.ReasonOK, "")
	// restarts in the last hour
	e = docEnv(t, config.Default())
	for i := range doctorRestartsPerHour + 1 {
		e.s.web.restartTimes = append(e.s.web.restartTimes, time.Now().Add(-time.Duration(i)*time.Minute))
	}
	e.s.web.restartTimes = append(e.s.web.restartTimes, time.Now().Add(-2*time.Hour))
	r = checkWorkers(t.Context(), e)[0]
	want(t, r, ipc.DoctorProblem, ipc.ReasonRestarts, "")
	if r.Params["restarts"] != strconv.Itoa(doctorRestartsPerHour+1) {
		t.Fatalf("restarts %+v", r.Params)
	}
}

func TestDoctorFolderACL(t *testing.T) {
	e := docEnv(t, config.Default())
	want(t, one(t, checkFolderACLs, e), ipc.DoctorOK, ipc.ReasonOK, "")
	e.probes.Folder = func(f Folder) error {
		if f.Path == e.s.opts.Paths.Secrets() {
			return errors.New("an unexpected writer")
		}
		return nil
	}
	r := one(t, checkFolderACLs, e)
	want(t, r, ipc.DoctorProblem, ipc.ReasonDiffers, ipc.FixRepair)
	if r.Params["folder"] != e.s.opts.Paths.Secrets() {
		t.Fatalf("folder %+v", r.Params)
	}
	// the production reader: a missing folder, and one any user may write
	me, err := winsec.CurrentCaller()
	if err != nil {
		t.Fatal(err)
	}
	id := soleIdentity(me.SID)
	dir := filepath.Join(t.TempDir(), "open")
	if err := winsec.CreateFolderSDDL(dir, "D:P(A;OICI;FA;;;"+me.SID+")(A;OICI;FA;;;WD)"); err != nil {
		t.Fatal(err)
	}
	if err := checkFolder(Folder{Path: dir, Owner: winsec.SIDAdministrators, Writers: []string{me.SID}}, id); err == nil {
		t.Fatal("a folder anyone may write passed")
	}
	if err := checkFolder(Folder{Path: filepath.Join(dir, "gone")}, id); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing folder: %v", err)
	}
	e.probes.Folder = func(f Folder) error { return checkFolder(Folder{Path: filepath.Join(dir, "gone")}, id) }
	want(t, one(t, checkFolderACLs, e), ipc.DoctorProblem, ipc.ReasonMissing, ipc.FixRepair)
}

func TestDoctorBinaries(t *testing.T) {
	e := docEnv(t, config.Default())
	want(t, one(t, checkBinaries, e), ipc.DoctorOK, ipc.ReasonOK, "")
	e.probes.Program = func() (string, string) { return ipc.ReasonChanged, tunnel.ExeName }
	r := one(t, checkBinaries, e)
	want(t, r, ipc.DoctorProblem, ipc.ReasonChanged, ipc.FixRepair)
	if r.Params["file"] != tunnel.ExeName {
		t.Fatalf("file %+v", r.Params)
	}
	e = docEnv(t, config.Default())
	e.st.Tunnel.RepairNeeded = true
	want(t, one(t, checkBinaries, e), ipc.DoctorProblem, ipc.ReasonChanged, ipc.FixRepair)
	// the production reader on a test binary: not an installed program
	if reason, _ := checkInstalledFiles(); reason == "" {
		t.Fatal("the test binary passed as an installed soireehost.exe")
	}
}

func TestDoctorBlockRules(t *testing.T) {
	dir := `C:\Program Files\SoireeHost`
	self := func(rest string) string {
		return "v2.33|" + rest + "|Name=" + FirewallRuleSelf + "|"
	}
	cf := goodRules(dir)[1]
	tests := []struct {
		name   string
		rules  []FirewallRule
		reason string
	}{
		{"as setup adds them", goodRules(dir), ""},
		{"env in path, all profiles", []FirewallRule{rule(t, self(`Action=Block|Active=TRUE|Dir=In|Profile=Domain|Profile=Private|Profile=Public|App=%ProgramFiles%\SoireeHost\soireehost.exe`)), cf}, ""},
		{"missing", []FirewallRule{cf}, ipc.ReasonMissing},
		{"disabled", []FirewallRule{rule(t, self(`Action=Block|Active=FALSE|Dir=In|App=`+dir+`\soireehost.exe`)), cf}, ipc.ReasonDiffers},
		{"allow", []FirewallRule{rule(t, self(`Action=Allow|Active=TRUE|Dir=In|App=`+dir+`\soireehost.exe`)), cf}, ipc.ReasonDiffers},
		{"outbound", []FirewallRule{rule(t, self(`Action=Block|Active=TRUE|Dir=Out|App=`+dir+`\soireehost.exe`)), cf}, ipc.ReasonDiffers},
		{"narrowed to a port", []FirewallRule{rule(t, self(`Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=80|App=`+dir+`\soireehost.exe`)), cf}, ipc.ReasonDiffers},
		{"one profile", []FirewallRule{rule(t, self(`Action=Block|Active=TRUE|Dir=In|Profile=Public|App=`+dir+`\soireehost.exe`)), cf}, ipc.ReasonDiffers},
		{"other program", []FirewallRule{rule(t, self(`Action=Block|Active=TRUE|Dir=In|App=C:\Other\soireehost.exe`)), cf}, ipc.ReasonDiffers},
		{"a second, wrong copy", append(goodRules(dir), rule(t, self(`Action=Block|Active=FALSE|Dir=In|App=`+dir+`\soireehost.exe`))), ipc.ReasonDiffers},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := docEnv(t, config.Default())
			e.probes.ProgramDir = func() (string, error) { return dir, nil }
			e.probes.FirewallRules = func() ([]FirewallRule, error) { return tc.rules, nil }
			r := one(t, checkBlockRules, e)
			if tc.reason == "" {
				want(t, r, ipc.DoctorOK, ipc.ReasonOK, "")
				return
			}
			want(t, r, ipc.DoctorProblem, tc.reason, ipc.FixRepair)
		})
	}
	e := docEnv(t, config.Default())
	e.probes.FirewallRules = func() ([]FirewallRule, error) { return nil, os.ErrPermission }
	want(t, one(t, checkBlockRules, e), ipc.DoctorUnknown, ipc.ReasonUnreadable, "")
	// rules that Windows does not apply do not count
	e = docEnv(t, config.Default())
	e.probes.FirewallOff = func() (string, error) { return "Public", nil }
	r := one(t, checkBlockRules, e)
	want(t, r, ipc.DoctorProblem, ipc.ReasonFirewallOff, "")
	if r.Params["profile"] != "Public" {
		t.Fatalf("%+v", r.Params)
	}
	if _, err := firewallOff(); err != nil {
		t.Logf("firewall profiles unreadable here: %v", err)
	}
	for _, bad := range []string{"", "Action=Block", "v2.33|Action", "v2.33|=x", "v1.0|Action=Block", strings.Repeat("v2.33|A=b", 2000)} {
		if _, ok := ParseFirewallRule(bad); ok {
			t.Errorf("parsed %.40q", bad)
		}
	}
	// the production reader works without administrator rights (or says
	// it cannot); it never starts a process
	if _, err := readFirewallRules(); err != nil && !errors.Is(err, os.ErrPermission) {
		t.Logf("firewall rules unreadable here: %v", err)
	}
}

func TestDoctorTunnel(t *testing.T) {
	cfg := config.Default()
	cfg.Sites = []config.Site{docProxy("app", "127.0.0.1:3000")}
	e := docEnv(t, cfg)
	want(t, one(t, checkTunnelState, e), ipc.DoctorOK, ipc.ReasonOK, "")
	e.st.Tunnel.TokenSet = false
	want(t, one(t, checkTunnelState, e), ipc.DoctorProblem, ipc.ReasonNoToken, ipc.FixOpenToken)
	e.st.Tunnel.TokenSet = true
	e.st.Tunnel.Tunnels = []ipc.TunnelView{{Kind: ipc.TunnelKindToken, State: ipc.TunnelReconnecting, Since: time.Now().Add(-time.Minute)}}
	want(t, one(t, checkTunnelState, e), ipc.DoctorOK, ipc.ReasonOK, "")
	e.st.Tunnel.Tunnels[0].Since = time.Now().Add(-doctorTunnelGrace - time.Minute)
	want(t, one(t, checkTunnelState, e), ipc.DoctorProblem, ipc.ReasonDown, "")
	e.rec.Config.Tunnel.Offline = true
	want(t, one(t, checkTunnelState, e), ipc.DoctorOK, ipc.ReasonOK, "")
	want(t, one(t, checkOffline, e), ipc.DoctorNote, ipc.ReasonOffline, ipc.FixGoOnline)
	e.rec.Config.Tunnel.Offline = false
	want(t, one(t, checkOffline, e), ipc.DoctorOK, ipc.ReasonOK, "")
}

func TestDoctorSiteHealth(t *testing.T) {
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	closed := freePort(t)
	cfg := config.Default()
	off := docProxy("off", "127.0.0.1:1")
	off.Enabled = false
	cfg.Sites = []config.Site{
		docProxy("up", l.Addr().String()),
		docProxy("down", fmt.Sprintf("127.0.0.1:%d", closed)),
		docProxy("lan", "192.168.1.20:8080"),
		docStatic("gone", filepath.Join(t.TempDir(), "missing")),
		docStatic("here", t.TempDir()),
		off,
	}
	e := docEnv(t, cfg)
	var dialled []string
	e.probes.Dial = func(ctx context.Context, addr string) error {
		dialled = append(dialled, addr)
		return dialLoopback(ctx, addr)
	}
	r := checkSiteHealth(t.Context(), e)
	if len(r) != 5 {
		t.Fatalf("results %+v", r)
	}
	want(t, r[0], ipc.DoctorOK, ipc.ReasonOK, "")
	want(t, r[1], ipc.DoctorProblem, ipc.ReasonPortClosed, ipc.FixOpenSite)
	if r[1].Params["port"] != strconv.Itoa(closed) || r[1].Fix.SiteID != "down" {
		t.Fatalf("closed port %+v", r[1])
	}
	want(t, r[2], ipc.DoctorUnknown, ipc.ReasonLANTarget, "")
	want(t, r[3], ipc.DoctorProblem, ipc.ReasonMissing, ipc.FixOpenSite)
	want(t, r[4], ipc.DoctorOK, ipc.ReasonOK, "")
	// S-76: only loopback is ever dialled
	for _, a := range dialled {
		host, _, _ := net.SplitHostPort(a)
		if host != "127.0.0.1" {
			t.Fatalf("dialled %s", a)
		}
	}
	want(t, one(t, checkSiteHealth, docEnv(t, config.Default())), ipc.DoctorOK, ipc.ReasonOK, "")
}

func TestDoctorExposureWorkerDown(t *testing.T) {
	cfg := config.Default()
	cfg.Sites = []config.Site{docStatic("blog", t.TempDir())}
	want(t, one(t, checkExposure, docEnv(t, cfg)), ipc.DoctorUnknown, ipc.ReasonUnavailable, "")
	// no time left in the run
	ctx, cancel := context.WithTimeout(t.Context(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	r := checkExposure(ctx, docEnv(t, cfg))
	want(t, r[0], ipc.DoctorUnknown, ipc.ReasonTimeout, "")
}

func TestDoctorWAFAndWeakened(t *testing.T) {
	cfg := config.Default()
	detect, offSite, plain := docProxy("d", "127.0.0.1:3000"), docProxy("o", "127.0.0.1:3001"), docProxy("p", "127.0.0.1:3002")
	detect.Firewall.Mode, offSite.Firewall.Mode = config.FirewallDetect, config.FirewallOff
	cfg.Sites = []config.Site{detect, offSite, plain}
	r := checkWAF(t.Context(), docEnv(t, cfg))
	want(t, r[0], ipc.DoctorNote, ipc.ReasonDetect, ipc.FixTurnOnBlocking)
	want(t, r[1], ipc.DoctorNote, ipc.ReasonOff, ipc.FixTurnOnBlocking)
	want(t, r[2], ipc.DoctorOK, ipc.ReasonOK, "")
	if r[0].Fix.SiteID != "d" {
		t.Fatalf("fix site %+v", r[0].Fix)
	}

	lan := docProxy("lan", "192.168.1.20:8080")
	lan.Proxy.AllowLAN = true
	hdr := docProxy("hdr", "127.0.0.1:3003")
	hdr.RemoveHeaders = []string{"Content-Security-Policy"}
	list := docStatic("list", `C:\Sites\list`)
	list.Static.DirectoryListing = true
	list.AllowWellKnown = true
	cfg.Sites = []config.Site{lan, hdr, list, plain}
	r = checkWeakened(t.Context(), docEnv(t, cfg))
	var reasons []string
	for _, x := range r {
		if x.State != ipc.DoctorNote || x.Fix == nil || x.Fix.ID != ipc.FixOpenSite {
			t.Fatalf("%+v", x)
		}
		reasons = append(reasons, x.Params["site"]+":"+x.Reason)
	}
	if !slices.Equal(reasons, []string{"lan:lan", "hdr:headers", "list:listing", "list:well_known"}) {
		t.Fatalf("reasons %v", reasons)
	}
	want(t, one(t, checkWeakened, docEnv(t, config.Default())), ipc.DoctorOK, ipc.ReasonOK, "")
}

func TestDoctorUpdates(t *testing.T) {
	old := time.Now().Add(-doctorUpdateStale - time.Hour)
	tests := []struct {
		name          string
		st            ipc.UpdateStatus
		off           bool
		state, reason string
		fix           string
	}{
		{"idle", ipc.UpdateStatus{State: ipc.UpdateIdle, LastCheck: time.Now()}, false, ipc.DoctorOK, ipc.ReasonOK, ""},
		{"turned off", ipc.UpdateStatus{State: ipc.UpdateOff}, true, ipc.DoctorNote, ipc.ReasonOff, ipc.FixTurnOnUpdates},
		{"not a release build", ipc.UpdateStatus{State: ipc.UpdateOff}, false, ipc.DoctorOK, ipc.ReasonOK, ""},
		{"failed", ipc.UpdateStatus{State: ipc.UpdateFailed, Problem: "network"}, false, ipc.DoctorProblem, ipc.ReasonFailed, ipc.FixCheckUpdates},
		{"interrupted", ipc.UpdateStatus{State: ipc.UpdateInterrupted}, false, ipc.DoctorProblem, ipc.ReasonInterrupted, ipc.FixRepair},
		{"stale", ipc.UpdateStatus{State: ipc.UpdateIdle, LastCheck: old}, false, ipc.DoctorProblem, ipc.ReasonStale, ipc.FixCheckUpdates},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := docEnv(t, config.Default())
			e.st.Update, e.rec.Config.Updates.Off = tc.st, tc.off
			want(t, one(t, checkUpdates, e), tc.state, tc.reason, tc.fix)
		})
	}
}

func TestDoctorRecordsAndSystem(t *testing.T) {
	e := docEnv(t, config.Default())
	want(t, one(t, checkAuditChain, e), ipc.DoctorOK, ipc.ReasonOK, "")
	e.s.auditRep = audit.Report{Breaks: []audit.Break{{}}}
	want(t, one(t, checkAuditChain, e), ipc.DoctorProblem, ipc.ReasonBroken, "")

	e = docEnv(t, config.Default())
	want(t, one(t, checkConfigValid, e), ipc.DoctorOK, ipc.ReasonOK, "")
	e.st.ConfigNote = "restored"
	want(t, one(t, checkConfigValid, e), ipc.DoctorProblem, ipc.ReasonRestored, ipc.FixOpenBackups)
	e.rec.Config.Listen = "0.0.0.0:80"
	want(t, one(t, checkConfigValid, e), ipc.DoctorProblem, ipc.ReasonInvalid, ipc.FixOpenBackups)
	e.recErr = errors.New("unreadable")
	want(t, one(t, checkConfigValid, e), ipc.DoctorUnknown, ipc.ReasonUnreadable, "")

	e = docEnv(t, config.Default())
	want(t, one(t, checkDisk, e), ipc.DoctorOK, ipc.ReasonOK, "")
	e.probes.FreeBytes = func(string) (uint64, error) { return 200 << 20, nil }
	r := one(t, checkDisk, e)
	want(t, r, ipc.DoctorProblem, ipc.ReasonLow, "")
	if r.Params["free_mb"] != "200" {
		t.Fatalf("free %+v", r.Params)
	}
	e.probes.FreeBytes = func(string) (uint64, error) { return 0, os.ErrPermission }
	want(t, one(t, checkDisk, e), ipc.DoctorUnknown, ipc.ReasonUnreadable, "")
	if free, err := freeBytes(t.TempDir()); err != nil || free == 0 {
		t.Fatalf("free space: %d %v", free, err)
	}
	want(t, one(t, checkOutbound, e), ipc.DoctorOK, ipc.ReasonListed, "")
}

func fwLine(t *testing.T, ts time.Time, site, host, ip string, ruleID int) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"level": "warn", "ts": 1, "logger": "http.handlers.waf", "msg": "firewall event",
		"event": map[string]any{"time": ts, "site": site, "mode": "block", "action": "blocked", "status": 403,
			"paranoia_level": 1, "method": "GET", "host": host, "uri": "/x", "client_ip": ip,
			"rules": []map[string]any{{"id": ruleID, "severity": "critical", "msg": "matched"}}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeDocLog(t *testing.T, dir, name string, lines []string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorOwnTraffic(t *testing.T) {
	cfg := config.Default()
	cfg.Sites = []config.Site{docProxy("app", "127.0.0.1:3000"), docProxy("quiet", "127.0.0.1:3001")}
	e := docEnv(t, cfg)
	t0 := time.Now().Add(-time.Hour).UTC()
	var fw, acc []string
	for i := range 30 {
		ts := t0.Add(time.Duration(i) * time.Second)
		fw = append(fw, fwLine(t, ts, "app", "app.example.com", fmt.Sprintf("198.51.100.%d", i%10), 942100))
		acc = append(acc, accessLine(t, ts, "app.example.com", "/x", "ua", 403))
	}
	// a rule hit by one address only is an attacker, not the site's own traffic
	for i := range 30 {
		fw = append(fw, fwLine(t, t0.Add(time.Duration(i)*time.Second), "quiet", "quiet.example.com", "203.0.113.9", 941100))
	}
	// old events do not count
	fw = append([]string{fwLine(t, time.Now().Add(-48*time.Hour), "quiet", "quiet.example.com", "203.0.113.1", 920100)}, fw...)
	writeDocLog(t, e.s.opts.Paths.WebLogs(), "firewall.log", fw)
	writeDocLog(t, e.s.opts.Paths.WebLogs(), accesslog.LogName, acc)
	r := one(t, checkOwnTraffic, e)
	want(t, r, ipc.DoctorProblem, ipc.ReasonOwnTraffic, ipc.FixOpenActivity)
	if r.Params["rule"] != "942100" || r.Params["blocked"] != "30" || r.Fix.RuleID != 942100 || r.Fix.SiteID != "app" {
		t.Fatalf("%+v %+v", r.Params, r.Fix)
	}
	// with many more requests that went through, the share is too small
	for i := range 200 {
		acc = append(acc, accessLine(t, t0.Add(time.Duration(i)*time.Millisecond), "app.example.com", "/", "ua", 200))
	}
	writeDocLog(t, e.s.opts.Paths.WebLogs(), accesslog.LogName, acc)
	want(t, one(t, checkOwnTraffic, e), ipc.DoctorOK, ipc.ReasonOK, "")
	want(t, one(t, checkOwnTraffic, docEnv(t, cfg)), ipc.DoctorOK, ipc.ReasonOK, "")

	// a site with no address of its own has no requests to compare the
	// blocks with, so Doctor does not call them its own visitors (code review)
	local := cfg
	local.Sites = []config.Site{docProxy("app", "127.0.0.1:3000")}
	local.Sites[0].Hostnames = nil
	e = docEnv(t, local)
	writeDocLog(t, e.s.opts.Paths.WebLogs(), "firewall.log", fw)
	writeDocLog(t, e.s.opts.Paths.WebLogs(), accesslog.LogName, nil)
	want(t, one(t, checkOwnTraffic, e), ipc.DoctorOK, ipc.ReasonOK, "")
}

func TestDoctorBoundsResults(t *testing.T) {
	p := map[string]string{}
	for i := range ipc.MaxDoctorParams + 3 {
		p[fmt.Sprintf("k%02d", i)] = strings.Repeat("é", ipc.MaxDoctorParamLen)
	}
	r := boundCheck(ipc.DoctorCheck{State: "fine", Params: p, Fix: &ipc.DoctorFix{ID: "format_disk", Method: "site.remove"}})
	if r.State != ipc.DoctorUnknown || len(r.Params) != ipc.MaxDoctorParams || r.Fix != nil {
		t.Fatalf("%+v", r)
	}
	for _, v := range r.Params {
		if len(v) > ipc.MaxDoctorParamLen || !strings.HasPrefix(strings.Repeat("é", 200), v) {
			t.Fatalf("param not cut cleanly: %d", len(v))
		}
	}
	r = boundCheck(ipc.DoctorCheck{State: ipc.DoctorNote, Fix: &ipc.DoctorFix{ID: ipc.FixStopServing, Method: ipc.MethodSiteRemove}})
	if r.Fix.Method != ipc.MethodSiteSetEnabled {
		t.Fatalf("fix method taken from the result: %+v", r.Fix)
	}
}

// swapChecks replaces the check list for one test.
func swapChecks(t *testing.T, checks []doctorCheckFn) {
	t.Helper()
	old := doctorChecks
	doctorChecks = checks
	t.Cleanup(func() { doctorChecks = old })
}

// The time limit: a check that hangs is "could not check", and the run
// returns within its limit.
func TestDoctorCheckTimeout(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	swapChecks(t, []doctorCheckFn{
		{id: ipc.CheckDisk, group: ipc.GroupSystem, run: func(ctx context.Context, _ *doctorEnv) []ipc.DoctorCheck {
			select {
			case <-release:
			case <-time.After(time.Minute):
			}
			return okResult()
		}},
		{id: ipc.CheckOutbound, group: ipc.GroupSystem, run: checkOutbound},
	})
	h := start(t)
	began := time.Now()
	res := h.sup.doctorRun(t.Context())
	if took := time.Since(began); took > doctorCheckLimit+time.Second {
		t.Fatalf("run took %v", took)
	}
	if len(res.Checks) != 2 || res.Checks[0].State != ipc.DoctorUnknown || res.Checks[0].Reason != ipc.ReasonTimeout || res.Checks[1].State != ipc.DoctorOK {
		t.Fatalf("%+v", res.Checks)
	}
}

// Two concurrent calls share one run; one caller is limited to one run
// every few seconds; another caller gets its own.
func TestDoctorOneRunAtATime(t *testing.T) {
	var runs atomic.Int32
	gate := make(chan struct{})
	swapChecks(t, []doctorCheckFn{{id: ipc.CheckOutbound, group: ipc.GroupSystem, run: func(context.Context, *doctorEnv) []ipc.DoctorCheck {
		runs.Add(1)
		<-gate
		return okResult()
	}}})
	h := start(t)
	a, b := winsec.Caller{SID: "S-1-5-21-1-2-3-1001"}, winsec.Caller{SID: "S-1-5-21-1-2-3-1002"}
	var wg sync.WaitGroup
	for _, c := range []winsec.Caller{a, b} {
		wg.Go(func() {
			if _, e := h.sup.doctor(t.Context(), c); e != nil {
				t.Error(e)
			}
		})
	}
	for runs.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	close(gate)
	wg.Wait()
	if n := runs.Load(); n != 1 {
		t.Fatalf("%d runs for two concurrent calls", n)
	}
	if _, e := h.sup.doctor(t.Context(), a); e != nil || runs.Load() != 1 {
		t.Fatalf("caller a ran again within the gap: %d %v", runs.Load(), e)
	}
	h.sup.doc.mu.Lock()
	h.sup.doc.now = func() time.Time { return time.Now().Add(doctorCallerGap) }
	h.sup.doc.mu.Unlock()
	if _, e := h.sup.doctor(t.Context(), a); e != nil || runs.Load() != 2 {
		t.Fatalf("caller a after the gap: %d %v", runs.Load(), e)
	}
}

// treeDigest hashes every file under dir.
func treeDigest(t *testing.T, dir string) map[string][32]byte {
	t.Helper()
	out := map[string][32]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p) // #nosec G304 G122 -- the test's own data folder
		if err != nil {
			return err
		}
		out[p] = sha256.Sum256(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func failingProbes() DoctorProbes {
	fail := errors.New("broken on purpose")
	return DoctorProbes{
		Folder:        func(Folder) error { return fail },
		Program:       func() (string, string) { return ipc.ReasonChanged, tunnel.ExeName },
		FirewallRules: func() ([]FirewallRule, error) { return nil, nil },
		FirewallOff:   func() (string, error) { return "Public", nil },
		ProgramDir:    func() (string, error) { return `C:\SH`, nil },
		FreeBytes:     func(string) (uint64, error) { return 1, nil },
		Dial:          func(context.Context, string) error { return fail },
	}
}

// S-76: a run in which every check fails changes nothing: the config
// revision, the audit log, the secrets and every file under the config,
// audit and secrets folders are byte-identical afterwards, and the run goes
// through the control pipe as a read.
func TestDoctorChangesNothing(t *testing.T) {
	// the folder first, so its clean-up runs after the supervisor stopped
	root := testutil.SiteDir(t)
	h := start(t)
	site := docStatic("blog", root)
	site.Firewall.Mode = config.FirewallOff
	if err := h.confirmed(ipc.MethodSitePut, &ipc.SitePutParams{Site: site}, nil); err != nil {
		t.Fatal(err)
	}
	h.sup.opts.DoctorProbes = failingProbes()
	rev := h.sup.store.LastGood()
	before := map[string]map[string][32]byte{}
	for _, d := range []string{h.paths.Config(), h.paths.Audit(), h.paths.Secrets()} {
		before[d] = treeDigest(t, d)
	}
	var res ipc.DoctorResult
	if err := h.call(ipc.MethodDoctorRun, ipc.None{}, &res); err != nil {
		t.Fatal(err)
	}
	problems := 0
	for _, c := range res.Checks {
		if c.State == ipc.DoctorProblem {
			problems++
		}
	}
	if problems < 5 {
		t.Fatalf("expected many problems: %+v", res.Checks)
	}
	cur, err := h.sup.current()
	if err != nil || cur.Revision != rev || h.sup.store.LastGood() != rev {
		t.Fatalf("revision changed: %d -> %d (%v)", rev, cur.Revision, err)
	}
	for d, want := range before {
		got := treeDigest(t, d)
		if len(got) != len(want) {
			t.Fatalf("%s: files changed", d)
		}
		for p, sum := range want {
			if got[p] != sum {
				t.Fatalf("%s changed", p)
			}
		}
	}
}

// S-77: every fix on Doctor's list is an existing control method; none is
// one the policy table does not know; the list holds only the methods owner
// decision 2 names; and each fix, called with its own parameters and no
// token, goes through without a confirmation (it never weakens) and writes
// its audit entry.
func TestDoctorFixesAreExistingNonWeakeningCalls(t *testing.T) {
	allowed := []string{"", ipc.MethodSiteSetEnabled, ipc.MethodSitePut, ipc.MethodUpdateSetCheck, ipc.MethodUpdateCheck, ipc.MethodTunnelOffline}
	for id, m := range ipc.DoctorFixes() {
		if !slices.Contains(allowed, m) {
			t.Errorf("fix %s calls %s, which is not on owner decision 2's list", id, m)
		}
		if _, ok := policies[m]; m != "" && !ok {
			t.Errorf("fix %s calls %s, which is not a control method", id, m)
		}
	}
	h := start(t)
	site := docProxy("app", "127.0.0.1:3000")
	site.Firewall.Mode = config.FirewallDetect
	if err := h.confirmed(ipc.MethodSitePut, &ipc.SitePutParams{Site: site}, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.confirmed(ipc.MethodUpdateSetCheck, &ipc.UpdateSetCheckParams{Check: false}, nil); err != nil && !strings.Contains(err.Error(), "unavailable") {
		t.Fatal(err)
	}
	if err := h.call(ipc.MethodTunnelOffline, ipc.OfflineParams{Offline: true}, nil); err != nil {
		t.Fatal(err)
	}
	blocking := site
	blocking.Firewall.Mode = config.FirewallBlock
	calls := []struct {
		fix    string
		params any
	}{
		{ipc.FixTurnOnBlocking, ipc.SitePutParams{Site: blocking}},
		{ipc.FixStopServing, ipc.SiteEnabledParams{ID: "app", Enabled: false}},
		{ipc.FixGoOnline, ipc.OfflineParams{Offline: false}},
		{ipc.FixTurnOnUpdates, ipc.UpdateSetCheckParams{Check: true}},
	}
	for _, c := range calls {
		var rep ipc.AuditListResult
		if err := h.call(ipc.MethodAuditList, ipc.AuditListParams{Limit: ipc.MaxAuditPage}, &rep); err != nil {
			t.Fatal(err)
		}
		m, _ := ipc.DoctorFixMethod(c.fix)
		err := h.call(m, c.params, nil)
		var e *ipc.Error
		if errors.As(err, &e) && e.Code == ipc.CodeConfirmationRequired {
			t.Fatalf("fix %s needs a confirmation: it weakens (owner decision 3)", c.fix)
		}
		noUpdater := c.fix == ipc.FixTurnOnUpdates && errors.As(err, &e) && e.Code == ipc.CodeUnavailable
		if err != nil && !noUpdater {
			t.Fatalf("fix %s: %v", c.fix, err)
		}
		if err != nil {
			continue // no updater in this test build: nothing changed, nothing to audit
		}
		var after ipc.AuditListResult
		if err := h.call(ipc.MethodAuditList, ipc.AuditListParams{Limit: ipc.MaxAuditPage}, &after); err != nil {
			t.Fatal(err)
		}
		if len(after.Entries) <= len(rep.Entries) {
			t.Fatalf("fix %s wrote no audit entry", c.fix)
		}
	}
}

// S-78: secrets, the tunnel token as stored, pipe names and strangers' text
// planted in the logs never appear in a doctor.run result.
func TestDoctorResultCarriesNoSecrets(t *testing.T) {
	h := start(t)
	site := docProxy("app", "127.0.0.1:3000")
	if err := h.call(ipc.MethodSitePut, ipc.SitePutParams{Site: site}, nil); err != nil {
		t.Fatal(err)
	}
	token := canaryToken(t, 78)
	if err := h.sup.secrets.Set(secrets.TunnelToken, []byte(token)); err != nil {
		t.Fatal(err)
	}
	ua, path := "Mozilla/5.0 STRANGER-UA-"+canary, "/STRANGER-PATH-"+canary
	t0 := time.Now().Add(-time.Hour).UTC()
	var fw, acc []string
	for i := range 40 {
		ts := t0.Add(time.Duration(i) * time.Second)
		acc = append(acc, accessLine(t, ts, "app.example.com", path, ua, 403))
		ev := fwLine(t, ts, "app", "app.example.com", fmt.Sprintf("198.51.100.%d", i), 942100)
		fw = append(fw, strings.Replace(ev, `"/x"`, `"`+path+`"`, 1))
	}
	writeDocLog(t, h.paths.WebLogs(), "firewall.log", fw)
	writeDocLog(t, h.paths.WebLogs(), accesslog.LogName, acc)
	var raw json.RawMessage
	if err := h.call(ipc.MethodDoctorRun, ipc.None{}, &raw); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"prot.own_traffic"`) || !strings.Contains(string(raw), "942100") {
		t.Fatalf("the planted logs were not read: %s", raw)
	}
	for _, needle := range []string{token, canary, "STRANGER", h.sup.opts.Pipes.Control, h.sup.opts.Pipes.Web, h.sup.opts.Pipes.Tunnel, `\\.\pipe`} {
		if strings.Contains(string(raw), needle) {
			t.Fatalf("result carries %q: %s", needle, raw)
		}
	}
}

// site.exposure through the real web worker: a live folder with a planted
// .env is a Problem whose fix is to stop serving it; every check answers,
// in the screen's order, within the run's limit.
func TestDoctorRunFindsPlantedEnv(t *testing.T) {
	root := testutil.SiteDir(t)
	h := start(t)
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("KEY=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.call(ipc.MethodSitePut, ipc.SitePutParams{Site: docStatic("blog", root)}, nil); err != nil {
		t.Fatal(err)
	}
	// a .env the path rules never serve is a Note
	h.sup.opts.DoctorProbes = DoctorProbes{Folder: func(Folder) error { return nil }, Program: func() (string, string) { return "", "" }}
	exposure := func() ipc.DoctorCheck {
		t.Helper()
		h.sup.doc.mu.Lock()
		h.sup.doc.callers = nil // not rate limited between these runs
		h.sup.doc.mu.Unlock()
		var res ipc.DoctorResult
		if err := h.call(ipc.MethodDoctorRun, ipc.None{}, &res); err != nil {
			t.Fatal(err)
		}
		for _, c := range res.Checks {
			if c.ID == ipc.CheckExposure {
				return c
			}
		}
		t.Fatal("no exposure result")
		return ipc.DoctorCheck{}
	}
	want(t, exposure(), ipc.DoctorNote, ipc.ReasonHeld, ipc.FixOpenSite)
	// one that would be served is a Problem, once it is live
	if err := os.WriteFile(filepath.Join(root, "prod.env"), []byte("KEY=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	want(t, exposure(), ipc.DoctorProblem, ipc.ReasonExposed, ipc.FixStopServing)
	h.sup.doc.mu.Lock()
	h.sup.doc.callers = nil
	h.sup.doc.mu.Unlock()
	var res ipc.DoctorResult
	if err := h.call(ipc.MethodDoctorRun, ipc.None{}, &res); err != nil {
		t.Fatal(err)
	}
	t.Logf("doctor.run took %d ms", res.DurationMs)
	if res.DurationMs > doctorRunLimit.Milliseconds() {
		t.Fatalf("run took %d ms", res.DurationMs)
	}
	var ids []string
	for _, c := range res.Checks {
		if !slices.Contains(ids, c.ID) {
			ids = append(ids, c.ID)
		}
		if c.ID == ipc.CheckExposure && c.State != ipc.DoctorOK {
			if c.State != ipc.DoctorProblem || c.Reason != ipc.ReasonExposed || c.Fix == nil || c.Fix.ID != ipc.FixStopServing || c.Fix.SiteID != "blog" || c.Fix.Method != ipc.MethodSiteSetEnabled {
				t.Fatalf("exposure: %+v %+v", c, c.Fix)
			}
		}
	}
	var order []string
	for _, c := range doctorChecks {
		order = append(order, c.id)
	}
	if !slices.Equal(ids, order) {
		t.Fatalf("checks %v, want %v", ids, order)
	}
	for _, c := range res.Checks {
		if c.ID == ipc.CheckExposure && c.Reason == ipc.ReasonExposed {
			return
		}
	}
	t.Fatalf("the planted .env was not found: %+v", res.Checks)
}

// A panic inside a run clears it: later calls run again instead of waiting.
func TestDoctorPanicDoesNotWedge(t *testing.T) {
	swapChecks(t, []doctorCheckFn{{id: ipc.CheckOutbound, group: ipc.GroupSystem, run: checkOutbound}})
	s := &Supervisor{started: time.Now()}
	s.web = newWorkerMgr(s, ipc.RoleWeb, "", "")
	s.tunnel = newWorkerMgr(s, ipc.RoleTunnel, "", "")
	// no store: the snapshot panics in doctorRun itself
	func() {
		defer func() { _ = recover() }()
		_, _ = s.doctor(t.Context(), winsec.Caller{SID: "S-1-5-21-1-2-3-1"})
	}()
	s.doc.mu.Lock()
	running := s.doc.running
	s.doc.mu.Unlock()
	if running != nil {
		t.Fatal("a panicking run was left running")
	}
}

// The largest possible result (MaxSites sites, each with every per-site
// result, names at their longest) fits in one frame, and the checks that
// are not per site are never cut.
func TestDoctorWorstCaseFitsAFrame(t *testing.T) {
	var checks []ipc.DoctorCheck
	name := strings.Repeat("\u00e9", 64)
	for i := range config.MaxSites {
		p := map[string]string{"site": fmt.Sprintf("site-%03d", i), "name": name, "port": "65535", "count": "1000"}
		for range 8 {
			checks = append(checks, ipc.DoctorCheck{ID: ipc.CheckWeakened, Group: ipc.GroupProtection, State: ipc.DoctorNote, Reason: ipc.ReasonWellKnown,
				Params: p, Fix: &ipc.DoctorFix{ID: ipc.FixOpenSite, SiteID: p["site"]}})
		}
	}
	if len(checks)+len(doctorChecks) > ipc.MaxDoctorChecks {
		t.Fatalf("cap %d below the worst case %d", ipc.MaxDoctorChecks, len(checks)+len(doctorChecks))
	}
	b, err := json.Marshal(ipc.Response{ID: 1, Result: mustJSON(t, ipc.DoctorResult{Checks: checks})})
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > ipc.MaxFrame {
		t.Fatalf("worst-case result is %d bytes, over the %d-byte frame", len(b), ipc.MaxFrame)
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
