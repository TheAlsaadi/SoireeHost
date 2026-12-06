//go:build e2e

package e2e

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/secrets"
	"github.com/TheAlsaadi/SoireeHost/internal/setup"
	"github.com/TheAlsaadi/SoireeHost/internal/supervisor"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// setMCP turns MCP on or off through the control pipe. Turning it on is a
// weakening change, so it must come back confirmation_required first (S-32,
// S-37).
func setMCP(t *testing.T, c *ipc.Client, on bool) {
	t.Helper()
	p := ipc.MCPSetParams{On: on}
	err := call(t, c, ipc.MethodMCPSet, p, nil)
	if on {
		var e *ipc.Error
		if !errors.As(err, &e) || e.Code != ipc.CodeConfirmationRequired || e.Confirmation == nil {
			t.Fatalf("turning MCP on did not ask for confirmation: %v", err)
		}
		p.Confirmation = e.Confirmation.Token
		err = call(t, c, ipc.MethodMCPSet, p, nil)
	}
	if err != nil {
		t.Fatalf("turning MCP on=%v: %v", on, err)
	}
}

// mcpOffAtEnd turns MCP off when the test ends, pass or fail. Cleanups run
// after t.Context() is cancelled, so it dials with a context of its own.
func mcpOffAtEnd(t *testing.T) {
	t.Helper()
	file := ipc.PipeFilePath(layout(t).DataRoot, ipc.ControlPipeFile)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c, err := ipc.DialControlFile(ctx, file, winsec.ServiceSID(winsec.SupervisorService))
		if err != nil {
			t.Logf("turning MCP off at the end: %v", err)
			return
		}
		defer func() { _ = c.Close() }()
		if err := c.Call(ctx, ipc.MethodMCPSet, ipc.MCPSetParams{On: false}, nil); err != nil {
			t.Logf("turning MCP off at the end: %v", err)
		}
	})
}

// auditEnd is the newest audit entry's sequence number; audit.list pages
// forward from After.
func auditEnd(t *testing.T, c *ipc.Client) uint64 {
	t.Helper()
	var after uint64
	for {
		var al ipc.AuditListResult
		if err := call(t, c, ipc.MethodAuditList, ipc.AuditListParams{After: after, Limit: ipc.MaxAuditPage}, &al); err != nil {
			t.Fatal(err)
		}
		if len(al.Entries) == 0 {
			return after
		}
		after = al.Entries[len(al.Entries)-1].Seq
	}
}

func mcpState(t *testing.T, c *ipc.Client) bool {
	t.Helper()
	var r ipc.MCPGetResult
	if err := call(t, c, ipc.MethodMCPGet, ipc.None{}, &r); err != nil {
		t.Fatal(err)
	}
	return r.On
}

// mcpPipeFile is the MCP pipe-name file; it exists only while MCP is on.
func mcpPipeFile(t *testing.T) string {
	t.Helper()
	return ipc.PipeFilePath(layout(t).DataRoot, ipc.MCPPipeFile)
}

// mcpClient dials the MCP pipe the way the mcp role does: the name from its
// file, and the file's and the pipe's owner checked against the supervisor's
// service SID (DR-1).
func mcpClient(t *testing.T) *ipc.Client {
	t.Helper()
	file, sup := mcpPipeFile(t), string(winsec.SupervisorAccount())
	c := ipc.NewClient(func(ctx context.Context) (net.Conn, error) { return ipc.DialFile(ctx, file, sup) })
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func gone(path string) bool {
	_, err := os.Stat(path)
	return errors.Is(err, os.ErrNotExist)
}

// waitGone waits for the supervisor to remove a file it removes in the
// background of a change.
func waitGone(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !gone(path) {
		if time.Now().After(deadline) {
			t.Fatalf("%s is still there", path)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// S-37, S-38 on the installed services: MCP is off after install, with no
// pipe; turning it on needs a confirmation; the pipe then admits control
// users only and serves only its allow-list, refusing and auditing a secret
// call; turning it off closes it again. The mcp role itself refuses to run
// elevated.
func TestMCPPipeOnInstalledSystem(t *testing.T) {
	waitAllRunning(t)
	c := control(t)
	file := mcpPipeFile(t)
	if mcpState(t, c) {
		t.Fatal("MCP is on after install")
	}
	if !gone(file) {
		t.Fatal("the MCP pipe-name file exists while MCP is off")
	}

	mcpOffAtEnd(t)
	setMCP(t, c, true)
	name := livePipe(t, ipc.MCPPipeFile)
	if !strings.HasPrefix(name, `\\.\pipe\`+ipc.MCPPipePrefix) {
		t.Fatalf("MCP pipe name %q", name)
	}
	m := mcpClient(t)
	var st ipc.MCPStatusResult
	if err := call(t, m, ipc.MethodMCPStatus, ipc.None{}, &st); err != nil || st.State == "" {
		t.Fatalf("mcp.status: %+v, %v", st, err)
	}

	// refused calls: secrets, the switch, deciding approvals and asking for
	// a secret change are not on the MCP pipe's allow-list
	since := auditEnd(t, c)
	refused := []struct {
		method string
		params any
	}{
		{ipc.MethodSecretSet, ipc.SecretSetParams{Name: secrets.TunnelToken, Value: canary}},
		{ipc.MethodSecretRemove, ipc.SecretRemoveParams{Name: secrets.TunnelToken}},
		{ipc.MethodMCPSet, ipc.MCPSetParams{On: false}},
		{ipc.MethodApprovalDecide, ipc.ApprovalDecideParams{ID: "0123456789abcdef", Approve: true}},
		{ipc.MethodConfigExport, ipc.None{}},
		{ipc.MethodApprovalAsk, ipc.ApprovalRequestParams{Method: ipc.MethodSecretSet, Params: []byte(`{}`)}},
	}
	for _, r := range refused {
		err := call(t, m, r.method, r.params, nil)
		if e, ok := errors.AsType[*ipc.Error](err); !ok || e.Code != ipc.CodeForbidden {
			t.Errorf("%s on the MCP pipe: %v", r.method, err)
		}
	}
	var al ipc.AuditListResult
	if err := call(t, c, ipc.MethodAuditList, ipc.AuditListParams{After: since, Limit: ipc.MaxAuditPage}, &al); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range al.Entries {
		if e.Action == "mcp.refused" && e.Detail["origin"] == "mcp" {
			seen[e.Detail["method"]] = true
		}
	}
	for _, meth := range []string{ipc.MethodSecretSet, ipc.MethodSecretRemove, ipc.MethodMCPSet, ipc.MethodApprovalDecide} {
		if !seen[meth] {
			t.Errorf("refused %s not audited as mcp.refused", meth)
		}
	}

	// S-30 on the fourth pipe: another account can neither read its name
	// nor open it
	user := "shmcp" + randHex()[:6]
	pass := "Aa1!" + randHex()[:10]
	if out, err := exec.CommandContext(t.Context(), "net", "user", user, pass, "/add").CombinedOutput(); err != nil { // #nosec G204 -- test user on a throwaway runner
		t.Fatalf("creating test user: %v %s", err, out)
	}
	defer func() { _ = exec.CommandContext(context.Background(), "net", "user", user, "/delete").Run() }() //nolint:gosec // G204: test user on a throwaway runner
	tok := logon(t, user, pass)
	defer func() { _ = tok.Close() }()
	res := asUser(t, tok, func() map[string]error {
		_, err := os.ReadFile(file) // #nosec G304 -- fixed SoiréeHost path
		return map[string]error{"read the MCP pipe-name file": err, "open the MCP pipe": openPipe(name)}
	})
	for what, err := range res {
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Errorf("second user could %s (error: %v)", what, err)
		}
	}

	// the role refuses to run elevated, as on this runner
	cmd := exec.CommandContext(t.Context(), layout(t).Exe(), "mcp") // #nosec G204 -- the installed program
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Errorf("the mcp role ran elevated: %s", out)
	}

	// off: no file, and the old name admits nobody
	setMCP(t, c, false)
	waitGone(t, file)
	if err := openPipe(name); err == nil {
		t.Error("the MCP pipe still accepts connections after MCP was turned off")
	}
}

// serviceNow is a service's state, or ok=false if it does not exist. It
// closes its handles at once: Windows does not finish deleting a service
// while any handle to it is open, and the shared service helper keeps its
// handles until the test ends.
func serviceNow(name string) (state svc.State, ok bool, err error) {
	m, err := mgr.Connect()
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = s.Close() }()
	st, err := s.Query()
	if err != nil {
		return 0, true, err
	}
	return st.State, true, nil
}

// waitServices waits until every SoiréeHost service is running (or, with
// running false, until none exists), holding no handle between checks.
func waitServices(t *testing.T, running bool, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		done := true
		for _, n := range []string{winsec.SupervisorService, winsec.WebService, winsec.TunnelService} {
			st, ok, err := serviceNow(n)
			if running {
				done = done && err == nil && ok && st == svc.Running
			} else {
				done = done && err == nil && !ok
			}
		}
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the services did not reach running=%v within %v", running, within)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// checkSetupTurnsMCPOff is TestMCPSetupTurnsMCPOff (S-37): setup turns MCP
// off at install, repair and uninstall, so a data folder that outlives
// SoiréeHost never brings an open MCP pipe back. It uninstalls and installs
// again, so it runs last in the setup step (setupstop_test.go) and opens no
// service handle that would hold the services' deletion back.
func checkSetupTurnsMCPOff(t *testing.T) {
	if os.Getenv("SOIREEHOST_SETUP_E2E") != "1" {
		t.Skip("set SOIREEHOST_SETUP_E2E=1 to run the setup tests")
	}
	if _, err := os.Stat(ciCopy); err != nil {
		t.Skipf("%s is not here: %v", ciCopy, err)
	}
	setupPrivileges(t)
	waitServices(t, true, 90*time.Second)
	l := layout(t)
	state := supervisor.Paths{Root: l.DataRoot}.MCPStateFile()
	mcpOffAtEnd(t)
	steps := []struct {
		name string
		run  func() setup.Code
	}{
		{"install", func() setup.Code { return runExe(t, ciCopy, "install") }},
		{"repair", func() setup.Code { return runExe(t, l.Exe(), "repair") }},
		{"uninstall", func() setup.Code { return runExe(t, ciCopy, "uninstall") }},
	}
	for _, s := range steps {
		setMCP(t, control(t), true)
		if gone(state) || gone(mcpPipeFile(t)) {
			t.Fatalf("before %s: MCP on, but its state or pipe-name file is missing", s.name)
		}
		if code := s.run(); code != setup.CodeOK {
			t.Fatalf("setup %s exited %d", s.name, code)
		}
		if !gone(state) {
			t.Errorf("after setup %s the MCP state file is still there", s.name)
		}
		if s.name == "uninstall" {
			// the data folder was kept: install again for the steps after this
			waitServices(t, false, 60*time.Second)
			if code := runExe(t, ciCopy, "install"); code != setup.CodeOK {
				t.Fatalf("install after uninstall exited %d", code)
			}
		}
		waitServices(t, true, 90*time.Second)
		if mcpState(t, control(t)) {
			t.Errorf("MCP is on after setup %s", s.name)
		}
		if !gone(mcpPipeFile(t)) {
			t.Errorf("the MCP pipe-name file is there after setup %s", s.name)
		}
	}
}
