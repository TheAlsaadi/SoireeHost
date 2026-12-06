package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/TheAlsaadi/SoireeHost/internal/audit"
	"github.com/TheAlsaadi/SoireeHost/internal/config"
	"github.com/TheAlsaadi/SoireeHost/internal/fsutil"
	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// The MCP pipe (ADR-0011 section 2, S-37). It exists only while MCP is on:
// turning MCP on opens it under a new random name, turning it off closes it
// and every connection on it, and removes its pipe-name file. On it the
// supervisor serves mcpPolicies and nothing else.

// MCPStateFile records whether MCP is on. Setup removes it at every install
// and repair, so MCP is off after each (S-37).
func (p Paths) MCPStateFile() string { return filepath.Join(p.Config(), MCPStateName) }

// MCPStateName is the MCP state file's name in the config folder.
const MCPStateName = "mcp.json"

type mcpState struct {
	On bool `json:"on"`
}

// mcpOnSentence is what turning MCP on weakens (S-32).
const mcpOnSentence = "An AI app on this PC will be able to read your site names, settings, status, Doctor's results and summaries of the logs, and the AI app's company will see them. " +
	"It can stop sites, stop quick shares and take everything offline on its own; anything that exposes more waits for your approval here."

// mcpHost runs the MCP pipe.
type mcpHost struct {
	// mu serialises turning the pipe on and off. Calls on the pipe never
	// take it: stopping waits for them to end.
	mu     sync.Mutex
	on     atomic.Bool
	parent context.Context // the supervisor's run context; nil before Run
	cancel context.CancelFunc
	done   chan struct{}
	asks   *approvals
}

func readMCPState(path string) bool {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed path under the protected config folder
	if err != nil {
		return false
	}
	var st mcpState
	// anything but a clean {"on":true} leaves MCP off
	return json.Unmarshal(b, &st) == nil && st.On
}

func (s *Supervisor) writeMCPState(on bool) error {
	b, err := json.Marshal(mcpState{On: on})
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(s.opts.Paths.MCPStateFile(), b)
}

// mcpOn reports whether MCP is on.
func (s *Supervisor) mcpOn() bool {
	return s.mcp.on.Load()
}

// mcpRun starts the MCP pipe if MCP is on, and returns a function that
// stops it, for Run.
func (s *Supervisor) mcpRun(ctx context.Context) (stop func()) {
	s.mcp.mu.Lock()
	s.mcp.parent = ctx
	if s.mcp.on.Load() {
		if err := s.mcpStartLocked(); err != nil {
			// MCP stays off rather than half on; the panel shows it off
			s.mcp.on.Store(false)
			_ = s.record(audit.System, audit.MCPSet, map[string]string{"on": "false", "outcome": "pipe_failed"})
		}
	}
	s.mcp.mu.Unlock()
	return func() {
		s.mcp.mu.Lock()
		defer s.mcp.mu.Unlock()
		s.mcpStopLocked()
		s.mcp.parent = nil
	}
}

func (s *Supervisor) mcpPipeFile() string {
	return ipc.PipeFilePath(s.opts.Paths.Root, ipc.MCPPipeFile)
}

// mcpStartLocked opens the pipe under a new name, publishes the name and
// serves it. Called with mcp.mu held.
func (s *Supervisor) mcpStartLocked() error {
	if s.mcp.parent == nil || s.mcp.cancel != nil {
		return nil
	}
	name, err := ipc.NewPipeName(ipc.MCPPipePrefix)
	if err != nil {
		return err
	}
	// the same descriptor as the control pipe (S-30)
	ln, err := ipc.Listen(name, s.controlSDDL())
	if err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(s.mcpPipeFile(), []byte(name)); err != nil {
		_ = ln.Close()
		return fmt.Errorf("publishing the MCP pipe name (run Repair if its folder is missing): %w", err)
	}
	ctx, cancel := context.WithCancel(s.mcp.parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = ipc.ServeControl(ctx, ln, s.authorize, s.handleMCP)
	}()
	s.mcp.cancel, s.mcp.done = cancel, done
	return nil
}

// mcpStopLocked closes the pipe and every connection on it, and removes
// the pipe-name file. Called with mcp.mu held.
func (s *Supervisor) mcpStopLocked() {
	if s.mcp.cancel != nil {
		s.mcp.cancel()
		<-s.mcp.done
		s.mcp.cancel, s.mcp.done = nil, nil
	}
	if err := os.Remove(s.mcpPipeFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		// a name left behind points at a pipe that no longer exists
		_ = fsutil.WriteAtomic(s.mcpPipeFile(), nil)
	}
}

// mcpGet answers mcp.get.
func (s *Supervisor) mcpGet() ipc.MCPGetResult {
	return ipc.MCPGetResult{On: s.mcpOn(), Pending: len(s.mcp.asks.pending())}
}

// mcpSet turns MCP on (a weakening change, S-32, S-37) or off.
func (s *Supervisor) mcpSet(c winsec.Caller, p *ipc.MCPSetParams) (any, *ipc.Error) {
	s.mcp.mu.Lock()
	defer s.mcp.mu.Unlock()
	if p.On == s.mcp.on.Load() {
		return s.mcpGet(), nil
	}
	detail := map[string]string{"on": fmt.Sprint(p.On)}
	if p.On {
		var w weakenings
		w.add("mcp_on", mcpOnSentence)
		q := *p
		q.Confirmation = ""
		if e := w.check(s.conf, confirmRequest{sid: c.SID, method: ipc.MethodMCPSet, params: q, token: p.Confirmation}, detail); e != nil {
			return nil, e
		}
	}
	if !p.On {
		// off takes effect even if the setting cannot be saved: calls are
		// refused and the pipe closes first
		s.mcp.on.Store(false)
		s.mcpStopLocked()
		s.mcp.asks.clear()
	}
	if err := s.writeMCPState(p.On); err != nil {
		if p.On {
			return nil, ipc.Errorf(ipc.CodeInternal, "The MCP setting could not be saved, so MCP stays off.")
		}
		// a missing state file reads as off: never leave {"on":true} behind
		// for the next start (S-37)
		if rerr := os.Remove(s.opts.Paths.MCPStateFile()); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			_ = s.record(actorOf(c.SID), audit.MCPSet, map[string]string{"on": "false", "outcome": "not_saved"})
			return nil, ipc.Errorf(ipc.CodeInternal, "MCP is off now, but the setting could not be saved, so it may come back on when the service restarts. Run Repair from the Doctor page.")
		}
	}
	if p.On {
		if err := s.mcpStartLocked(); err != nil {
			_ = s.writeMCPState(false)
			return nil, ipc.Errorf(ipc.CodeUnavailable, "The MCP pipe could not be opened. Run Repair from the Doctor page, then try again.")
		}
	}
	s.mcp.on.Store(p.On)
	if err := s.record(actorOf(c.SID), audit.MCPSet, detail); err != nil && p.On {
		// turning MCP on stands only with its audit entry (S-32)
		s.mcpStopLocked()
		_ = s.writeMCPState(false)
		s.mcp.on.Store(false)
		return nil, errNotAudited
	}
	return s.mcpGet(), nil
}

// mcpHandler is one MCP-pipe method.
type mcpHandler func(s *Supervisor, ctx context.Context, c winsec.Caller, params any) (any, *ipc.Error)

// mcpPolicies is the MCP pipe's allow-list (S-37, S-38). A method missing
// here is refused and audited, whatever the mcp role asks; no entry takes
// a confirmation token, a secret or a path.
var mcpPolicies map[string]mcpHandler

// The table is filled in init because its handlers refer back to it
// (approval.decide runs a control method; the MCP switch starts the pipe).
func init() {
	mcpPolicies = map[string]mcpHandler{
		ipc.MethodMCPStatus: func(s *Supervisor, _ context.Context, _ winsec.Caller, _ any) (any, *ipc.Error) {
			return s.mcpStatus(), nil
		},
		ipc.MethodMCPSite: mcpWith(func(s *Supervisor, ctx context.Context, c winsec.Caller, p *ipc.MCPSiteParams) (any, *ipc.Error) {
			return s.mcpSite(ctx, c, p.ID)
		}),
		ipc.MethodMCPDoctor: func(s *Supervisor, ctx context.Context, c winsec.Caller, _ any) (any, *ipc.Error) {
			checks, e := s.mcpDoctor(ctx, c)
			if e != nil {
				return nil, e
			}
			return ipc.MCPDoctorResult{Checks: checks}, nil
		},
		ipc.MethodMCPFirewall: mcpWith(func(s *Supervisor, _ context.Context, _ winsec.Caller, p *ipc.MCPSummaryParams) (any, *ipc.Error) {
			return s.mcpFirewall(p)
		}),
		ipc.MethodMCPRequests: mcpWith(func(s *Supervisor, _ context.Context, _ winsec.Caller, p *ipc.MCPSummaryParams) (any, *ipc.Error) {
			return s.mcpRequests(p)
		}),
		ipc.MethodMCPHistory: func(s *Supervisor, _ context.Context, _ winsec.Caller, _ any) (any, *ipc.Error) {
			return s.mcpHistory()
		},
		ipc.MethodMCPAudit: mcpWith(func(s *Supervisor, _ context.Context, _ winsec.Caller, p *ipc.MCPAuditParams) (any, *ipc.Error) {
			return s.mcpAudit(p)
		}),
		ipc.MethodMCPSecrets: func(s *Supervisor, ctx context.Context, c winsec.Caller, _ any) (any, *ipc.Error) {
			return policies[ipc.MethodSecretStatus].handle(s, ctx, c, &ipc.None{})
		},
		ipc.MethodMCPSiteStop: mcpWith(func(s *Supervisor, _ context.Context, c winsec.Caller, p *ipc.MCPSiteIDParams) (any, *ipc.Error) {
			return s.mcpReduce(c, ipc.MethodMCPSiteStop, p.SiteID, func() (any, *ipc.Error) {
				return s.siteSetEnabled(c, &ipc.SiteEnabledParams{ID: p.SiteID, Enabled: false})
			})
		}),
		ipc.MethodMCPShareStop: mcpWith(func(s *Supervisor, _ context.Context, c winsec.Caller, p *ipc.MCPSiteIDParams) (any, *ipc.Error) {
			return s.mcpReduce(c, ipc.MethodMCPShareStop, p.SiteID, func() (any, *ipc.Error) {
				return s.quickShareStop(c, p.SiteID)
			})
		}),
		ipc.MethodMCPOffline: func(s *Supervisor, _ context.Context, c winsec.Caller, _ any) (any, *ipc.Error) {
			return s.mcpReduce(c, ipc.MethodMCPOffline, "", func() (any, *ipc.Error) {
				return s.setOffline(c, true)
			})
		},
		ipc.MethodApprovalAsk: mcpWith(func(s *Supervisor, _ context.Context, c winsec.Caller, p *ipc.ApprovalRequestParams) (any, *ipc.Error) {
			return s.approvalRequest(c, p)
		}),
		ipc.MethodApprovalState: mcpWith(func(s *Supervisor, _ context.Context, _ winsec.Caller, p *ipc.ApprovalIDParams) (any, *ipc.Error) {
			st, ok := s.mcp.asks.state(p.ID)
			if !ok {
				return nil, ipc.Errorf(ipc.CodeNotFound, "There is no such request. Requests are kept for an hour after they end.")
			}
			return ipc.ApprovalStatusResult{ID: p.ID, State: st}, nil
		}),
	}
}

func mcpWith[T any](f func(s *Supervisor, ctx context.Context, c winsec.Caller, p *T) (any, *ipc.Error)) mcpHandler {
	return func(s *Supervisor, ctx context.Context, c winsec.Caller, params any) (any, *ipc.Error) {
		p, perr := paramsAs[T](params)
		if perr != nil {
			return nil, perr
		}
		return f(s, ctx, c, p)
	}
}

// handleMCP serves one call on the MCP pipe: the allow-list first, then
// whether MCP is still on, then the caller (S-30, S-37).
func (s *Supervisor) handleMCP(ctx context.Context, c winsec.Caller, method string, params any) (any, *ipc.Error) {
	h, ok := mcpPolicies[method]
	if !ok {
		_ = s.record(actorOf(c.SID), audit.MCPRefused, map[string]string{"origin": "mcp", "method": method, "outcome": "not_allowed"})
		return nil, ipc.Errorf(ipc.CodeForbidden, "An AI app may not make this call. Use SoiréeHost's control panel.")
	}
	if !s.mcpOn() {
		_ = s.record(actorOf(c.SID), audit.MCPRefused, map[string]string{"origin": "mcp", "method": method, "outcome": "mcp_off"})
		return nil, ipc.Errorf(ipc.CodeForbidden, "MCP is turned off in SoiréeHost's Settings.")
	}
	if !s.authorize(c) {
		_ = s.record(actorOf(c.SID), audit.MCPRefused, map[string]string{"origin": "mcp", "method": method, "outcome": "not_admitted"})
		return nil, ipc.Errorf(ipc.CodeForbidden, "This account may not control SoiréeHost.")
	}
	return h(s, ctx, c, params)
}

// mcpReduce runs one exposure-lowering call and audits it with the origin
// mcp (ADR-0011 section 6). The call itself writes its own entry too.
func (s *Supervisor) mcpReduce(c winsec.Caller, method, site string, run func() (any, *ipc.Error)) (any, *ipc.Error) {
	if method != ipc.MethodMCPOffline && !config.ValidSiteID(site) {
		// the AI's text never reaches the audit log unchecked
		_ = s.record(actorOf(c.SID), audit.MCPRefused, map[string]string{"origin": "mcp", "method": method, "outcome": "invalid_site"})
		return nil, ipc.Errorf(ipc.CodeInvalid, "That is not a valid site id. get_status lists them.")
	}
	before, _ := s.current()
	res, e := run()
	detail := map[string]string{"origin": "mcp", "method": method, "outcome": "ok"}
	if site != "" {
		detail["site"] = site
	}
	if e != nil {
		detail["outcome"] = e.Code
	}
	_ = s.record(actorOf(c.SID), audit.MCPCall, detail)
	if e != nil {
		return nil, e
	}
	out := ipc.MCPDone{}
	if r, ok := res.(ipc.ConfigResult); ok {
		out.Revision = r.Revision
	} else if cur, err := s.current(); err == nil {
		out.Revision = cur.Revision
	}
	out.Changed = out.Revision != before.Revision
	return out, nil
}
