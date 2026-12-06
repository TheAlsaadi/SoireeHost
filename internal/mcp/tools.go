package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
)

// kind is what a tool may do (ADR-0011 section 3).
type kind int

const (
	kindRead kind = iota + 1
	kindReduce
	kindAsk
)

// tool is one MCP tool: its schema for the AI app and the supervisor call
// it makes. args decodes the arguments strictly; call makes the call.
type tool struct {
	name, title, description string
	kind                     kind
	schema                   map[string]any
	call                     func(ctx context.Context, b Backend, args json.RawMessage) (any, error)
}

// annotations are hints for the AI app, never a control (the
// specification's own words); the control is the supervisor's allow-list.
func (t tool) annotations() map[string]any {
	return map[string]any{
		"title":           t.title,
		"readOnlyHint":    t.kind == kindRead,
		"destructiveHint": false,
		"idempotentHint":  t.kind != kindAsk,
		"openWorldHint":   false,
	}
}

func object(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

var (
	siteIDProp = map[string]any{"type": "string", "description": "The site's id, as get_status lists it.", "maxLength": 64}
	hoursProp  = map[string]any{"type": "integer", "minimum": 1, "maximum": 168, "description": "How many hours back to count (default 24)."}
	noArgs     = object(map[string]any{})
	siteArgs   = object(map[string]any{"site_id": siteIDProp}, "site_id")
	sumArgs    = object(map[string]any{"site_id": siteIDProp, "hours": hoursProp})
)

// call makes one supervisor call with decoded params and returns its result.
func call[P, R any](method string) func(context.Context, Backend, json.RawMessage) (any, error) {
	return func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
		var p P
		if err := decodeArgs(raw, &p); err != nil {
			return nil, err
		}
		var r R
		if err := b.Call(ctx, method, p, &r); err != nil {
			return nil, err
		}
		return r, nil
	}
}

// errArgs is a tool's arguments that do not fit its schema.
var errArgs = errors.New("arguments do not match the input schema")

const argsText = "The arguments do not match this tool's input schema."

func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	if decodeStrict(raw, v) != nil {
		return errArgs
	}
	return nil
}

// siteArg is the arguments of a tool that names a site.
type siteArg struct {
	SiteID string `json:"site_id"`
}

// ask sends one approval request for method with the params build makes
// from the tool's arguments.
func ask[A any](method string, build func(A) any) func(context.Context, Backend, json.RawMessage) (any, error) {
	return func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
		var a A
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		p, err := json.Marshal(build(a))
		if err != nil {
			return nil, errArgs
		}
		var r ipc.ApprovalRequestResult
		if err := b.Call(ctx, ipc.MethodApprovalAsk, ipc.ApprovalRequestParams{Method: method, Params: p}, &r); err != nil {
			return nil, err
		}
		return askResult{ApprovalRequestResult: r, State: ipc.ApprovalPending,
			Next: "The user must approve this in the SoiréeHost control panel. Check it with approval_status."}, nil
	}
}

type askResult struct {
	ipc.ApprovalRequestResult
	State string `json:"state"`
	Next  string `json:"next"`
}

// tools is the whole tool list. Every name maps to one method on the MCP
// pipe; no tool sets a secret, imports or exports settings, touches
// updates or setup, approves a request, or turns MCP on or off.
var tools = []tool{
	// reads
	{name: "get_status", title: "Status", kind: kindRead, schema: noArgs,
		description: "SoiréeHost's state: version, workers, tunnels, the offline switch, updates, and every site with its main settings.",
		call:        call[ipc.None, ipc.MCPStatusResult](ipc.MethodMCPStatus)},
	{name: "list_sites", title: "List sites", kind: kindRead, schema: noArgs,
		description: "Every site with its type, whether it is served, its hostnames and its firewall mode.",
		call: func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
			r, err := call[ipc.None, ipc.MCPStatusResult](ipc.MethodMCPStatus)(ctx, b, raw)
			if err != nil {
				return nil, err
			}
			return map[string]any{"sites": r.(ipc.MCPStatusResult).Sites}, nil
		}},
	{name: "get_site", title: "Site settings and health", kind: kindRead, schema: siteArgs,
		description: "One site's settings and its Doctor results.",
		call: func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
			var a siteArg
			if err := decodeArgs(raw, &a); err != nil {
				return nil, err
			}
			var r ipc.MCPSiteResult
			err := b.Call(ctx, ipc.MethodMCPSite, ipc.MCPSiteParams{ID: a.SiteID}, &r)
			return r, err
		}},
	{name: "run_doctor", title: "Doctor", kind: kindRead, schema: noArgs,
		description: "Runs every Doctor check. Each result has an id, a state (ok, note, problem, unknown), a reason code and, when there is one, a fix the user can apply in the control panel.",
		call:        call[ipc.None, ipc.MCPDoctorResult](ipc.MethodMCPDoctor)},
	{name: "firewall_summary", title: "Firewall summary", kind: kindRead, schema: sumArgs,
		description: "How often each firewall rule matched, by site and rule id, with first and last times. Counts only, never request text.",
		call:        call[ipc.MCPSummaryParams, ipc.MCPFirewallResult](ipc.MethodMCPFirewall)},
	{name: "request_summary", title: "Request summary", kind: kindRead, schema: sumArgs,
		description: "How many requests each site answered with each status code, with first and last times. Counts only, never request text.",
		call:        call[ipc.MCPSummaryParams, ipc.MCPRequestsResult](ipc.MethodMCPRequests)},
	{name: "settings_history", title: "Settings history", kind: kindRead, schema: noArgs,
		description: "The saved settings revisions: number, time and a short summary.",
		call:        call[ipc.None, ipc.MCPHistoryResult](ipc.MethodMCPHistory)},
	{name: "audit_log", title: "Audit log", kind: kindRead,
		schema: object(map[string]any{
			"after": map[string]any{"type": "integer", "minimum": 0, "description": "Return entries after this sequence number."},
			"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "At most this many entries (default 50)."},
		}),
		description: "The audit log of changes, with whether its hash chain is intact.",
		call:        call[ipc.MCPAuditParams, ipc.MCPAuditResult](ipc.MethodMCPAudit)},
	{name: "secrets_status", title: "Secrets status", kind: kindRead, schema: noArgs,
		description: "Whether each secret (the tunnel token) is set, and when. Never the value.",
		call:        call[ipc.None, ipc.SecretStatusResult](ipc.MethodMCPSecrets)},
	{name: "update_status", title: "Update status", kind: kindRead, schema: noArgs,
		description: "The update check's state and the last check time.",
		call: func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
			r, err := call[ipc.None, ipc.MCPStatusResult](ipc.MethodMCPStatus)(ctx, b, raw)
			if err != nil {
				return nil, err
			}
			return r.(ipc.MCPStatusResult).Update, nil
		}},
	// reduce exposure: allowed directly, audited by the supervisor
	{name: "stop_site", title: "Stop serving a site", kind: kindReduce, schema: siteArgs,
		description: "Stops serving one site. This only lowers exposure, so it needs no approval.",
		call:        call[ipc.MCPSiteIDParams, ipc.MCPDone](ipc.MethodMCPSiteStop)},
	{name: "stop_quick_share", title: "Stop a quick share", kind: kindReduce, schema: siteArgs,
		description: "Stops one site's temporary quick share link.",
		call:        call[ipc.MCPSiteIDParams, ipc.MCPDone](ipc.MethodMCPShareStop)},
	{name: "go_offline", title: "Take everything offline", kind: kindReduce, schema: noArgs,
		description: "Turns on the offline switch: every tunnel stops, so no site is reachable from the internet.",
		call:        call[ipc.None, ipc.MCPDone](ipc.MethodMCPOffline)},
	{name: "rerun_exposure_check", title: "Rerun the exposure check", kind: kindRead, schema: noArgs,
		description: "Checks every live static site's folder again for files that look like secrets.",
		call: func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
			r, err := call[ipc.None, ipc.MCPDoctorResult](ipc.MethodMCPDoctor)(ctx, b, raw)
			if err != nil {
				return nil, err
			}
			d := r.(ipc.MCPDoctorResult)
			d.Checks = slices.DeleteFunc(d.Checks, func(c ipc.DoctorCheck) bool { return c.ID != ipc.CheckExposure })
			return d, nil
		}},
	// expose or weaken: approval requests only
	{name: "request_serve_site", title: "Ask to serve a site again", kind: kindAsk, schema: siteArgs,
		description: "Asks the user to serve a stopped site again. The user decides in the control panel.",
		call:        ask(ipc.MethodSiteSetEnabled, func(a siteArg) any { return ipc.SiteEnabledParams{ID: a.SiteID, Enabled: true} })},
	{name: "request_quick_share", title: "Ask to start a quick share", kind: kindAsk, schema: siteArgs,
		description: "Asks the user to share a site through a temporary link.",
		call:        ask(ipc.MethodQuickShareStart, func(a siteArg) any { return ipc.QuickShareParams{SiteID: a.SiteID} })},
	{name: "request_go_online", title: "Ask to bring everything online", kind: kindAsk, schema: noArgs,
		description: "Asks the user to turn the offline switch off.",
		call:        ask(ipc.MethodTunnelOffline, func(struct{}) any { return ipc.OfflineParams{Offline: false} })},
	{name: "request_remove_site", title: "Ask to remove a site", kind: kindAsk, schema: siteArgs,
		description: "Asks the user to remove a site from SoiréeHost. Its files are not touched.",
		call:        ask(ipc.MethodSiteRemove, func(a siteArg) any { return ipc.SiteIDParams{ID: a.SiteID} })},
	{name: "request_rollback", title: "Ask to roll back the settings", kind: kindAsk,
		schema:      object(map[string]any{"revision": map[string]any{"type": "integer", "minimum": 1, "description": "The revision to go back to, from settings_history."}}, "revision"),
		description: "Asks the user to restore an earlier settings revision.",
		call: ask(ipc.MethodConfigRollback, func(a struct {
			Revision uint64 `json:"revision"`
		}) any {
			return ipc.RollbackParams{Revision: a.Revision}
		})},
	{name: "request_site_change", title: "Ask to add or change a site", kind: kindAsk,
		schema: object(map[string]any{"site": map[string]any{"type": "object",
			"description": "The whole site as get_site's settings would save it: id, name, enabled, hostnames, type (static or proxy), static {root, directory_listing} or proxy {target, allow_lan}, firewall {mode, paranoia_level}, and limits."}}, "site"),
		description: "Asks the user to add a site or change one, including its firewall, headers and limits.",
		call: ask(ipc.MethodSitePut, func(a struct {
			Site json.RawMessage `json:"site"`
		}) any {
			return map[string]json.RawMessage{"site": a.Site}
		})},
	{name: "approval_status", title: "Approval status", kind: kindRead,
		schema:      object(map[string]any{"id": map[string]any{"type": "string", "maxLength": 64}}, "id"),
		description: "Whether the user approved, declined or has not yet decided a request, or it expired.",
		call:        call[ipc.ApprovalIDParams, ipc.ApprovalStatusResult](ipc.MethodApprovalState)},
}

func toolByName(name string) (tool, bool) {
	i := slices.IndexFunc(tools, func(t tool) bool { return t.name == name })
	if i < 0 {
		return tool{}, false
	}
	return tools[i], true
}

func toolList() []map[string]any {
	out := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		out = append(out, map[string]any{
			"name":        t.name,
			"title":       t.title,
			"description": t.description,
			"inputSchema": t.schema,
			"annotations": t.annotations(),
		})
	}
	return out
}

type content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content           []content `json:"content"`
	StructuredContent any       `json:"structuredContent,omitempty"`
	IsError           bool      `json:"isError"`
}

func errorResult(msg string) toolResult {
	return toolResult{Content: []content{{Type: "text", Text: msg}}, IsError: true}
}

// callTool runs one tool under the rate limits. A failure is a tool result
// with isError set, so the AI can read it, as the specification asks.
func (s *Server) callTool(ctx context.Context, t tool, args json.RawMessage) toolResult {
	now := s.opts.Now()
	if !s.calls.allow(now) {
		return errorResult("Too many tool calls this minute. Wait a moment and try again.")
	}
	if t.kind == kindAsk && !s.asks.allow(now) {
		return errorResult("Too many approval requests this hour. Ask the user to look at the control panel.")
	}
	ctx, cancel := context.WithTimeout(ctx, s.opts.CallTimeout)
	defer cancel()
	res, err := t.call(ctx, s.opts.Backend, args)
	if err != nil {
		return errorResult(errorText(err))
	}
	b, err := json.Marshal(res)
	if err != nil {
		return errorResult("Could not encode the result.")
	}
	// structuredContent must be an object; every result type here is one
	return toolResult{Content: []content{{Type: "text", Text: string(b)}}, StructuredContent: json.RawMessage(b)}
}

// errorText is what the AI reads for a failed call: the supervisor's own
// sentence, or a fixed one. Nothing from the pipe layer passes through.
func errorText(err error) string {
	var ie *ipc.Error
	switch {
	case errors.As(err, &ie):
		return ie.Message
	case errors.Is(err, errArgs):
		return argsText
	case errors.Is(err, context.DeadlineExceeded):
		return "SoiréeHost did not answer in time."
	default:
		return "SoiréeHost is not reachable. MCP may be turned off in the control panel's Settings, or the service is not running."
	}
}
