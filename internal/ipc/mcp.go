package ipc

import (
	"encoding/json"
	"maps"
	"slices"
	"time"
)

// The MCP pipe (ADR-0011). The supervisor opens a fourth pipe only while
// MCP is turned on, and serves on it only the methods below: reads that
// return summaries, the calls that reduce exposure, and approval requests.
// Every result is built from fixed fields, so none carries a secret, a
// masked value or a stranger's raw text (S-37 to S-39).
const (
	MCPPipePrefix = "soireehost-mcp-"
	MCPPipeFile   = "mcp.pipe"
)

// Methods served on the MCP pipe only.
const (
	MethodMCPStatus     = "mcp.status"
	MethodMCPSite       = "mcp.site"
	MethodMCPDoctor     = "mcp.doctor"
	MethodMCPFirewall   = "mcp.firewall_summary"
	MethodMCPRequests   = "mcp.requests_summary"
	MethodMCPHistory    = "mcp.history"
	MethodMCPAudit      = "mcp.audit"
	MethodMCPSecrets    = "mcp.secrets"
	MethodMCPSiteStop   = "mcp.site_stop"
	MethodMCPShareStop  = "mcp.share_stop"
	MethodMCPOffline    = "mcp.offline"
	MethodApprovalAsk   = "approval.request"
	MethodApprovalState = "approval.status"
)

// Methods served on the control pipe only, for the control panel.
const (
	// MethodMCPGet reports whether MCP is on and how many approvals wait.
	MethodMCPGet = "mcp.get"
	// MethodMCPSet turns MCP on or off. Turning it on is a weakening change
	// (S-32, S-37).
	MethodMCPSet = "mcp.set"
	// MethodApprovalList lists the approval requests that wait.
	MethodApprovalList = "approval.list"
	// MethodApprovalDecide approves or declines one. It exists only on the
	// control pipe: the MCP role can ask, never decide (ADR-0011 section 5).
	MethodApprovalDecide = "approval.decide"
)

// Approval limits (ADR-0011 section 5).
const (
	MaxPendingApprovals = 5
	ApprovalTTL         = 10 * time.Minute
)

// Approval states.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDeclined = "declined"
	ApprovalExpired  = "expired"
	// ApprovalFailed: the user approved, but the call itself failed (for
	// example the site changed since the request). The AI must ask again.
	ApprovalFailed = "failed"
)

// ApprovableMethods are the expose-or-weaken calls an AI may ask for
// (ADR-0011 section 3). Secrets, settings import and export, updates and
// the MCP switch are not among them and never will be.
var ApprovableMethods = []string{
	MethodSitePut,
	MethodSiteSetEnabled,
	MethodSiteRemove,
	MethodQuickShareStart,
	MethodTunnelOffline,
	MethodConfigRollback,
}

// MCPSummaryWindow bounds how far back a log summary may look.
const MCPSummaryWindow = 7 * 24 * time.Hour

// MCPStatusResult is mcp.status: the state of the service, its workers,
// the tunnels and the sites, from fixed fields only. It leaves out every
// free sentence a worker or cloudflared could have shaped, quick share
// links, and the user's SID.
type MCPStatusResult struct {
	Version   string       `json:"version"`
	State     string       `json:"state"`
	Revision  uint64       `json:"revision"`
	AuditOK   bool         `json:"audit_ok"`
	StartedAt time.Time    `json:"started_at"`
	Restored  bool         `json:"settings_restored"`
	Workers   []MCPWorker  `json:"workers"`
	Tunnel    MCPTunnel    `json:"tunnel"`
	Update    UpdateStatus `json:"update"`
	Sites     []MCPSite    `json:"sites"`
}

// MCPWorker is one worker's state.
type MCPWorker struct {
	Role     string    `json:"role"`
	State    string    `json:"state"`
	Since    time.Time `json:"since"`
	Restarts int       `json:"restarts"`
	HasError bool      `json:"has_error"`
}

// MCPTunnel is the tunnels' state without links or tokens.
type MCPTunnel struct {
	Offline      bool            `json:"offline"`
	TokenSet     bool            `json:"token_set"`
	RepairNeeded bool            `json:"repair_needed"`
	Tunnels      []MCPTunnelView `json:"tunnels"`
}

// MCPTunnelView is one tunnel.
type MCPTunnelView struct {
	Kind        string    `json:"kind"`
	SiteID      string    `json:"site_id,omitempty"`
	State       string    `json:"state"`
	Connections int       `json:"connections"`
	Temporary   bool      `json:"temporary"`
	Since       time.Time `json:"since,omitzero"`
}

// MCPSite is one site as the user set it up. Names, hostnames and targets
// are the user's own settings, not strangers' text (ADR-0011 section 4).
type MCPSite struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	Enabled        bool     `json:"enabled"`
	Hostnames      []string `json:"hostnames"`
	QuickShare     bool     `json:"quick_share"`
	FirewallMode   string   `json:"firewall_mode"`
	ParanoiaLevel  int      `json:"paranoia_level"`
	ProxyTarget    string   `json:"proxy_target,omitempty"`
	AllowLAN       bool     `json:"allow_lan,omitempty"`
	StaticRoot     string   `json:"static_root,omitempty"`
	Listing        bool     `json:"directory_listing,omitempty"`
	WellKnown      bool     `json:"allow_well_known,omitempty"`
	RemovedHeaders []string `json:"removed_headers,omitempty"`
	MaxBodyBytes   int64    `json:"max_body_bytes"`
	RatePerMinute  int      `json:"rate_limit_per_minute"`
}

// MCPSiteParams names a site.
type MCPSiteParams struct {
	ID string `json:"id"`
}

// MCPSiteResult is mcp.site: one site's settings and its Doctor results.
type MCPSiteResult struct {
	Site   MCPSite       `json:"site"`
	Checks []DoctorCheck `json:"checks"`
}

// MCPDoctorResult is mcp.doctor: Doctor's checks with closed-set reasons and
// only the parameters in MCPDoctorParamKeys.
type MCPDoctorResult struct {
	Checks []DoctorCheck `json:"checks"`
}

// MCPDoctorParamKeys are the Doctor result parameters that may reach an AI:
// site ids and the names the user gave them, ports, counts and closed-set
// codes. File, folder and profile names are left out.
var MCPDoctorParamKeys = []string{"site", "name", "port", "rule", "role", "state", "problem", "revision", "breaks", "free_mb"}

// MCPSummaryParams selects one site (all if empty) and how many hours back
// to look (1 to 168; zero means 24).
type MCPSummaryParams struct {
	SiteID string `json:"site_id"`
	Hours  int    `json:"hours"`
}

// MCPFirewallResult is mcp.firewall_summary: counts by site and rule id.
type MCPFirewallResult struct {
	From    time.Time         `json:"from"`
	To      time.Time         `json:"to"`
	Total   int               `json:"total"`
	Rules   []MCPRuleCount    `json:"rules"`
	Actions []MCPCountByLabel `json:"actions"`
	// Partial says the window held more events than one summary reads.
	Partial bool `json:"partial"`
}

// MCPRuleCount is how often one rule matched on one site.
type MCPRuleCount struct {
	SiteID string    `json:"site_id"`
	RuleID int       `json:"rule_id"`
	Count  int       `json:"count"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
}

// MCPCountByLabel is a count under a closed-set label.
type MCPCountByLabel struct {
	SiteID string `json:"site_id"`
	Label  string `json:"label"`
	Count  int    `json:"count"`
}

// MCPRequestsResult is mcp.requests_summary: counts by site and status code.
type MCPRequestsResult struct {
	From     time.Time        `json:"from"`
	To       time.Time        `json:"to"`
	Total    int              `json:"total"`
	Statuses []MCPStatusCount `json:"statuses"`
	// Unmatched counts requests for a host that is no site's.
	Unmatched int  `json:"unmatched"`
	Partial   bool `json:"partial"`
}

// MCPStatusCount is how many requests one site answered with one status.
type MCPStatusCount struct {
	SiteID string    `json:"site_id"`
	Status int       `json:"status"`
	Count  int       `json:"count"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
}

// MCPHistoryResult is mcp.history: the settings revisions without the
// settings themselves or who saved them.
type MCPHistoryResult struct {
	Revisions []MCPRevision `json:"revisions"`
	LastGood  uint64        `json:"last_good"`
}

// MCPRevision is one saved revision.
type MCPRevision struct {
	Revision uint64    `json:"revision"`
	SavedAt  time.Time `json:"saved_at"`
	Summary  string    `json:"summary"`
	Sites    int       `json:"sites"`
}

// MCPAuditParams pages through the audit log.
type MCPAuditParams struct {
	After uint64 `json:"after"`
	Limit int    `json:"limit"`
}

// MCPAuditResult is mcp.audit: entries with only the detail keys in
// MCPAuditDetailKeys, and the chain check.
type MCPAuditResult struct {
	Entries []MCPAuditEntry `json:"entries"`
	ChainOK bool            `json:"chain_ok"`
	Breaks  int             `json:"breaks"`
}

// MCPAuditEntry is one audit entry.
type MCPAuditEntry struct {
	Seq    uint64            `json:"seq"`
	Time   time.Time         `json:"time"`
	System bool              `json:"system"`
	Action string            `json:"action"`
	Detail map[string]string `json:"detail,omitempty"`
}

// MCPAuditDetailKeys are the audit detail keys an AI may read: ids, closed
// sets, numbers and the origin. Folder paths, targets and reasons are left
// out.
var MCPAuditDetailKeys = []string{"site", "type", "enabled", "revision", "to_revision", "new_revision", "weakening", "origin", "method", "outcome", "approval", "decision", "offline", "on", "check", "version", "audit_ok", "role"}

// MCPSiteIDParams names a site for a reducing call.
type MCPSiteIDParams struct {
	SiteID string `json:"site_id"`
}

// MCPDone answers a reducing call.
type MCPDone struct {
	Revision uint64 `json:"revision"`
	Changed  bool   `json:"changed"`
}

// ApprovalRequestParams asks the user to approve one call. Params is the
// call's own params, decoded strictly into its type; a confirmation field
// in them is refused.
type ApprovalRequestParams struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

// ApprovalRequestResult names the stored request.
type ApprovalRequestResult struct {
	ID      string    `json:"id"`
	Expires time.Time `json:"expires"`
}

// ApprovalIDParams names one request.
type ApprovalIDParams struct {
	ID string `json:"id"`
}

// ApprovalStatusResult is one request's state.
type ApprovalStatusResult struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

// Approval is one request as the control panel lists it. Summary is the
// supervisor's own sentence, built from the call's validated fields; the
// sentences of what the call weakens come when the user approves (S-32).
type Approval struct {
	ID          string    `json:"id"`
	Method      string    `json:"method"`
	Summary     string    `json:"summary"`
	RequestedAt time.Time `json:"requested_at"`
	Expires     time.Time `json:"expires"`
}

// ApprovalListResult lists the requests that wait.
type ApprovalListResult struct {
	Pending []Approval `json:"pending"`
}

// ApprovalDecideParams approves or declines a request. Approving runs the
// stored call as the deciding user; a call that weakens protection answers
// confirmation_required, and Confirmation carries the token back, exactly
// as for the same call made from any other screen.
type ApprovalDecideParams struct {
	ID           string `json:"id"`
	Approve      bool   `json:"approve"`
	Confirmation string `json:"confirmation,omitempty"`
}

// ApprovalDecideResult is the outcome; Result is the approved call's own
// result.
type ApprovalDecideResult struct {
	State  string          `json:"state"`
	Result json.RawMessage `json:"result,omitempty"`
}

// MCPGetResult is mcp.get.
type MCPGetResult struct {
	On      bool `json:"on"`
	Pending int  `json:"pending"`
}

// MCPSetParams turns MCP on or off.
type MCPSetParams struct {
	On           bool   `json:"on"`
	Confirmation string `json:"confirmation,omitempty"`
}

// mcpParamTypes are the MCP pipe's methods.
var mcpParamTypes = map[string]func() any{
	MethodMCPStatus:     func() any { return &None{} },
	MethodMCPSite:       func() any { return &MCPSiteParams{} },
	MethodMCPDoctor:     func() any { return &None{} },
	MethodMCPFirewall:   func() any { return &MCPSummaryParams{} },
	MethodMCPRequests:   func() any { return &MCPSummaryParams{} },
	MethodMCPHistory:    func() any { return &None{} },
	MethodMCPAudit:      func() any { return &MCPAuditParams{} },
	MethodMCPSecrets:    func() any { return &None{} },
	MethodMCPSiteStop:   func() any { return &MCPSiteIDParams{} },
	MethodMCPShareStop:  func() any { return &MCPSiteIDParams{} },
	MethodMCPOffline:    func() any { return &None{} },
	MethodApprovalAsk:   func() any { return &ApprovalRequestParams{} },
	MethodApprovalState: func() any { return &ApprovalIDParams{} },
}

// MCPMethods lists the methods the MCP pipe serves.
func MCPMethods() []string { return slices.Sorted(maps.Keys(mcpParamTypes)) }

// DecodeParams decodes one control method's params strictly into its type,
// as DecodeRequest would. approval.request uses it for the call it carries.
func DecodeParams(method string, raw json.RawMessage) (any, error) {
	mk, ok := paramTypes[method]
	if !ok {
		return nil, errUnknownMethod(method)
	}
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	p := mk()
	if err := decodeStrict(raw, p); err != nil {
		return nil, err
	}
	return p, nil
}
