package supervisor

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/secrets"
)

// mcpClass says what an AI can do with one IPC method through MCP
// (ADR-0011 section 3).
type mcpClass int

const (
	// Control-pipe methods.
	// classPanelOnly is served to the control panel only. The AI gets the
	// same facts, if any, through an mcp.* summary instead.
	classPanelOnly mcpClass = iota + 1
	// classApprovable may reach the supervisor from an AI only as an
	// approval request that the user decides in the panel.
	classApprovable
	// classNever is in ADR-0011's "Never" row: secrets, settings import and
	// export, updates, the MCP switch and deciding approvals. Refused on the
	// MCP pipe and in approval requests.
	classNever

	// MCP-pipe methods.
	// classMCPRead returns a summary built from fixed fields (S-39).
	classMCPRead
	// classMCPReduce only lowers exposure and is audited (S-38).
	classMCPReduce
	// classMCPAsk files or reads an approval request.
	classMCPAsk
)

// mcpClasses classifies every IPC method. A method added to ipc without
// a line here fails TestEveryIPCMethodClassified, so nobody can add one
// without deciding what an AI may do with it.
var mcpClasses = map[string]mcpClass{
	ipc.MethodStatus:         classPanelOnly, // mcp.status
	ipc.MethodConfigGet:      classPanelOnly, // mcp.site, mcp.status
	ipc.MethodConfigHistory:  classPanelOnly, // mcp.history
	ipc.MethodAuditList:      classPanelOnly, // mcp.audit
	ipc.MethodFirewallEvents: classPanelOnly, // raw events; mcp.firewall_summary
	ipc.MethodAccessList:     classPanelOnly, // raw requests; mcp.requests_summary
	ipc.MethodDoctorRun:      classPanelOnly, // mcp.doctor
	ipc.MethodQuickShareStop: classPanelOnly, // mcp.share_stop
	ipc.MethodSecretStatus:   classPanelOnly, // mcp.secrets (set or not, and when)
	ipc.MethodMCPGet:         classPanelOnly,
	ipc.MethodApprovalList:   classPanelOnly,
	ipc.MethodUpdateCheck:    classNever,

	ipc.MethodSitePut:         classApprovable,
	ipc.MethodSiteSetEnabled:  classApprovable, // enabled=false: mcp.site_stop
	ipc.MethodSiteRemove:      classApprovable,
	ipc.MethodQuickShareStart: classApprovable,
	ipc.MethodTunnelOffline:   classApprovable, // offline=true: mcp.offline
	ipc.MethodConfigRollback:  classApprovable,

	ipc.MethodSecretSet:      classNever,
	ipc.MethodSecretRemove:   classNever, // EN-28: a secret operation
	ipc.MethodConfigImport:   classNever,
	ipc.MethodConfigExport:   classNever,
	ipc.MethodUpdateSetCheck: classNever,
	ipc.MethodMCPSet:         classNever,
	ipc.MethodApprovalDecide: classNever,

	ipc.MethodMCPStatus:   classMCPRead,
	ipc.MethodMCPSite:     classMCPRead,
	ipc.MethodMCPDoctor:   classMCPRead,
	ipc.MethodMCPFirewall: classMCPRead,
	ipc.MethodMCPRequests: classMCPRead,
	ipc.MethodMCPHistory:  classMCPRead,
	ipc.MethodMCPAudit:    classMCPRead,
	ipc.MethodMCPSecrets:  classMCPRead,

	ipc.MethodMCPSiteStop:  classMCPReduce,
	ipc.MethodMCPShareStop: classMCPReduce,
	ipc.MethodMCPOffline:   classMCPReduce,

	ipc.MethodApprovalAsk:   classMCPAsk,
	ipc.MethodApprovalState: classMCPAsk,
}

// S-37, S-38: every IPC method, on either pipe, is classified, and the
// supervisor's tables agree with the classification.
func TestEveryIPCMethodClassified(t *testing.T) {
	control, mcp := ipc.Methods(), ipc.MCPMethods()
	for _, m := range control {
		c, ok := mcpClasses[m]
		switch {
		case !ok:
			t.Errorf("control method %s is not classified for MCP: add it to mcpClasses", m)
		case c >= classMCPRead:
			t.Errorf("control method %s is classified as an MCP-pipe method", m)
		}
		if _, served := mcpPolicies[m]; served {
			t.Errorf("control method %s is served on the MCP pipe", m)
		}
		if _, ok := policies[m]; !ok {
			t.Errorf("control method %s has no policy", m)
		}
		if got, want := slices.Contains(ipc.ApprovableMethods, m), c == classApprovable; got != want {
			t.Errorf("%s: in ApprovableMethods %v, classified approvable %v", m, got, want)
		}
	}
	for _, m := range mcp {
		c, ok := mcpClasses[m]
		if !ok || c < classMCPRead {
			t.Errorf("MCP method %s is not classified as one", m)
		}
		if slices.Contains(control, m) {
			t.Errorf("%s is on both pipes", m)
		}
		if _, ok := policies[m]; ok {
			t.Errorf("MCP method %s has a control policy", m)
		}
	}
	for m := range mcpPolicies {
		if !slices.Contains(mcp, m) {
			t.Errorf("mcpPolicies serves %s, which is not an MCP method", m)
		}
	}
	if len(mcpPolicies) != len(mcp) {
		t.Errorf("mcpPolicies has %d methods, ipc %d", len(mcpPolicies), len(mcp))
	}
	for m := range mcpClasses {
		if !slices.Contains(control, m) && !slices.Contains(mcp, m) {
			t.Errorf("mcpClasses names %s, which ipc does not know", m)
		}
	}
	// the ADR's "Never" row, spelled out so a reclassification is noticed
	for _, m := range []string{ipc.MethodSecretSet, ipc.MethodSecretRemove, ipc.MethodConfigImport, ipc.MethodConfigExport,
		ipc.MethodUpdateCheck, ipc.MethodUpdateSetCheck, ipc.MethodMCPSet, ipc.MethodApprovalDecide} {
		if mcpClasses[m] != classNever {
			t.Errorf("%s must be classified never", m)
		}
	}
}

// S-38: no control method other than the approvable ones can be asked for,
// and none can be called on the MCP pipe, whatever its params.
func TestMCPRefusesEveryUnapprovableMethod(t *testing.T) {
	h := start(t)
	h.turnMCP(true)
	c := h.mcpClient()
	for _, m := range ipc.Methods() {
		if mcpClasses[m] == classApprovable {
			continue
		}
		err := h.mcpCall(c, ipc.MethodApprovalAsk, ipc.ApprovalRequestParams{Method: m, Params: json.RawMessage(`{}`)}, nil)
		if errCode(err) != ipc.CodeForbidden {
			t.Errorf("approval request for %s: %v", m, err)
		}
	}
	// EN-28's token removal, with valid params, on the MCP pipe itself
	if err := h.mcpCall(c, ipc.MethodSecretRemove, ipc.SecretRemoveParams{Name: secrets.TunnelToken}, nil); errCode(err) != ipc.CodeForbidden {
		t.Fatalf("secret.remove on the MCP pipe: %v", err)
	}
	var list ipc.ApprovalListResult
	if err := h.call(ipc.MethodApprovalList, ipc.None{}, &list); err != nil || len(list.Pending) != 0 {
		t.Fatalf("pending approvals after refused requests: %+v, %v", list, err)
	}
}

// S-37: turning MCP off stands even when its setting cannot be written: the
// state file goes, and a missing file reads as off at the next start.
func TestMCPOffWhenStateCannotBeWritten(t *testing.T) {
	h := start(t)
	h.turnMCP(true)
	f := h.paths.MCPStateFile()
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	// a folder in its place: writing the file now fails, removing it works
	if err := os.Mkdir(f, 0o700); err != nil {
		t.Fatal(err)
	}
	h.turnMCP(false)
	if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the MCP state path is still there: %v", err)
	}
	if h.sup.mcpOn() || readMCPState(f) {
		t.Fatal("MCP would be on after a restart")
	}
}
