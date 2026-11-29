package gui

import (
	"context"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
)

// The control panel's side of MCP (ADR-0011 sections 5 and 7): the switch,
// and the approval requests an AI app made. Approving is the user's act on
// SoiréeHost's own screen; a weakening call then asks for confirmation as
// it would from any other screen (S-32).

// MCPState reports whether MCP is on and how many requests wait.
func (s *Control) MCPState(ctx context.Context) (ipc.MCPGetResult, error) {
	return call[ipc.MCPGetResult](ctx, s.c, ipc.MethodMCPGet, ipc.None{})
}

// SetMCP turns MCP on or off. Turning it on is a weakening change: the first
// call answers confirmation_required, and the token comes back here only
// after the user has confirmed.
func (s *Control) SetMCP(ctx context.Context, on bool, confirmation string) (ipc.MCPGetResult, error) {
	return call[ipc.MCPGetResult](ctx, s.c, ipc.MethodMCPSet, ipc.MCPSetParams{On: on, Confirmation: confirmation})
}

// Approvals lists the requests that wait.
func (s *Control) Approvals(ctx context.Context) (ipc.ApprovalListResult, error) {
	return call[ipc.ApprovalListResult](ctx, s.c, ipc.MethodApprovalList, ipc.None{})
}

// DecideApproval approves or declines one request.
func (s *Control) DecideApproval(ctx context.Context, id string, approve bool, confirmation string) (ipc.ApprovalDecideResult, error) {
	return call[ipc.ApprovalDecideResult](ctx, s.c, ipc.MethodApprovalDecide, ipc.ApprovalDecideParams{ID: id, Approve: approve, Confirmation: confirmation})
}
