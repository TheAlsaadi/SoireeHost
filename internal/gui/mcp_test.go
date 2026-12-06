package gui

import (
	"slices"
	"testing"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
)

// The MCP bindings go to the control pipe's own methods, and a confirmation
// travels back exactly as the user gave it (S-32, ADR-0011).
func TestMCPBindings(t *testing.T) {
	f := &fakeSupervisor{answer: func(string, any) (any, error) { return struct{}{}, nil }}
	c := NewControl(f)
	if _, err := c.MCPState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetMCP(t.Context(), true, "tok"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Approvals(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DecideApproval(t.Context(), "id1", true, "tok2"); err != nil {
		t.Fatal(err)
	}
	want := []string{ipc.MethodMCPGet, ipc.MethodMCPSet, ipc.MethodApprovalList, ipc.MethodApprovalDecide}
	if !slices.Equal(f.calls, want) {
		t.Fatalf("calls %v", f.calls)
	}
	if p := f.params[1].(ipc.MCPSetParams); !p.On || p.Confirmation != "tok" {
		t.Fatalf("%+v", p)
	}
	if p := f.params[3].(ipc.ApprovalDecideParams); p.ID != "id1" || !p.Approve || p.Confirmation != "tok2" {
		t.Fatalf("%+v", p)
	}
	// the panel never calls an MCP-pipe method
	for _, m := range f.calls {
		if slices.Contains(ipc.MCPMethods(), m) {
			t.Fatalf("the panel called %s", m)
		}
	}
}
