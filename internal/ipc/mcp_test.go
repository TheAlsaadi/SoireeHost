package ipc

import (
	"encoding/json"
	"slices"
	"testing"
)

// Every MCP-pipe and control-pipe MCP method decodes strictly, and the two
// sets do not overlap (ADR-0011, S-37).
func TestDecodeMCPMethods(t *testing.T) {
	for _, m := range append(MCPMethods(), MethodMCPGet, MethodMCPSet, MethodApprovalList, MethodApprovalDecide) {
		_, p, err := DecodeRequest([]byte(`{"id":1,"method":"` + m + `","params":{}}`))
		if err != nil || p == nil {
			t.Errorf("%s: %v", m, err)
		}
		if _, _, err := DecodeRequest([]byte(`{"id":1,"method":"` + m + `","params":{"confirmation_x":1}}`)); err == nil {
			t.Errorf("%s accepted an unknown field", m)
		}
	}
	for _, m := range MCPMethods() {
		if slices.Contains(Methods(), m) {
			t.Errorf("%s is on both pipes", m)
		}
	}
}

func TestDecodeParams(t *testing.T) {
	for _, m := range ApprovableMethods {
		if _, err := DecodeParams(m, nil); err != nil {
			t.Errorf("%s: %v", m, err)
		}
	}
	p, err := DecodeParams(MethodSiteSetEnabled, json.RawMessage(`{"id":"a","enabled":true}`))
	if err != nil || p.(*SiteEnabledParams).ID != "a" {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := DecodeParams(MethodSiteSetEnabled, json.RawMessage(`{"id":"a","extra":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := DecodeParams(MethodMCPStatus, nil); err == nil {
		t.Fatal("an MCP-pipe method decoded as a control call")
	}
	if _, err := DecodeParams("exec.run", nil); err == nil {
		t.Fatal("unknown method accepted")
	}
}
