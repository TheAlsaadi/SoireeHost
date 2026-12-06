package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
)

// fakeBackend records calls and answers from a table.
type fakeBackend struct {
	calls   []string
	params  []any
	answers map[string]any
	err     error
}

func (f *fakeBackend) Call(_ context.Context, method string, params, out any) error {
	f.calls = append(f.calls, method)
	f.params = append(f.params, params)
	if f.err != nil {
		return f.err
	}
	if a, ok := f.answers[method]; ok && out != nil {
		b, _ := json.Marshal(a)
		return json.Unmarshal(b, out)
	}
	return nil
}

func session(t *testing.T, b Backend, lines ...string) []map[string]any {
	t.Helper()
	s := NewServer(Options{Backend: b, Version: "1.2.3"})
	in := strings.Join(append([]string{`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`}, lines...), "\n") + "\n"
	var out bytes.Buffer
	if err := s.Serve(t.Context(), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	var replies []map[string]any
	for l := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("reply %q: %v", l, err)
		}
		replies = append(replies, m)
	}
	return replies
}

func TestInitializeNegotiates(t *testing.T) {
	r := session(t, &fakeBackend{})
	res := r[0]["result"].(map[string]any)
	if res["protocolVersion"] != "2025-06-18" {
		t.Fatalf("version %v", res["protocolVersion"])
	}
	caps := res["capabilities"].(map[string]any)
	if _, ok := caps["tools"]; !ok || len(caps) != 1 {
		t.Fatalf("capabilities %v: tools only", caps)
	}
	s := NewServer(Options{Backend: &fakeBackend{}})
	rep := s.Handle(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`))
	if v := rep.Result.(initializeResult).ProtocolVersion; v != protocolVersions[0] {
		t.Fatalf("unknown version answered with %s", v)
	}
	// 2026-07-28 has no initialize: a client naming it there gets the newest
	// revision that does
	rep = s.Handle(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}`))
	if v := rep.Result.(initializeResult).ProtocolVersion; v != "2025-11-25" {
		t.Fatalf("2026-07-28 in initialize answered with %s", v)
	}
	// a client that speaks both revisions probes with server/discover; an
	// error that is not a 2026-07-28 one makes it fall back to initialize
	rep = s.Handle(t.Context(), []byte(`{"jsonrpc":"2.0","id":2,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`))
	if rep.Error == nil || rep.Error.Code != codeNoMethod {
		t.Fatalf("server/discover: %+v", rep)
	}
}

func TestToolsListHasNoForbiddenTool(t *testing.T) {
	r := session(t, &fakeBackend{}, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	list := r[1]["result"].(map[string]any)["tools"].([]any)
	if len(list) != len(tools) {
		t.Fatalf("%d tools listed, %d defined", len(list), len(tools))
	}
	for _, x := range list {
		name := x.(map[string]any)["name"].(string)
		for _, bad := range []string{"secret", "token", "import", "export", "update_check", "setup", "repair", "uninstall", "mcp", "approve", "decide"} {
			if strings.Contains(name, bad) && name != "secrets_status" && name != "update_status" {
				t.Errorf("tool %s looks like a forbidden one (%s)", name, bad)
			}
		}
	}
}

// S-38: each tool calls only MCP-pipe methods, and an asking tool only
// approval.request with an approvable method.
func TestToolsCallOnlyMCPMethods(t *testing.T) {
	for _, tl := range tools {
		f := &fakeBackend{}
		args := `{}`
		switch {
		case slices.Contains(required(tl), "site_id"):
			args = `{"site_id":"blog"}`
		case tl.name == "request_rollback":
			args = `{"revision":2}`
		case tl.name == "request_site_change":
			args = `{"site":{"id":"blog"}}`
		case tl.name == "approval_status":
			args = `{"id":"x"}`
		}
		s := NewServer(Options{Backend: f})
		res := s.callTool(t.Context(), tl, json.RawMessage(args))
		if res.IsError {
			t.Errorf("%s: %v", tl.name, res.Content)
			continue
		}
		for i, m := range f.calls {
			if !slices.Contains(ipc.MCPMethods(), m) {
				t.Errorf("%s called %s, not an MCP pipe method", tl.name, m)
			}
			if m == ipc.MethodApprovalAsk {
				p := f.params[i].(ipc.ApprovalRequestParams)
				if !slices.Contains(ipc.ApprovableMethods, p.Method) {
					t.Errorf("%s asks for %s", tl.name, p.Method)
				}
				if strings.Contains(string(p.Params), "confirmation") {
					t.Errorf("%s sends a confirmation", tl.name)
				}
			}
		}
		if (tl.kind == kindAsk) != slices.Contains(f.calls, ipc.MethodApprovalAsk) {
			t.Errorf("%s: kind %d, calls %v", tl.name, tl.kind, f.calls)
		}
	}
}

func required(tl tool) []string {
	r, _ := tl.schema["required"].([]string)
	return r
}

func TestToolCallResultAndErrors(t *testing.T) {
	f := &fakeBackend{answers: map[string]any{ipc.MethodMCPStatus: ipc.MCPStatusResult{Version: "9", Sites: []ipc.MCPSite{{ID: "blog"}}}}}
	r := session(t, f,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_sites","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_site","arguments":{"site_id":"blog","extra":1}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"set_secret","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":5,"method":"ping"}`,
	)
	if len(r) != 6 {
		t.Fatalf("%d replies, want 6 (the notification gets none)", len(r))
	}
	res := r[1]["result"].(map[string]any)
	if res["isError"] != false || !strings.Contains(res["content"].([]any)[0].(map[string]any)["text"].(string), `"blog"`) {
		t.Fatalf("list_sites: %v", res)
	}
	if r[2]["result"].(map[string]any)["isError"] != true {
		t.Fatal("unknown argument accepted")
	}
	if r[3]["error"].(map[string]any)["code"].(float64) != codeInvalidParams {
		t.Fatalf("unknown tool: %v", r[3])
	}
	if r[4]["error"].(map[string]any)["code"].(float64) != codeNoMethod {
		t.Fatalf("resources/list: %v", r[4])
	}
	if _, ok := r[5]["result"]; !ok {
		t.Fatal("ping")
	}
	if len(f.calls) != 1 {
		t.Fatalf("calls %v: only list_sites reaches the supervisor", f.calls)
	}
}

func TestBackendErrorText(t *testing.T) {
	f := &fakeBackend{err: ipc.Errorf(ipc.CodeForbidden, "MCP is turned off.")}
	s := NewServer(Options{Backend: f})
	res := s.callTool(t.Context(), tools[0], nil)
	if !res.IsError || res.Content[0].Text != "MCP is turned off." {
		t.Fatalf("%+v", res)
	}
	f.err = context.Canceled
	res = s.callTool(t.Context(), tools[0], nil)
	if !res.IsError || !strings.Contains(res.Content[0].Text, "not reachable") {
		t.Fatalf("%+v", res)
	}
}

func TestToolsNeedInitialize(t *testing.T) {
	s := NewServer(Options{Backend: &fakeBackend{}})
	rep := s.Handle(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if rep.Error == nil {
		t.Fatal("tools/list before initialize")
	}
}

func TestRateLimits(t *testing.T) {
	now := time.Date(2026, 11, 29, 1, 0, 0, 0, time.UTC)
	f := &fakeBackend{}
	s := NewServer(Options{Backend: f, Now: func() time.Time { return now }})
	read, _ := toolByName("get_status")
	for i := range MaxCallsPerMinute {
		if s.callTool(t.Context(), read, nil).IsError {
			t.Fatalf("call %d refused", i)
		}
	}
	if !s.callTool(t.Context(), read, nil).IsError {
		t.Fatal("the per-minute cap did not hold")
	}
	now = now.Add(time.Minute)
	askTool, _ := toolByName("request_go_online")
	for i := range MaxApprovalsPerHour {
		if s.callTool(t.Context(), askTool, nil).IsError {
			t.Fatalf("ask %d refused", i)
		}
	}
	if !s.callTool(t.Context(), askTool, nil).IsError {
		t.Fatal("the per-hour approval cap did not hold")
	}
}

func TestMalformedMessages(t *testing.T) {
	s := NewServer(Options{Backend: &fakeBackend{}})
	for _, in := range []string{
		`not json`,
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","extra":true}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping"} {}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`,
	} {
		rep := s.Handle(t.Context(), []byte(in))
		if rep == nil || rep.Error == nil {
			t.Errorf("%s: accepted", in)
		}
	}
	// a line over the cap is dropped whole and answered once
	big := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":"` + strings.Repeat("a", MaxMessage) + `"}}`
	var out bytes.Buffer
	if err := s.Serve(t.Context(), strings.NewReader(big+"\n"+`{"jsonrpc":"2.0","id":2,"method":"ping"}`+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "too large") || !strings.Contains(lines[1], `"id":2`) {
		t.Fatalf("%d lines: %.200s", len(lines), out.String())
	}
}

// FuzzHandle: no message panics the server, every reply is valid JSON-RPC,
// and nothing but an MCP pipe method reaches the supervisor.
func FuzzHandle(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","id":9,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_site","arguments":{"site_id":"a"}}}`,
		`{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"request_site_change","arguments":{"site":{"id":"a","confirmation":"t"}}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`[1,2]`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		b := &fakeBackend{}
		s := NewServer(Options{Backend: b})
		s.initialized = true
		rep := s.Handle(context.Background(), data)
		if rep != nil {
			out, err := json.Marshal(rep)
			if err != nil {
				t.Fatal(err)
			}
			var back map[string]any
			if json.Unmarshal(out, &back) != nil || back["jsonrpc"] != "2.0" {
				t.Fatalf("bad reply %s", out)
			}
		}
		for _, m := range b.calls {
			if !slices.Contains(ipc.MCPMethods(), m) {
				t.Fatalf("called %s", m)
			}
		}
	})
}
