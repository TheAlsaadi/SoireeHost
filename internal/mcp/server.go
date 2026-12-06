// Package mcp is the SoiréeHost MCP server (ADR-0011): the `mcp` role,
// started by the user's own AI app, speaking the Model Context Protocol over
// standard input and output only. It holds no secret and opens no port. Each
// tool is one call on the supervisor's MCP pipe, where the supervisor serves
// an allow-list of its own (S-37, S-38), so a bug here cannot widen what an
// AI can do.
//
// The JSON-RPC layer is in-house: initialize, ping, tools/list and
// tools/call, newline-delimited, with a size cap per message and strict
// decoding. The official SDK was measured and left out (docs/DEPENDENCIES.md).
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

// MaxMessage bounds one JSON-RPC message, as the control pipe bounds a frame.
const MaxMessage = 1 << 20

// Protocol versions this server speaks, newest first: the revisions that
// open with initialize. A client asking for another gets the newest, as
// those revisions say. The 2026-07-28 revision has no initialize (each
// request carries its version, and servers answer server/discover); it is
// not offered here. A client that speaks both asks server/discover first,
// gets "method not found" and falls back to initialize, as that revision's
// backward-compatibility rules require.
var protocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

// JSON-RPC error codes.
const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeNoMethod       = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
)

// Backend is the supervisor's MCP pipe (ipc.Client in production).
type Backend interface {
	Call(ctx context.Context, method string, params, out any) error
}

// Options configure a server.
type Options struct {
	Backend Backend
	Version string
	// Now is the clock for the rate limits (time.Now when nil).
	Now func() time.Time
	// CallTimeout bounds one call to the supervisor.
	CallTimeout time.Duration
}

// Server answers one AI app session.
type Server struct {
	opts        Options
	calls       window // tool calls a minute
	asks        window // approval requests an hour
	initialized bool
}

// NewServer returns a server.
func NewServer(o Options) *Server {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.CallTimeout == 0 {
		o.CallTimeout = 60 * time.Second
	}
	return &Server{
		opts:  o,
		calls: window{span: time.Minute, max: MaxCallsPerMinute},
		asks:  window{span: time.Hour, max: MaxApprovalsPerHour},
	}
}

// Rate limits (ADR-0011 section 6).
const (
	MaxCallsPerMinute   = 60
	MaxApprovalsPerHour = 10
)

// window is a sliding-window counter.
type window struct {
	mu    sync.Mutex
	span  time.Duration
	max   int
	times []time.Time
}

func (w *window) allow(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	cut := now.Add(-w.span)
	w.times = slices.DeleteFunc(w.times, func(t time.Time) bool { return !t.After(cut) })
	if len(w.times) >= w.max {
		return false
	}
	w.times = append(w.times, now)
	return true
}

// message is one JSON-RPC message. Only these keys are accepted.
type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

var nullID = json.RawMessage("null")

// decodeStrict decodes exactly one JSON value into v, refusing unknown
// fields and trailing data.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

// decodeLoose decodes exactly one JSON value into v, ignoring fields it does
// not know: initialize carries client capabilities that grow with the
// specification.
func decodeLoose(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

// validID accepts a string or an integer id, as JSON-RPC allows.
func validID(id json.RawMessage) bool {
	if len(id) == 0 {
		return false
	}
	var s string
	if json.Unmarshal(id, &s) == nil {
		return len(s) <= 256
	}
	var n int64
	return json.Unmarshal(id, &n) == nil
}

// Decode parses one line. It returns the reply to send (nil for a
// notification or a message that needs none) and whether the message was a
// well-formed request or notification.
func Decode(line []byte) (message, *response) {
	var m message
	if len(line) > MaxMessage {
		return m, &response{JSONRPC: "2.0", ID: nullID, Error: &rpcError{codeInvalidRequest, "Message too large."}}
	}
	if err := decodeStrict(line, &m); err != nil {
		return m, &response{JSONRPC: "2.0", ID: nullID, Error: &rpcError{codeParse, "Not a valid JSON-RPC message."}}
	}
	if m.JSONRPC != "2.0" || (len(m.ID) > 0 && !validID(m.ID)) {
		return m, &response{JSONRPC: "2.0", ID: nullID, Error: &rpcError{codeInvalidRequest, "Not a valid JSON-RPC 2.0 message."}}
	}
	if m.Method == "" {
		// a response to a request this server never sends: ignore it
		return m, nil
	}
	if len(m.Result) > 0 || len(m.Error) > 0 {
		return m, &response{JSONRPC: "2.0", ID: idOrNull(m.ID), Error: &rpcError{codeInvalidRequest, "A request has no result or error."}}
	}
	return m, nil
}

func idOrNull(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return nullID
	}
	return id
}

// Serve reads messages from in and writes replies to out until in ends or
// ctx is cancelled. Messages are handled one at a time.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	r := bufio.NewReaderSize(in, 64<<10)
	w := bufio.NewWriter(out)
	for {
		if ctx.Err() != nil {
			return nil
		}
		line, tooLong, err := readLine(r)
		if errors.Is(err, io.EOF) && len(line) == 0 && !tooLong {
			return nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		var reply *response
		if tooLong {
			reply = &response{JSONRPC: "2.0", ID: nullID, Error: &rpcError{codeInvalidRequest, "Message too large."}}
		} else if len(bytes.TrimSpace(line)) > 0 {
			reply = s.Handle(ctx, line)
		}
		if reply != nil {
			b, merr := json.Marshal(reply)
			if merr != nil {
				b, _ = json.Marshal(response{JSONRPC: "2.0", ID: nullID, Error: &rpcError{codeInternal, "Could not encode the reply."}})
			}
			if _, werr := w.Write(append(b, '\n')); werr != nil {
				return werr
			}
			if ferr := w.Flush(); ferr != nil {
				return ferr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

// readLine reads one newline-terminated line of at most MaxMessage bytes.
// A longer line is read to its end and dropped whole.
func readLine(r *bufio.Reader) (line []byte, tooLong bool, err error) {
	var buf []byte
	for {
		chunk, isPrefix, rerr := r.ReadLine()
		if !tooLong {
			if len(buf)+len(chunk) > MaxMessage {
				tooLong, buf = true, nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if rerr != nil {
			return buf, tooLong, rerr
		}
		if !isPrefix {
			return buf, tooLong, nil
		}
	}
}

// Handle answers one message; nil means no reply.
func (s *Server) Handle(ctx context.Context, line []byte) *response {
	m, bad := Decode(line)
	if bad != nil || m.Method == "" {
		return bad
	}
	notification := len(m.ID) == 0
	result, rerr := s.dispatch(ctx, m)
	if notification {
		return nil
	}
	if rerr != nil {
		return &response{JSONRPC: "2.0", ID: m.ID, Error: rerr}
	}
	return &response{JSONRPC: "2.0", ID: m.ID, Result: result}
}

type initializeParams struct {
	ProtocolVersion string `json:"protocolVersion"`
}

type initializeResult struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities"`
	ServerInfo      serverInfo     `json:"serverInfo"`
	Instructions    string         `json:"instructions"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Title   string `json:"title"`
	Version string `json:"version"`
}

// instructions tell the AI app what this server is and is not for.
const instructions = "SoiréeHost hosts the user's websites on this PC. These tools read its state as summaries and can lower exposure (stop a site, stop a quick share, go offline). " +
	"Anything that exposes more or weakens protection is only a request: the user approves or declines it in the SoiréeHost control panel. " +
	"No tool returns secrets or visitors' raw requests."

type toolsCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Meta      json.RawMessage `json:"_meta,omitempty"`
}

type emptyParams struct {
	Meta   json.RawMessage `json:"_meta,omitempty"`
	Cursor string          `json:"cursor,omitempty"`
}

func (s *Server) dispatch(ctx context.Context, m message) (any, *rpcError) {
	switch m.Method {
	case "initialize":
		var p initializeParams
		if len(m.Params) == 0 || decodeLoose(m.Params, &p) != nil {
			return nil, &rpcError{codeInvalidParams, "initialize needs its params."}
		}
		v := protocolVersions[0]
		if slices.Contains(protocolVersions, p.ProtocolVersion) {
			v = p.ProtocolVersion
		}
		s.initialized = true
		return initializeResult{
			ProtocolVersion: v,
			Capabilities:    map[string]any{"tools": map[string]any{"listChanged": false}},
			ServerInfo:      serverInfo{Name: "soireehost", Title: "SoiréeHost", Version: s.opts.Version},
			Instructions:    instructions,
		}, nil
	case "notifications/initialized", "notifications/cancelled":
		return nil, nil
	case "ping":
		return struct{}{}, nil
	case "tools/list":
		if !s.initialized {
			return nil, &rpcError{codeInvalidRequest, "Send initialize first."}
		}
		var p emptyParams
		if len(m.Params) > 0 && decodeStrict(m.Params, &p) != nil {
			return nil, &rpcError{codeInvalidParams, "tools/list takes no params."}
		}
		return map[string]any{"tools": toolList()}, nil
	case "tools/call":
		if !s.initialized {
			return nil, &rpcError{codeInvalidRequest, "Send initialize first."}
		}
		var p toolsCallParams
		if len(m.Params) == 0 || decodeStrict(m.Params, &p) != nil {
			return nil, &rpcError{codeInvalidParams, "tools/call needs a tool name and arguments."}
		}
		t, ok := toolByName(p.Name)
		if !ok {
			return nil, &rpcError{codeInvalidParams, fmt.Sprintf("There is no tool %q.", truncate(p.Name, 64))}
		}
		return s.callTool(ctx, t, p.Arguments), nil
	default:
		return nil, &rpcError{codeNoMethod, "This server offers tools only."}
	}
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
