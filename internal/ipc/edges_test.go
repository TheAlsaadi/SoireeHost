//go:build windows

package ipc

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/config"
)

func TestErrorTypes(t *testing.T) {
	e := Errorf("bad_thing", "value %d too big", 7)
	if e.Code != "bad_thing" || e.Error() != "bad_thing: value 7 too big" {
		t.Fatalf("%v", e)
	}
	inner := errors.New("disk full")
	ce := Coded(FailOther, inner)
	if ce.Error() != "disk full" || !errors.Is(ce, inner) {
		t.Fatalf("coded error: %v", ce)
	}
	if got := FailureCode(ce, "x"); got != FailOther {
		t.Errorf("code %q", got)
	}
	if got := FailureCode(inner, "fallback"); got != "fallback" {
		t.Errorf("fallback %q", got)
	}
}

func TestDataRootIsProgramData(t *testing.T) {
	r, err := DataRoot()
	if err != nil || filepath.Base(r) != "SoireeHost" || !filepath.IsAbs(r) {
		t.Fatalf("%q, %v", r, err)
	}
}

func TestPipeNameFileLayout(t *testing.T) {
	root := filepath.Join("C:", "data")
	if got := PipeFileFolder(root, WebPipeFile); filepath.Base(got) != "pipe-web" {
		t.Errorf("folder %q", got)
	}
	if got := PipeFilePath(root, ControlPipeFile); filepath.Base(got) != ControlPipeFile {
		t.Errorf("path %q", got)
	}
}

// Dialling through a pipe-name file fails cleanly when the file is missing,
// names a pipe nobody serves, or is owned by someone else.
func TestDialFileFailures(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := DialFile(ctx, filepath.Join(t.TempDir(), "none.pipe"), me(t)); err == nil {
		t.Error("missing file dialled")
	}
	if _, err := DialControlFile(ctx, filepath.Join(t.TempDir(), "none.pipe"), me(t)); err == nil {
		t.Error("DialControlFile on a missing file succeeded")
	}
	file, owner := writeNameFile(t, pipeDir+"soireehost-web-"+strings.Repeat("b", 32))
	if _, err := DialFile(ctx, file, owner); err == nil {
		t.Error("a pipe nobody serves was dialled")
	}
	c := ControlFileClient(file, owner)
	if c == nil {
		t.Fatal("nil client")
	}
	// The wait variant gives up when its context ends and returns the cause.
	short, cancel2 := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel2()
	if _, err := dialFileWait(short, file, owner); err == nil {
		t.Error("dialFileWait succeeded with no server")
	}
}

func TestTunnelReportValidate(t *testing.T) {
	ok := TunnelReport{Tunnels: []TunnelState{
		{Kind: TunnelKindToken, State: TunnelConnected, Connections: MaxConnections, Problems: []string{ProblemExited}},
		{Kind: TunnelKindQuick, SiteID: "abc", State: TunnelStarting},
	}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid report refused: %v", err)
	}
	many := make([]TunnelState, 2+config.MaxQuickShares)
	allProblems := append([]string{}, tunnelProblems...)
	bad := map[string]TunnelReport{
		"too many tunnels":       {Tunnels: many},
		"token with site":        {Tunnels: []TunnelState{{Kind: TunnelKindToken, SiteID: "abc", State: TunnelDown}}},
		"token with hostname":    {Tunnels: []TunnelState{{Kind: TunnelKindToken, Hostname: "x.trycloudflare.com", State: TunnelDown}}},
		"repeated site":          {Tunnels: []TunnelState{{Kind: TunnelKindQuick, SiteID: "abc", State: TunnelDown}, {Kind: TunnelKindQuick, SiteID: "abc", State: TunnelDown}}},
		"bad site id":            {Tunnels: []TunnelState{{Kind: TunnelKindQuick, SiteID: "", State: TunnelDown}}},
		"unknown kind":           {Tunnels: []TunnelState{{Kind: "ssh", State: TunnelDown}}},
		"unknown state":          {Tunnels: []TunnelState{{Kind: TunnelKindToken, State: "flying"}}},
		"negative connections":   {Tunnels: []TunnelState{{Kind: TunnelKindToken, State: TunnelDown, Connections: -1}}},
		"too many connections":   {Tunnels: []TunnelState{{Kind: TunnelKindToken, State: TunnelDown, Connections: MaxConnections + 1}}},
		"too many problems":      {Tunnels: []TunnelState{{Kind: TunnelKindToken, State: TunnelDown, Problems: append(allProblems, ProblemExited)}}},
		"unknown problem":        {Tunnels: []TunnelState{{Kind: TunnelKindToken, State: TunnelDown, Problems: []string{"boom"}}}},
		"two token tunnels":      {Tunnels: []TunnelState{{Kind: TunnelKindToken, State: TunnelDown}, {Kind: TunnelKindToken, State: TunnelDown}}},
		"foreign quick hostname": {Tunnels: []TunnelState{{Kind: TunnelKindQuick, SiteID: "abc", State: TunnelDown, Hostname: "a.example.com"}}},
	}
	for name, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
