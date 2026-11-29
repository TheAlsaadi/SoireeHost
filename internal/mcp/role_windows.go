package mcp

import (
	"context"
	"errors"
	"net"
	"os"
	"os/signal"

	"golang.org/x/sys/windows"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// Limits confine the role: it never starts a process (ADR-0011 section 1).
var Limits = winsec.Limits{MemoryBytes: 256 << 20, ActiveProcesses: 1, NoChildProcesses: true}

// ErrElevated is the refusal to run with administrator rights.
var ErrElevated = errors.New("the mcp role refuses to run elevated; start it from your AI app as yourself")

// Run is the mcp role: confined, as the signed-in user, never elevated,
// serving MCP on standard input and output until either ends.
func Run(version string) error {
	if windows.GetCurrentProcessToken().IsElevated() {
		return ErrElevated
	}
	if err := winsec.ConfineNested(Limits); err != nil {
		return err
	}
	root, err := ipc.DataRoot()
	if err != nil {
		return err
	}
	file := ipc.PipeFilePath(root, ipc.MCPPipeFile)
	sup := string(winsec.SupervisorAccount())
	client := ipc.NewClient(func(ctx context.Context) (net.Conn, error) { return ipc.DialFile(ctx, file, sup) })
	defer client.Close() //nolint:errcheck // nothing to do about it at exit
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return NewServer(Options{Backend: client, Version: version}).Serve(ctx, os.Stdin, os.Stdout)
}
