// Command soireehost is the whole SoiréeHost application. The first argument
// selects the role; with no argument it opens the control panel.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/TheAlsaadi/SoireeHost/internal/dllsearch"
	"github.com/TheAlsaadi/SoireeHost/internal/gui"
	"github.com/TheAlsaadi/SoireeHost/internal/mcp"
	"github.com/TheAlsaadi/SoireeHost/internal/setup"
	"github.com/TheAlsaadi/SoireeHost/internal/supervisor"
	"github.com/TheAlsaadi/SoireeHost/internal/svcrun"
	"github.com/TheAlsaadi/SoireeHost/internal/tunnel"
	"github.com/TheAlsaadi/SoireeHost/internal/version"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
	"github.com/TheAlsaadi/SoireeHost/internal/worker"
)

// role identifies which part of the application this process runs as.
type role string

const (
	roleGUI     role = "gui"
	roleService role = "service"
	roleWorker  role = "worker"
	roleTunnel  role = "tunnel"
	roleSetup   role = "setup"
	// roleMCP is the MCP server the user's AI app starts (ADR-0011)
	roleMCP role = "mcp"
)

// parseRole picks the role from the command-line arguments (without the
// program name). Unknown roles are an error; nothing guesses.
func parseRole(args []string) (role, error) {
	if len(args) == 0 {
		return roleGUI, nil
	}
	switch r := role(args[0]); r {
	case roleGUI, roleService, roleWorker, roleTunnel, roleSetup, roleMCP:
		return r, nil
	default:
		return "", fmt.Errorf("unknown role %q", args[0])
	}
}

// exitCode turns a role's result into the process exit code: 0 for success,
// 2 for a role started the wrong way, 1 for anything else.
func exitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, svcrun.ErrNotService):
		fmt.Fprintln(os.Stderr, "soireehost:", err)
		return 2
	default:
		fmt.Fprintln(os.Stderr, "soireehost:", err)
		return 1
	}
}

func run(args []string) int {
	r, err := parseRole(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "soireehost:", err)
		return 2
	}
	// S-24: every role loads DLLs from System32 only. The restriction is
	// already in force from dllsearch's package init (R-20); applying it
	// again here keeps main's guarantee independent of init order.
	if dllsearch.Err != nil {
		fmt.Fprintln(os.Stderr, "soireehost: restricting DLL search to System32:", dllsearch.Err)
		return 1
	}
	if err := winsec.RestrictDLLSearch(); err != nil {
		fmt.Fprintln(os.Stderr, "soireehost:", err)
		return 1
	}
	v := version.Current()
	switch r {
	case roleGUI:
		return exitCode(gui.Run(args[min(1, len(args)):]))
	case roleService:
		return exitCode(supervisor.RunService(v))
	case roleWorker:
		return runWorker(args[1:])
	case roleTunnel:
		return exitCode(tunnel.RunService(v))
	case roleSetup:
		return runSetup(args[1:])
	case roleMCP:
		return exitCode(mcp.Run(v))
	}
	return 2
}

// runWebWorker runs the web worker service.
func runWebWorker() int { return exitCode(worker.RunService(version.Current())) }

func runSetup(args []string) int {
	inv, err := setup.ParseArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return int(setup.CodeUsage)
	}
	l, err := setup.DefaultLayout()
	if err != nil {
		return exitCode(err)
	}
	switch inv.Cmd {
	case setup.CmdInstall:
		return setupExit(inv.Cmd, setup.Install(l))
	case setup.CmdRepair:
		return setupExit(inv.Cmd, setup.Repair(l))
	case setup.CmdApplyUpdate:
		return setupExit(inv.Cmd, setup.ApplyUpdate(l))
	case setup.CmdUninstall:
		return setupExit(inv.Cmd, setup.Uninstall(l, inv.Purge))
	}
	return int(setup.CodeUsage)
}

// setupExit reports a setup result as its closed-set exit code, which the
// control panel turns into a sentence, and writes its detail to the event
// log and to standard error (ADR-0010).
func setupExit(cmd setup.Command, err error) int {
	setup.Report(cmd, err)
	if err != nil {
		fmt.Fprintln(os.Stderr, "soireehost:", err)
	}
	return int(setup.ExitCode(err))
}

func main() {
	os.Exit(run(os.Args[1:]))
}
