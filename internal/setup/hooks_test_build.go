//go:build setuptesthooks

package setup

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// testKillAt ends the process at step when SOIREEHOST_TEST_KILL_AT names
// it, as a power cut would. Only the CI isolation job builds with this tag,
// and a production build with it does not compile (guard_hooks.go).
func testKillAt(step Step) {
	if os.Getenv("SOIREEHOST_TEST_KILL_AT") == string(step) {
		os.Exit(99)
	}
}

// testRestartAt tries to start the supervisor at step when the
// comma-separated SOIREEHOST_TEST_RESTART_AT names it, as a recovery action
// scheduled by an earlier failure would (the CI flake of 28 Nov 2026, run
// 46130645262), and prints whether the service manager started it or
// refused. The start goes to the service manager as the recovery action
// does, without setting the start type back as startSupervisor would.
func testRestartAt(step Step) {
	if !slices.Contains(strings.Split(os.Getenv("SOIREEHOST_TEST_RESTART_AT"), ","), string(step)) {
		return
	}
	if err := startService(winsec.SupervisorService); err != nil {
		fmt.Printf("test restart at %s: refused: %v\n", step, err)
		return
	}
	fmt.Printf("test restart at %s: started\n", step)
}
