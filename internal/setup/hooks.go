//go:build !setuptesthooks

package setup

// testKillAt does nothing in a normal build. Builds with the
// setuptesthooks tag stop the process at a chosen update step, so the CI
// isolation job can check recovery from an interrupted update (ADR-0010).
func testKillAt(Step) {}

// testRestartAt does nothing in a normal build. Builds with the
// setuptesthooks tag try to start the supervisor at chosen update steps, as
// the service manager's recovery action can, so the CI isolation job can
// check that such a start is refused (PR3-4) and that an update survives
// it.
func testRestartAt(Step) {}

// testServicesAt does nothing in a normal build. Builds with the
// setuptesthooks tag print whether any service runs at a chosen point, so
// the CI isolation job can check that a rollback hands the restored
// program's repair stopped services.
func testServicesAt(string) {}
