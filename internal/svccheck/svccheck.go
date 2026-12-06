// Package svccheck compares the three SoiréeHost services' configuration
// with what setup applies (S-20, S-21): Doctor's svc.identity check
// (ADR-0012). It only reads. It runs in the control panel, as the signed-in
// user: the worker services' descriptors grant interactive users query-config
// and read-control, and grant the supervisor neither, so the supervisor
// cannot read this (measured at build time, 28 Nov 2026).
package svccheck

import (
	"slices"
	"strings"

	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// Start types, as the service manager reports them.
const (
	StartAuto   = 2 // SERVICE_AUTO_START
	StartManual = 3 // SERVICE_DEMAND_START
)

// SidRestricted is SERVICE_SID_TYPE_RESTRICTED.
const SidRestricted = 3

// Privilege is the only privilege setup leaves the services (S-20).
const Privilege = "SeChangeNotifyPrivilege"

// Want is one service as setup leaves it.
type Want struct {
	Name  string
	Role  string // the subcommand after the binary path
	Start uint32
	// DACL is the service descriptor's access list setup applies, or "" for
	// the supervisor, whose descriptor setup leaves as Windows creates it.
	DACL string
}

// Got is one service as the service manager reports it.
type Got struct {
	Account    string
	SidType    uint32
	Privileges []string
	BinaryPath string
	Start      uint32
	DACL       string // the access list in SDDL, "D:..."
}

// Expected lists the three services as setup registers them.
func Expected() []Want {
	return []Want{
		{Name: winsec.SupervisorService, Role: "service", Start: StartAuto},
		{Name: winsec.WebService, Role: "worker", Start: StartManual, DACL: winsec.WorkerServiceSDDL(winsec.SupervisorAccount())},
		{Name: winsec.TunnelService, Role: "tunnel", Start: StartManual, DACL: winsec.WorkerServiceSDDL(winsec.SupervisorAccount())},
	}
}

// Field names a Compare difference reports. They are closed-set codes, shown
// under Details, never free text (S-78).
const (
	FieldAccount    = "account"
	FieldSidType    = "sid_type"
	FieldPrivileges = "privileges"
	FieldBinaryPath = "binary_path"
	FieldStart      = "start_type"
	FieldDACL       = "descriptor"
)

// Compare returns the first field in which g differs from w for the program
// at exe, or "" when it matches. canonDACL turns an SDDL access list into the
// form the service manager reports, so the two compare as strings.
func Compare(w Want, exe string, g Got, canonDACL func(string) (string, error)) string {
	switch {
	case !strings.EqualFold(g.Account, `NT SERVICE\`+w.Name):
		return FieldAccount
	case g.SidType != SidRestricted:
		return FieldSidType
	case !slices.Equal(g.Privileges, []string{Privilege}):
		return FieldPrivileges
	case !strings.EqualFold(g.BinaryPath, `"`+exe+`" `+w.Role):
		return FieldBinaryPath
	case g.Start != w.Start:
		return FieldStart
	}
	if w.DACL != "" {
		want, err := canonDACL(w.DACL)
		got, gerr := canonDACL(g.DACL)
		if err != nil || gerr != nil || want != got {
			return FieldDACL
		}
	} else if !onlyAdminsChange(g.DACL) {
		// the supervisor keeps the descriptor Windows gives a new service,
		// so only who may change it is checked
		return FieldDACL
	}
	return ""
}
