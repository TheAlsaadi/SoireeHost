package ipc

import (
	"maps"
	"time"
)

// MethodDoctorRun runs every Doctor check and returns the results
// (ADR-0012). It is a read: it changes nothing and writes no audit entry
// (S-76).
const MethodDoctorRun = "doctor.run"

// Doctor states (ADR-0012 section 2). "Could not check" is never shown as OK.
const (
	DoctorOK      = "ok"
	DoctorNote    = "note"
	DoctorProblem = "problem"
	DoctorUnknown = "unknown" // could not check
)

// Doctor groups, in the order the screen shows them.
const (
	GroupServices   = "services"
	GroupFolders    = "folders"
	GroupFirewall   = "firewall"
	GroupTunnel     = "tunnel"
	GroupSites      = "sites"
	GroupProtection = "protection"
	GroupUpdates    = "updates"
	GroupRecords    = "records"
	GroupSystem     = "system"
)

// Doctor check ids (ADR-0012 section 2). CheckSupervisor, CheckIdentity and
// CheckUnfinished run in the control panel, the rest in the supervisor.
const (
	CheckSupervisor  = "svc.supervisor"
	CheckWorkers     = "svc.workers"
	CheckIdentity    = "svc.identity"
	CheckFolderACL   = "fs.acl"
	CheckBinaries    = "fs.binaries"
	CheckBlockRules  = "fw.block_rules"
	CheckTunnelState = "tun.state"
	CheckOffline     = "tun.offline"
	CheckSiteHealth  = "site.health"
	CheckExposure    = "site.exposure"
	CheckWAF         = "prot.waf"
	CheckOwnTraffic  = "prot.own_traffic"
	CheckWeakened    = "prot.weakened"
	CheckUpdates     = "upd.health"
	CheckUnfinished  = "upd.unfinished" // EN-32
	CheckAuditChain  = "audit.chain"
	CheckConfigValid = "cfg.valid"
	CheckDisk        = "sys.disk"
	CheckOutbound    = "sys.outbound"
)

// Doctor reason codes: closed set, one catalogue entry per check and reason
// (doctor.<check>.<reason>.title in the control panel's catalogue).
const (
	ReasonOK          = "ok"
	ReasonTimeout     = "timeout"      // the check ran out of time
	ReasonUnreadable  = "unreadable"   // the facts could not be read
	ReasonUnavailable = "unavailable"  // the web server, which answers it, is down
	ReasonNotRunning  = "not_running"  // svc.supervisor, svc.workers
	ReasonNoAnswer    = "no_answer"    // svc.supervisor: running, pipe silent; upd.unfinished: no answer from the service
	ReasonRestarts    = "restarts"     // svc.workers
	ReasonDiffers     = "differs"      // svc.identity, fs.acl, fw.block_rules
	ReasonMissing     = "missing"      // fs.binaries, fw.block_rules, site.health (folder)
	ReasonChanged     = "changed"      // fs.binaries
	ReasonNoToken     = "no_token"     // tun.state
	ReasonDown        = "down"         // tun.state
	ReasonOffline     = "offline"      // tun.offline
	ReasonPortClosed  = "port_closed"  // site.health
	ReasonExposed     = "exposed"      // site.exposure
	ReasonIncomplete  = "incomplete"   // site.exposure
	ReasonHeld        = "held"         // site.exposure: risky files that are never served
	ReasonDetect      = "detect"       // prot.waf
	ReasonOff         = "off"          // prot.waf, upd.health
	ReasonOwnTraffic  = "blocking"     // prot.own_traffic
	ReasonLAN         = "lan"          // prot.weakened
	ReasonHeaders     = "headers"      // prot.weakened
	ReasonListing     = "listing"      // prot.weakened
	ReasonWellKnown   = "well_known"   // prot.weakened
	ReasonFailed      = "failed"       // upd.health
	ReasonInterrupted = "interrupted"  // upd.health
	ReasonStale       = "stale"        // upd.health
	ReasonUpdating    = "updating"     // upd.unfinished: an update runs now
	ReasonJournal     = "journal"      // upd.unfinished: an update stopped part way
	ReasonLeftover    = "leftover"     // upd.unfinished: .new or .failed program files
	ReasonVersion     = "version"      // upd.unfinished: the Apps entry names another version
	ReasonBroken      = "broken"       // audit.chain
	ReasonInvalid     = "invalid"      // cfg.valid
	ReasonRestored    = "restored"     // cfg.valid
	ReasonLow         = "low"          // sys.disk
	ReasonListed      = "listed"       // sys.outbound
	ReasonNotChecked  = "not_checked"  // not looked at on purpose: a link Doctor does not follow
	ReasonLANTarget   = "lan_target"   // site.health: an app on the LAN, which Doctor never dials
	ReasonFirewallOff = "firewall_off" // fw.block_rules: Windows Firewall is off, or ignores local rules
)

// Doctor fix ids (ADR-0012 section 3, owner decisions 2 and 3). A fix is an
// existing control call, Repair, or a place in the panel to open; none
// weakens a protection.
const (
	FixRepair         = "repair"
	FixStopServing    = "stop_serving"     // site.set_enabled, enabled false
	FixTurnOnBlocking = "turn_on_blocking" // site.put, firewall mode block
	FixTurnOnUpdates  = "turn_on_updates"  // update.set_check, check true
	FixCheckUpdates   = "check_updates"    // update.check
	FixGoOnline       = "go_online"        // tunnel.set_offline, offline false
	FixOpenToken      = "open_token"       // Settings at the token field
	FixOpenSite       = "open_site"        // the site's screen
	FixOpenSiteWAF    = "open_site_firewall"
	FixOpenActivity   = "open_activity" // Activity filtered to a site and rule
	FixOpenBackups    = "open_backups"
)

// doctorFixMethods is Doctor's fix list: each fix id and the one existing
// control method it calls ("" for Repair and the open-a-screen fixes, which
// call none). The control panel refuses a fix that is not on this list, or
// one whose method differs (ADR-0012 section 5).
var doctorFixMethods = map[string]string{
	FixRepair:         "",
	FixStopServing:    MethodSiteSetEnabled,
	FixTurnOnBlocking: MethodSitePut,
	FixTurnOnUpdates:  MethodUpdateSetCheck,
	FixCheckUpdates:   MethodUpdateCheck,
	FixGoOnline:       MethodTunnelOffline,
	FixOpenToken:      "",
	FixOpenSite:       "",
	FixOpenSiteWAF:    "",
	FixOpenActivity:   "",
	FixOpenBackups:    "",
}

// Doctor result bounds (S-78).
const (
	MaxDoctorChecks   = 8*256 + 32 // 8 results per site at most (MaxSites 256), and the others
	MaxDoctorParams   = 8
	MaxDoctorParamLen = 256
)

// DoctorResult is doctor.run's answer.
type DoctorResult struct {
	Checks     []DoctorCheck `json:"checks"`
	Started    time.Time     `json:"started"`
	DurationMs int64         `json:"duration_ms"`
}

// DoctorCheck is one check's result: closed-set codes and a few named,
// bounded parameters. The supervisor writes no sentences into it (S-78).
type DoctorCheck struct {
	ID     string            `json:"id"`
	Group  string            `json:"group"`
	State  string            `json:"state"`
	Reason string            `json:"reason"`
	Params map[string]string `json:"params,omitempty"`
	Fix    *DoctorFix        `json:"fix,omitempty"`
}

// DoctorFix names a result's fix: an id from DoctorFixMethods, the method it
// calls, and the site it applies to. The parameters of the call follow from
// the id (FixStopServing is site.set_enabled with this site and enabled
// false, and so on), so a result cannot carry other parameters.
type DoctorFix struct {
	ID     string `json:"id"`
	Method string `json:"method,omitempty"`
	SiteID string `json:"site_id,omitempty"`
	RuleID int    `json:"rule_id,omitempty"`
}

// DoctorFixMethod returns the method a fix calls ("" for Repair and the fixes
// that open a screen), and whether the fix is on Doctor's list. The list
// cannot be changed from outside this package.
func DoctorFixMethod(id string) (string, bool) {
	m, ok := doctorFixMethods[id]
	return m, ok
}

// DoctorFixes returns a copy of Doctor's fix list.
func DoctorFixes() map[string]string {
	return maps.Clone(doctorFixMethods)
}
