// Package setup is the elevated setup role: install, repair, apply a
// verified update, uninstall. See docs/adr/0006-supervisor-ipc-and-stores.md
// and docs/adr/0010-setup-role.md.
package setup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/TheAlsaadi/SoireeHost/internal/sitecheck"
	"github.com/TheAlsaadi/SoireeHost/internal/supervisor"
	"github.com/TheAlsaadi/SoireeHost/internal/version"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec/sdparse"
)

// Layout is where setup puts things.
type Layout struct {
	ProgramDir string // %ProgramFiles%\SoireeHost
	DataRoot   string // %ProgramData%\SoireeHost
}

// Exe is the installed binary.
func (l Layout) Exe() string { return filepath.Join(l.ProgramDir, ExeName) }

// DefaultLayout reads the folders from Windows.
func DefaultLayout() (Layout, error) {
	loc, err := sitecheck.DefaultLocations()
	if err != nil {
		return Layout{}, err
	}
	return Layout{
		ProgramDir: filepath.Join(loc.ProgramFiles[0], "SoireeHost"),
		DataRoot:   filepath.Join(loc.ProgramData, "SoireeHost"),
	}, nil
}

type serviceSpec struct {
	name, display, description, role string
	start                            uint32
}

var services = []serviceSpec{
	{winsec.SupervisorService, "SoiréeHost", "Runs SoiréeHost: keeps settings and secrets, and starts the web server and tunnel.", "service", mgr.StartAutomatic},
	{winsec.WebService, "SoiréeHost web server", "Serves SoiréeHost sites on this PC only. Started by SoiréeHost.", "worker", mgr.StartManual},
	{winsec.TunnelService, "SoiréeHost tunnel", "Connects SoiréeHost to Cloudflare. Started by SoiréeHost.", "tunnel", mgr.StartManual},
}

// Install installs SoiréeHost from the running binary, or upgrades or
// repairs an install of the same or an older version. It must run elevated.
func Install(l Layout) error {
	sid, err := requireAdmin()
	if err != nil {
		return err
	}
	unlock, err := lockSetup()
	if err != nil {
		return err
	}
	defer unlock()
	kind, err := decideInstall(installedVersion(), version.Current())
	if err != nil {
		return err
	}
	// an interrupted update is finished or undone before anything else; a
	// version put back by it needs none of its own steps, because this one
	// installs itself over it next
	_ = winsec.EnablePrivileges("SeBackupPrivilege", "SeRestorePrivilege", "SeDebugPrivilege")
	if _, err := recoverUpdate(l, sid); err != nil && ExitCode(err) != CodeRolledBack {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	// Open the program now, before anything waits, and keep it open: the
	// copy below reads this handle, so what is installed is the file that
	// was checked here, whatever happens to the path meanwhile (DR-9).
	img, err := openSelf(self, sid)
	if err != nil {
		return err
	}
	defer img.Close() //nolint:errcheck // read-only
	if err := winsec.EnablePrivileges("SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege"); err != nil {
		return err
	}
	// a running install holds the binary open; stop it before replacing it
	restore, err := requireStopped()
	if err != nil {
		return err
	}
	if err := copyBinary(img, self, l.Exe()); err != nil {
		// copyBinary leaves the installed program as it was
		restore()
		return fmt.Errorf("copying the program: %w", err)
	}
	if err := installSteps(l, sid); err != nil {
		if kind != installRepair {
			// The new program is in place but its steps are not all done:
			// started now, it would run on a mixed install (SF-1).
			return fmt.Errorf("%w; SoiréeHost was left stopped, because the new version is only partly installed: run setup again", err)
		}
		restore()
		return err
	}
	// start at sign-in, for the installing user (owner decision of 15 Nov
	// 2026); a failure here is not worth failing the install for
	_ = writeRunEntry(l)
	return startSupervisor()
}

// Repair runs every install step except copying the program, from the
// installed program only (ADR-0010).
//
// During an update, apply-update holds the setup lock and starts the new
// version's repair; that child alone runs without the lock, and it is
// recognised by the journal, which names its parent (ADR-0010).
func Repair(l Layout) error {
	sid, err := requireAdmin()
	if err != nil {
		return err
	}
	if err := requireInstalledCopy(l); err != nil {
		return err
	}
	unlock, err := lockSetup()
	child := false
	if err != nil {
		if ExitCode(err) != CodeBusy || !childOfUpdater(l) {
			return err
		}
		child, unlock = true, func() {}
	}
	defer unlock()
	if err := winsec.EnablePrivileges("SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege"); err != nil {
		return err
	}
	// SeDebugPrivilege lets setup wait for each service's process to end
	_ = winsec.EnablePrivileges("SeDebugPrivilege")
	if !child {
		rec, err := recoverUpdate(l, sid)
		if err != nil {
			return err
		}
		if rec.rolledBack {
			// the restored version's own steps run here or in its own
			// repair (PR3-2)
			return finishRestored(l, rec, unlock, fail(CodeRolledBack, errors.New("an interrupted update was undone and the previous version restored and set up again")))
		}
	}
	// cloudflared.exe is open while the tunnel runs
	restore, err := requireStopped()
	if err != nil {
		return err
	}
	if err := installSteps(l, sid); err != nil {
		// repair writes this program's own files again, so what is in place
		// is one version whichever step failed (SF-1)
		restore()
		return err
	}
	if !child {
		clearUpdateLeftovers(l)
	}
	return startSupervisor()
}

// installSteps are the steps install and repair share: everything after the
// program is in place, up to starting the supervisor.
func installSteps(l Layout, sid string) error {
	// S-23: only this elevated role unpacks cloudflared, into the program
	// folder; install and repair both write it again
	if _, err := installCloudflared(l); err != nil {
		return fmt.Errorf("unpacking cloudflared: %w", err)
	}
	// S-02: block inbound traffic to both programs
	if err := addFirewallRules(l); err != nil {
		return err
	}
	if err := makeFolders(l.DataRoot, sid); err != nil {
		return fmt.Errorf("creating data folders: %w", err)
	}
	if err := writeControlUsers(l.DataRoot, sid); err != nil {
		return err
	}
	// S-37: MCP is off after every install and repair
	if err := os.Remove(supervisor.Paths{Root: l.DataRoot}.MCPStateFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("turning MCP off: %w", err)
	}
	if err := registerServices(l.Exe()); err != nil {
		return err
	}
	registerEventSources()
	return writeAppsEntry(l, version.Current())
}

// openSelf refuses to install from a folder that another account could
// change, then opens the program so that no one can replace or rename it
// until setup ends (no write or delete sharing). Setup runs as an
// administrator and copies itself into Program Files to run as three
// services, so a file another user swapped in at that path would be
// installed in its place (DR-9). Accepted writers: the person running setup,
// Administrators, SYSTEM, TrustedInstaller, and the owner placeholders
// CREATOR OWNER and OWNER RIGHTS.
func openSelf(self, user string) (*os.File, error) {
	allowed := []string{winsec.SIDSystem, winsec.SIDAdministrators, user, winsec.SIDTrustedInstaller, winsec.SIDCreatorOwner, winsec.SIDOwnerRights}
	for _, p := range []string{filepath.Dir(self), self} {
		if err := winsec.CheckWriters(p, allowed...); errors.Is(err, winsec.ErrLinkInPath) {
			return nil, fail(CodeUnsafeSource, fmt.Errorf("refusing to install from %s, because it is reached through a link or junction (%w); "+
				"copy soireehost.exe to a plain folder that only you and administrators can change, and run setup from there",
				filepath.Dir(self), err))
		} else if err != nil {
			return nil, fail(CodeUnsafeSource, fmt.Errorf("refusing to install from %s, because another account could replace the program there (%w); "+
				"copy soireehost.exe to a folder only you and administrators can change, such as your Downloads folder, and run setup from there",
				filepath.Dir(self), err))
		}
	}
	p, err := windows.UTF16PtrFromString(self)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", self, err)
	}
	return os.NewFile(uintptr(h), self), nil
}

// copyBinary copies the program open as in (found at src) to dst, unless
// src is dst.
func copyBinary(in *os.File, src, dst string) error {
	if a, err := filepath.Abs(src); err == nil && strings.EqualFold(a, dst) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil { // #nosec G301 -- Program Files permissions are inherited from Windows (Administrators write, Users read)
		return err
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return err
	}
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755) // #nosec G302 G304 -- program file under Program Files
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return replaceProgram(tmp, dst)
}

// replaceProgram moves src over dst. A control panel still running from
// dst (the tray starts at sign-in) keeps it open, and Windows refuses to
// replace a running program but allows renaming it: the old file is then
// moved aside and deleted at the next restart, as uninstall does.
func replaceProgram(src, dst string) error {
	err := moveFile(src, dst)
	if err == nil || !exists(dst) {
		return err
	}
	aside, aerr := moveAside(dst)
	if aerr != nil {
		return err
	}
	if err := moveFile(src, dst); err != nil {
		// put the old program back where it was
		_ = moveFile(aside, dst)
		return err
	}
	return nil
}

// makeFolders creates %ProgramData%\SoireeHost and its subfolders with the
// ADR-0006 descriptors.
func makeFolders(root, caller string) error {
	sup, web, tun := winsec.SupervisorAccount(), winsec.WebAccount(), winsec.TunnelAccount()
	p := supervisor.Paths{Root: root}
	// Every folder gets an explicit owner, so nothing created earlier by
	// another account keeps an owner's rights. Secrets are owned by SYSTEM:
	// the supervisor's S-22 check allows no one else there.
	// The table is the supervisor's, which checks the same folders at every
	// start. The control pipe's name may be read by the user named in
	// control-users.json, which writeControlUsers sets to caller.
	var steps []struct{ path, sddl string }
	for _, f := range p.Folders(supervisor.Identity{Supervisor: sup, Web: web, Tunnel: tun}, []string{caller}) {
		steps = append(steps, struct{ path, sddl string }{f.Path, "O:" + f.Owner + f.SDDL})
	}
	// Whether the root already exists is decided by creating it: a separate
	// check and create would leave a gap in which a standard user could
	// create it first (DR-8). An existing root, and everything inside it,
	// must belong to Administrators, SYSTEM or a SoiréeHost service.
	if err := winsec.CreateFolderSDDL(root, steps[0].sddl); err != nil {
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return fmt.Errorf("%s: %w", root, err)
		}
		if err := checkDataRoot(root); err != nil {
			return err
		}
		// lock the root first, so nothing new can be planted while the
		// walk below runs
		if err := winsec.ForceSDDL(root, steps[0].sddl); err != nil {
			return fmt.Errorf("%s: %w", root, err)
		}
		if err := checkContents(root, caller, string(sup), string(web), string(tun)); err != nil {
			return err
		}
	} else {
		steps = steps[1:] // the root is steps[0]
	}
	for _, s := range steps {
		fi, err := os.Lstat(s.path)
		if errors.Is(err, os.ErrNotExist) {
			// A new folder is created with its final descriptor in the same
			// call. Created any other way it would carry %ProgramData%'s
			// permissions for a moment, long enough for a standard user to
			// plant a subfolder or file inside it (Phase 2 security review).
			if err := winsec.CreateFolderSDDL(s.path, s.sddl); err != nil {
				return fmt.Errorf("%s: %w", s.path, err)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", s.path, err)
		}
		if !fi.IsDir() || fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return fmt.Errorf("refusing to install: %s is not a plain folder (a link or junction?)", s.path)
		}
		// on a reinstall the folders already lock out even their owner, so
		// the descriptor is written with SeRestorePrivilege
		if err := winsec.ForceSDDL(s.path, s.sddl); err != nil {
			return fmt.Errorf("%s: %w", s.path, err)
		}
	}
	return nil
}

// checkDataRoot refuses an existing %ProgramData%\SoireeHost that is a link
// or junction, or that is owned by anyone but Administrators or SYSTEM. A
// standard user can create folders in %ProgramData%, so one could create
// this folder before the first install, plant a config or a junction in it,
// and keep an owner's rights over it.
func checkDataRoot(root string) error {
	fi, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return fmt.Errorf("refusing to install: %s is not a plain folder (a link or junction?); delete it and run setup again", root)
	}
	sd, err := windows.GetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("reading the owner of %s: %w", root, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("%s has no owner", root)
	}
	if o := owner.String(); o != winsec.SIDAdministrators && o != winsec.SIDSystem {
		return fmt.Errorf("refusing to install: %s already exists and was created by another account (%s); delete it and run setup again", root, o)
	}
	return nil
}

// checkContents refuses an existing data root that holds a link, junction or
// hard-linked file, or anything owned by an account other than
// Administrators, SYSTEM, the administrator running setup, or a SoiréeHost
// service. Re-permissioning sets only
// the folders' own descriptors, so anything a standard user planted inside
// before setup ran (a folder that lets everyone write, a config, an audit
// log) would otherwise survive the install (DR-8). The walk opens every
// entry through its parent's handle, so it cannot be redirected while it
// runs.
func checkContents(root string, services ...string) error {
	allowed := append([]string{winsec.SIDAdministrators, winsec.SIDSystem}, services...)
	return winsec.WalkTree(root, func(e winsec.TreeEntry) error {
		name := filepath.Join(root, e.Rel)
		if e.IsLink() || (!e.IsDir() && e.Links > 1) {
			return fmt.Errorf("refusing to install: %s is a link; delete %s and run setup again", name, root)
		}
		sd, err := windows.GetSecurityInfo(e.Handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return fmt.Errorf("reading the owner of %s: %w", name, err)
		}
		owner, _, err := sd.Owner()
		if err != nil || owner == nil {
			return fmt.Errorf("%s has no owner", name)
		}
		if !slices.Contains(allowed, owner.String()) {
			return fmt.Errorf("refusing to install: %s was created by another account (%s) and may have been planted; "+
				"check it, delete it if you do not recognise it, and run setup again", name, owner)
		}
		return nil
	})
}

// registerEventSources lets each service write to the Application event
// log under its own name. A source that already exists is replaced.
func registerEventSources() {
	for _, name := range eventSources() {
		_ = eventlog.Remove(name)
		_ = eventlog.InstallAsEventCreate(name, eventlog.Error|eventlog.Warning|eventlog.Info)
	}
}

// eventSources are the three services' sources and setup's own (ADR-0010).
func eventSources() []string {
	names := []string{EventSource}
	for _, spec := range services {
		names = append(names, spec.name)
	}
	return names
}

// Report writes the outcome of a setup command to the Application event
// log under EventSource (ADR-0010): setup started from the Windows prompt
// has no console, so this is where its detail goes. Setup's errors never
// carry a secret. Nothing is written if the log cannot be opened.
func Report(cmd Command, err error) {
	el, oerr := eventlog.Open(EventSource)
	if oerr != nil {
		return
	}
	defer el.Close() //nolint:errcheck // nothing to do on failure
	kind, id, text := eventFor(cmd, err)
	switch kind {
	case eventInfo:
		_ = el.Info(id, text)
	case eventWarning:
		_ = el.Warning(id, text)
	default:
		_ = el.Error(id, text)
	}
}

// requireStopped stops the installed services before their files or folders
// are changed. One that does not stop ends the action, as in apply-update
// (sharp-edges finding SE7-8), and the services are put back as they were.
// On success it returns restore, which the caller runs if a later step
// fails, so a failed install or repair does not leave SoiréeHost stopped
// (SF-1). Either way the supervisor is started again only if a service was
// running before; it starts the workers itself. On a first install nothing
// was running and nothing is started.
func requireStopped() (restore func(), err error) {
	wasRunning := servicesRunning()
	restore = func() {
		if wasRunning {
			_ = startSupervisor()
		}
	}
	if stopServices() {
		return restore, nil
	}
	restore()
	return nil, fail(CodeFailed, errors.New("a SoiréeHost service did not stop; restart the PC and run setup again"))
}

func writeControlUsers(root, user string) error {
	b, err := json.Marshal(supervisor.ControlUsers{Users: []string{user}})
	if err != nil {
		return err
	}
	// The file is written with an explicit owner and descriptor, so it never
	// depends on the elevated token's default owner (which is the user's own
	// account on a full administrator token) or on an earlier file's.
	p := supervisor.Paths{Root: root}.ControlUsersFile()
	sup := winsec.SupervisorAccount()
	sddl := "O:" + winsec.SIDAdministrators + "D:P(A;;FA;;;" + winsec.SIDSystem + ")(A;;FA;;;" + winsec.SIDAdministrators + ")(A;;FR;;;" + string(sup) + ")"
	return winsec.WriteFileSDDL(p, sddl, b)
}

func registerServices(exe string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connecting to the service manager: %w", err)
	}
	defer m.Disconnect() //nolint:errcheck // nothing to do on failure
	for _, spec := range services {
		cfg := mgr.Config{
			ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
			StartType:        spec.start,
			ErrorControl:     mgr.ErrorNormal,
			DisplayName:      spec.display,
			Description:      spec.description,
			ServiceStartName: `NT SERVICE\` + spec.name,
			SidType:          windows.SERVICE_SID_TYPE_RESTRICTED,
		}
		s, err := m.OpenService(spec.name)
		if err == nil {
			cfg.BinaryPathName = quote(exe) + " " + spec.role
			err = s.UpdateConfig(cfg)
		} else {
			s, err = m.CreateService(spec.name, exe, cfg, spec.role)
		}
		if err != nil {
			return fmt.Errorf("registering %s: %w", spec.name, err)
		}
		err = configureService(s, spec)
		_ = s.Close()
		if err != nil {
			return fmt.Errorf("configuring %s: %w", spec.name, err)
		}
	}
	return nil
}

// configureService trims privileges, sets recovery for the supervisor, and
// locks the worker services so only the supervisor may start and stop them.
func configureService(s *mgr.Service, spec serviceSpec) error {
	if err := setRequiredPrivileges(s.Handle, "SeChangeNotifyPrivilege"); err != nil {
		return err
	}
	if spec.name == winsec.SupervisorService {
		actions := []mgr.RecoveryAction{
			{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		}
		if err := s.SetRecoveryActions(actions, 24*60*60); err != nil {
			return err
		}
		return s.SetRecoveryActionsOnNonCrashFailures(true)
	}
	sd, err := windows.SecurityDescriptorFromString(winsec.WorkerServiceSDDL(winsec.SupervisorAccount()))
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// setRequiredPrivileges sets SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO: the
// service's token gets only these privileges (S-20).
func setRequiredPrivileges(h windows.Handle, privs ...string) error {
	var multi []uint16
	for _, p := range privs {
		u, err := windows.UTF16FromString(p)
		if err != nil {
			return err
		}
		multi = append(multi, u...)
	}
	multi = append(multi, 0)
	info := struct{ privileges *uint16 }{&multi[0]}
	// #nosec G103 -- SERVICE_REQUIRED_PRIVILEGES_INFO is one pointer to a multi-string, as the API defines
	return windows.ChangeServiceConfig2(h, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&info)))
}

// startSupervisor starts the supervisor service, which starts the workers.
// It first sets the service to start automatically again, undoing
// holdSupervisor: every start setup means to make goes through here.
func startSupervisor() error {
	if err := setSupervisorStart(windows.SERVICE_AUTO_START); err != nil {
		return err
	}
	return startService(winsec.SupervisorService)
}

// startService starts one service as it is configured.
func startService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck // nothing to do on failure
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close() //nolint:errcheck // nothing to do on failure
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("starting %s: %w", name, err)
	}
	return nil
}

// holdSupervisor sets the supervisor service to disabled while an update
// changes its files or settings (post-Stage 3 review finding PR3-4). The
// service manager's recovery action, scheduled 5, 30 or 60 seconds after a
// failure, cannot be cancelled once queued, but it cannot start a disabled
// service. A service that is running keeps running; the caller stops it.
// startSupervisor and every install or repair (registerServices) set the
// start type back, so a setup run interrupted here heals at the next one.
func holdSupervisor() error {
	return setSupervisorStart(windows.SERVICE_DISABLED)
}

// setSupervisorStart changes only the supervisor's start type.
func setSupervisorStart(start uint32) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck // nothing to do on failure
	s, err := m.OpenService(winsec.SupervisorService)
	if err != nil {
		return err
	}
	defer s.Close() //nolint:errcheck // nothing to do on failure
	if err := windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, start, windows.SERVICE_NO_CHANGE,
		nil, nil, nil, nil, nil, nil, nil); err != nil {
		return fmt.Errorf("setting the start type of %s: %w", winsec.SupervisorService, err)
	}
	return nil
}

// Uninstall stops and removes the three services and the program folder.
// With purge it also removes %ProgramData%\SoireeHost, taking ownership of
// folders that only the services could otherwise open.
func Uninstall(l Layout, purge bool) error {
	if _, err := requireAdmin(); err != nil {
		return err
	}
	unlock, err := lockSetup()
	if err != nil {
		return err
	}
	defer unlock()
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck // nothing to do on failure
	// SeDebugPrivilege lets stopAndWait open each service's process
	_ = winsec.EnablePrivileges("SeDebugPrivilege")
	var errs []error
	allStopped := true
	// Record every service's process before stopping anything: the
	// supervisor stops the workers itself, and a worker that then reports
	// "stopped" shows no process id even if its process is still running.
	var pids []uint32
	for _, spec := range services {
		if s, err := m.OpenService(spec.name); err == nil {
			if st, err := s.Query(); err == nil && st.ProcessId != 0 {
				pids = append(pids, st.ProcessId)
			}
			_ = s.Close()
		}
	}
	// supervisor first: it stops both workers itself
	for _, spec := range services {
		s, err := m.OpenService(spec.name)
		if err != nil {
			// one that exists but cannot be opened may still run (SF-2)
			if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
				allStopped = false
				errs = append(errs, fmt.Errorf("opening %s: %w", spec.name, err))
			}
			continue
		}
		if !stopAndWait(s) {
			allStopped = false
		}
		if err := s.Delete(); err != nil {
			errs = append(errs, fmt.Errorf("removing %s: %w", spec.name, err))
		}
		_ = s.Close()
		_ = eventlog.Remove(spec.name)
	}
	_ = eventlog.Remove(EventSource)
	for _, pid := range pids {
		if !processExited(pid, 10*time.Second) {
			allStopped = false
		}
	}
	removeFirewallRules(l)
	// S-37: MCP is off after uninstall too, so a kept data folder never
	// brings it back on with a later install of another build
	if err := os.Remove(supervisor.Paths{Root: l.DataRoot}.MCPStateFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("turning MCP off: %w", err))
	}
	if err := removeAppsEntry(); err != nil {
		errs = append(errs, err)
	}
	removeRunEntry()
	// the program folder goes now; files still in use, this program among
	// them, go at the next restart (ADR-0010)
	if _, err := removeProgramFolder(l.ProgramDir, removedFolderSDDL); err != nil {
		errs = append(errs, err)
	}
	if purge && !allStopped {
		// A service process still running could change the data folder while
		// it is taken over, so the purge waits for a restart (DR-7).
		errs = append(errs, fail(CodeDataKept, errors.New("a SoiréeHost service did not stop, so the data folder was kept; restart the PC and run uninstall --purge again")))
	} else if purge {
		if err := takeBack(l.DataRoot); err != nil {
			errs = append(errs, err)
		} else if err := os.RemoveAll(l.DataRoot); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// stopAndWait stops a service and reports whether its process has exited.
// A service can report "stopped" and keep running, so the process itself is
// waited on.
func stopAndWait(s *mgr.Service) bool {
	st, err := s.Query()
	if err != nil {
		return false
	}
	pid := st.ProcessId
	if st.State != svc.Stopped {
		if st, err = s.Control(svc.Stop); err != nil {
			if st, err = s.Query(); err != nil {
				return false
			}
		}
		deadline := time.Now().Add(20 * time.Second)
		for st.State != svc.Stopped && time.Now().Before(deadline) {
			time.Sleep(250 * time.Millisecond)
			if st, err = s.Query(); err != nil {
				return false
			}
			if st.ProcessId != 0 {
				pid = st.ProcessId
			}
			// a service that was still starting refused the stop; ask
			// again once it runs
			if st.State == svc.Running {
				if c, err := s.Control(svc.Stop); err == nil {
					st = c
				}
			}
		}
		if st.State != svc.Stopped {
			return false
		}
	}
	return processExited(pid, 10*time.Second)
}

// processExited waits up to wait for process pid to end. A pid that no
// longer exists counts as ended.
func processExited(pid uint32, wait time.Duration) bool {
	if pid == 0 {
		return true
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return errors.Is(err, windows.ERROR_INVALID_PARAMETER)
	}
	defer windows.CloseHandle(h)                                             //nolint:errcheck // nothing to do on failure
	ev, err := windows.WaitForSingleObject(h, uint32(wait/time.Millisecond)) // #nosec G115 -- a few seconds
	return err == nil && ev == windows.WAIT_OBJECT_0
}

// takeBack makes Administrators owner of root and everything under it, with
// full control, so an elevated uninstall can delete folders that only the
// services could open.
func takeBack(root string) error {
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := winsec.EnablePrivileges("SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege"); err != nil {
		return err
	}
	d, err := sdparse.Parse("O:" + winsec.SIDAdministrators + "D:P(A;OICI;FA;;;" + winsec.SIDAdministrators + ")")
	if err != nil {
		return err
	}
	// WalkTree opens each entry through its parent's handle and never enters
	// a link, so a junction swapped in during the walk is taken over as a
	// link object and its target is never touched (DR-7). A file with
	// several hard links is not re-permissioned (that would change its other
	// ends too); RemoveAll unlinks it through the folder, which
	// Administrators then control.
	return winsec.WalkTree(root, func(e winsec.TreeEntry) error {
		if !e.IsDir() && e.Links > 1 {
			return nil
		}
		if err := windows.SetKernelObjectSecurity(e.Handle, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, d.SD); err != nil {
			return fmt.Errorf("taking ownership of %s: %w", filepath.Join(root, e.Rel), err)
		}
		return nil
	})
}
