package supervisor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/tunnel"
)

// firewallRulesKey is where Windows Firewall keeps its local rules. Users
// may read it (KR for BUILTIN\Users, measured 28 Nov 2026), so Doctor reads
// it without starting a process and without a new dependency.
const firewallRulesKey = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`

// readFirewallRules returns the rules named like setup's two block rules.
func readFirewallRules() ([]FirewallRule, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, firewallRulesKey, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close() //nolint:errcheck // nothing to do on failure
	names, err := k.ReadValueNames(maxRules)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var out []FirewallRule
	for _, n := range names {
		v, _, err := k.GetStringValue(n)
		if err != nil {
			continue
		}
		r, ok := ParseFirewallRule(v)
		if !ok {
			continue
		}
		if name := r.one("Name"); name == FirewallRuleSelf || name == FirewallRuleCloudflared {
			out = append(out, r)
		}
	}
	return out, nil
}

// firewallProfiles are the three profiles, by their registry key names and
// the names a result shows.
var firewallProfiles = [][2]string{{"DomainProfile", "Domain"}, {"StandardProfile", "Private"}, {"PublicProfile", "Public"}}

// Group Policy settings win over local ones (WindowsFirewall policy keys).
const (
	firewallPolicyKey = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	firewallGPOKey    = `SOFTWARE\Policies\Microsoft\WindowsFirewall`
)

// firewallOff names a profile in which Windows Firewall is off, or in which
// Group Policy tells it to ignore local rules (AllowLocalPolicyMerge 0), so
// setup's block rules would not apply. Missing values mean the defaults: on,
// local rules merged. Inbound block rules win over allow rules in Windows
// Firewall, so an allow rule cannot override them.
func firewallOff() (string, error) {
	for _, p := range firewallProfiles {
		gpoName := p[0]
		if gpoName == "StandardProfile" {
			gpoName = "PrivateProfile"
		}
		enabled, err := readDWORD(firewallGPOKey+`\`+gpoName, "EnableFirewall")
		if err != nil {
			return "", err
		}
		if enabled < 0 {
			if enabled, err = readDWORD(firewallPolicyKey+`\`+p[0], "EnableFirewall"); err != nil {
				return "", err
			}
		}
		if enabled == 0 {
			return p[1], nil
		}
		merge, err := readDWORD(firewallGPOKey+`\`+gpoName, "AllowLocalPolicyMerge")
		if err != nil {
			return "", err
		}
		if merge == 0 {
			return p[1], nil
		}
	}
	return "", nil
}

// readDWORD reads a DWORD under HKLM, or -1 when the key or value is absent.
func readDWORD(path, name string) (int64, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return -1, nil
	}
	if err != nil {
		return 0, err
	}
	defer k.Close() //nolint:errcheck // nothing to do on failure
	v, _, err := k.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return -1, nil
	}
	if err != nil {
		return 0, err
	}
	return int64(v & 0xffffffff), nil // #nosec G115 -- a DWORD fits
}

// expandEnv expands %VAR% the way the firewall stores program paths.
func expandEnv(s string) string {
	if x, err := registry.ExpandString(s); err == nil {
		return x
	}
	return s
}

// installDir is the folder of the running soireehost.exe.
func installDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Dir(exe), nil
}

// maxCloudflaredBytes bounds the hash of cloudflared.exe.
const maxCloudflaredBytes = 512 << 20

// checkInstalledFiles is fs.binaries: the program folder and soireehost.exe
// pass the start check (S-22), and cloudflared.exe matches its pin (S-23).
func checkInstalledFiles() (reason, file string) {
	exe, err := os.Executable()
	if err != nil {
		return ipc.ReasonMissing, "soireehost.exe"
	}
	if err := checkProgram(exe); err != nil {
		return ipc.ReasonChanged, "soireehost.exe"
	}
	f, err := os.Open(filepath.Join(filepath.Dir(exe), tunnel.ExeName)) // #nosec G304 -- fixed name in the install folder
	if err != nil {
		return ipc.ReasonMissing, tunnel.ExeName
	}
	defer f.Close() //nolint:errcheck // read only
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxCloudflaredBytes)); err != nil {
		return ipc.ReasonMissing, tunnel.ExeName
	}
	if hex.EncodeToString(h.Sum(nil)) != tunnel.CloudflaredSHA256 {
		return ipc.ReasonChanged, tunnel.ExeName
	}
	return "", ""
}

// freeBytes is the free space the supervisor may use on path's volume.
func freeBytes(path string) (uint64, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var free, total, all uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, &total, &all); err != nil {
		return 0, err
	}
	return free, nil
}
