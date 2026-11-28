package supervisor

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/tunnel"
)

// The two Windows Firewall rules setup adds (S-02). Setup uses these names,
// so the two cannot drift apart.
const (
	FirewallRuleSelf        = "SoireeHost block inbound soireehost.exe"
	FirewallRuleCloudflared = "SoireeHost block inbound cloudflared.exe"
)

// Bounds on the firewall rule store, which administrators and the firewall
// service write: a rule string longer than maxRuleText is skipped, and
// reading stops after maxRules values.
const (
	maxRuleText = 8 << 10
	maxRules    = 20000
)

// FirewallRule is one rule from the firewall's rule store: each field of its
// "v2.x|Key=Value|..." string. A key may appear more than once (Profile).
type FirewallRule struct {
	Fields map[string][]string
}

// one returns a field's only value, or "" when it is missing or repeated.
func (r FirewallRule) one(key string) string {
	if v := r.Fields[key]; len(v) == 1 {
		return v[0]
	}
	return ""
}

// ParseFirewallRule reads one rule string as the firewall stores it in the
// registry. It reports false for text that is not a rule.
func ParseFirewallRule(s string) (FirewallRule, bool) {
	if len(s) > maxRuleText {
		return FirewallRule{}, false
	}
	parts := strings.Split(s, "|")
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "v2.") {
		return FirewallRule{}, false
	}
	r := FirewallRule{Fields: map[string][]string{}}
	for _, p := range parts[1:] {
		if p == "" {
			continue
		}
		k, v, ok := strings.Cut(p, "=")
		if !ok || k == "" {
			return FirewallRule{}, false
		}
		r.Fields[k] = append(r.Fields[k], v)
	}
	return r, true
}

// ruleKeysAllowed are the keys a block rule as setup adds it may carry. Any
// other key (a port, an address, a protocol, a service, an interface) narrows
// the rule, so it no longer blocks everything inbound for the program.
var ruleKeysAllowed = []string{"Action", "Active", "Dir", "App", "Name", "Desc", "EmbedCtxt", "Profile"}

// compareBlockRules checks that each of setup's two block rules exists, is
// enabled, inbound, Block, for every profile, and names the installed
// program (S-02). It returns a reason and the rule's name, or "".
func compareBlockRules(rules []FirewallRule, programDir string) (reason, name string) {
	want := [][2]string{
		{FirewallRuleSelf, filepath.Join(programDir, "soireehost.exe")},
		{FirewallRuleCloudflared, filepath.Join(programDir, tunnel.ExeName)},
	}
	for _, w := range want {
		found := false
		for _, r := range rules {
			if r.one("Name") != w[0] {
				continue
			}
			found = true
			if !blockRuleOK(r, w[1]) {
				return ipc.ReasonDiffers, w[0]
			}
		}
		if !found {
			return ipc.ReasonMissing, w[0]
		}
	}
	return "", ""
}

func blockRuleOK(r FirewallRule, program string) bool {
	for k := range r.Fields {
		if !slices.Contains(ruleKeysAllowed, k) {
			return false
		}
	}
	if !strings.EqualFold(r.one("Action"), "Block") || !strings.EqualFold(r.one("Active"), "TRUE") || !strings.EqualFold(r.one("Dir"), "In") {
		return false
	}
	if !strings.EqualFold(filepath.Clean(expandEnv(r.one("App"))), filepath.Clean(program)) {
		return false
	}
	// no Profile field means every profile; otherwise all three are named
	if prof := r.Fields["Profile"]; len(prof) > 0 {
		for _, want := range []string{"Domain", "Private", "Public"} {
			if !slices.ContainsFunc(prof, func(p string) bool { return strings.EqualFold(p, want) }) {
				return false
			}
		}
	}
	return true
}
