package supervisor

import (
	"strings"
	"testing"
)

// FuzzParseFirewallRule: the firewall rule store is written by
// administrators and the firewall service, not by SoiréeHost; whatever it
// holds, the parser and the comparison never panic, and a rule that is not
// an inbound Block rule for the installed program never passes.
func FuzzParseFirewallRule(f *testing.F) {
	f.Add(`v2.33|Action=Block|Active=TRUE|Dir=In|App=C:\SH\soireehost.exe|Name=` + FirewallRuleSelf + "|")
	f.Add(`v2.33|Action=Allow|Active=FALSE|Dir=Out|Protocol=6|Profile=Public|RPort=2869|App=%SystemRoot%\system32\svchost.exe|Name=@FirewallAPI.dll,-32765|`)
	f.Add("v2.10||=|Name=")
	f.Fuzz(func(t *testing.T, s string) {
		r, ok := ParseFirewallRule(s)
		if !ok {
			return
		}
		if blockRuleOK(r, `C:\SH\soireehost.exe`) {
			if !strings.EqualFold(r.one("Action"), "Block") || !strings.EqualFold(r.one("Dir"), "In") || !strings.EqualFold(r.one("Active"), "TRUE") {
				t.Fatalf("passed a rule that does not block inbound: %q", s)
			}
		}
		_, _ = compareBlockRules([]FirewallRule{r}, `C:\SH`)
	})
}
