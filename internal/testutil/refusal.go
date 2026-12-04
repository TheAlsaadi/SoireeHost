package testutil

import (
	"bytes"
	"regexp"
)

// refusalProvisioning is cloudflared's own report of the answer Cloudflare's
// quick-tunnel service gave when it asked for a new quick tunnel. The service
// answers 429 when it limits an address and 503 when it is unwell; the same
// words appear with and without Cloudflare's own message after them
// ("status 429: [10000] Tunnelstore request failed"). Only that request makes
// cloudflared print this sentence, so a 429 or 503 that a site answered with
// can never match it.
var refusalProvisioning = regexp.MustCompile(`quick tunnel provisioning failed with status (?:429|503)(?:\D|$)`)

// refusalTunnelstore is Cloudflare's own message with a 429 or 503 in front
// of it, in any other wording cloudflared puts around it.
var refusalTunnelstore = regexp.MustCompile(`status (?:429|503)\b.*Tunnelstore`)

// QuickTunnelRefusal looks through cloudflared's log (the tunnel launcher's
// cloudflared.log, whose lines start with "[quick SITE] " or "[token] ") for
// Cloudflare's explicit refusal to make a quick tunnel: status 429 or 503
// from the quick-tunnel service. It returns the first such line and true, without
// the "[quick SITE] " prefix when a site is named. With siteID set only that quick share's own lines count,
// so a refusal an earlier test met cannot excuse a later one.
//
// Anything else returns false: a timeout, a crash, another status, a 429 or
// 503 from somewhere other than the quick-tunnel service, an empty log. A
// caller that skips a test on a true result must let every other cause fail
// the test.
func QuickTunnelRefusal(log []byte, siteID string) (string, bool) {
	var prefix []byte
	if siteID != "" {
		prefix = []byte("[quick " + siteID + "] ")
	}
	for line := range bytes.Lines(log) {
		line = bytes.TrimSpace(line)
		if prefix != nil {
			rest, ok := bytes.CutPrefix(line, prefix)
			if !ok {
				continue
			}
			line = rest
		}
		if refusalProvisioning.Match(line) || refusalTunnelstore.Match(line) {
			return string(line), true
		}
	}
	return "", false
}
