package testutil

import (
	"strings"
	"testing"
)

// Lines in the tunnel log as the launcher writes them: its prefix, then what
// cloudflared printed. The 429 lines are copied from CI runs 47265184557 and
// 47292211748 (4 Dec 2026). No 503 line was captured; the 503 ones follow the
// same wording with the status changed.
const (
	line429Message = "[quick share-8660d2] quick tunnel provisioning failed with status 429: [10000] Tunnelstore request failed"
	line429Bare    = "[quick share-38d5e8] quick tunnel provisioning failed with status 429"
	line503Message = "[quick share-8660d2] quick tunnel provisioning failed with status 503: [10000] Tunnelstore request failed"
	line503Bare    = "[quick share-38d5e8] quick tunnel provisioning failed with status 503"
	lineProgress   = `[token] {"level":"info","message":"Generated Connector ID: 963669be-2611-48ef-b921-0fedabdb7e52","time":"2026-12-04T07:58:16Z"}`
	lineRequesting = "[quick share-8660d2] Requesting new quick Tunnel on trycloudflare.com..."
	lineConnError  = `[token] {"error":"Failed to get tunnel","level":"error","message":"failed to serve incoming request","time":"2026-12-04T07:58:16Z"}`
)

func TestQuickTunnelRefusalRecognisesCloudflare(t *testing.T) {
	for _, tc := range []struct {
		name string
		log  string
		site string
		want string
	}{
		{"429 with Cloudflare's message", line429Message, "share-8660d2", strings.TrimPrefix(line429Message, "[quick share-8660d2] ")},
		{"429 without a message", line429Bare, "share-38d5e8", strings.TrimPrefix(line429Bare, "[quick share-38d5e8] ")},
		{"503 with Cloudflare's message", line503Message, "share-8660d2", strings.TrimPrefix(line503Message, "[quick share-8660d2] ")},
		{"503 without a message", line503Bare, "share-38d5e8", strings.TrimPrefix(line503Bare, "[quick share-38d5e8] ")},
		{"any site when none is named, the line whole", line429Message, "", line429Message},
		{"among other lines, with Windows line ends",
			lineProgress + "\r\n" + lineRequesting + "\r\n" + lineConnError + "\r\n" + line429Message + "\r\n" + line429Bare + "\r\n",
			"share-8660d2", strings.TrimPrefix(line429Message, "[quick share-8660d2] ")},
		{"429 after a line cloudflared wrapped around it",
			`[quick share-1] failed to request quick Tunnel: status 429: [10000] Tunnelstore request failed` + "\n", "share-1",
			"failed to request quick Tunnel: status 429: [10000] Tunnelstore request failed"},
		{"503 around Tunnelstore in other words",
			`[quick share-1] error: status 503 from api.trycloudflare.com: Tunnelstore unavailable`, "share-1",
			"error: status 503 from api.trycloudflare.com: Tunnelstore unavailable"},
		{"the line of the last status digit", "[quick share-1] quick tunnel provisioning failed with status 429\n", "share-1",
			"quick tunnel provisioning failed with status 429"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := QuickTunnelRefusal([]byte(tc.log), tc.site)
			if !ok || got != tc.want {
				t.Fatalf("QuickTunnelRefusal(%q, %q) = %q, %v; want %q, true", tc.log, tc.site, got, ok, tc.want)
			}
		})
	}
}

// Only Cloudflare's refusal counts. Everything else, which must still fail a
// test, is not one.
func TestQuickTunnelRefusalIgnoresEverythingElse(t *testing.T) {
	for _, tc := range []struct {
		name string
		log  string
		site string
	}{
		{"an empty log", "", ""},
		{"an empty log for a site", "", "share-1"},
		{"only blank lines", "\n\r\n  \n", "share-1"},
		{"progress lines only", lineProgress + "\n" + lineRequesting + "\n", "share-1"},
		{"a connection error of the token tunnel", lineConnError + "\n", ""},
		{"a timeout reaching the service",
			`[quick share-1] failed to request quick Tunnel: Post "https://api.trycloudflare.com/tunnel": context deadline exceeded` + "\n", "share-1"},
		{"another status from the service",
			"[quick share-1] quick tunnel provisioning failed with status 500: [10000] Tunnelstore request failed\n", "share-1"},
		{"a 502 from the service", "[quick share-1] quick tunnel provisioning failed with status 502\n", "share-1"},
		{"a longer status number",
			"[quick share-1] quick tunnel provisioning failed with status 4290\n", "share-1"},
		{"a 429 from a site's own response",
			`[quick share-1] {"level":"error","message":"Request failed","status":429,"origin":"http://127.0.0.1:8787"}` + "\n", "share-1"},
		{"a 429 in a web server line",
			`[quick share-1] GET / HTTP/1.1 429 Too Many Requests` + "\n", "share-1"},
		{"a site answering 429 with words about status",
			"[quick share-1] origin returned status 429 Too Many Requests\n", "share-1"},
		{"a 503 from a site",
			"[quick share-1] origin returned status 503 Service Unavailable\n", "share-1"},
		{"Tunnelstore without a refusal status",
			"[quick share-1] Tunnelstore request failed\n", "share-1"},
		{"a 404 with Tunnelstore", "[quick share-1] status 404: [10000] Tunnelstore request failed\n", "share-1"},
		{"the launcher's own note", "[quick share-1] SoiréeHost: cloudflared could not be started: access denied\n", "share-1"},
		{"a refusal that another quick share met", line429Message + "\n", "share-ffffff"},
		{"a refusal of the token tunnel when a site is named", "[token] quick tunnel provisioning failed with status 429\n", "share-1"},
		{"a prefix that only starts like the site's", "[quick share-8660d29] quick tunnel provisioning failed with status 429\n", "share-8660d2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := QuickTunnelRefusal([]byte(tc.log), tc.site); ok {
				t.Fatalf("QuickTunnelRefusal(%q, %q) = %q, true; want false", tc.log, tc.site, got)
			}
		})
	}
}

// The refusal of one share is found even when later lines belong to others,
// and the first one is reported.
func TestQuickTunnelRefusalFindsTheRightShare(t *testing.T) {
	log := strings.Join([]string{
		"[quick share-aaaaaa] quick tunnel provisioning failed with status 429",
		"[quick share-bbbbbb] Requesting new quick Tunnel on trycloudflare.com...",
		"[quick share-bbbbbb] quick tunnel provisioning failed with status 503",
		"[quick share-bbbbbb] quick tunnel provisioning failed with status 429",
	}, "\n")
	got, ok := QuickTunnelRefusal([]byte(log), "share-bbbbbb")
	if !ok || got != "quick tunnel provisioning failed with status 503" {
		t.Fatalf("got %q, %v", got, ok)
	}
	if _, ok := QuickTunnelRefusal([]byte(log), "share-cccccc"); ok {
		t.Fatal("a share that was never refused was reported refused")
	}
}
