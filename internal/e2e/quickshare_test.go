//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/supervisor"
	"github.com/TheAlsaadi/SoireeHost/internal/testutil"
	"github.com/TheAlsaadi/SoireeHost/internal/tunnel"
)

// Quick share links come from Cloudflare's free quick-tunnel service
// (trycloudflare.com), which answers 429 or 503 when it limits an address or
// is unwell, as it did to GitHub's runners on 3 and 4 Dec 2026. So a CI run
// asks for as few links as it can (owner decision of 4 Dec 2026):
//
//   - the timed first-site step makes its own, in its own process, because it
//     measures from a clean install;
//   - every other test that only needs a working link shares one, made by
//     the first test that asks for it (TestOutboundTraffic, which starts its
//     network trace first so the trace sees the link made) and used again by
//     TestQuickShareOverInternet;
//   - TestTamperedCloudflaredRefused runs on the same share and ends it, as
//     the last test that uses one. It restarts cloudflared, which asks for
//     one more link.
//
// When Cloudflare refuses and no link can be made, the tests that need one
// skip, with Cloudflare's own words in the message and as a GitHub warning
// (skipRefused). A skip is not evidence that the test passed. Any other
// reason a link does not come, for example a timeout with no refusal in
// cloudflared's log, a crash or no cloudflared process, still fails the test.
//
// The share is published once per test process and stopped by the last test
// that uses it, or by TestMain.

// sharedPage is what the shared site shows.
const sharedPage = "SOIREEHOST-QUICK-SHARE"

// linkWait is how long a test waits for a link. cloudflared retries while a
// refusal clears, so a short refusal does not fail a run.
const linkWait = 5 * time.Minute

var shared struct {
	mu   sync.Mutex
	id   string // the shared site; empty when no share is up
	port int    // the share's own listener, on loopback
	// refusal is Cloudflare's refusal that ended a wait for a link. Once set,
	// later tests skip at once instead of each waiting out its own timeout
	// and asking again.
	refusal string
}

// sharedShare is the shared quick share, up.
type sharedShare struct {
	ID   string
	Port int
}

// ensureSharedShare publishes the shared site and starts its quick share, once.
// It does not wait for a link.
func ensureSharedShare(t *testing.T, c *ipc.Client) sharedShare {
	t.Helper()
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if shared.id != "" {
		return sharedShare{ID: shared.id, Port: shared.port}
	}
	waitAllRunning(t)
	if err := call(t, c, ipc.MethodTunnelOffline, ipc.OfflineParams{Offline: false}, nil); err != nil {
		t.Fatal(err)
	}
	id := publishTestSite(t, c, sharedPage)
	var res ipc.ConfigResult
	if err := call(t, c, ipc.MethodQuickShareStart, ipc.QuickShareParams{SiteID: id}, &res); err != nil {
		t.Fatal(err)
	}
	port := 0
	for _, s := range res.Config.Sites {
		if s.ID == id && s.QuickShare != nil {
			port = s.QuickShare.Port
		}
	}
	if port == 0 {
		t.Fatalf("no quick share port in %+v", res.Config.Sites)
	}
	shared.id, shared.port = id, port
	return sharedShare{ID: id, Port: port}
}

// sharedQuickShare returns the shared quick share with its link up, making
// the share if no test has yet. If Cloudflare refuses to make a link, it
// skips the test.
func sharedQuickShare(t *testing.T, c *ipc.Client) (sharedShare, ipc.TunnelView) {
	t.Helper()
	shared.mu.Lock()
	refusal := shared.refusal
	shared.mu.Unlock()
	if refusal != "" {
		skipRefused(t, refusal)
	}
	s := ensureSharedShare(t, c)
	v, refusal := quickLinkOrRefusal(t, c, s.ID, linkWait)
	if refusal != "" {
		shared.mu.Lock()
		shared.refusal = refusal
		shared.mu.Unlock()
		skipRefused(t, refusal)
	}
	return s, v
}

// releaseSharedShare ends the shared share and removes its site, for the last
// test that uses it. Another call to sharedQuickShare makes a new one.
func releaseSharedShare(c *ipc.Client) {
	shared.mu.Lock()
	id := shared.id
	shared.id, shared.port = "", 0
	shared.mu.Unlock()
	if id == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = c.Call(ctx, ipc.MethodQuickShareStop, ipc.QuickShareParams{SiteID: id}, nil)
	_ = c.Call(ctx, ipc.MethodSiteRemove, ipc.SiteIDParams{ID: id}, nil)
}

// stopSharedShareAtExit is TestMain's backstop for a run that stopped before
// the last user of the share did.
func stopSharedShareAtExit() {
	shared.mu.Lock()
	id := shared.id
	shared.mu.Unlock()
	if id == "" {
		return
	}
	c, err := dialSoak(context.Background())
	if err != nil {
		return
	}
	defer func() { _ = c.Close() }()
	releaseSharedShare(c)
}

// isSharedShare reports whether id is the shared share's site.
func isSharedShare(id string) bool {
	shared.mu.Lock()
	defer shared.mu.Unlock()
	return shared.id != "" && shared.id == id
}

// waitQuickLink waits for the quick share of site id to have a link and
// returns its view. If the wait runs out and cloudflared's log shows that
// Cloudflare refused, it skips the test; any other timeout fails it.
func waitQuickLink(t *testing.T, c *ipc.Client, id string, within time.Duration) ipc.TunnelView {
	t.Helper()
	v, refusal := quickLinkOrRefusal(t, c, id, within)
	if refusal != "" {
		skipRefused(t, refusal)
	}
	return v
}

// quickLinkOrRefusal waits until the quick share of site id is connected with
// a link, and returns its view. If the time runs out and the tunnel log, as
// written during the wait, holds Cloudflare's explicit refusal for this
// share, it returns that line instead. Any other timeout fails the test.
func quickLinkOrRefusal(t *testing.T, c *ipc.Client, id string, within time.Duration) (ipc.TunnelView, string) {
	t.Helper()
	before := tunnelLog(t)
	deadline := time.Now().Add(within)
	var last ipc.TunnelStatus
	for {
		last = status(t, c).Tunnel
		if v, ok := quickView(last, id); ok && v.URL != "" && v.State == ipc.TunnelConnected {
			return v, ""
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Second)
	}
	during := logSince(before, tunnelLog(t))
	if line, ok := testutil.QuickTunnelRefusal(during, id); ok {
		return ipc.TunnelView{}, line
	}
	t.Fatalf("timed out waiting for a quick share link, and cloudflared's log shows no refusal from Cloudflare; tunnel status %+v\nlast log lines of the share:\n%s",
		last, lastLines(during, "[quick "+id+"] ", 5))
	return ipc.TunnelView{}, ""
}

// skipRefused skips the test because Cloudflare refused to make a quick
// tunnel, and says so on the run's summary page.
func skipRefused(t *testing.T, line string) {
	t.Helper()
	msg := fmt.Sprintf("Cloudflare's quick-tunnel service refused to make a quick share link: %q. This test did not run against a real link; the skip is not a pass.", line)
	// a GitHub annotation, which the run's summary page shows
	fmt.Printf("::warning title=Quick share test skipped, Cloudflare refused::%s: %s\n", t.Name(), githubEscape(msg))
	t.Skip(msg)
}

// githubEscape escapes the data part of a workflow command.
func githubEscape(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

// tunnelLog is the tunnel launcher's log of cloudflared's output: the older
// file, then the current one.
func tunnelLog(t *testing.T) []byte {
	t.Helper()
	dir := supervisor.Paths{Root: layout(t).DataRoot}.TunnelLogs()
	var all []byte
	for _, name := range []string{tunnel.LogName + ".1", tunnel.LogName} {
		b, _ := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: the tunnel log of this install
		all = append(all, b...)
	}
	return all
}

// logSince is what was added to a log since before was read. If the log was
// rotated meanwhile, it is all of after.
func logSince(before, after []byte) []byte {
	if bytes.HasPrefix(after, before) {
		return after[len(before):]
	}
	return after
}

// lastLines are the last n lines of log that start with prefix.
func lastLines(log []byte, prefix string, n int) string {
	var keep []string
	for line := range strings.SplitSeq(string(log), "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, prefix) {
			keep = append(keep, line)
		}
	}
	if len(keep) > n {
		keep = keep[len(keep)-n:]
	}
	if len(keep) == 0 {
		return "(none)"
	}
	return strings.Join(keep, "\n")
}
