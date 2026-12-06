package supervisor

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/audit"
	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/secrets"
	"github.com/TheAlsaadi/SoireeHost/internal/testutil"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// auditEntries is the whole audit log through the control API.
func auditEntries(t *testing.T, h *harness) []audit.Entry {
	t.Helper()
	var al ipc.AuditListResult
	if err := h.call(ipc.MethodAuditList, ipc.AuditListParams{Limit: ipc.MaxAuditPage}, &al); err != nil {
		t.Fatal(err)
	}
	return al.Entries
}

func countAction(entries []audit.Entry, action string) int {
	n := 0
	for _, e := range entries {
		if e.Action == action {
			n++
		}
	}
	return n
}

// setToken stores tok as the first tunnel token and waits for the plan.
func (h *harness) setToken(tok string) {
	h.t.Helper()
	if err := h.call(ipc.MethodSecretSet, ipc.SecretSetParams{Name: secrets.TunnelToken, Value: tok}, nil); err != nil {
		h.t.Fatal(err)
	}
	h.waitPlan("the token", func(p ipc.TunnelPlan) bool { return p.Token == tok })
}

// EN-28, S-36, S-40: removing the tunnel token deletes it, is recorded with
// the caller's SID and no secret, and the next tunnel plan has no token, so
// the token tunnel stops and sites show no permanent address; a quick share
// keeps running. Removing again finds nothing and records nothing.
func TestSecretRemoveStopsTokenTunnel(t *testing.T) {
	h := start(t)
	me, err := winsec.CurrentCaller()
	if err != nil {
		t.Fatal(err)
	}
	// one site with a permanent hostname, one shared through quick share
	if err := h.call(ipc.MethodSitePut, ipc.SitePutParams{Site: h.proxySite("app", "127.0.0.1:3000")}, nil); err != nil {
		t.Fatal(err)
	}
	share := h.proxySite("blog", "127.0.0.1:3001")
	share.Hostnames = nil
	if err := h.call(ipc.MethodSitePut, ipc.SitePutParams{Site: share}, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.call(ipc.MethodQuickShareStart, ipc.QuickShareParams{SiteID: "blog"}, nil); err != nil {
		t.Fatal(err)
	}
	tok := canaryToken(t, 40)
	if err := h.call(ipc.MethodSecretSet, ipc.SecretSetParams{Name: secrets.TunnelToken, Value: tok}, nil); err != nil {
		t.Fatal(err)
	}
	h.waitPlan("the token and the share", func(p ipc.TunnelPlan) bool { return p.Token == tok && len(p.Shares) == 1 })
	h.report(ipc.TunnelReport{Tunnels: []ipc.TunnelState{
		{Kind: ipc.TunnelKindToken, State: ipc.TunnelConnected, Connections: 4},
		{Kind: ipc.TunnelKindQuick, SiteID: "blog", State: ipc.TunnelConnected, Connections: 4, Hostname: "fake-share.trycloudflare.com"},
	}})
	if st := h.status(); !st.Tunnel.TokenSet {
		t.Fatalf("token not reported as set: %+v", st.Tunnel)
	}
	before := auditEntries(t, h)

	var res ipc.SecretStatusResult
	if err := h.call(ipc.MethodSecretRemove, ipc.SecretRemoveParams{Name: secrets.TunnelToken}, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Secrets) != 1 || res.Secrets[0].Set || len(res.Warnings) != 0 {
		t.Fatalf("result %+v", res)
	}
	// the plan sent before the call returned has no token and keeps the share
	plan := h.waitPlan("no token, share kept", func(p ipc.TunnelPlan) bool { return p.Token == "" })
	if len(plan.Shares) != 1 || plan.Shares[0].SiteID != "blog" || plan.Offline {
		t.Fatalf("plan after removal %v", plan)
	}
	for _, p := range []string{"tunnel_token.bin", "tunnel_token.json"} {
		if _, err := os.Stat(filepath.Join(h.paths.Secrets(), p)); !os.IsNotExist(err) {
			t.Errorf("%s still there: %v", p, err)
		}
	}
	var sec ipc.SecretStatusResult
	if err := h.call(ipc.MethodSecretStatus, ipc.None{}, &sec); err != nil || sec.Secrets[0].Set {
		t.Fatalf("status after removal %+v %v", sec, err)
	}
	// the launcher reports what is left: the quick share only
	h.report(ipc.TunnelReport{Tunnels: []ipc.TunnelState{
		{Kind: ipc.TunnelKindQuick, SiteID: "blog", State: ipc.TunnelConnected, Connections: 4, Hostname: "fake-share.trycloudflare.com"},
	}})
	var st ipc.StatusResult
	deadline := time.Now().Add(10 * time.Second)
	for {
		st = h.status()
		if len(st.Tunnel.Tunnels) == 1 && st.Tunnel.Tunnels[0].Kind == ipc.TunnelKindQuick {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tunnels after removal %+v", st.Tunnel.Tunnels)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st.Tunnel.TokenSet || len(st.Tunnel.Warnings) != 0 {
		t.Fatalf("tunnel status after removal %+v", st.Tunnel)
	}

	after := auditEntries(t, h)
	if countAction(after, "secret.remove") != 1 || len(after) != len(before)+1 {
		t.Fatalf("want exactly one new secret.remove entry, got %d entries after %d", len(after), len(before))
	}
	e := after[len(after)-1]
	if e.Action != "secret.remove" || e.Actor != me.SID || len(e.Detail) != 1 || e.Detail["name"] != secrets.TunnelToken {
		t.Fatalf("audit entry %+v", e)
	}

	// a second removal: nothing to remove, nothing recorded, plan unchanged
	var ae *ipc.Error
	err = h.call(ipc.MethodSecretRemove, ipc.SecretRemoveParams{Name: secrets.TunnelToken}, nil)
	if !errors.As(err, &ae) || ae.Code != ipc.CodeNotFound {
		t.Fatalf("second removal: %v", err)
	}
	if n := len(auditEntries(t, h)); n != len(after) {
		t.Fatalf("a removal that found nothing was recorded (%d entries, was %d)", n, len(after))
	}

	// S-40: no token in any answer, the audit log or anywhere on disk
	all := fmt.Sprintf("%+v %+v %+v %v", res, st, sec, err)
	if b, jerr := json.Marshal(after); jerr == nil {
		all += string(b)
	}
	if strings.Contains(all, tok) || strings.Contains(all, canary) {
		t.Fatalf("the token leaked: %s", all)
	}
	testutil.SweepFiles(t, h.paths.Root, []byte(tok), nil)

	// a new token can be saved without confirmation, as on a fresh install
	tok2 := canaryToken(t, 41)
	h.setToken(tok2)
}

// EN-28: only the tunnel token can be removed (the audit anchor and any
// other name are refused without being repeated), and a caller that may not
// control SoiréeHost is refused; neither touches the store or the log.
func TestSecretRemoveRefusals(t *testing.T) {
	h := start(t)
	tok := canaryToken(t, 42)
	h.setToken(tok)
	anchor, err := h.sup.secrets.Status("audit_anchor")
	if err != nil || !anchor.Set {
		t.Fatalf("no audit anchor to protect: %+v %v", anchor, err)
	}
	before := auditEntries(t, h)
	for _, name := range []string{"audit_anchor", "", "Tunnel_Token", `..\tunnel_token`, tok} {
		var e *ipc.Error
		err := h.call(ipc.MethodSecretRemove, ipc.SecretRemoveParams{Name: name}, nil)
		if !errors.As(err, &e) || e.Code != ipc.CodeInvalid {
			t.Errorf("name %.20q: %v", name, err)
		}
		if strings.Contains(fmt.Sprint(err), tok) || strings.Contains(fmt.Sprint(err), canary) {
			t.Error("the error repeats the value given as the name")
		}
	}
	if st, err := h.sup.secrets.Status("audit_anchor"); err != nil || !st.Set {
		t.Fatalf("the audit anchor was removed: %+v %v", st, err)
	}

	// S-30: the caller is checked on this call too
	h.sup.users = nil
	stranger := winsec.Caller{SID: "S-1-5-21-1-2-3-4242"}
	if _, e := h.sup.handle(t.Context(), stranger, ipc.MethodSecretRemove, &ipc.SecretRemoveParams{Name: secrets.TunnelToken}); e == nil || e.Code != ipc.CodeForbidden {
		t.Fatalf("unadmitted caller: %v", e)
	}
	if st, err := h.sup.secrets.Status(secrets.TunnelToken); err != nil || !st.Set {
		t.Fatalf("a refused caller removed the token: %+v %v", st, err)
	}
	// the caller is no longer admitted, so the log is read in-process
	if after := h.sup.auditTail(t); countAction(after, "secret.remove") != 0 || len(after) != len(before) {
		t.Fatalf("a refused removal was recorded (%d entries, was %d)", len(after), len(before))
	}
}

// auditTail reads the audit log in-process, for a test whose caller is no
// longer admitted to the control API.
func (s *Supervisor) auditTail(t *testing.T) []audit.Entry {
	t.Helper()
	res, e := s.auditList(&ipc.AuditListParams{Limit: ipc.MaxAuditPage})
	if e != nil {
		t.Fatal(e)
	}
	return res.(ipc.AuditListResult).Entries
}

// S-32, S-36: the token cannot be put back, so a removal that cannot be
// recorded is refused and the token stays, still in the tunnel plan.
func TestSecretRemoveNotAuditedIsRefused(t *testing.T) {
	h := start(t)
	tok := canaryToken(t, 43)
	h.setToken(tok)
	logPath := filepath.Join(h.paths.Audit(), "audit.log")
	if err := os.Rename(logPath, logPath+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(logPath, 0o700); err != nil {
		t.Fatal(err)
	}
	var e *ipc.Error
	if err := h.call(ipc.MethodSecretRemove, ipc.SecretRemoveParams{Name: secrets.TunnelToken}, nil); !errors.As(err, &e) || e.Code != ipc.CodeUnavailable {
		t.Fatalf("unaudited removal: %v", err)
	}
	if got, err := h.sup.secrets.Get(secrets.TunnelToken); err != nil || string(got) != tok {
		t.Fatal("the token was removed without an audit entry")
	}
	h.waitPlan("the token kept", func(p ipc.TunnelPlan) bool { return p.Token == tok })
}

// EN-28: a delete that fails is reported (without the store's own error
// text) and recorded as failed after the removal entry.
func TestSecretRemoveFailureRecorded(t *testing.T) {
	h := start(t)
	h.setToken(canaryToken(t, 44))
	// a non-empty folder where the blob should be: Status says set, the
	// delete fails
	blob := filepath.Join(h.paths.Secrets(), "tunnel_token.bin")
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(blob, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	var e *ipc.Error
	err := h.call(ipc.MethodSecretRemove, ipc.SecretRemoveParams{Name: secrets.TunnelToken}, nil)
	if !errors.As(err, &e) || e.Code != ipc.CodeInternal || strings.Contains(e.Message, h.paths.Root) {
		t.Fatalf("failed removal: %v", err)
	}
	entries := auditEntries(t, h)
	n := len(entries)
	if n < 2 || entries[n-2].Action != "secret.remove" || entries[n-1].Action != "secret.remove.failed" {
		t.Fatalf("want secret.remove then secret.remove.failed, got %+v", entries[max(0, n-2):])
	}
}

// EN-28, GO-6: two removals at once are serialised: exactly one removes the
// token, the other finds nothing, and one entry is recorded.
func TestConcurrentSecretRemoves(t *testing.T) {
	h := start(t)
	h.setToken(canaryToken(t, 45))
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Go(func() {
			errs[i] = h.call(ipc.MethodSecretRemove, ipc.SecretRemoveParams{Name: secrets.TunnelToken}, nil)
		})
	}
	wg.Wait()
	ok, missing := 0, 0
	for _, err := range errs {
		var e *ipc.Error
		switch {
		case err == nil:
			ok++
		case errors.As(err, &e) && e.Code == ipc.CodeNotFound:
			missing++
		default:
			t.Fatal(err)
		}
	}
	if ok != 1 || missing != 1 {
		t.Fatalf("%d removed, %d found nothing", ok, missing)
	}
	if n := countAction(auditEntries(t, h), "secret.remove"); n != 1 {
		t.Fatalf("%d secret.remove entries", n)
	}
	h.waitPlan("no token", func(p ipc.TunnelPlan) bool { return p.Token == "" })
}
