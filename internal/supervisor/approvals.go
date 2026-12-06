package supervisor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/audit"
	"github.com/TheAlsaadi/SoireeHost/internal/config"
	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// Approval requests (ADR-0011 section 5, S-38). Through MCP an AI can ask
// for a call that exposes more or weakens protection; the user decides in
// the control panel, on SoiréeHost's own screen. approval.decide exists on
// the control pipe only, and approving runs the stored call as the deciding
// user through the same handler, validation and S-32 confirmation as any
// other screen: the AI never holds a confirmation token.

// approvalsKept bounds the finished requests kept for approval.status.
const (
	approvalsKept    = 64
	approvalKeptFor  = time.Hour
	approvalIDLength = 16
)

type approval struct {
	ipc.Approval
	raw json.RawMessage // the call's params as validated
	// basis is, for site.put, the site as it was when the AI asked ("" if
	// new): approving replaces the whole site, so a site the user changed
	// since is not overwritten with the AI's older copy
	basis string
	state string
	ended time.Time
	busy  bool // an approve is running it
}

type approvals struct {
	mu    sync.Mutex
	now   func() time.Time
	items map[string]*approval
}

func newApprovals(now func() time.Time) *approvals {
	if now == nil {
		now = time.Now
	}
	return &approvals{now: now, items: map[string]*approval{}}
}

// pruneLocked expires pending requests past their time and forgets
// finished ones after approvalKeptFor or beyond approvalsKept.
func (as *approvals) pruneLocked() {
	now := as.now()
	var ended []*approval
	for id, a := range as.items {
		if a.state == ipc.ApprovalPending && now.After(a.Expires) && !a.busy {
			a.state, a.ended = ipc.ApprovalExpired, now
		}
		if a.state != ipc.ApprovalPending {
			if now.Sub(a.ended) > approvalKeptFor {
				delete(as.items, id)
				continue
			}
			ended = append(ended, a)
		}
	}
	if len(ended) > approvalsKept {
		sort.Slice(ended, func(i, j int) bool { return ended[i].ended.Before(ended[j].ended) })
		for _, a := range ended[:len(ended)-approvalsKept] {
			delete(as.items, a.ID)
		}
	}
}

func (as *approvals) pending() []ipc.Approval {
	as.mu.Lock()
	defer as.mu.Unlock()
	as.pruneLocked()
	out := []ipc.Approval{}
	for _, a := range as.items {
		if a.state == ipc.ApprovalPending {
			out = append(out, a.Approval)
		}
	}
	slices.SortFunc(out, func(a, b ipc.Approval) int { return a.RequestedAt.Compare(b.RequestedAt) })
	return out
}

func (as *approvals) add(method, summary string, raw json.RawMessage, basis string) (ipc.Approval, *ipc.Error) {
	var b [approvalIDLength]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ipc.Approval{}, ipc.Errorf(ipc.CodeInternal, "Could not store the request.")
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	as.pruneLocked()
	n := 0
	for _, a := range as.items {
		if a.state == ipc.ApprovalPending {
			n++
		}
	}
	if n >= ipc.MaxPendingApprovals {
		return ipc.Approval{}, ipc.Errorf(ipc.CodeUnavailable, "%d requests already wait for the user. Ask them to look at SoiréeHost's control panel.", ipc.MaxPendingApprovals)
	}
	now := as.now()
	a := &approval{ID: hex.EncodeToString(b[:]), Method: method, Summary: summary, RequestedAt: now, Expires: now.Add(ipc.ApprovalTTL),
		raw: raw, basis: basis, state: ipc.ApprovalPending}
	as.items[a.ID] = a
	return a.Approval, nil
}

func (as *approvals) state(id string) (string, bool) {
	as.mu.Lock()
	defer as.mu.Unlock()
	as.pruneLocked()
	a, ok := as.items[id]
	if !ok {
		return "", false
	}
	return a.state, true
}

// claim marks a pending request busy for an approve; release ends it.
func (as *approvals) claim(id string) (*approval, *ipc.Error) {
	as.mu.Lock()
	defer as.mu.Unlock()
	as.pruneLocked()
	a, ok := as.items[id]
	if !ok || a.state != ipc.ApprovalPending {
		return nil, ipc.Errorf(ipc.CodeNotFound, "That request is no longer waiting. It may have expired; the AI app can ask again.")
	}
	if a.busy {
		return nil, ipc.Errorf(ipc.CodeUnavailable, "That request is being approved already.")
	}
	a.busy = true
	return a, nil
}

func (as *approvals) release(a *approval, state string) {
	as.mu.Lock()
	defer as.mu.Unlock()
	a.busy = false
	if state != ipc.ApprovalPending {
		a.state, a.ended = state, as.now()
	}
}

func (as *approvals) clear() {
	as.mu.Lock()
	defer as.mu.Unlock()
	now := as.now()
	for _, a := range as.items {
		if a.state == ipc.ApprovalPending {
			a.state, a.ended = ipc.ApprovalDeclined, now
		}
	}
}

// confirmationOf returns a decoded params value's confirmation field, if
// it has one.
func paramsConfirmation(p any) string {
	v := reflect.ValueOf(p)
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return ""
	}
	f := v.FieldByName("Confirmation")
	if !f.IsValid() || f.Kind() != reflect.String {
		return ""
	}
	return f.String()
}

func setConfirmation(p any, token string) {
	v := reflect.ValueOf(p)
	if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
		return
	}
	if f := v.Elem().FieldByName("Confirmation"); f.IsValid() && f.CanSet() && f.Kind() == reflect.String {
		f.SetString(token)
	}
}

// approvalRequest stores one request from the MCP pipe after checking it as
// far as can be done without making it: an approvable method, params that
// decode strictly into its type, no confirmation token, a site that exists
// and, for site.put, settings that validate.
func (s *Supervisor) approvalRequest(c winsec.Caller, p *ipc.ApprovalRequestParams) (any, *ipc.Error) {
	refuse := func(outcome string, e *ipc.Error) (any, *ipc.Error) {
		_ = s.record(actorOf(c.SID), audit.MCPRefused, map[string]string{"origin": "mcp", "method": ipc.MethodApprovalAsk, "outcome": outcome})
		return nil, e
	}
	if !slices.Contains(ipc.ApprovableMethods, p.Method) {
		return refuse("not_approvable", ipc.Errorf(ipc.CodeForbidden, "An AI app cannot ask for this call. The user can make it in the control panel."))
	}
	params, err := ipc.DecodeParams(p.Method, p.Params)
	if err != nil {
		return refuse("invalid_params", ipc.Errorf(ipc.CodeInvalid, "The call's params are not valid for %s.", p.Method))
	}
	if paramsConfirmation(params) != "" {
		// S-38: MCP never carries a confirmation token
		return refuse("confirmation_token", ipc.Errorf(ipc.CodeForbidden, "A request through MCP cannot carry a confirmation. The user confirms in the control panel."))
	}
	rec, rerr := s.current()
	if rerr != nil {
		return nil, ipc.Errorf(ipc.CodeInternal, "The saved settings could not be read.")
	}
	summary, e := approvalSummary(rec.Config, params)
	if e != nil {
		return refuse("invalid_"+e.Code, e)
	}
	basis := ""
	if sp, ok := params.(*ipc.SitePutParams); ok {
		basis = siteBasis(rec.Config, sp.Site.ID)
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return nil, ipc.Errorf(ipc.CodeInternal, "Could not store the request.")
	}
	a, e := s.mcp.asks.add(p.Method, summary, raw, basis)
	if e != nil {
		return refuse("cap", e)
	}
	_ = s.record(actorOf(c.SID), audit.ApprovalRequest, map[string]string{"origin": "mcp", "method": p.Method, "approval": a.ID})
	return ipc.ApprovalRequestResult{ID: a.ID, Expires: a.Expires}, nil
}

// siteBasis is a site's settings as JSON, or "" if there is no such site.
func siteBasis(cfg config.Config, id string) string {
	site, ok := siteNamed(cfg, id)
	if !ok {
		return ""
	}
	b, err := json.Marshal(site)
	if err != nil {
		return "?"
	}
	return string(b)
}

func siteNamed(cfg config.Config, id string) (config.Site, bool) {
	i := slices.IndexFunc(cfg.Sites, func(x config.Site) bool { return x.ID == id })
	if i < 0 {
		return config.Site{}, false
	}
	return cfg.Sites[i], true
}

func siteLabel(site config.Site) string {
	if site.Name != "" && site.Name != site.ID {
		return fmt.Sprintf("%q (%s)", site.Name, site.ID)
	}
	return fmt.Sprintf("%q", site.ID)
}

// approvalSummary is the supervisor's own sentence for a request, built
// from validated fields. It checks what can be checked now; approving
// checks everything again.
func approvalSummary(cfg config.Config, params any) (string, *ipc.Error) {
	missing := ipc.Errorf(ipc.CodeNotFound, "There is no site with that id. get_status lists them.")
	switch p := params.(type) {
	case *ipc.SiteEnabledParams:
		site, ok := siteNamed(cfg, p.ID)
		if !ok {
			return "", missing
		}
		if !p.Enabled {
			return "", ipc.Errorf(ipc.CodeInvalid, "Stopping a site needs no approval: use stop_site.")
		}
		return "Serve the site " + siteLabel(site) + " again.", nil
	case *ipc.SiteIDParams:
		site, ok := siteNamed(cfg, p.ID)
		if !ok {
			return "", missing
		}
		return "Remove the site " + siteLabel(site) + " from SoiréeHost. Its files are not touched.", nil
	case *ipc.QuickShareParams:
		site, ok := siteNamed(cfg, p.SiteID)
		if !ok {
			return "", missing
		}
		return "Share the site " + siteLabel(site) + " through a temporary quick share link.", nil
	case *ipc.OfflineParams:
		if p.Offline {
			return "", ipc.Errorf(ipc.CodeInvalid, "Going offline needs no approval: use go_offline.")
		}
		return "Turn the offline switch off and bring every site back online.", nil
	case *ipc.RollbackParams:
		if p.Revision == 0 {
			return "", ipc.Errorf(ipc.CodeInvalid, "Name a revision from settings_history.")
		}
		return fmt.Sprintf("Go back to settings revision %d.", p.Revision), nil
	case *ipc.SitePutParams:
		next, err := cloneConfig(cfg)
		if err != nil {
			return "", ipc.Errorf(ipc.CodeInternal, "Could not copy the settings.")
		}
		old, exists := siteNamed(cfg, p.Site.ID)
		if exists {
			i := slices.IndexFunc(next.Sites, func(x config.Site) bool { return x.ID == p.Site.ID })
			next.Sites[i] = p.Site
		} else {
			next.Sites = append(next.Sites, p.Site)
		}
		next.Normalize()
		if err := next.Validate(); err != nil {
			return "", ipc.Errorf(ipc.CodeInvalid, "Those settings are not valid: %v", err)
		}
		// the site as it would be saved, defaults filled in; the summary
		// gives the values, so the user sees what would go on the internet
		proposed := next.Sites[slices.IndexFunc(next.Sites, func(x config.Site) bool { return x.ID == p.Site.ID })]
		if !exists {
			return "Add the site " + siteLabel(proposed) + ": " + strings.Join(fieldValues(proposed, changedFields(config.Site{}, proposed)), "; ") + ".", nil
		}
		changed := changedFields(old, proposed)
		if len(changed) == 0 {
			return "", ipc.Errorf(ipc.CodeInvalid, "That is how the site is set up already.")
		}
		return "Change the site " + siteLabel(old) + ": " + strings.Join(fieldValues(proposed, changed), "; ") + ".", nil
	}
	return "", ipc.Errorf(ipc.CodeInvalid, "That call cannot be requested.")
}

// changedFields names the settings of a site that differ, by their JSON
// names, ignoring the quick share (which site.put keeps as it is).
func changedFields(a, b config.Site) []string {
	am, bm := siteFields(a), siteFields(b)
	var out []string
	for k, v := range bm {
		if k != "quick_share" && string(am[k]) != string(v) {
			out = append(out, k)
		}
	}
	for k := range am {
		if _, ok := bm[k]; !ok && k != "quick_share" {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// maxShownValue bounds one value in an approval's summary.
const maxShownValue = 160

// fieldValues gives each named field with its new value as JSON, cut to
// maxShownValue characters.
func fieldValues(site config.Site, keys []string) []string {
	m := siteFields(site)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			out = append(out, k+" removed")
			continue
		}
		out = append(out, k+" = "+truncateRunes(string(v), maxShownValue))
	}
	return out
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func siteFields(s config.Site) map[string]json.RawMessage {
	b, _ := json.Marshal(s)
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	return m
}

// approvalList answers approval.list.
func (s *Supervisor) approvalList() ipc.ApprovalListResult {
	return ipc.ApprovalListResult{Pending: s.mcp.asks.pending()}
}

// approvalDecide answers approval.decide (control pipe only). Approving
// runs the stored call as the deciding user, with fresh validation; if it
// weakens protection the answer is confirmation_required with the S-32
// sentences, and the request waits for the user's confirmation.
func (s *Supervisor) approvalDecide(ctx context.Context, c winsec.Caller, p *ipc.ApprovalDecideParams) (any, *ipc.Error) {
	a, e := s.mcp.asks.claim(p.ID)
	if e != nil {
		return nil, e
	}
	detail := map[string]string{"origin": "mcp", "method": a.Method, "approval": a.ID}
	if !p.Approve {
		s.mcp.asks.release(a, ipc.ApprovalDeclined)
		detail["decision"] = ipc.ApprovalDeclined
		_ = s.record(actorOf(c.SID), audit.ApprovalDecide, detail)
		return ipc.ApprovalDecideResult{State: ipc.ApprovalDeclined}, nil
	}
	params, err := ipc.DecodeParams(a.Method, a.raw)
	if err != nil {
		s.mcp.asks.release(a, ipc.ApprovalFailed)
		return nil, ipc.Errorf(ipc.CodeInternal, "The stored request could not be read.")
	}
	if sp, ok := params.(*ipc.SitePutParams); ok {
		rec, rerr := s.current()
		if rerr != nil || siteBasis(rec.Config, sp.Site.ID) != a.basis {
			s.mcp.asks.release(a, ipc.ApprovalFailed)
			detail["decision"] = ipc.ApprovalFailed
			detail["outcome"] = "changed_since"
			_ = s.record(actorOf(c.SID), audit.ApprovalDecide, detail)
			return nil, ipc.Errorf(ipc.CodeUnavailable, "The site changed after the AI app asked, so this request no longer fits. The AI app can ask again.")
		}
	}
	setConfirmation(params, p.Confirmation)
	res, he := policies[a.Method].handle(s, ctx, c, params)
	switch {
	case he != nil && he.Code == ipc.CodeConfirmationRequired:
		// still waiting: the panel shows the sentences and sends the token
		s.mcp.asks.release(a, ipc.ApprovalPending)
		return nil, he
	case he != nil:
		s.mcp.asks.release(a, ipc.ApprovalFailed)
		detail["decision"] = ipc.ApprovalFailed
		detail["outcome"] = he.Code
		_ = s.record(actorOf(c.SID), audit.ApprovalDecide, detail)
		return nil, he
	}
	s.mcp.asks.release(a, ipc.ApprovalApproved)
	detail["decision"] = ipc.ApprovalApproved
	_ = s.record(actorOf(c.SID), audit.ApprovalDecide, detail)
	b, err := json.Marshal(res)
	if err != nil {
		b = nil
	}
	return ipc.ApprovalDecideResult{State: ipc.ApprovalApproved, Result: b}, nil
}
