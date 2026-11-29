package supervisor

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/accesslog"
	"github.com/TheAlsaadi/SoireeHost/internal/audit"
	"github.com/TheAlsaadi/SoireeHost/internal/config"
	"github.com/TheAlsaadi/SoireeHost/internal/fwevent"
	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

// The MCP pipe's reads (ADR-0011 section 4, S-39). Each result is built
// field by field from the supervisor's own state, never by passing a
// control result through, so a stranger's text (a path, a user agent, a
// Host header, a rule message quoting a request), a worker's free text, a
// secret or a masked value has no field to travel in.

// mcpSummaryPages bounds the log pages one summary reads.
const mcpSummaryPages = 20

func mcpSiteOf(site config.Site) ipc.MCPSite {
	v := ipc.MCPSite{
		ID: site.ID, Name: site.Name, Type: site.Type, Enabled: site.Enabled,
		Hostnames:      slices.Clone(site.Hostnames),
		QuickShare:     site.QuickShare != nil,
		FirewallMode:   site.Firewall.Mode,
		ParanoiaLevel:  site.Firewall.ParanoiaLevel,
		WellKnown:      site.AllowWellKnown,
		RemovedHeaders: slices.Clone(site.RemoveHeaders),
		MaxBodyBytes:   site.MaxBodyBytes,
		RatePerMinute:  site.RateLimitPerMinute,
	}
	if v.Hostnames == nil {
		v.Hostnames = []string{}
	}
	if site.Proxy != nil {
		v.ProxyTarget, v.AllowLAN = site.Proxy.Target, site.Proxy.AllowLAN
	}
	if site.Static != nil {
		v.StaticRoot, v.Listing = site.Static.Root, site.Static.DirectoryListing
	}
	return v
}

func (s *Supervisor) mcpStatus() ipc.MCPStatusResult {
	st := s.status()
	rec, _ := s.current()
	out := ipc.MCPStatusResult{
		Version: st.Version, State: st.State, Revision: st.Revision, AuditOK: st.AuditOK,
		StartedAt: st.StartedAt, Restored: st.ConfigNote != "",
		Workers: []ipc.MCPWorker{}, Sites: []ipc.MCPSite{},
		Tunnel: ipc.MCPTunnel{
			Offline: st.Tunnel.Offline, TokenSet: st.Tunnel.TokenSet,
			RepairNeeded: st.Tunnel.RepairNeeded, Tunnels: []ipc.MCPTunnelView{},
		},
		// UpdateStatus holds closed-set codes and a version only
		Update: ipc.UpdateStatus{State: st.Update.State, Version: st.Update.Version, LastCheck: st.Update.LastCheck, Problem: st.Update.Problem},
	}
	for _, w := range st.Workers {
		out.Workers = append(out.Workers, ipc.MCPWorker{Role: w.Role, State: w.State, Since: w.Since, Restarts: w.Restarts, HasError: w.LastError != ""})
	}
	for _, t := range st.Tunnel.Tunnels {
		// no quick share link: it is the address strangers reach, and it is
		// cloudflared's text
		out.Tunnel.Tunnels = append(out.Tunnel.Tunnels, ipc.MCPTunnelView{Kind: t.Kind, SiteID: t.SiteID, State: t.State, Connections: t.Connections, Temporary: t.Temporary, Since: t.Since})
	}
	for _, site := range rec.Config.Sites {
		out.Sites = append(out.Sites, mcpSiteOf(site))
	}
	return out
}

// mcpCheck keeps a Doctor result's codes and only the parameters in
// ipc.MCPDoctorParamKeys.
func mcpCheck(c ipc.DoctorCheck) ipc.DoctorCheck {
	out := ipc.DoctorCheck{ID: c.ID, Group: c.Group, State: c.State, Reason: c.Reason}
	for _, k := range ipc.MCPDoctorParamKeys {
		if v, ok := c.Params[k]; ok {
			if out.Params == nil {
				out.Params = map[string]string{}
			}
			out.Params[k] = v
		}
	}
	if c.Fix != nil {
		f := *c.Fix
		out.Fix = &f
	}
	return out
}

func (s *Supervisor) mcpDoctor(ctx context.Context, c winsec.Caller) ([]ipc.DoctorCheck, *ipc.Error) {
	res, e := s.doctor(ctx, c)
	if e != nil {
		return nil, e
	}
	r, ok := res.(ipc.DoctorResult)
	if !ok {
		return nil, ipc.Errorf(ipc.CodeInternal, "Doctor did not answer.")
	}
	out := make([]ipc.DoctorCheck, 0, len(r.Checks))
	for _, ch := range r.Checks {
		out = append(out, mcpCheck(ch))
	}
	return out, nil
}

func (s *Supervisor) mcpSite(ctx context.Context, c winsec.Caller, id string) (any, *ipc.Error) {
	rec, err := s.current()
	if err != nil {
		return nil, ipc.Errorf(ipc.CodeInternal, "The saved settings could not be read.")
	}
	i := slices.IndexFunc(rec.Config.Sites, func(x config.Site) bool { return x.ID == id })
	if i < 0 {
		return nil, ipc.Errorf(ipc.CodeNotFound, "There is no site with that id. get_status lists them.")
	}
	checks, e := s.mcpDoctor(ctx, c)
	if e != nil {
		return nil, e
	}
	mine := []ipc.DoctorCheck{}
	for _, ch := range checks {
		if ch.Params["site"] == id || (ch.Fix != nil && ch.Fix.SiteID == id) {
			mine = append(mine, ch)
		}
	}
	return ipc.MCPSiteResult{Site: mcpSiteOf(rec.Config.Sites[i]), Checks: mine}, nil
}

// summaryWindow checks a summary's params and returns its time range.
func (s *Supervisor) summaryWindow(p *ipc.MCPSummaryParams) (from, to time.Time, cfg config.Config, e *ipc.Error) {
	if p.SiteID != "" && !config.ValidSiteID(p.SiteID) {
		return from, to, cfg, ipc.Errorf(ipc.CodeInvalid, "That is not a valid site id.")
	}
	h := p.Hours
	if h == 0 {
		h = 24
	}
	if h < 1 || time.Duration(h)*time.Hour > ipc.MCPSummaryWindow {
		return from, to, cfg, ipc.Errorf(ipc.CodeInvalid, "Hours must be between 1 and 168.")
	}
	rec, err := s.current()
	if err != nil {
		return from, to, cfg, ipc.Errorf(ipc.CodeInternal, "The saved settings could not be read.")
	}
	to = time.Now()
	return to.Add(-time.Duration(h) * time.Hour), to, rec.Config, nil
}

func configSiteIDs(cfg config.Config) map[string]bool {
	m := map[string]bool{}
	for _, site := range cfg.Sites {
		m[site.ID] = true
	}
	return m
}

// spread widens [first, last] to include t.
func spread(first, last *time.Time, t time.Time) {
	if first.IsZero() || t.Before(*first) {
		*first = t
	}
	if t.After(*last) {
		*last = t
	}
}

func (s *Supervisor) mcpFirewall(p *ipc.MCPSummaryParams) (any, *ipc.Error) {
	from, to, cfg, e := s.summaryWindow(p)
	if e != nil {
		return nil, e
	}
	known := configSiteIDs(cfg)
	type key struct {
		site string
		rule int
	}
	type akey struct{ site, action string }
	rules := map[key]*ipc.MCPRuleCount{}
	actions := map[akey]int{}
	out := ipc.MCPFirewallResult{From: from, To: to, Rules: []ipc.MCPRuleCount{}, Actions: []ipc.MCPCountByLabel{}}
	before := to
	for page := 0; ; page++ {
		if page == mcpSummaryPages {
			out.Partial = true
			break
		}
		pg, err := fwevent.Read(s.opts.Paths.WebLogs(), fwevent.Query{Site: p.SiteID, Before: before, Limit: fwevent.MaxPage})
		if err != nil {
			return nil, ipc.Errorf(ipc.CodeInternal, "The firewall log could not be read.")
		}
		done := !pg.More || len(pg.Events) == 0
		for _, ev := range pg.Events {
			if ev.Time.Before(from) {
				done = true
				break
			}
			site := ev.Site
			if !known[site] {
				site = "" // only the user's own site ids, never the log's text
			}
			out.Total++
			action := ev.Action
			if action != fwevent.ActionBlocked && action != fwevent.ActionDetected {
				action = "other"
			}
			actions[akey{site, action}]++
			for _, r := range ev.Rules {
				k := key{site, r.ID}
				rc := rules[k]
				if rc == nil {
					rc = &ipc.MCPRuleCount{SiteID: site, RuleID: r.ID}
					rules[k] = rc
				}
				rc.Count++
				spread(&rc.First, &rc.Last, ev.Time)
			}
		}
		if done {
			break
		}
		last := pg.Events[len(pg.Events)-1].Time
		if !last.Before(before) {
			out.Partial = true // the page did not move back in time
			break
		}
		before = last
	}
	for _, rc := range rules {
		out.Rules = append(out.Rules, *rc)
	}
	slices.SortFunc(out.Rules, func(a, b ipc.MCPRuleCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.SiteID, b.SiteID), cmp.Compare(a.RuleID, b.RuleID))
	})
	for _, k := range slices.SortedFunc(maps.Keys(actions), func(a, b akey) int { return cmp.Or(cmp.Compare(a.site, b.site), cmp.Compare(a.action, b.action)) }) {
		out.Actions = append(out.Actions, ipc.MCPCountByLabel{SiteID: k.site, Label: k.action, Count: actions[k]})
	}
	return out, nil
}

func (s *Supervisor) mcpRequests(p *ipc.MCPSummaryParams) (any, *ipc.Error) {
	from, to, cfg, e := s.summaryWindow(p)
	if e != nil {
		return nil, e
	}
	hosts := s.siteHosts(cfg)
	type key struct {
		site   string
		status int
	}
	counts := map[key]*ipc.MCPStatusCount{}
	out := ipc.MCPRequestsResult{From: from, To: to, Statuses: []ipc.MCPStatusCount{}}
	q := accesslog.Query{After: from, Before: to, Limit: accesslog.MaxPage}
	if p.SiteID != "" {
		q.Hosts = map[string]bool{}
		for h, id := range hosts {
			if id == p.SiteID {
				q.Hosts[h] = true
			}
		}
	}
	for page := 0; ; page++ {
		if page == mcpSummaryPages {
			out.Partial = true
			break
		}
		pg, err := accesslog.Read(s.opts.Paths.WebLogs(), q)
		if err != nil {
			return nil, ipc.Errorf(ipc.CodeInternal, "The access log could not be read.")
		}
		for _, en := range pg.Entries {
			// the Host header is a stranger's text: it is only looked up
			id, ok := hosts[en.Host]
			if !ok {
				out.Unmatched++
				continue
			}
			out.Total++
			k := key{id, en.Status}
			sc := counts[k]
			if sc == nil {
				sc = &ipc.MCPStatusCount{SiteID: id, Status: en.Status}
				counts[k] = sc
			}
			sc.Count++
			spread(&sc.First, &sc.Last, en.Time)
		}
		if !pg.More || len(pg.Entries) == 0 {
			break
		}
		last := pg.Entries[len(pg.Entries)-1].Time
		if !last.Before(q.Before) {
			out.Partial = true
			break
		}
		q.Before = last
	}
	for _, sc := range counts {
		out.Statuses = append(out.Statuses, *sc)
	}
	slices.SortFunc(out.Statuses, func(a, b ipc.MCPStatusCount) int {
		return cmp.Or(cmp.Compare(a.SiteID, b.SiteID), cmp.Compare(a.Status, b.Status))
	})
	return out, nil
}

func (s *Supervisor) mcpHistory() (any, *ipc.Error) {
	h, err := s.store.History()
	if err != nil {
		return nil, ipc.Errorf(ipc.CodeInternal, "The settings history could not be read.")
	}
	out := ipc.MCPHistoryResult{Revisions: make([]ipc.MCPRevision, 0, len(h)), LastGood: s.store.LastGood()}
	for _, r := range h {
		// Summary is the supervisor's own action name (Store.Save's
		// summary argument), never free text
		out.Revisions = append(out.Revisions, ipc.MCPRevision{Revision: r.Revision, SavedAt: r.SavedAt, Summary: r.Summary, Sites: len(r.Config.Sites)})
	}
	return out, nil
}

// mcpAuditLimit is the default and largest audit page through MCP.
const (
	mcpAuditDefault = 50
	mcpAuditMax     = 200
)

func (s *Supervisor) mcpAudit(p *ipc.MCPAuditParams) (any, *ipc.Error) {
	limit := p.Limit
	if limit == 0 {
		limit = mcpAuditDefault
	}
	if limit < 1 || limit > mcpAuditMax {
		return nil, ipc.Errorf(ipc.CodeInvalid, "The limit must be between 1 and %d.", mcpAuditMax)
	}
	res, e := s.auditList(&ipc.AuditListParams{After: p.After, Limit: limit})
	if e != nil {
		return nil, e
	}
	r, ok := res.(ipc.AuditListResult)
	if !ok {
		return nil, ipc.Errorf(ipc.CodeInternal, "The audit log could not be read.")
	}
	out := ipc.MCPAuditResult{Entries: make([]ipc.MCPAuditEntry, 0, len(r.Entries)), ChainOK: r.Report.OK(), Breaks: len(r.Report.Breaks)}
	for _, en := range r.Entries {
		e := ipc.MCPAuditEntry{Seq: en.Seq, Time: en.Time, System: en.Actor == audit.System.String(), Action: en.Action}
		for _, k := range ipc.MCPAuditDetailKeys {
			if v, ok := en.Detail[k]; ok {
				if e.Detail == nil {
					e.Detail = map[string]string{}
				}
				e.Detail[k] = v
			}
		}
		out.Entries = append(out.Entries, e)
	}
	return out, nil
}
