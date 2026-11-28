package supervisor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/config"
	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/sitecheck"
	"github.com/TheAlsaadi/SoireeHost/internal/testutil"
	"github.com/TheAlsaadi/SoireeHost/internal/winsec"
)

func staticSite(t *testing.T, id string) config.Site {
	t.Helper()
	root := filepath.Join(testutil.SiteDir(t), id)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return config.Site{ID: id, Name: id, Enabled: true, Hostnames: []string{id + ".example.com"},
		Type: config.TypeStatic, Static: &config.Static{Root: root}}
}

// Sharp-edges finding SE7-3: a site whose .well-known setting changed while
// its folder was checked is not switched on by that check.
func TestEnableRefusesSiteChangedDuringScan(t *testing.T) {
	site := staticSite(t, "blog")
	site.Enabled = false
	var h *harness
	var changeErr *ipc.Error
	h = startWith(t, &fakeServices{webScan: func(req ipc.ScanRequest) (sitecheck.ExposureReport, error) {
		if !req.AllowWellKnown {
			changed := site
			changed.AllowWellKnown = true
			// straight to the handler: the control connection is busy with
			// the call being scanned for
			_, changeErr = h.sup.sitePut(winsec.Caller{SID: "test"}, &ipc.SitePutParams{Site: changed})
		}
		return sitecheck.ExposureReport{Findings: []sitecheck.Finding{}}, nil
	}}, nil, 20*time.Second)
	if err := h.call(ipc.MethodSitePut, ipc.SitePutParams{Site: site}, nil); err != nil {
		t.Fatal(err)
	}
	err := h.call(ipc.MethodSiteSetEnabled, ipc.SiteEnabledParams{ID: "blog", Enabled: true}, nil)
	if changeErr != nil {
		t.Fatalf("the change during the scan: %v", changeErr)
	}
	var e *ipc.Error
	if !errors.As(err, &e) || e.Code != ipc.CodeUnavailable {
		t.Fatalf("switched on with a check of other settings: %v", err)
	}
}

// Code review finding CR-5: when a check is cut off, the confirmation holds
// although the next check reached other files. CR-6: a full list of
// never-served names is reported as "at least".
func TestIncompleteScanConfirmationHolds(t *testing.T) {
	site := staticSite(t, "blog")
	var scans atomic.Int32
	h := startWith(t, &fakeServices{webScan: func(ipc.ScanRequest) (sitecheck.ExposureReport, error) {
		rep := sitecheck.ExposureReport{Incomplete: true}
		for i := range sitecheck.MaxBlockedFindings {
			rep.Findings = append(rep.Findings, sitecheck.Finding{Path: fmt.Sprintf("%d/.env", i), Kind: sitecheck.KindBlockedName})
		}
		// each scan gets one file further
		for i := range scans.Add(1) {
			rep.Findings = append(rep.Findings, sitecheck.Finding{Path: fmt.Sprintf("%d.env", i), Kind: sitecheck.KindEnvFile, Served: true})
		}
		return rep, nil
	}}, nil, 20*time.Second)
	var res ipc.ConfigResult
	if err := h.confirmed(ipc.MethodSitePut, &ipc.SitePutParams{Site: site}, &res); err != nil {
		t.Fatalf("the confirmation did not hold: %v", err)
	}
	if !strings.Contains(strings.Join(res.Warnings, " "), "at least 100 file(s)") {
		t.Errorf("warnings = %q", res.Warnings)
	}
}

// Code review finding CR-4: a rollback names the site in each sentence and
// warning, and lists each weakening once.
func TestRollbackNamesEachSite(t *testing.T) {
	sites := []config.Site{staticSite(t, "one"), staticSite(t, "two")}
	h := startWith(t, &fakeServices{webScan: func(ipc.ScanRequest) (sitecheck.ExposureReport, error) {
		return sitecheck.ExposureReport{Incomplete: true, Findings: []sitecheck.Finding{{Path: ".env", Kind: sitecheck.KindBlockedName}}}, nil
	}}, nil, 20*time.Second)
	var live ipc.ConfigResult
	for _, site := range sites {
		if err := h.confirmed(ipc.MethodSitePut, &ipc.SitePutParams{Site: site}, &live); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"one", "two"} {
		if err := h.call(ipc.MethodSiteSetEnabled, ipc.SiteEnabledParams{ID: id, Enabled: false}, nil); err != nil {
			t.Fatal(err)
		}
	}
	p := &ipc.RollbackParams{Revision: live.Revision}
	err := h.call(ipc.MethodConfigRollback, p, nil)
	var e *ipc.Error
	if !errors.As(err, &e) || e.Code != ipc.CodeConfirmationRequired ||
		!strings.Contains(e.Message, `Site "one": The folder`) || !strings.Contains(e.Message, `Site "two": The folder`) {
		t.Fatalf("rollback confirmation: %v", err)
	}
	var res ipc.ConfigResult
	if err := h.confirmed(ipc.MethodConfigRollback, p, &res); err != nil {
		t.Fatal(err)
	}
	warnings := strings.Join(res.Warnings, " ")
	if !strings.Contains(warnings, `Site "one": The folder holds 1`) || !strings.Contains(warnings, `Site "two": The folder holds 1`) {
		t.Errorf("warnings = %q", res.Warnings)
	}
	if !auditHas(t, h, "config.rollback", "weakening", "scan_incomplete") {
		t.Error("the weakening was not audited once")
	}
}

// Sharp-edges finding SE7-6: times that would panic or spin are replaced by
// the defaults.
func TestUpdaterRefusesNegativeTimes(t *testing.T) {
	u := newUpdater(t.TempDir(), "1.0.0", UpdateOptions{FirstDelay: -1, Interval: -1, Jitter: -1}, nil, nil)
	if u.opts.FirstDelay <= 0 || u.opts.Interval <= 0 || u.opts.Jitter <= 0 {
		t.Fatalf("options = %+v", u.opts)
	}
}
