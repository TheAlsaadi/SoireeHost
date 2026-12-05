package main

import (
	"os"
	"strings"
	"testing"
)

// PR3-5: a run whose quick-share, S-42 tunnel or first-site check was
// skipped is refused; a run with only other annotations is not.
func TestSkippedTestsRefused(t *testing.T) {
	clean := `{"title":"First live site","message":"56 s from the downloaded program","annotation_level":"notice"}
{"title":"Quick share link for the phone check","message":"Open https://x.trycloudflare.com","annotation_level":"notice"}
{"title":"","message":"Node.js 20 actions are deprecated","annotation_level":"warning"}
`
	if got, err := skipped(strings.NewReader(clean)); err != nil || len(got) != 0 {
		t.Fatalf("a clean run: %v %v", got, err)
	}
	if got, err := skipped(strings.NewReader("")); err != nil || len(got) != 0 {
		t.Fatalf("no annotations: %v %v", got, err)
	}
	for _, line := range []string{
		`{"title":"Quick share test skipped, Cloudflare refused","message":"TestQuickShareOverInternet: refused","annotation_level":"warning"}`,
		`{"title":"Quick share test skipped, Cloudflare refused","message":"TestOutboundTraffic: refused","annotation_level":"warning"}`,
		`{"title":"First live site NOT MEASURED","message":"the 5-minute check did not run","annotation_level":"warning"}`,
	} {
		got, err := skipped(strings.NewReader(clean + line + "\n"))
		if err != nil || len(got) != 1 {
			t.Errorf("%s: %v %v", line, got, err)
		}
	}
	if _, err := skipped(strings.NewReader(`{"title":`)); err == nil {
		t.Error("damaged input was accepted")
	}
}

// The markers are the titles CI actually writes: a renamed annotation would
// otherwise let a skipped run through the gate unnoticed.
func TestMarkersMatchCI(t *testing.T) {
	sources := map[string]string{
		"Quick share test skipped":     "../../internal/e2e/quickshare_test.go",
		"First live site NOT MEASURED": "../../.github/workflows/ci.yml",
	}
	if len(sources) != len(skipMarkers) {
		t.Fatalf("%d markers, %d sources", len(skipMarkers), len(sources))
	}
	for _, m := range skipMarkers {
		b, err := os.ReadFile(sources[m])
		if err != nil {
			t.Fatalf("%s: %v", m, err)
		}
		if !strings.Contains(string(b), "::warning title="+m) {
			t.Errorf("%s no longer writes the annotation %q", sources[m], m)
		}
	}
}

// PR3-5: the release workflow's gate runs this check on the CI run of the
// tagged commit, with the permission to read its annotations.
func TestReleaseGateChecksSkips(t *testing.T) {
	b, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	wf := string(b)
	for _, want := range []string{"checks: read", "/annotations", "go run ./build/releasegate"} {
		if !strings.Contains(wf, want) {
			t.Errorf("release.yml does not contain %q", want)
		}
	}
}
