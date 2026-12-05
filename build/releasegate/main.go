// Command releasegate is part of the release workflow's gate (post-Stage 3
// review finding PR3-5). It reads a CI run's check-run annotations, one JSON
// object per line on standard input as the GitHub API gives them, and exits
// with status 1 when any shows that a required test was skipped instead of
// run: the quick-share test and the tunnel half of the S-42 traffic capture
// skip when Cloudflare refuses to make a quick tunnel (pull request 76),
// and the timed first-site check is then not measured. Pull request CI
// still passes with those skips; a release is not cut from such a run.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// skipMarkers are the titles of the annotations CI writes when a required
// test did not run. They must match internal/e2e/quickshare_test.go
// (skipRefused) and .github/workflows/ci.yml; a test checks both.
var skipMarkers = []string{
	"Quick share test skipped",
	"First live site NOT MEASURED",
}

// annotation is the part of a check-run annotation this reads.
type annotation struct {
	Title   string `json:"title"`
	Message string `json:"message"`
	Level   string `json:"annotation_level"`
}

// maxInput bounds what is read.
const maxInput = 16 << 20

// skipped returns one line for each annotation that marks a skipped test.
func skipped(r io.Reader) ([]string, error) {
	dec := json.NewDecoder(bufio.NewReader(io.LimitReader(r, maxInput)))
	var out []string
	for {
		var a annotation
		err := dec.Decode(&a)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading the annotations: %w", err)
		}
		for _, m := range skipMarkers {
			if strings.Contains(a.Title, m) {
				out = append(out, a.Title+": "+a.Message)
				break
			}
		}
	}
}

func main() {
	found, err := skipped(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if len(found) > 0 {
		fmt.Println("This CI run skipped tests a release needs:")
		for _, f := range found {
			fmt.Println("  " + f)
		}
		os.Exit(1)
	}
	fmt.Println("No skipped release tests in this CI run.")
}
