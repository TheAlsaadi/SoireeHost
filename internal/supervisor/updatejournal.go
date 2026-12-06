package supervisor

import (
	"encoding/json"
	"io"
	"os"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/ipc"
	"github.com/TheAlsaadi/SoireeHost/internal/version"
)

// UpdateJournalName is apply-update's journal in the program folder
// (ADR-0010); setup writes it and the supervisor only looks for it.
const UpdateJournalName = "update.json"

// UpdateStalled is how long a journal must stay unchanged before status
// calls the update interrupted: longer than apply-update waits for the new
// version's repair (5 minutes) and its supervisor's answer (90 seconds), so
// an update still running is never reported as stopped. Doctor's
// unfinished-update check uses it too (EN-32).
const UpdateStalled = 10 * time.Minute

// statusUpdate is the update part of status: an interrupted update first,
// since it needs Repair before anything else.
func (s *Supervisor) statusUpdate() ipc.UpdateStatus {
	switch {
	case s.updateInterrupted():
		return ipc.UpdateStatus{State: ipc.UpdateInterrupted}
	case s.upd != nil:
		return s.upd.status()
	default:
		return ipc.UpdateStatus{State: ipc.UpdateOff}
	}
}

// updateInterrupted reports whether an update stopped part way: its journal
// is still in the program folder and has not changed for UpdateStalled.
// Repair then finishes or undoes it (S-63, owner's decision of 27 Nov 2026).
func (s *Supervisor) updateInterrupted() bool {
	if s.opts.UpdateJournal == "" {
		return false
	}
	fi, err := os.Lstat(s.opts.UpdateJournal)
	return err == nil && time.Since(fi.ModTime()) > UpdateStalled
}

// firstAnchoredVersion is the first release whose supervisor keeps the
// audit anchor (SE-13). 1.0.0-rc.1 and every earlier build append to the
// audit log without moving it.
const firstAnchoredVersion = "1.0.0"

// maxJournalRead bounds the journal read here; setup's own limit is 4 KB.
const maxJournalRead = 4 << 10

// olderVersionUpdate returns the version that an update under way is
// replacing, when that version predates the audit anchor, and "" otherwise
// (no journal, an unreadable one, an invalid version, or one that keeps the
// anchor). Such a version may have run on this log after the anchor was
// saved, put back by a rollback, and its entries are then not tampering
// (post-Stage 3 review finding PR3-3). The journal is setup's, in the
// program folder, which the supervisor's account can read but not write, so
// a compromised supervisor cannot claim an older version to hide entries it
// added (ADR-0006, Audit anchor).
func olderVersionUpdate(journal string) string {
	if journal == "" {
		return ""
	}
	f, err := os.Open(journal) // #nosec G304 -- setup's journal beside soireehost.exe
	if err != nil {
		return ""
	}
	defer f.Close() //nolint:errcheck // read-only
	var j struct {
		From string `json:"from"`
	}
	if err := json.NewDecoder(io.LimitReader(f, maxJournalRead)).Decode(&j); err != nil {
		return ""
	}
	if c, err := version.Compare(j.From, firstAnchoredVersion); err != nil || c >= 0 {
		return ""
	}
	return j.From
}
