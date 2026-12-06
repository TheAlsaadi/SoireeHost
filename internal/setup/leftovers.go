package setup

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/TheAlsaadi/SoireeHost/internal/supervisor"
	"github.com/TheAlsaadi/SoireeHost/internal/tunnel"
)

// ExeName is the program's file name in the program folder.
const ExeName = "soireehost.exe"

// Program-folder names of an update besides the journal (ADR-0010). Doctor's
// unfinished-update check (EN-32) reads them from here.
const (
	// NewSuffix marks the staged program, copied in before the swap.
	NewSuffix = ".new"
	// PreviousSuffix marks a replaced program file, kept until the next
	// update so a rollback can put it back (S-63).
	PreviousSuffix = ".previous"
	// FailedSuffix marks a new program file set aside while the previous
	// one goes back.
	FailedSuffix = ".failed"
)

// ProgramFileNames are the program files an update replaces, by name in
// the program folder.
func ProgramFileNames() []string { return []string{tunnel.ExeName, ExeName} }

// UpdateLeftovers is what an unfinished update left in the program folder
// (EN-32).
type UpdateLeftovers struct {
	// Journal: the update journal is there, so an update runs or stopped
	// part way.
	Journal bool
	// Stalled: the journal has not changed for supervisor.UpdateStalled, so
	// the update is not running any more and Repair must finish or undo it.
	Stalled bool
	// Files counts .new and .failed program files. Without a journal nothing
	// uses them; Repair removes them.
	Files int
}

// FindUpdateLeftovers looks in dir, the program folder, for what an update
// leaves while it runs. It only reads names and times, and follows no link.
// .previous files are not counted: setup keeps them after every update that
// finished, until the next one (S-63).
func FindUpdateLeftovers(dir string, now time.Time) (UpdateLeftovers, error) {
	var u UpdateLeftovers
	fi, err := os.Lstat(filepath.Join(dir, journalName))
	switch {
	case err == nil:
		u.Journal = true
		u.Stalled = now.Sub(fi.ModTime()) > supervisor.UpdateStalled
	case !errors.Is(err, fs.ErrNotExist):
		return UpdateLeftovers{}, err
	}
	for _, f := range ProgramFileNames() {
		for _, suffix := range []string{NewSuffix, FailedSuffix} {
			_, err := os.Lstat(filepath.Join(dir, f+suffix))
			switch {
			case err == nil:
				u.Files++
			case !errors.Is(err, fs.ErrNotExist):
				return UpdateLeftovers{}, err
			}
		}
	}
	return u, nil
}
