package winsec

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// ErrNotPlainFile means the path names a link, a folder, a device or pipe, or a
// file with more than one hard link.
var ErrNotPlainFile = errors.New("not a plain file")

// OpenPlainFile opens path for reading only if it is a plain file with one
// name. It does not follow a link at path, and it checks the open handle, so
// it is safe for a file in a folder a less trusted account writes (sharp-edges
// finding S12V-2). Folders above path are not checked.
func OpenPlainFile(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// the sharing is os.Open's
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	kind, err := windows.GetFileType(h)
	var fi windows.ByHandleFileInformation
	if err == nil && kind == windows.FILE_TYPE_DISK {
		err = windows.GetFileInformationByHandle(h, &fi)
	}
	switch {
	case err != nil:
		err = &os.PathError{Op: "stat", Path: path, Err: err}
	case kind != windows.FILE_TYPE_DISK,
		fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0,
		fi.NumberOfLinks != 1:
		err = fmt.Errorf("%s: %w", path, ErrNotPlainFile)
	}
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
