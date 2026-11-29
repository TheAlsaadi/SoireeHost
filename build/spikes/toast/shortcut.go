//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procCoCreateInstance = windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")

var (
	clsidShellLink   = guid("00021401-0000-0000-C000-000000000046")
	iidShellLink     = guid("000214F9-0000-0000-C000-000000000046")
	iidPropertyStore = guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")
	iidPersistFile   = guid("0000010B-0000-0000-C000-000000000046")
)

// propertyKey is PROPERTYKEY; appIDKey is PKEY_AppUserModel_ID.
type propertyKey struct {
	fmtid windows.GUID
	pid   uint32
}

var (
	appIDKey     = propertyKey{fmtid: guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), pid: 5}
	activatorKey = propertyKey{fmtid: guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), pid: 26}
)

// propVariant is a PROPVARIANT holding one pointer (a VT_LPWSTR string or a
// VT_CLSID), 24 bytes on x64.
type propVariant struct {
	vt    uint16
	_     [3]uint16
	value unsafe.Pointer
	_     uintptr
}

// shortcutPath is in the user's own Start menu, one name per variant.
func shortcutPath() (string, error) {
	programs, err := windows.KnownFolderPath(windows.FOLDERID_Programs, 0)
	if err != nil {
		return "", fmt.Errorf("start menu folder: %w", err)
	}
	name := "SoireeHost toast spike.lnk"
	if activatorCLSID != nil {
		name = "SoireeHost toast spike activator.lnk"
	}
	return filepath.Join(programs, name), nil
}

// createShortcut writes a Start menu shortcut to this program that carries the
// app identity (System.AppUserModel.ID) and, if given, the activator's CLSID
// (System.AppUserModel.ToastActivatorCLSID). The COM apartment must be open.
func createShortcut(path, id string, clsid *windows.GUID) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	var link *object
	const inProcess = 1
	r, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsidShellLink)), 0, inProcess, // #nosec G103 -- COM in parameters
		uintptr(unsafe.Pointer(&iidShellLink)), uintptr(unsafe.Pointer(&link))) // #nosec G103 -- COM in and out parameters
	if err := hresult(r); err != nil {
		return fmt.Errorf("CoCreateInstance ShellLink: %w", err)
	}
	defer link.release()
	target, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	if err := link.call(20, uintptr(unsafe.Pointer(target))); err != nil { // #nosec G103 -- IShellLinkW.SetPath
		return fmt.Errorf("SetPath: %w", err)
	}

	store, err := link.query(&iidPropertyStore)
	if err != nil {
		return err
	}
	defer store.release()
	value, err := windows.UTF16PtrFromString(id)
	if err != nil {
		return err
	}
	v := &propVariant{vt: 31, value: unsafe.Pointer(value)}                                               // #nosec G103 -- VT_LPWSTR
	if err := store.call(6, uintptr(unsafe.Pointer(&appIDKey)), uintptr(unsafe.Pointer(v))); err != nil { // #nosec G103 -- IPropertyStore.SetValue copies both
		return fmt.Errorf("SetValue: %w", err)
	}
	if clsid != nil {
		c := &propVariant{vt: 72, value: unsafe.Pointer(clsid)}                                                   // #nosec G103 -- VT_CLSID
		if err := store.call(6, uintptr(unsafe.Pointer(&activatorKey)), uintptr(unsafe.Pointer(c))); err != nil { // #nosec G103 -- IPropertyStore.SetValue copies both
			return fmt.Errorf("SetValue activator: %w", err)
		}
	}
	if err := store.call(7); err != nil { // IPropertyStore.Commit
		return fmt.Errorf("commit: %w", err)
	}

	file, err := link.query(&iidPersistFile)
	if err != nil {
		return err
	}
	defer file.release()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if err := file.call(6, uintptr(unsafe.Pointer(name)), 1); err != nil { // #nosec G103 -- IPersistFile.Save
		return fmt.Errorf("save shortcut: %w", err)
	}
	return nil
}
