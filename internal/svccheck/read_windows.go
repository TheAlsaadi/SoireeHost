package svccheck

import (
	"errors"
	"regexp"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// ErrNotInstalled is returned when a service does not exist.
var ErrNotInstalled = errors.New("the service is not installed")

// queryAccess is all Read asks for: query the configuration and status, and
// read the descriptor. No change right is requested.
const queryAccess = windows.SERVICE_QUERY_CONFIG | windows.SERVICE_QUERY_STATUS | windows.READ_CONTROL

// openSCM connects with SC_MANAGER_CONNECT only; mgr.Connect asks for full
// access, which a standard user does not have.
func openSCM() (windows.Handle, error) {
	return windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
}

func openService(m windows.Handle, name string, access uint32) (windows.Handle, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	h, err := windows.OpenService(m, n, access)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return 0, ErrNotInstalled
	}
	return h, err
}

// Read returns one service's configuration, required privileges and access
// list.
func Read(name string) (Got, error) {
	m, err := openSCM()
	if err != nil {
		return Got{}, err
	}
	defer windows.CloseServiceHandle(m) //nolint:errcheck // nothing to do on failure
	h, err := openService(m, name, queryAccess)
	if err != nil {
		return Got{}, err
	}
	s := &mgr.Service{Name: name, Handle: h}
	defer s.Close() //nolint:errcheck // nothing to do on failure
	c, err := s.Config()
	if err != nil {
		return Got{}, err
	}
	privs, err := requiredPrivileges(h)
	if err != nil {
		return Got{}, err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return Got{}, err
	}
	return Got{Account: c.ServiceStartName, SidType: c.SidType, Privileges: privs, BinaryPath: c.BinaryPathName, Start: c.StartType, DACL: sd.String()}, nil
}

// requiredPrivileges reads SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, a
// pointer to a double-NUL-terminated list inside the same buffer.
func requiredPrivileges(h windows.Handle) ([]string, error) {
	var need uint32
	err := windows.QueryServiceConfig2(h, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, nil, 0, &need)
	if err != nil && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, err
	}
	if need < uint32(unsafe.Sizeof(uintptr(0))) || need > 64<<10 {
		return nil, errors.New("the service's privilege list has an unexpected size")
	}
	buf := make([]byte, need)
	if err := windows.QueryServiceConfig2(h, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &buf[0], need, &need); err != nil {
		return nil, err
	}
	// #nosec G103 -- SERVICE_REQUIRED_PRIVILEGES_INFO is one pointer to a multi-string, which the API places in buf
	p := uintptr(unsafe.Pointer(*(**uint16)(unsafe.Pointer(&buf[0]))))
	if p == 0 {
		return nil, nil
	}
	base := uintptr(unsafe.Pointer(&buf[0])) // #nosec G103 -- the address of the buffer, to bound the pointer above
	off := p - base
	if p < base || off >= uintptr(len(buf)) {
		return nil, errors.New("the service's privilege list is outside its buffer")
	}
	return ParseMultiString(buf[off:]), nil
}

// ParseMultiString reads a list of NUL-terminated UTF-16 strings ending in an
// empty one, never past the end of b.
func ParseMultiString(b []byte) []string {
	var out []string
	var cur []uint16
	for i := 0; i+1 < len(b); i += 2 {
		c := uint16(b[i]) | uint16(b[i+1])<<8
		if c != 0 {
			cur = append(cur, c)
			continue
		}
		if len(cur) == 0 {
			return out
		}
		out = append(out, windows.UTF16ToString(cur))
		cur = cur[:0]
	}
	return out
}

// changeRights are the service rights that change it or its descriptor:
// SERVICE_CHANGE_CONFIG, DELETE, WRITE_DAC, WRITE_OWNER, and the generic
// write and all rights that include them.
const changeRights = windows.SERVICE_CHANGE_CONFIG | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

// onlyAdminsChange reports whether an access list lets no one but SYSTEM
// and Administrators change the service.
func onlyAdminsChange(sddl string) bool {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return false // no access list grants everyone everything
	}
	for i := range uint32(acl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return false
		}
		// every ACE type keeps its mask right after the header; a deny ACE
		// takes rights away and is never a problem
		if denyACE(ace.Header.AceType) || ace.Mask&changeRights == 0 {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			// a callback or object ACE that grants change rights: its SID
			// is not at SidStart, and it grants them to someone, so it fails
			return false
		}
		// #nosec G103 -- the SID starts at SidStart inside the ACE, as the API defines
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if s := sid.String(); s != "S-1-5-18" && s != "S-1-5-32-544" {
			return false
		}
	}
	return true
}

// denyACE reports the deny ACE types: ACCESS_DENIED, ACCESS_DENIED_OBJECT,
// ACCESS_DENIED_CALLBACK and ACCESS_DENIED_CALLBACK_OBJECT.
func denyACE(t byte) bool {
	return t == windows.ACCESS_DENIED_ACE_TYPE || t == 0x6 || t == 0xA || t == 0xC
}

// CanonDACL turns an SDDL access list into the form GetSecurityInfo reports,
// without the list's protected and auto-inherit flags (P, AI, AR). A service
// inherits nothing, so they change nothing, and setup applies the list
// without them: the worker services read back as "D:(...)" although
// WorkerServiceSDDL says "D:P(...)" (installed-system test, 6 Dec 2026).
// The entries themselves, their order and NO_ACCESS_CONTROL are kept.
func CanonDACL(sddl string) (string, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return "", err
	}
	return daclFlags.ReplaceAllString(sd.String(), "D:"), nil
}

// daclFlags matches the access list's inheritance flags after "D:".
var daclFlags = regexp.MustCompile(`^D:(?:P|AI|AR)+`)

// Running reports whether a service is running. It needs only
// SERVICE_QUERY_STATUS, which interactive users have on every service.
func Running(name string) (bool, error) {
	m, err := openSCM()
	if err != nil {
		return false, err
	}
	defer windows.CloseServiceHandle(m) //nolint:errcheck // nothing to do on failure
	h, err := openService(m, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false, err
	}
	defer windows.CloseServiceHandle(h) //nolint:errcheck // nothing to do on failure
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err != nil {
		return false, err
	}
	return st.CurrentState == windows.SERVICE_RUNNING, nil
}
