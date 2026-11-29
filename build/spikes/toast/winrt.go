//go:build windows

package main

import (
	"fmt"
	"runtime"
	"sync/atomic"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	combase                = windows.NewLazySystemDLL("combase.dll")
	procRoInitialize       = combase.NewProc("RoInitialize")
	procRoActivateInstance = combase.NewProc("RoActivateInstance")
	procRoGetFactory       = combase.NewProc("RoGetActivationFactory")
	procCreateString       = combase.NewProc("WindowsCreateString")
	procDeleteString       = combase.NewProc("WindowsDeleteString")
	procStringRawBuffer    = combase.NewProc("WindowsGetStringRawBuffer")

	shell32       = windows.NewLazySystemDLL("shell32.dll")
	procSetAppID  = shell32.NewProc("SetCurrentProcessExplicitAppUserModelID")
	eventHandlers []*handler // keeps every handler alive; Windows holds them
	pinner        runtime.Pinner
)

// Interface ids from windows.ui.notifications.idl and windows.data.xml.dom.idl
// (Windows SDK). The three handler ids are those of the parameterised
// TypedEventHandler<ToastNotification, T> instances.
var (
	iidUnknown          = guid("00000000-0000-0000-C000-000000000046")
	iidAgileObject      = guid("94EA2B94-E9CC-49E0-C0FF-EE64CA8F5B90")
	iidXMLDocument      = guid("F7F3A506-1E87-42D6-BCFB-B8C809FA5494")
	iidXMLDocumentIO    = guid("6CD0E74E-EE65-4489-9EBF-CA43E87BA637")
	iidManagerStatics   = guid("50AC103F-D235-4598-BBEF-98FE4D1A3AD4")
	iidManagerStatics2  = guid("7AB93C52-0E48-4750-BA9D-1A4113981847")
	iidHistory2         = guid("3BC3D253-2F31-4092-9129-8AD5ABF067DA")
	iidFactory          = guid("04124B20-82C6-4229-B109-FD9ED4662B53")
	iidToast2           = guid("9DFB9FD1-143A-490E-90BF-B9FBA7132DE7")
	iidActivatedArgs    = guid("E3BF92F3-C197-436F-8265-0625824F8DAC")
	iidDismissedArgs    = guid("3F89D935-D9CB-4538-A0F0-FFE7659938F8")
	iidFailedArgs       = guid("35176862-CFD4-44F8-AD64-F500FD896C3B")
	iidActivatedHandler = guid("AB54DE2D-97D9-5528-B6AD-105AFE156530")
	iidDismissedHandler = guid("61C2402F-0ED0-5A18-AB69-59F4AA99A368")
	iidFailedHandler    = guid("95E3E803-C969-5E3A-9753-EA2AD22A9A33")
)

func guid(s string) windows.GUID {
	g, err := windows.GUIDFromString("{" + s + "}")
	if err != nil {
		panic(err)
	}
	return g
}

// object is any COM interface pointer: a pointer to a table of methods.
// Slots 0-2 are IUnknown; WinRT interfaces start their own methods at 6.
type object struct{ vtbl *[32]uintptr }

// call runs method slot. The pragma keeps pointers passed as uintptr alive and
// in place for the call.
//
//go:uintptrescapes
func (o *object) call(slot int, args ...uintptr) error {
	all := append([]uintptr{uintptr(unsafe.Pointer(o))}, args...) // #nosec G103 -- COM passes the interface pointer first
	r, _, _ := syscall.SyscallN(o.vtbl[slot], all...)
	return hresult(r)
}

func hresult(r uintptr) error {
	if int32(r) < 0 { // #nosec G115 -- an HRESULT is the low 32 bits
		return fmt.Errorf("HRESULT 0x%08X", uint32(r)) // #nosec G115 -- as above
	}
	return nil
}

func (o *object) release() {
	if o != nil {
		_, _, _ = syscall.SyscallN(o.vtbl[2], uintptr(unsafe.Pointer(o))) // #nosec G103 -- IUnknown.Release
	}
}

func (o *object) query(iid *windows.GUID) (*object, error) {
	var out *object
	err := o.call(0, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&out))) // #nosec G103 -- COM out parameter
	if err != nil {
		return nil, fmt.Errorf("QueryInterface %v: %w", iid, err)
	}
	return out, nil
}

type hstring uintptr

func newString(s string) (hstring, error) {
	u := utf16.Encode([]rune(s))
	if len(u) == 0 {
		return 0, nil
	}
	var h hstring
	r, _, _ := procCreateString.Call(uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)), uintptr(unsafe.Pointer(&h))) // #nosec G103 -- WindowsCreateString copies the buffer
	return h, hresult(r)
}

func (h hstring) free() { _, _, _ = procDeleteString.Call(uintptr(h)) }

func (h hstring) String() string {
	var n uint32
	r, _, _ := procStringRawBuffer.Call(uintptr(h), uintptr(unsafe.Pointer(&n))) // #nosec G103 -- out parameter
	if r == 0 || n == 0 {
		return ""
	}
	p := *(**uint16)(unsafe.Pointer(&r))                 // #nosec G103 -- the buffer belongs to the HSTRING, not to Go
	return string(utf16.Decode(unsafe.Slice(p, int(n)))) // #nosec G103 -- length from the same call
}

func roInitialize() error {
	const multiThreaded = 1
	r, _, _ := procRoInitialize.Call(multiThreaded)
	return hresult(r)
}

func setProcessAppID(id string) error {
	p, err := windows.UTF16PtrFromString(id)
	if err != nil {
		return err
	}
	r, _, _ := procSetAppID.Call(uintptr(unsafe.Pointer(p))) // #nosec G103 -- string argument
	return hresult(r)
}

func factory(class string, iid *windows.GUID) (*object, error) {
	h, err := newString(class)
	if err != nil {
		return nil, err
	}
	defer h.free()
	var out *object
	r, _, _ := procRoGetFactory.Call(uintptr(h), uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&out))) // #nosec G103 -- out parameter
	if err := hresult(r); err != nil {
		return nil, fmt.Errorf("RoGetActivationFactory %s: %w", class, err)
	}
	return out, nil
}

func activate(class string) (*object, error) {
	h, err := newString(class)
	if err != nil {
		return nil, err
	}
	defer h.free()
	var out *object
	r, _, _ := procRoActivateInstance.Call(uintptr(h), uintptr(unsafe.Pointer(&out))) // #nosec G103 -- out parameter
	if err := hresult(r); err != nil {
		return nil, fmt.Errorf("RoActivateInstance %s: %w", class, err)
	}
	return out, nil
}

// handler is a COM object written in Go that implements one TypedEventHandler.
// It declares itself agile, so Windows calls it on its own threads.
type handler struct {
	vtbl *handlerVtbl
	iid  windows.GUID
	refs atomic.Int32
	on   func(args *object)
}

type handlerVtbl struct{ queryInterface, addRef, release, invoke uintptr }

var vtbl = &handlerVtbl{
	queryInterface: windows.NewCallback(func(this *handler, iid *windows.GUID, out **handler) uintptr {
		if *iid == iidUnknown || *iid == iidAgileObject || *iid == this.iid {
			this.refs.Add(1)
			*out = this
			return 0
		}
		*out = nil
		return 0x80004002 // E_NOINTERFACE
	}),
	addRef:  windows.NewCallback(func(this *handler) uintptr { return uintptr(this.refs.Add(1)) }),
	release: windows.NewCallback(func(this *handler) uintptr { return uintptr(this.refs.Add(-1)) }),
	invoke: windows.NewCallback(func(this *handler, _, args *object) uintptr {
		this.on(args)
		return 0
	}),
}

// subscribe calls an add_<Event> method of a toast with a new handler. The
// handler is never freed: the spike, like the tray, makes only a few.
func subscribe(toast *object, slot int, iid windows.GUID, on func(args *object)) error {
	h := &handler{vtbl: vtbl, iid: iid, on: on}
	h.refs.Store(1)
	pinner.Pin(h)
	pinner.Pin(vtbl)
	eventHandlers = append(eventHandlers, h)
	var token int64
	return toast.call(slot, uintptr(unsafe.Pointer(h)), uintptr(unsafe.Pointer(&token))) // #nosec G103 -- pinned delegate and out parameter
}
