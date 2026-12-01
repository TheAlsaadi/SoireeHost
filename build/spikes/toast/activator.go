//go:build windows

package main

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A toast activator without a registered server: this process offers the class
// object while it runs (CoRegisterClassObject), and the identity names its
// CLSID. Nothing is written under HKCU\Software\Classes\CLSID, so there is no
// command line Windows could start once the process has ended.

var procCoRegisterClassObject = windows.NewLazySystemDLL("ole32.dll").NewProc("CoRegisterClassObject")

var (
	iidClassFactory        = guid("00000001-0000-0000-C000-000000000046")
	iidActivationCallback  = guid("53E31837-6600-4A81-9395-75CFFE746F94")
	activationFactoryTable = &factoryVtbl{
		queryInterface: windows.NewCallback(func(this *comServer, iid *windows.GUID, out **comServer) uintptr {
			return this.query(iid, out, iidClassFactory)
		}),
		addRef:  windows.NewCallback(func(*comServer) uintptr { return 2 }),
		release: windows.NewCallback(func(*comServer) uintptr { return 1 }),
		createInstance: windows.NewCallback(func(this *comServer, outer uintptr, iid *windows.GUID, out **comServer) uintptr {
			if outer != 0 {
				*out = nil
				return 0x80040110 // CLASS_E_NOAGGREGATION
			}
			return this.instance.query(iid, out, iidActivationCallback)
		}),
		lockServer: windows.NewCallback(func(*comServer, uintptr) uintptr { return 0 }),
	}
	activationTable = &activatorVtbl{
		queryInterface: windows.NewCallback(func(this *comServer, iid *windows.GUID, out **comServer) uintptr {
			return this.query(iid, out, iidActivationCallback)
		}),
		addRef:  windows.NewCallback(func(*comServer) uintptr { return 2 }),
		release: windows.NewCallback(func(*comServer) uintptr { return 1 }),
		// INotificationActivationCallback.Activate. Any program of this user
		// can call it, so the argument is untrusted.
		activate: windows.NewCallback(func(this *comServer, _, arguments *uint16, _, _ uintptr) uintptr {
			this.on(windows.UTF16PtrToString(arguments))
			return 0
		}),
	}
)

type factoryVtbl struct{ queryInterface, addRef, release, createInstance, lockServer uintptr }

type activatorVtbl struct{ queryInterface, addRef, release, activate uintptr }

// comServer is either of the two objects. Both live as long as the process, so
// reference counts are constants.
type comServer struct {
	vtbl     unsafe.Pointer
	instance *comServer // the factory's one activator
	on       func(argument string)
}

func (s *comServer) query(iid *windows.GUID, out **comServer, own windows.GUID) uintptr {
	if *iid == iidUnknown || *iid == own {
		*out = s
		return 0
	}
	*out = nil
	return 0x80004002 // E_NOINTERFACE
}

// serveActivator offers the class until the process ends.
func serveActivator(clsid windows.GUID, on func(argument string)) error {
	activator := &comServer{vtbl: unsafe.Pointer(activationTable), on: on}                        // #nosec G103 -- a COM method table
	classFactory := &comServer{vtbl: unsafe.Pointer(activationFactoryTable), instance: activator} // #nosec G103 -- a COM method table
	for _, p := range []any{activator, classFactory, activationTable, activationFactoryTable} {
		pinner.Pin(p)
	}
	const localServer, multipleUse = 4, 1
	var cookie uint32
	r, _, _ := procCoRegisterClassObject.Call(uintptr(unsafe.Pointer(&clsid)), uintptr(unsafe.Pointer(classFactory)), // #nosec G103 -- COM in parameters
		localServer, multipleUse, uintptr(unsafe.Pointer(&cookie))) // #nosec G103 -- COM out parameter
	if err := hresult(r); err != nil {
		return fmt.Errorf("CoRegisterClassObject: %w", err)
	}
	return nil
}
