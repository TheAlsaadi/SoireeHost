package ipc

import "testing"

// Doctor's fix list (ADR-0012): every fix id maps to one method, a copy of
// the list cannot change it, and an unknown id is not on it.
func TestDoctorFixList(t *testing.T) {
	fixes := DoctorFixes()
	if len(fixes) != len(doctorFixMethods) {
		t.Fatalf("copy has %d fixes", len(fixes))
	}
	for id, m := range fixes {
		got, ok := DoctorFixMethod(id)
		if !ok || got != m {
			t.Fatalf("%s: %q %v", id, got, ok)
		}
		if m != "" {
			if _, known := paramTypes[m]; !known {
				t.Fatalf("%s calls %s, not a control method", id, m)
			}
		}
	}
	fixes[FixStopServing] = MethodSiteRemove
	if m, _ := DoctorFixMethod(FixStopServing); m != MethodSiteSetEnabled {
		t.Fatal("changing a copy changed the fix list")
	}
	if _, ok := DoctorFixMethod("format_disk"); ok {
		t.Fatal("an unknown fix is on the list")
	}
	// doctor.run takes no parameters
	if _, _, err := DecodeRequest([]byte(`{"id":1,"method":"doctor.run","params":{"all":true}}`)); err == nil {
		t.Fatal("doctor.run accepted a parameter")
	}
}
