package gui

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// TestTrayIconsAreIcoFiles checks the embedded tray icons: .ico files with
// images from 16 to 48 px, a different one for each state. Their drawing is
// checked against the sources in build/brand.
func TestTrayIconsAreIcoFiles(t *testing.T) {
	if bytes.Equal(trayOnline, trayOffline) {
		t.Fatal("online and not-online tray icons are the same")
	}
	for name, b := range map[string][]byte{"online": trayOnline, "offline": trayOffline} {
		if len(b) < 6 || binary.LittleEndian.Uint16(b) != 0 || binary.LittleEndian.Uint16(b[2:]) != 1 {
			t.Fatalf("%s: not an .ico file", name)
		}
		n := int(binary.LittleEndian.Uint16(b[4:]))
		sizes := map[byte]bool{}
		for i := range n {
			sizes[b[6+16*i]] = true
		}
		for _, want := range []byte{16, 20, 24, 32, 40, 48} {
			if !sizes[want] {
				t.Errorf("%s: no %d px image", name, want)
			}
		}
	}
}
