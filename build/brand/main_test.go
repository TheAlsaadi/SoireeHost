package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"image"
	"image/png"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// root is the repository root, from this folder.
const root = "../.."

// TestCommittedIconsMatchSources fails when an icon in the repository was
// edited by hand or a source changed without running the generator.
// Icons are compared by pixels: PNG compression may differ between Go
// releases, the drawing may not.
func TestCommittedIconsMatchSources(t *testing.T) {
	outs, err := outputs()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range outs {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(o.path)))
		if err != nil {
			t.Errorf("%s: %v (run go run ./build/brand from the repository root)", o.path, err)
			continue
		}
		if !o.ico {
			if !bytes.Equal(got, o.data) {
				t.Errorf("%s differs from its source (run go run ./build/brand)", o.path)
			}
			continue
		}
		want, _ := decodeICO(o.data)
		have, err := decodeICO(got)
		if err != nil || len(have) != len(want) {
			t.Errorf("%s: %d images, want %d (%v)", o.path, len(have), len(want), err)
			continue
		}
		for i := range want {
			if have[i].size != want[i].size || !samePixels(t, have[i].png, want[i].png) {
				t.Errorf("%s: the %d px image differs from its source (run go run ./build/brand)", o.path, want[i].size)
			}
		}
	}
}

func samePixels(t *testing.T, a, b []byte) bool {
	t.Helper()
	ia, err := png.Decode(bytes.NewReader(a))
	if err != nil {
		t.Error(err)
		return false
	}
	ib, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		t.Error(err)
		return false
	}
	na, oka := ia.(*image.NRGBA)
	nb, okb := ib.(*image.NRGBA)
	return oka && okb && na.Rect == nb.Rect && bytes.Equal(na.Pix, nb.Pix)
}

// TestEverySourceParses keeps every file in src usable, and each drawn for
// a pixel grid has the size its name says.
func TestEverySourceParses(t *testing.T) {
	names, err := fs.Glob(sources, "src/*.svg")
	if err != nil || len(names) == 0 {
		t.Fatal("no sources", err)
	}
	for _, name := range names {
		src, _ := sources.ReadFile(name)
		dr, err := parseSVG(src)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		want := 120.0
		for _, s := range []string{"16", "24", "32"} {
			if strings.HasSuffix(name, "-"+s+".svg") {
				want = map[string]float64{"16": 16, "24": 24, "32": 32}[s]
			}
		}
		if strings.HasPrefix(name, "src/wordmark") {
			want = 520
		}
		if dr.w != want {
			t.Errorf("%s: viewBox width %v, want %v", name, dr.w, want)
		}
		if !strings.Contains(string(src), `aria-label="SoiréeHost`) {
			t.Errorf("%s: no accessible name", name)
		}
	}
}

func TestParserRefusesWhatItCannotDraw(t *testing.T) {
	for _, src := range []string{
		`<svg viewBox="0 0 10 10"><line x1="0" y1="0" x2="1" y2="1"/></svg>`,
		`<svg viewBox="0 0 10 10"><rect width="1" height="1" stroke="#000000"/></svg>`,
		`<svg viewBox="0 0 10 10"><rect width="1" height="1" fill="red"/></svg>`,
		`<svg viewBox="0 0 10 10"><path d="M0 0 A1 1 0 0 1 2 2 Z"/></svg>`,
		`<svg viewBox="0 0 10 10"><path d="L1 1 Z"/></svg>`,
		`<svg viewBox="0 0 10 10"><g transform="skewX(10)"><rect width="1" height="1"/></g></svg>`,
		`<svg viewBox="0 0 10 0"><rect width="1" height="1"/></svg>`,
		`<svg viewBox="0 0 10 10"><text>x</text></svg>`,
		`<svg viewBox="0 0 10 10"><script/></svg>`,
		`<svg viewBox="0 0 10 10"><image href="x.png"/></svg>`,
	} {
		if _, err := parseSVG([]byte(src)); err == nil {
			t.Errorf("parsed %s", src)
		}
	}
}

// TestRenderCoverage checks the rasteriser on shapes whose pixels are known.
func TestRenderCoverage(t *testing.T) {
	dr, err := parseSVG([]byte(`<svg viewBox="0 0 4 4">
		<rect x="1" y="1" width="2" height="2" fill="#ff0000"/>
		<rect x="0" y="0" width="0.5" height="4" fill="#0000ff" fill-opacity="0.5"/>
		<path fill-rule="evenodd" d="M2 0 H4 V1 H2 Z M2 0 H4 V1 H2 Z" fill="#00ff00"/>
	</svg>`))
	if err != nil {
		t.Fatal(err)
	}
	img := render(dr, 4)
	for _, c := range []struct {
		x, y int
		want [4]uint8
	}{
		{1, 1, [4]uint8{255, 0, 0, 255}}, // inside the rect
		{3, 3, [4]uint8{}},               // outside everything
		{0, 2, [4]uint8{0, 0, 255, 64}},  // half a pixel at half opacity
		{3, 0, [4]uint8{}},               // evenodd: the same square twice is a hole
	} {
		p := img.NRGBAAt(c.x, c.y)
		if got := [4]uint8{p.R, p.G, p.B, p.A}; got != c.want {
			t.Errorf("pixel %d,%d = %v, want %v", c.x, c.y, got, c.want)
		}
	}
}

// TestSysoLinksAsIconResource checks the object the linker gets: a COFF file
// whose .rsrc section holds the images and the two icon groups, with one
// relocation per data entry.
func TestSysoLinksAsIconResource(t *testing.T) {
	icons, err := renderSet("mark", exeSizes)
	if err != nil {
		t.Fatal(err)
	}
	b, err := encodeSyso(icons)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := encodeSyso(icons)
	if !bytes.Equal(b, again) {
		t.Fatal("two runs differ")
	}
	f, err := pe.NewFile(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 || f.TimeDateStamp != 0 || len(f.Sections) != 1 || f.Sections[0].Name != ".rsrc" {
		t.Fatalf("header: machine %#x, time %d, %d sections", f.Machine, f.TimeDateStamp, len(f.Sections))
	}
	sec := f.Sections[0]
	if want := len(icons) + 2; len(sec.Relocs) != want {
		t.Fatalf("%d relocations, want %d", len(sec.Relocs), want)
	}
	data, _ := sec.Data()
	// root: two types, RT_ICON then RT_GROUP_ICON
	if n := binary.LittleEndian.Uint16(data[14:]); n != 2 {
		t.Fatalf("%d types", n)
	}
	for i, r := range sec.Relocs {
		if r.Type != 3 || r.SymbolTableIndex != 0 {
			t.Errorf("relocation %d: type %d, symbol %d", i, r.Type, r.SymbolTableIndex)
		}
		at := binary.LittleEndian.Uint32(data[r.VirtualAddress:])
		size := binary.LittleEndian.Uint32(data[r.VirtualAddress+4:])
		if int(at+size) > len(data) {
			t.Errorf("data entry %d points outside the section", i)
		}
		if i < len(icons) && !bytes.Equal(data[at:at+size], icons[i].png) {
			t.Errorf("image %d is not the %d px PNG", i, icons[i].size)
		}
	}
}
