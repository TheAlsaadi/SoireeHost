// Command brand draws SoiréeHost's icons from the SVG sources in
// build/brand/src, so no icon in the repository is edited by hand.
//
// Run from the repository root:
//
//	go run ./build/brand                 write the committed icons
//	go run ./build/brand -syso FILE      write the program's icon resource
//	go run ./build/brand -preview DIR    write preview sheets (not committed)
//
// The test in this folder checks that the committed icons match the sources.
package main

import (
	"embed"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"os"
	"path/filepath"
	"strings"
)

//go:embed src/*.svg
var sources embed.FS

// exeSizes are the images in the program's icon: the standard Windows
// sizes, for 100 % to 200 % scaling, Explorer's views and the Start menu.
var exeSizes = []int{16, 20, 24, 32, 40, 48, 64, 96, 128, 256}

// traySizes cover the notification-area icon from 100 % (16 px) to 300 %
// (48 px) scaling; Wails picks the image that fits.
var traySizes = []int{16, 20, 24, 32, 40, 48}

// exeSourceFor picks the drawing for a size of the program's icon (the
// taskbar, the title bar, Explorer). It is one design at every size: the
// full mark from 40 px up, and below that the same drawing and colours with
// the smallest details left out, never a different style.
//
//	16 px        monitor and coupe (mark-tiny)
//	20, 24 px    monitor and coupe (mark-small)
//	32 px        monitor, chip and coupe (mark-medium)
//	40 px up     everything (mark)
func exeSourceFor(base string, n int) string {
	if base != "mark" {
		return sourceFor(base, n)
	}
	switch {
	case n <= 16:
		return "mark-tiny.svg"
	case n <= 24:
		return "mark-small.svg"
	case n <= 32:
		return "mark-medium.svg"
	default:
		return "mark.svg"
	}
}

// sourceFor picks the drawing for a size of the tray icons, which are a
// state indicator and keep their own pixel-grid drawings. Small icons are
// drawn again on their own pixel grid with fewer, thicker shapes instead of
// being shrunk: 16 px; 20 and 24 px; 32, 40 and 48 px. The full drawing is
// for 64 px up.
func sourceFor(base string, n int) string {
	switch {
	case n <= 16:
		return base + "-16.svg"
	case n <= 24:
		return base + "-24.svg"
	case n <= 48:
		return base + "-32.svg"
	default:
		return base + ".svg"
	}
}

// output is one generated file, by its path from the repository root.
type output struct {
	path string
	data []byte
	ico  bool // compared by pixels, not bytes (PNG compression may change with Go)
}

func renderSet(base string, sizes []int, pick func(string, int) string) ([]icon, error) {
	icons := make([]icon, 0, len(sizes))
	for _, n := range sizes {
		img, err := renderSource(pick(base, n), n)
		if err != nil {
			return nil, err
		}
		icons = append(icons, icon{size: n, png: encodePNG(img)})
	}
	return icons, nil
}

func renderSource(name string, n int) (*image.NRGBA, error) {
	src, err := sources.ReadFile("src/" + name)
	if err != nil {
		return nil, err
	}
	dr, err := parseSVG(src)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return render(dr, n), nil
}

// outputs builds every committed file.
func outputs() ([]output, error) {
	var outs []output
	for _, set := range []struct {
		path, base string
		sizes      []int
		pick       func(string, int) string
	}{
		{"build/brand/out/soireehost.ico", "mark", exeSizes, exeSourceFor},
		{"internal/gui/tray-online.ico", "mark", traySizes, sourceFor},
		{"internal/gui/tray-offline.ico", "tray-offline", traySizes, sourceFor},
	} {
		icons, err := renderSet(set.base, set.sizes, set.pick)
		if err != nil {
			return nil, err
		}
		outs = append(outs, output{path: set.path, data: encodeICO(icons), ico: true})
	}
	// the control panel shows the full mark as an image from its own bundle
	for _, name := range []string{"mark.svg"} {
		b, err := sources.ReadFile("src/" + name)
		if err != nil {
			return nil, err
		}
		outs = append(outs, output{path: "frontend/src/assets/brand/" + name, data: b})
	}
	for _, theme := range []string{"light", "dark"} {
		b, err := lockup(theme)
		if err != nil {
			return nil, err
		}
		outs = append(outs, output{path: "docs/brand/lockup-" + theme + ".svg", data: b})
	}
	return outs, nil
}

// darkText maps the wordmark's light-theme colours to the dark theme's:
// text-primary, the accent (plum-600 to plum-200) and text-secondary.
var darkText = strings.NewReplacer(`fill="#1b1b1b"`, `fill="#f2f2f2"`, `fill="#6b3a60"`, `fill="#dbb6d1"`, `fill="#5f5f5f"`, `fill="#ababab"`)

// lockup puts the full mark beside the wordmark and tagline, as in the
// owner's concept: a 176-unit tile, a 44-unit gap, the text block centred
// on the tile. It is SVG text built from the two sources, for the README.
func lockup(theme string) ([]byte, error) {
	inner := func(name string) (string, error) {
		b, err := sources.ReadFile("src/" + name)
		if err != nil {
			return "", err
		}
		s := string(b)
		start, end := strings.Index(s, ">"), strings.LastIndex(s, "</svg>")
		if start < 0 || end < start {
			return "", fmt.Errorf("%s: no <svg> element", name)
		}
		return s[start+1 : end], nil
	}
	mark, err := inner("mark.svg")
	if err != nil {
		return nil, err
	}
	word, err := inner("wordmark.svg")
	if err != nil {
		return nil, err
	}
	if theme == "dark" {
		word = darkText.Replace(word)
	}
	var b strings.Builder
	b.WriteString("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 740 176\" role=\"img\" aria-label=\"SoiréeHost: Local Hosting Control Center\">\n")
	b.WriteString("  <!-- Generated by build/brand from src/mark.svg and src/wordmark.svg (" + theme + " theme). Do not edit. -->\n")
	b.WriteString("  <g transform=\"scale(1.4666667)\">" + mark + "</g>\n")
	b.WriteString("  <g transform=\"translate(220 18)\">" + word + "</g>\n")
	b.WriteString("</svg>\n")
	return []byte(b.String()), nil
}

func main() {
	syso := flag.String("syso", "", "write the program's icon resource object to this file")
	preview := flag.String("preview", "", "write preview sheets to this folder")
	flag.Parse()
	if err := run(*syso, *preview); err != nil {
		fmt.Fprintln(os.Stderr, "brand:", err)
		os.Exit(1)
	}
}

func run(syso, preview string) error {
	switch {
	case syso != "":
		icons, err := renderSet("mark", exeSizes, exeSourceFor)
		if err != nil {
			return err
		}
		b, err := encodeSyso(icons)
		if err != nil {
			return err
		}
		return os.WriteFile(syso, b, 0o600)
	case preview != "":
		return writePreviews(preview)
	}
	outs, err := outputs()
	if err != nil {
		return err
	}
	for _, o := range outs {
		if err := os.MkdirAll(filepath.Dir(o.path), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(o.path, o.data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// Preview backgrounds: the Windows 11 light and dark taskbar and the
// control panel's light and dark window surfaces.
var backgrounds = []struct {
	name string
	bg   color.NRGBA
}{
	{"light", color.NRGBA{0xf3, 0xf3, 0xf3, 0xff}},
	{"dark", color.NRGBA{0x20, 0x20, 0x20, 0xff}},
}

// writePreviews draws each icon set at its real sizes and magnified four
// times, on light and dark backgrounds.
func writePreviews(dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	type row struct {
		base  string
		sizes []int
		zoom  int
		pick  func(string, int) string
	}
	rows := []row{
		{"mark", exeSizes, 1, exeSourceFor},
		{"mark", []int{16, 20, 24, 32, 40, 48}, 4, exeSourceFor},
		{"tray-offline", traySizes, 1, sourceFor},
		{"tray-offline", []int{16, 24, 32}, 4, sourceFor},
	}
	const gap = 24
	for _, b := range backgrounds {
		var imgs [][]*image.NRGBA
		width, height := gap, gap
		for _, r := range rows {
			var line []*image.NRGBA
			w, h := gap, 0
			for _, n := range r.sizes {
				img, err := renderSource(r.pick(r.base, n), n)
				if err != nil {
					return err
				}
				img = zoom(flatten(img, b.bg), r.zoom)
				line = append(line, img)
				w += img.Rect.Dx() + gap
				h = max(h, img.Rect.Dy())
			}
			imgs = append(imgs, line)
			width = max(width, w)
			height += h + gap
		}
		sheet := image.NewNRGBA(image.Rect(0, 0, width, height))
		draw.Draw(sheet, sheet.Rect, &image.Uniform{b.bg}, image.Point{}, draw.Src)
		y := gap
		for _, line := range imgs {
			x, h := gap, 0
			for _, img := range line {
				r := img.Rect.Add(image.Pt(x, y))
				draw.Draw(sheet, r, img, image.Point{}, draw.Src)
				x += img.Rect.Dx() + gap
				h = max(h, img.Rect.Dy())
			}
			y += h + gap
		}
		if err := os.WriteFile(filepath.Join(dir, "icons-"+b.name+".png"), encodePNG(sheet), 0o600); err != nil {
			return err
		}
		src, err := lockup(b.name)
		if err != nil {
			return err
		}
		dr, err := parseSVG(src)
		if err != nil {
			return fmt.Errorf("lockup: %w", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "lockup-"+b.name+".png"), encodePNG(flatten(render(dr, 1480), b.bg)), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// zoom scales by whole pixels, nearest neighbour, so pixels stay visible.
func zoom(img *image.NRGBA, k int) *image.NRGBA {
	if k == 1 {
		return img
	}
	w, h := img.Rect.Dx(), img.Rect.Dy()
	out := image.NewNRGBA(image.Rect(0, 0, w*k, h*k))
	for y := range h * k {
		for x := range w * k {
			out.SetNRGBA(x, y, img.NRGBAAt(x/k, y/k))
		}
	}
	return out
}
