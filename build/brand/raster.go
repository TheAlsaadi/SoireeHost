package main

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
	"sort"
)

// subRows is how many sample rows each pixel row gets. Horizontal coverage
// is exact, so 16 rows give 17 levels of vertical coverage, plenty for edges
// at icon sizes.
const subRows = 16

// render draws a source n pixels wide on a transparent canvas. Colours
// are blended in sRGB, as browsers blend SVG, and every step is plain
// float64 arithmetic in a fixed order, so the same source always gives the
// same bytes.
func render(dr *drawing, n int) *image.NRGBA {
	scale := float64(n) / dr.w
	w, h := n, int(math.Ceil(dr.h*scale))
	acc := make([]float64, w*h*4) // premultiplied r, g, b, a in 0..1
	cov := make([]float64, w*h)
	for _, sh := range dr.shapes {
		clear(cov)
		coverage(sh, scale, w, h, cov)
		r, g, b := float64(sh.rgb[0])/255, float64(sh.rgb[1])/255, float64(sh.rgb[2])/255
		for i, c := range cov {
			if c <= 0 {
				continue
			}
			a := math.Min(c, 1) * sh.alpha
			acc[i*4] = r*a + acc[i*4]*(1-a)
			acc[i*4+1] = g*a + acc[i*4+1]*(1-a)
			acc[i*4+2] = b*a + acc[i*4+2]*(1-a)
			acc[i*4+3] = a + acc[i*4+3]*(1-a)
		}
	}
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for i := range w * h {
		a := acc[i*4+3]
		if a <= 0 {
			continue
		}
		img.Pix[i*4] = to8(acc[i*4] / a)
		img.Pix[i*4+1] = to8(acc[i*4+1] / a)
		img.Pix[i*4+2] = to8(acc[i*4+2] / a)
		img.Pix[i*4+3] = to8(a)
	}
	return img
}

func to8(v float64) uint8 {
	return uint8(math.Round(math.Max(0, math.Min(1, v)) * 255))
}

type crossing struct {
	x   float64
	dir int
}

// coverage adds the shape's area in each pixel to cov: for each sample row
// it finds where the edges cross, applies the fill rule, and adds the exact
// horizontal overlap of every inside span.
func coverage(sh shape, scale float64, n, rows int, cov []float64) {
	type edge struct{ x0, y0, x1, y1 float64 }
	var edges []edge
	for _, poly := range sh.polys {
		for i := range poly {
			p, q := poly[i], poly[(i+1)%len(poly)]
			if p.y != q.y {
				edges = append(edges, edge{p.x * scale, p.y * scale, q.x * scale, q.y * scale})
			}
		}
	}
	var xs []crossing
	for sy := range rows * subRows {
		y := (float64(sy) + 0.5) / subRows
		xs = xs[:0]
		for _, e := range edges {
			switch {
			case e.y0 <= y && y < e.y1:
				xs = append(xs, crossing{e.x0 + (y-e.y0)*(e.x1-e.x0)/(e.y1-e.y0), 1})
			case e.y1 <= y && y < e.y0:
				xs = append(xs, crossing{e.x0 + (y-e.y0)*(e.x1-e.x0)/(e.y1-e.y0), -1})
			}
		}
		if len(xs) < 2 {
			continue
		}
		sort.Slice(xs, func(i, j int) bool {
			if xs[i].x != xs[j].x {
				return xs[i].x < xs[j].x
			}
			return xs[i].dir < xs[j].dir
		})
		row := cov[(sy/subRows)*n : (sy/subRows+1)*n]
		wind := 0
		for i := range len(xs) - 1 {
			wind += xs[i].dir
			inside := wind != 0
			if sh.evenOdd {
				inside = (i+1)%2 == 1
			}
			if inside {
				span(row, xs[i].x, xs[i+1].x, n)
			}
		}
	}
}

// span adds one sample row's share of [x0, x1) to the pixels it overlaps.
func span(row []float64, x0, x1 float64, n int) {
	x0 = math.Max(0, x0)
	x1 = math.Min(float64(n), x1)
	if x1 <= x0 {
		return
	}
	for px := int(x0); px < n && float64(px) < x1; px++ {
		lo := math.Max(x0, float64(px))
		hi := math.Min(x1, float64(px+1))
		if hi > lo {
			row[px] += (hi - lo) / subRows
		}
	}
}

// encodePNG writes img as a PNG. The encoder is deterministic for a given
// Go release.
func encodePNG(img image.Image) []byte {
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	_ = enc.Encode(&buf, img) // writing to memory cannot fail
	return buf.Bytes()
}

// flatten draws img over a solid background, for previews.
func flatten(img *image.NRGBA, bg color.NRGBA) *image.NRGBA {
	out := image.NewNRGBA(img.Rect)
	for i := 0; i < len(img.Pix); i += 4 {
		a := float64(img.Pix[i+3]) / 255
		for c := range 3 {
			out.Pix[i+c] = uint8(math.Round(float64(img.Pix[i+c])*a + float64([3]uint8{bg.R, bg.G, bg.B}[c])*(1-a)))
		}
		out.Pix[i+3] = 255
	}
	return out
}
