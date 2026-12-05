package main

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

// The sources use a small, fixed subset of SVG: filled rect, circle,
// ellipse and path elements, groups with transforms, solid fills with
// opacity, and the nonzero or evenodd fill rule. Anything else is an error,
// so a source cannot silently draw differently here than in a browser.

// pt is a point in viewBox units.
type pt struct{ x, y float64 }

// affine is the matrix [a c e; b d f; 0 0 1], as in SVG's matrix().
type affine struct{ a, b, c, d, e, f float64 }

var identity = affine{a: 1, d: 1}

// then returns the transform that applies n first and m after it, which is
// what an SVG transform list "m n" means.
func (m affine) then(n affine) affine {
	return affine{
		a: m.a*n.a + m.c*n.b,
		b: m.b*n.a + m.d*n.b,
		c: m.a*n.c + m.c*n.d,
		d: m.b*n.c + m.d*n.d,
		e: m.a*n.e + m.c*n.f + m.e,
		f: m.b*n.e + m.d*n.f + m.f,
	}
}

func (m affine) apply(p pt) pt {
	return pt{m.a*p.x + m.c*p.y + m.e, m.b*p.x + m.d*p.y + m.f}
}

// shape is one filled element, flattened to closed polygons.
type shape struct {
	polys   [][]pt
	rgb     [3]uint8
	alpha   float64
	evenOdd bool
}

// drawing is a parsed source.
type drawing struct {
	w, h   float64 // the viewBox: 0 0 w h
	shapes []shape
}

// style is what a group passes down to its children.
type style struct {
	m       affine
	fill    string
	opacity float64
	evenOdd bool
}

// segments is how many straight lines approximate one curve. The largest
// rendering is 256 px for a 120-unit viewBox, so a curve is at most a few
// hundred pixels long; 64 lines keep every error far below a pixel.
const segments = 64

var allowed = map[string]map[string]bool{
	"svg":     set("xmlns", "viewBox", "role", "aria-label"),
	"g":       set("transform", "fill", "fill-opacity", "fill-rule"),
	"rect":    set("x", "y", "width", "height", "rx", "transform", "fill", "fill-opacity", "fill-rule"),
	"circle":  set("cx", "cy", "r", "transform", "fill", "fill-opacity", "fill-rule"),
	"ellipse": set("cx", "cy", "rx", "ry", "transform", "fill", "fill-opacity", "fill-rule"),
	"path":    set("d", "transform", "fill", "fill-opacity", "fill-rule"),
}

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// parseSVG reads one source.
func parseSVG(src []byte) (*drawing, error) {
	dec := xml.NewDecoder(bytes.NewReader(src))
	dr := &drawing{}
	stack := []style{{m: identity, fill: "#000000", opacity: 1}}
	depth := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			name := t.Name.Local
			attrs, err := attrMap(t)
			if err != nil {
				return nil, err
			}
			if (name == "svg") != (depth == 1) {
				return nil, fmt.Errorf("<%s> at depth %d", name, depth)
			}
			if name == "svg" {
				if dr.w, dr.h, err = parseViewBox(attrs["viewBox"]); err != nil {
					return nil, err
				}
				continue
			}
			st, err := inherit(stack[len(stack)-1], attrs)
			if err != nil {
				return nil, fmt.Errorf("<%s>: %w", name, err)
			}
			stack = append(stack, st)
			if name == "g" {
				continue
			}
			polys, err := outline(name, attrs)
			if err != nil {
				return nil, fmt.Errorf("<%s>: %w", name, err)
			}
			sh, err := fillOf(st)
			if err != nil {
				return nil, fmt.Errorf("<%s>: %w", name, err)
			}
			for _, poly := range polys {
				for i := range poly {
					poly[i] = st.m.apply(poly[i])
				}
			}
			sh.polys = polys
			dr.shapes = append(dr.shapes, sh)
		case xml.EndElement:
			depth--
			if t.Name.Local != "svg" {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return nil, errors.New("text content is not supported")
			}
		case xml.Comment:
		default:
			return nil, fmt.Errorf("unsupported XML token %T", tok)
		}
	}
	if dr.w == 0 {
		return nil, errors.New("no <svg> element")
	}
	return dr, nil
}

func attrMap(t xml.StartElement) (map[string]string, error) {
	ok, known := allowed[t.Name.Local]
	if !known {
		return nil, fmt.Errorf("unsupported element <%s>", t.Name.Local)
	}
	m := make(map[string]string, len(t.Attr))
	for _, a := range t.Attr {
		if a.Name.Space != "" && a.Name.Local != "xmlns" || !ok[a.Name.Local] {
			return nil, fmt.Errorf("<%s>: unsupported attribute %q", t.Name.Local, a.Name.Local)
		}
		m[a.Name.Local] = a.Value
	}
	return m, nil
}

func parseViewBox(s string) (w, h float64, err error) {
	v, err := numbers(s)
	if err != nil || len(v) != 4 || v[0] != 0 || v[1] != 0 || v[2] <= 0 || v[3] <= 0 {
		return 0, 0, fmt.Errorf("viewBox %q: want 0 0 w h", s)
	}
	return v[2], v[3], nil
}

func inherit(parent style, attrs map[string]string) (style, error) {
	st := parent
	if s, ok := attrs["transform"]; ok {
		m, err := parseTransform(s)
		if err != nil {
			return st, err
		}
		st.m = parent.m.then(m)
	}
	if s, ok := attrs["fill"]; ok {
		st.fill = s
	}
	if s, ok := attrs["fill-opacity"]; ok {
		o, err := strconv.ParseFloat(s, 64)
		if err != nil || o < 0 || o > 1 {
			return st, fmt.Errorf("fill-opacity %q", s)
		}
		st.opacity = o // like SVG, a child's value replaces its group's
	}
	if s, ok := attrs["fill-rule"]; ok {
		switch s {
		case "nonzero":
			st.evenOdd = false
		case "evenodd":
			st.evenOdd = true
		default:
			return st, fmt.Errorf("fill-rule %q", s)
		}
	}
	return st, nil
}

func fillOf(st style) (shape, error) {
	s := strings.TrimPrefix(st.fill, "#")
	if len(s) != 6 || s == st.fill {
		return shape{}, fmt.Errorf("fill %q: want #rrggbb", st.fill)
	}
	v, err := hex.DecodeString(s)
	if err != nil {
		return shape{}, fmt.Errorf("fill %q: %w", st.fill, err)
	}
	return shape{rgb: [3]uint8{v[0], v[1], v[2]}, alpha: st.opacity, evenOdd: st.evenOdd}, nil
}

func parseTransform(s string) (affine, error) {
	m := identity
	rest := strings.TrimSpace(s)
	for rest != "" {
		open := strings.IndexByte(rest, '(')
		end := strings.IndexByte(rest, ')')
		if open < 0 || end < open {
			return m, fmt.Errorf("transform %q", s)
		}
		fn := strings.TrimSpace(rest[:open])
		v, err := numbers(rest[open+1 : end])
		if err != nil {
			return m, fmt.Errorf("transform %q: %w", s, err)
		}
		var n affine
		switch {
		case fn == "translate" && len(v) == 2:
			n = affine{a: 1, d: 1, e: v[0], f: v[1]}
		case fn == "translate" && len(v) == 1:
			n = affine{a: 1, d: 1, e: v[0]}
		case fn == "scale" && len(v) == 1:
			n = affine{a: v[0], d: v[0]}
		case fn == "scale" && len(v) == 2:
			n = affine{a: v[0], d: v[1]}
		case fn == "rotate" && len(v) == 1:
			r := v[0] * math.Pi / 180
			n = affine{a: math.Cos(r), b: math.Sin(r), c: -math.Sin(r), d: math.Cos(r)}
		case fn == "matrix" && len(v) == 6:
			n = affine{v[0], v[1], v[2], v[3], v[4], v[5]}
		default:
			return m, fmt.Errorf("transform %q: unsupported %s with %d values", s, fn, len(v))
		}
		m = m.then(n)
		rest = strings.TrimLeft(rest[end+1:], " ,")
	}
	return m, nil
}

// numbers splits a list of numbers separated by spaces or commas.
func numbers(s string) ([]float64, error) {
	var out []float64
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' }) {
		v, err := strconv.ParseFloat(f, 64)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func num(attrs map[string]string, key string, def float64) (float64, error) {
	s, ok := attrs[key]
	if !ok {
		return def, nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("%s %q", key, s)
	}
	return v, nil
}

// outline returns an element's polygons in its own coordinates.
func outline(name string, attrs map[string]string) ([][]pt, error) {
	get := func(keys ...string) ([]float64, error) {
		v := make([]float64, len(keys))
		for i, k := range keys {
			var err error
			if v[i], err = num(attrs, k, 0); err != nil {
				return nil, err
			}
		}
		return v, nil
	}
	switch name {
	case "rect":
		v, err := get("x", "y", "width", "height", "rx")
		if err != nil {
			return nil, err
		}
		if v[2] <= 0 || v[3] <= 0 || v[4] < 0 {
			return nil, errors.New("empty rect or negative rx")
		}
		return [][]pt{roundRect(v[0], v[1], v[2], v[3], v[4])}, nil
	case "circle":
		v, err := get("cx", "cy", "r")
		if err != nil {
			return nil, err
		}
		return [][]pt{ellipse(v[0], v[1], v[2], v[2])}, nil
	case "ellipse":
		v, err := get("cx", "cy", "rx", "ry")
		if err != nil {
			return nil, err
		}
		return [][]pt{ellipse(v[0], v[1], v[2], v[3])}, nil
	default: // path
		return parsePath(attrs["d"])
	}
}

// kappa places cubic control points that approximate a quarter circle.
const kappa = 0.5522847498307936

func roundRect(x, y, w, h, r float64) []pt {
	r = math.Min(r, math.Min(w, h)/2)
	if r == 0 {
		return []pt{{x, y}, {x + w, y}, {x + w, y + h}, {x, y + h}}
	}
	k := r * kappa
	var p []pt
	p = append(p, pt{x + r, y}, pt{x + w - r, y})
	p = cubic(p, pt{x + w - r + k, y}, pt{x + w, y + r - k}, pt{x + w, y + r})
	p = append(p, pt{x + w, y + h - r})
	p = cubic(p, pt{x + w, y + h - r + k}, pt{x + w - r + k, y + h}, pt{x + w - r, y + h})
	p = append(p, pt{x + r, y + h})
	p = cubic(p, pt{x + r - k, y + h}, pt{x, y + h - r + k}, pt{x, y + h - r})
	p = append(p, pt{x, y + r})
	p = cubic(p, pt{x, y + r - k}, pt{x + r - k, y}, pt{x + r, y})
	return p
}

func ellipse(cx, cy, rx, ry float64) []pt {
	kx, ky := rx*kappa, ry*kappa
	p := []pt{{cx + rx, cy}}
	p = cubic(p, pt{cx + rx, cy + ky}, pt{cx + kx, cy + ry}, pt{cx, cy + ry})
	p = cubic(p, pt{cx - kx, cy + ry}, pt{cx - rx, cy + ky}, pt{cx - rx, cy})
	p = cubic(p, pt{cx - rx, cy - ky}, pt{cx - kx, cy - ry}, pt{cx, cy - ry})
	p = cubic(p, pt{cx + kx, cy - ry}, pt{cx + rx, cy - ky}, pt{cx + rx, cy})
	return p
}

// cubic appends the flattened curve from the last point of p.
func cubic(p []pt, c1, c2, to pt) []pt {
	from := p[len(p)-1]
	for i := 1; i <= segments; i++ {
		t := float64(i) / segments
		u := 1 - t
		p = append(p, pt{
			u*u*u*from.x + 3*u*u*t*c1.x + 3*u*t*t*c2.x + t*t*t*to.x,
			u*u*u*from.y + 3*u*u*t*c1.y + 3*u*t*t*c2.y + t*t*t*to.y,
		})
	}
	return p
}

func quad(p []pt, c, to pt) []pt {
	from := p[len(p)-1]
	for i := 1; i <= segments; i++ {
		t := float64(i) / segments
		u := 1 - t
		p = append(p, pt{u*u*from.x + 2*u*t*c.x + t*t*to.x, u*u*from.y + 2*u*t*c.y + t*t*to.y})
	}
	return p
}

// parsePath reads path data with the commands M L H V C Q Z, absolute or
// relative. Every subpath is filled as closed, as SVG fills do.
func parsePath(d string) ([][]pt, error) {
	toks, err := pathTokens(d)
	if err != nil {
		return nil, err
	}
	var polys [][]pt
	var cur []pt
	var pos, start pt
	cmd := byte(0)
	i := 0
	take := func(n int) ([]float64, error) {
		if i+n > len(toks) {
			return nil, fmt.Errorf("path %q: command %c needs %d numbers", d, cmd, n)
		}
		v := make([]float64, n)
		for j := range n {
			if toks[i+j].cmd != 0 {
				return nil, fmt.Errorf("path %q: command %c needs %d numbers", d, cmd, n)
			}
			v[j] = toks[i+j].v
		}
		i += n
		return v, nil
	}
	flush := func() {
		if len(cur) >= 3 {
			polys = append(polys, cur)
		}
		cur = nil
	}
	for i < len(toks) {
		if toks[i].cmd != 0 {
			cmd = toks[i].cmd
			i++
		} else if cmd == 0 {
			return nil, fmt.Errorf("path %q: number before the first command", d)
		}
		if c := cmd | 0x20; c != 'm' && c != 'z' && cur == nil {
			return nil, fmt.Errorf("path %q: drawing before a moveto", d)
		}
		rel := cmd >= 'a'
		off := func(p pt) pt {
			if rel {
				return pt{pos.x + p.x, pos.y + p.y}
			}
			return p
		}
		switch cmd | 0x20 { // lower case
		case 'm':
			v, err := take(2)
			if err != nil {
				return nil, err
			}
			flush()
			pos = off(pt{v[0], v[1]})
			start = pos
			cur = []pt{pos}
			if rel {
				cmd = 'l'
			} else {
				cmd = 'L'
			}
		case 'l':
			v, err := take(2)
			if err != nil {
				return nil, err
			}
			pos = off(pt{v[0], v[1]})
			cur = append(cur, pos)
		case 'h':
			v, err := take(1)
			if err != nil {
				return nil, err
			}
			if rel {
				pos.x += v[0]
			} else {
				pos.x = v[0]
			}
			cur = append(cur, pos)
		case 'v':
			v, err := take(1)
			if err != nil {
				return nil, err
			}
			if rel {
				pos.y += v[0]
			} else {
				pos.y = v[0]
			}
			cur = append(cur, pos)
		case 'c':
			v, err := take(6)
			if err != nil {
				return nil, err
			}
			c1, c2, to := off(pt{v[0], v[1]}), off(pt{v[2], v[3]}), off(pt{v[4], v[5]})
			cur = cubic(cur, c1, c2, to)
			pos = to
		case 'q':
			v, err := take(4)
			if err != nil {
				return nil, err
			}
			c, to := off(pt{v[0], v[1]}), off(pt{v[2], v[3]})
			cur = quad(cur, c, to)
			pos = to
		case 'z':
			flush()
			pos = start
			cmd = 0
		default:
			return nil, fmt.Errorf("path %q: unsupported command %c", d, cmd)
		}
	}
	flush()
	if len(polys) == 0 {
		return nil, fmt.Errorf("path %q draws nothing", d)
	}
	return polys, nil
}

type pathTok struct {
	cmd byte
	v   float64
}

func pathTokens(d string) ([]pathTok, error) {
	var toks []pathTok
	for i := 0; i < len(d); {
		c := d[i]
		switch {
		case c == ' ' || c == ',' || c == '\n' || c == '\t' || c == '\r':
			i++
		case strings.IndexByte("MmLlHhVvCcQqZz", c) >= 0:
			toks = append(toks, pathTok{cmd: c})
			i++
		default:
			j := i
			if d[j] == '+' || d[j] == '-' {
				j++
			}
			dot := false
			for j < len(d) && (d[j] >= '0' && d[j] <= '9' || d[j] == '.' && !dot) {
				dot = dot || d[j] == '.'
				j++
			}
			if j < len(d) && (d[j] == 'e' || d[j] == 'E') {
				j++
				if j < len(d) && (d[j] == '+' || d[j] == '-') {
					j++
				}
				for j < len(d) && d[j] >= '0' && d[j] <= '9' {
					j++
				}
			}
			v, err := strconv.ParseFloat(d[i:j], 64)
			if err != nil || j == i {
				return nil, fmt.Errorf("path %q: bad number at %d", d, i)
			}
			toks = append(toks, pathTok{v: v})
			i = j
		}
	}
	return toks, nil
}
