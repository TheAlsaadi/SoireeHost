package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// icon is one image of an icon: its size and PNG bytes. Windows Vista and
// later read PNG images in .ico files and icon resources at every size.
type icon struct {
	size int
	png  []byte
}

// dirEntry is the part of an icon directory entry shared by .ico files and
// RT_GROUP_ICON resources.
func dirEntry(buf *bytes.Buffer, ic icon) {
	var w byte // 0 means 256
	if ic.size > 0 && ic.size < 256 {
		w = byte(ic.size)
	}
	buf.Write([]byte{w, w, 0, 0})                    // width, height, colours, reserved
	le(buf, uint16(1), uint16(32), u32(len(ic.png))) // planes, bits per pixel, size
}

// encodeICO writes an .ico file holding the images.
func encodeICO(icons []icon) []byte {
	var buf bytes.Buffer
	le(&buf, uint16(0), uint16(1), u16(len(icons)))
	off := 6 + 16*len(icons)
	for _, ic := range icons {
		dirEntry(&buf, ic)
		le(&buf, u32(off))
		off += len(ic.png)
	}
	for _, ic := range icons {
		buf.Write(ic.png)
	}
	return buf.Bytes()
}

// decodeICO reads back an .ico written by encodeICO.
func decodeICO(b []byte) ([]icon, error) {
	if len(b) < 6 || binary.LittleEndian.Uint16(b[2:]) != 1 {
		return nil, errors.New("not an .ico file")
	}
	n := int(binary.LittleEndian.Uint16(b[4:]))
	if len(b) < 6+16*n {
		return nil, errors.New("truncated .ico directory")
	}
	out := make([]icon, n)
	for i := range n {
		e := b[6+16*i:]
		size := int(e[0])
		if size == 0 {
			size = 256
		}
		length, off := int(binary.LittleEndian.Uint32(e[8:])), int(binary.LittleEndian.Uint32(e[12:]))
		if off < 0 || length < 0 || off+length > len(b) {
			return nil, errors.New("image outside the .ico file")
		}
		out[i] = icon{size: size, png: b[off : off+length]}
	}
	return out, nil
}

func le(buf *bytes.Buffer, vs ...any) {
	for _, v := range vs {
		_ = binary.Write(buf, binary.LittleEndian, v) // writing to memory cannot fail
	}
}

// Resource types and ids.
const (
	rtIcon      = 3
	rtGroupIcon = 14
	langEnUS    = 0x0409
	// Wails loads the window and tray icon from icon group 3 and the window
	// class icon from 32512 (IDI_APPLICATION); Explorer uses the first group,
	// 3. Both groups list the same images.
	groupApp   = 3
	groupClass = 32512
)

// resource is one leaf of the resource tree.
type resource struct {
	typ, id uint16
	data    []byte
}

// encodeSyso writes a COFF object for amd64 holding the icon as Windows
// resources, for the Go linker to put in the .rsrc section of the program.
// It has no timestamp, so the same icon always gives the same bytes.
func encodeSyso(icons []icon) ([]byte, error) {
	if len(icons) == 0 || len(icons) > 255 {
		return nil, fmt.Errorf("%d icon images", len(icons))
	}
	var res []resource
	var group bytes.Buffer
	le(&group, uint16(0), uint16(1), u16(len(icons)))
	for i, ic := range icons {
		res = append(res, resource{rtIcon, u16(i + 1), ic.png})
		dirEntry(&group, ic)
		le(&group, u16(i+1))
	}
	res = append(res, resource{rtGroupIcon, groupApp, group.Bytes()}, resource{rtGroupIcon, groupClass, group.Bytes()})

	// Layout, in section offsets: the root directory, one directory per
	// type, one per resource (its language), the data entries, the data.
	types := []uint16{rtIcon, rtGroupIcon}
	byType := map[uint16][]int{}
	for i, r := range res {
		byType[r.typ] = append(byType[r.typ], i)
	}
	off := 16 + 8*len(types)
	typeDir := map[uint16]int{}
	for _, t := range types {
		typeDir[t] = off
		off += 16 + 8*len(byType[t])
	}
	langDir := make([]int, len(res))
	for i := range res {
		langDir[i] = off
		off += 16 + 8
	}
	dataEntry := make([]int, len(res))
	for i := range res {
		dataEntry[i] = off
		off += 16
	}
	dataOff := make([]int, len(res))
	for i, r := range res {
		off = (off + 7) &^ 7
		dataOff[i] = off
		off += len(r.data)
	}
	size := (off + 3) &^ 3

	sec := make([]byte, size)
	put := func(at int, vs ...uint32) {
		for i, v := range vs {
			binary.LittleEndian.PutUint32(sec[at+4*i:], v)
		}
	}
	dir := func(at, ids int) {
		put(at, 0, 0, 0)                                     // characteristics, timestamp, version
		binary.LittleEndian.PutUint16(sec[at+14:], u16(ids)) // id entries; no named entries
	}
	const subdir = 0x80000000
	dir(0, len(types))
	for i, t := range types {
		put(16+8*i, uint32(t), u32(typeDir[t])|subdir)
		dir(typeDir[t], len(byType[t]))
		for j, ri := range byType[t] {
			put(typeDir[t]+16+8*j, uint32(res[ri].id), u32(langDir[ri])|subdir)
		}
	}
	var relocs bytes.Buffer
	for i, r := range res {
		dir(langDir[i], 1)
		put(langDir[i]+16, langEnUS, u32(dataEntry[i]))
		// the address of the data is relative to the section: the linker
		// turns it into an RVA through this relocation
		put(dataEntry[i], u32(dataOff[i]), u32(len(r.data)), 0, 0)
		le(&relocs, u32(dataEntry[i]), uint32(0), uint16(3)) // IMAGE_REL_AMD64_ADDR32NB, symbol 0
		copy(sec[dataOff[i]:], r.data)
	}

	const fileHeader, sectionHeader = 20, 40
	rawAt := fileHeader + sectionHeader
	relocAt := rawAt + len(sec)
	symAt := relocAt + relocs.Len()
	var out bytes.Buffer
	// file header: machine amd64, one section, no timestamp, symbol table, one symbol
	le(&out, uint16(0x8664), uint16(1), uint32(0), u32(symAt), uint32(1), uint16(0), uint16(0))
	// section header
	out.WriteString(".rsrc\x00\x00\x00")
	le(&out, uint32(0), uint32(0), u32(len(sec)), u32(rawAt), u32(relocAt), uint32(0),
		u16(len(res)), uint16(0), uint32(0x40000040)) // initialised data, readable
	out.Write(sec)
	out.Write(relocs.Bytes())
	// the section's symbol, which the relocations name
	out.WriteString(".rsrc\x00\x00\x00")
	le(&out, uint32(0), int16(1), uint16(0), uint8(3), uint8(0)) // value, section 1, type, static, no aux
	le(&out, uint32(4))                                          // empty string table
	return out.Bytes(), nil
}

// u16 and u32 convert sizes and offsets, which are far below the limits for
// a few icons of at most 256 px; a value out of range is a bug.
func u16(n int) uint16 {
	if n < 0 || n > math.MaxUint16 {
		panic(fmt.Sprintf("brand: %d does not fit in 16 bits", n))
	}
	return uint16(n)
}

func u32(n int) uint32 {
	if n < 0 || n > math.MaxUint32 {
		panic(fmt.Sprintf("brand: %d does not fit in 32 bits", n))
	}
	return uint32(n)
}
