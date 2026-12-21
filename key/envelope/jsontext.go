// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package envelope

import (
	"errors"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// The envelope is read the way the JavaScript side reads it: its bytes are
// decoded as UTF-8 with the WHATWG replacement rules and parsed as JSON.parse
// does, into strings of UTF-16 code units. The signature covers the JSON text
// the JavaScript side writes from those strings, lone surrogates included, so
// a reader that turned them into U+FFFD, or merged two keys that differ only
// there, would disagree about which envelopes are signed.

type jsonKind int

const (
	jsonNull jsonKind = iota
	jsonBool
	jsonNumber
	jsonString
	jsonArray
	jsonObject
)

type jsonValue struct {
	kind    jsonKind
	boolean bool
	number  float64
	text    []uint16
	items   []*jsonValue
	// Keyed by memberKey; a repeated name keeps its last value, as in JavaScript.
	members map[string]*jsonValue
}

var errJSON = errors.New("not JSON")

const (
	replacementChar  = 0xfffd
	surrogateMin     = 0xd800
	highSurrogateMax = 0xdbff
	lowSurrogateMin  = 0xdc00
	surrogateMax     = 0xdfff
	asciiLimit       = 0x80
	controlLimit     = 0x20
	hexDigits        = "0123456789abcdef"
)

// memberKey spells a member name so that names differing in any code unit,
// lone surrogates included, never collide.
func memberKey(units []uint16) string {
	out := make([]byte, 0, 2*len(units))
	for _, unit := range units {
		out = append(out, byte(unit>>8), byte(unit))
	}
	return string(out)
}

func nameKey(name string) string { return memberKey(utf16.Encode([]rune(name))) }

func (v *jsonValue) member(name string) (*jsonValue, bool) {
	value, ok := v.members[nameKey(name)]
	return value, ok
}

// decodeUTF8 turns bytes into UTF-16 code units, replacing each maximal
// invalid subsequence with U+FFFD as the WHATWG decoder does.
func decodeUTF8(data []byte) []uint16 {
	out := make([]uint16, 0, len(data))
	emit := func(r rune) {
		if r >= 0x10000 {
			high, low := utf16.EncodeRune(r)
			out = append(out, uint16(high), uint16(low))
			return
		}
		out = append(out, uint16(r))
	}
	needed, seen := 0, 0
	var point rune
	lower, upper := byte(0x80), byte(0xbf)
	for at := 0; at < len(data); at++ {
		b := data[at]
		if needed == 0 {
			switch {
			case b < asciiLimit:
				emit(rune(b))
			case b >= 0xc2 && b <= 0xdf:
				needed, point = 1, rune(b&0x1f)
			case b >= 0xe0 && b <= 0xef:
				if b == 0xe0 {
					lower = 0xa0
				}
				if b == 0xed {
					upper = 0x9f
				}
				needed, point = 2, rune(b&0x0f)
			case b >= 0xf0 && b <= 0xf4:
				if b == 0xf0 {
					lower = 0x90
				}
				if b == 0xf4 {
					upper = 0x8f
				}
				needed, point = 3, rune(b&0x07)
			default:
				emit(replacementChar)
			}
			continue
		}
		if b < lower || b > upper {
			needed, seen, point = 0, 0, 0
			lower, upper = 0x80, 0xbf
			emit(replacementChar)
			at--
			continue
		}
		lower, upper = 0x80, 0xbf
		point = point<<6 | rune(b&0x3f)
		seen++
		if seen == needed {
			emit(point)
			needed, seen, point = 0, 0, 0
		}
	}
	if needed != 0 {
		emit(replacementChar)
	}
	return out
}

// parseJSON parses UTF-8 bytes as Buffer#toString followed by JSON.parse.
func parseJSON(data []byte) (*jsonValue, error) {
	p := &jsonParser{in: decodeUTF8(data)}
	p.space()
	value, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.space()
	if p.at != len(p.in) {
		return nil, errJSON
	}
	return value, nil
}

type jsonParser struct {
	in []uint16
	at int
}

func (p *jsonParser) space() {
	for p.at < len(p.in) {
		switch p.in[p.at] {
		case ' ', '\t', '\n', '\r':
			p.at++
		default:
			return
		}
	}
}

func (p *jsonParser) peek() (uint16, bool) {
	if p.at >= len(p.in) {
		return 0, false
	}
	return p.in[p.at], true
}

func (p *jsonParser) literal(word string) bool {
	if len(p.in)-p.at < len(word) {
		return false
	}
	for i := 0; i < len(word); i++ {
		if p.in[p.at+i] != uint16(word[i]) {
			return false
		}
	}
	p.at += len(word)
	return true
}

func (p *jsonParser) value(depth int) (*jsonValue, error) {
	if depth >= maxJSONDepth {
		return nil, errJSON
	}
	c, ok := p.peek()
	if !ok {
		return nil, errJSON
	}
	switch {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		text, err := p.string()
		if err != nil {
			return nil, err
		}
		return &jsonValue{kind: jsonString, text: text}, nil
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case p.literal("true"):
		return &jsonValue{kind: jsonBool, boolean: true}, nil
	case p.literal("false"):
		return &jsonValue{kind: jsonBool}, nil
	case p.literal("null"):
		return &jsonValue{kind: jsonNull}, nil
	}
	return nil, errJSON
}

func (p *jsonParser) object(depth int) (*jsonValue, error) {
	p.at++
	out := &jsonValue{kind: jsonObject, members: map[string]*jsonValue{}}
	p.space()
	if c, ok := p.peek(); ok && c == '}' {
		p.at++
		return out, nil
	}
	for {
		p.space()
		if c, ok := p.peek(); !ok || c != '"' {
			return nil, errJSON
		}
		name, err := p.string()
		if err != nil {
			return nil, err
		}
		p.space()
		if c, ok := p.peek(); !ok || c != ':' {
			return nil, errJSON
		}
		p.at++
		p.space()
		value, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		out.members[memberKey(name)] = value
		p.space()
		c, ok := p.peek()
		if !ok {
			return nil, errJSON
		}
		p.at++
		if c == '}' {
			return out, nil
		}
		if c != ',' {
			return nil, errJSON
		}
	}
}

func (p *jsonParser) array(depth int) (*jsonValue, error) {
	p.at++
	out := &jsonValue{kind: jsonArray}
	p.space()
	if c, ok := p.peek(); ok && c == ']' {
		p.at++
		return out, nil
	}
	for {
		p.space()
		value, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		out.items = append(out.items, value)
		p.space()
		c, ok := p.peek()
		if !ok {
			return nil, errJSON
		}
		p.at++
		if c == ']' {
			return out, nil
		}
		if c != ',' {
			return nil, errJSON
		}
	}
}

func hexValue(c uint16) (uint16, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func (p *jsonParser) string() ([]uint16, error) {
	p.at++
	out := []uint16{}
	for {
		c, ok := p.peek()
		if !ok || c < controlLimit {
			return nil, errJSON
		}
		p.at++
		switch c {
		case '"':
			return out, nil
		case '\\':
			e, ok := p.peek()
			if !ok {
				return nil, errJSON
			}
			p.at++
			switch e {
			case '"', '\\', '/':
				out = append(out, e)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				if len(p.in)-p.at < 4 {
					return nil, errJSON
				}
				var unit uint16
				for i := 0; i < 4; i++ {
					digit, ok := hexValue(p.in[p.at+i])
					if !ok {
						return nil, errJSON
					}
					unit = unit<<4 | digit
				}
				p.at += 4
				out = append(out, unit)
			default:
				return nil, errJSON
			}
		default:
			out = append(out, c)
		}
	}
}

func (p *jsonParser) number() (*jsonValue, error) {
	start := p.at
	digits := func() int {
		n := 0
		for p.at < len(p.in) && p.in[p.at] >= '0' && p.in[p.at] <= '9' {
			p.at++
			n++
		}
		return n
	}
	if p.in[p.at] == '-' {
		p.at++
	}
	if c, ok := p.peek(); ok && c == '0' {
		p.at++
	} else if digits() == 0 {
		return nil, errJSON
	}
	if c, ok := p.peek(); ok && c == '.' {
		p.at++
		if digits() == 0 {
			return nil, errJSON
		}
	}
	if c, ok := p.peek(); ok && (c == 'e' || c == 'E') {
		p.at++
		if c, ok := p.peek(); ok && (c == '+' || c == '-') {
			p.at++
		}
		if digits() == 0 {
			return nil, errJSON
		}
	}
	text := make([]byte, 0, p.at-start)
	for _, unit := range p.in[start:p.at] {
		text = append(text, byte(unit))
	}
	// Out of range parses to an infinity or zero, as JSON.parse gives.
	number, err := strconv.ParseFloat(string(text), 64)
	if err != nil {
		var numErr *strconv.NumError
		if !errors.As(err, &numErr) || numErr.Err != strconv.ErrRange {
			return nil, errJSON
		}
	}
	return &jsonValue{kind: jsonNumber, number: number}, nil
}

// unitsOf is a Go string as JavaScript code units; it must be valid UTF-8.
func unitsOf(text string) []uint16 { return utf16.Encode([]rune(text)) }

// stringOf is code units as UTF-8, a lone surrogate becoming U+FFFD as
// Buffer.from(string) writes it.
func stringOf(units []uint16) string { return string(utf16.Decode(units)) }

func isASCII(units []uint16) bool {
	for _, unit := range units {
		if unit >= asciiLimit {
			return false
		}
	}
	return true
}

// asciiString is units known to be ASCII as a Go string.
func asciiString(units []uint16) (string, bool) {
	if !isASCII(units) {
		return "", false
	}
	out := make([]byte, len(units))
	for at, unit := range units {
		out[at] = byte(unit)
	}
	return string(out), true
}

// appendQuoted writes a string as JSON.stringify does: the short escapes, \u
// with lower-case hex for the other control characters and for lone
// surrogates, and every other character as itself, in UTF-8.
func appendQuoted(out []byte, units []uint16) []byte {
	out = append(out, '"')
	for at := 0; at < len(units); at++ {
		unit := units[at]
		switch unit {
		case '"':
			out = append(out, '\\', '"')
			continue
		case '\\':
			out = append(out, '\\', '\\')
			continue
		case '\b':
			out = append(out, '\\', 'b')
			continue
		case '\f':
			out = append(out, '\\', 'f')
			continue
		case '\n':
			out = append(out, '\\', 'n')
			continue
		case '\r':
			out = append(out, '\\', 'r')
			continue
		case '\t':
			out = append(out, '\\', 't')
			continue
		}
		switch {
		case unit < controlLimit:
			out = appendUnitEscape(out, unit)
		case unit >= surrogateMin && unit <= highSurrogateMax && at+1 < len(units) && units[at+1] >= lowSurrogateMin && units[at+1] <= surrogateMax:
			out = utf8.AppendRune(out, utf16.DecodeRune(rune(unit), rune(units[at+1])))
			at++
		case unit >= surrogateMin && unit <= surrogateMax:
			out = appendUnitEscape(out, unit)
		default:
			out = utf8.AppendRune(out, rune(unit))
		}
	}
	return append(out, '"')
}

func appendUnitEscape(out []byte, unit uint16) []byte {
	return append(out, '\\', 'u', hexDigits[unit>>12], hexDigits[unit>>8&0xf], hexDigits[unit>>4&0xf], hexDigits[unit&0xf])
}

func appendQuotedASCII(out []byte, text string) []byte { return appendQuoted(out, unitsOf(text)) }
