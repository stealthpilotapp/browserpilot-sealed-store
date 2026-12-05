// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// File kinds of the shared header.
const (
	KindDatabase  uint32 = 1
	KindTagTable  uint32 = 2
	KindBlob      uint32 = 3
	KindOPFS      uint32 = 4
	KindJar       uint32 = 5
	KindWebCrypto uint32 = 6
	KindProxy     uint32 = 7
	KindPassport  uint32 = 8
	KindApp       uint32 = 9
	KindHSTS      uint32 = 10
)

// The shared header's layout.
const (
	HeaderBytes      = 4096
	HeaderMACOffset  = HeaderBytes - 32
	HeaderVersion    = 1
	headerSaltAt     = 16
	headerBranchAt   = 32
	headerBirthAt    = 48
	headerReservedAt = 60
	headerCellAt     = 68
	headerCellEnd    = 84
	headerPlaceAt    = 654
	headerPlaceEnd   = headerPlaceAt + 32
	magicBytes       = 8
)

var kindMagic = map[uint32]string{
	KindDatabase:  "BPDB1",
	KindTagTable:  "BPTT1",
	KindBlob:      "BPBL1",
	KindOPFS:      "BPOF1",
	KindJar:       "BPCJ1",
	KindWebCrypto: "BPWK1",
	KindProxy:     "BPPX1",
	KindPassport:  "BPPS1",
	KindApp:       "BPAF1",
	KindHSTS:      "BPHS1",
}

// Magic is a kind's 8-byte magic: its 5-letter mark and 3 zero bytes.
func Magic(mark string) []byte {
	out := make([]byte, magicBytes)
	copy(out, mark)
	return out
}

// Header is the shared header's fields. LengthCell is the OPFS length cell as it lies on disk, already encrypted. Place
// is an immutable file's place cell, nil for 32 zero bytes: "no place".
type Header struct {
	Kind         uint32
	Salt         []byte
	Br           []byte
	BirthSsn     uint32
	BirthLane    uint16
	BirthCounter uint64
	LengthCell   []byte
	Place        []byte
}

// HeaderMAC is the header's last 32 bytes: HMAC-SHA256 under the bp/store/header/mac/v1 key of bytes 0–4063 with the
// length cell (68–83) taken as zeros, so the page process can move an OPFS file's length without the MAC key.
func HeaderMAC(key, body []byte) ([]byte, error) {
	if err := errors.Join(need("the header MAC key", key, KeyBytes), need("a header's body", body, HeaderMACOffset)); err != nil {
		return nil, err
	}
	covered := bytes.Clone(body)
	clear(covered[headerCellAt:headerCellEnd])
	return mac(key, covered), nil
}

// BuildHeader writes a header for every kind that has one; the passport has its own.
func BuildHeader(macKey []byte, h Header) ([]byte, error) {
	mark, ok := kindMagic[h.Kind]
	if !ok || h.Kind == KindPassport || h.Kind == KindApp {
		return nil, fmt.Errorf("kind %d has no shared header", h.Kind)
	}
	if err := errors.Join(need("file salt", h.Salt, SaltBytes), need("br", h.Br, BranchBytes)); err != nil {
		return nil, err
	}
	out := make([]byte, HeaderBytes)
	copy(out, Magic(mark))
	binary.BigEndian.PutUint32(out[8:], HeaderVersion)
	binary.BigEndian.PutUint32(out[12:], h.Kind)
	copy(out[headerSaltAt:], h.Salt)
	copy(out[headerBranchAt:], h.Br)
	birth, err := SessionNonce(h.BirthSsn, h.BirthLane, h.BirthCounter)
	if err != nil {
		return nil, err
	}
	copy(out[headerBirthAt:], birth)
	if h.Kind == KindOPFS {
		if err := need("the length cell", h.LengthCell, headerCellEnd-headerCellAt); err != nil {
			return nil, err
		}
		copy(out[headerCellAt:], h.LengthCell)
	} else if len(h.LengthCell) != 0 {
		return nil, errors.New("only an OPFS file has a length cell")
	}
	if len(h.Place) != 0 {
		if h.Kind != KindBlob {
			return nil, errors.New("only an immutable file has a place cell")
		}
		if err := need("the place cell", h.Place, headerPlaceEnd-headerPlaceAt); err != nil {
			return nil, err
		}
		copy(out[headerPlaceAt:], h.Place)
	}
	tag, err := HeaderMAC(macKey, out[:HeaderMACOffset])
	if err != nil {
		return nil, err
	}
	copy(out[HeaderMACOffset:], tag)
	return out, nil
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// ParseHeader reads and checks a header: magic for its kind, a known version, zero reserved bytes, a length cell only
// in OPFS, and the MAC.
func ParseHeader(macKey, raw []byte) (Header, error) {
	if err := need("a header", raw, HeaderBytes); err != nil {
		return Header{}, err
	}
	kind := binary.BigEndian.Uint32(raw[12:])
	mark, ok := kindMagic[kind]
	if !ok || kind == KindPassport || kind == KindApp || !bytes.Equal(raw[:magicBytes], Magic(mark)) {
		return Header{}, errors.New("the header's magic does not match its kind")
	}
	if version := binary.BigEndian.Uint32(raw[8:]); version < 1 || version > HeaderVersion {
		return Header{}, fmt.Errorf("the header's version %d is unknown", version)
	}
	if !allZero(raw[headerReservedAt:headerCellAt]) || !allZero(raw[headerCellEnd:headerPlaceAt]) || !allZero(raw[headerPlaceEnd:HeaderMACOffset]) {
		return Header{}, errors.New("the header's reserved bytes are not zero")
	}
	if kind != KindOPFS && !allZero(raw[headerCellAt:headerCellEnd]) {
		return Header{}, errors.New("only an OPFS file has a length cell")
	}
	if kind != KindBlob && !allZero(raw[headerPlaceAt:headerPlaceEnd]) {
		return Header{}, errors.New("only an immutable file has a place cell")
	}
	tag, err := HeaderMAC(macKey, raw[:HeaderMACOffset])
	if err != nil {
		return Header{}, err
	}
	if !hmac.Equal(tag, raw[HeaderMACOffset:]) {
		return Header{}, errors.New("the header's MAC does not hold")
	}
	ssn, lane, counter, err := ParseSessionNonce(raw[headerBirthAt : headerBirthAt+NonceBytes])
	if err != nil {
		return Header{}, err
	}
	h := Header{
		Kind:         kind,
		Salt:         bytes.Clone(raw[headerSaltAt:headerBranchAt]),
		Br:           bytes.Clone(raw[headerBranchAt:headerBirthAt]),
		BirthSsn:     ssn,
		BirthLane:    lane,
		BirthCounter: counter,
	}
	if kind == KindOPFS {
		h.LengthCell = bytes.Clone(raw[headerCellAt:headerCellEnd])
	}
	if kind == KindBlob && !allZero(raw[headerPlaceAt:headerPlaceEnd]) {
		h.Place = bytes.Clone(raw[headerPlaceAt:headerPlaceEnd])
	}
	return h, nil
}

// PlaceOf is an immutable file's place: SHA-256(bp/place/v1 ‖ 0 ‖ path), path the file's path from the
// store's root under its final name, components joined by '/', no leading or trailing '/', no '.' or '..'.
func PlaceOf(path string) ([]byte, error) {
	if path == "" || strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return nil, fmt.Errorf("%q is not a path from a store's root", path)
	}
	for _, component := range strings.Split(path, "/") {
		if component == "" || component == "." || component == ".." {
			return nil, fmt.Errorf("%q is not a path from a store's root", path)
		}
	}
	sum := sha256.Sum256(Info("bp/place/v1", []byte(path)))
	return sum[:], nil
}

// PlaceAdmits says whether an immutable file whose header carries the place cell `cell` (nil for zeros) opens at
// `path`: anywhere for a consumer that does not require its place; for one that does, only where the cell says.
func PlaceAdmits(cell []byte, path string, required bool) bool {
	if !required {
		return true
	}
	place, err := PlaceOf(path)
	return err == nil && len(cell) == len(place) && subtle.ConstantTimeCompare(cell, place) == 1
}

// singleLabels are the AAD labels of the files encrypted once: the cookie snapshot, the WebCrypto key, the proxy and
// the HSTS snapshot.
var singleLabels = map[uint32]string{
	KindJar:       "bp/jar/v1",
	KindWebCrypto: "bp/wk/v1",
	KindProxy:     "bp/px/v1",
	KindHSTS:      "bp/hs/v1",
}

// SingleAAD is a once-encrypted file's AAD: its label ‖ 0 ‖ file salt ‖ br.
func SingleAAD(kind uint32, fileSalt, br []byte) ([]byte, error) {
	label, ok := singleLabels[kind]
	if !ok {
		return nil, fmt.Errorf("kind %d is not encrypted once", kind)
	}
	if err := errors.Join(need("file salt", fileSalt, SaltBytes), need("br", br, BranchBytes)); err != nil {
		return nil, err
	}
	return Info(label, fileSalt, br), nil
}

// SealSingle is the body after a once-encrypted file's header: nonce ‖ ciphertext ‖ tag, under the kind's key, with
// the header's birth mark as the nonce.
func SealSingle(kindKey []byte, kind uint32, fileSalt, br, birth, plain []byte) ([]byte, error) {
	aad, err := SingleAAD(kind, fileSalt, br)
	if err != nil {
		return nil, err
	}
	return SealBlob(kindKey, birth, plain, aad)
}

// OpenSingle undoes SealSingle.
func OpenSingle(kindKey []byte, kind uint32, fileSalt, br, body []byte) ([]byte, error) {
	aad, err := SingleAAD(kind, fileSalt, br)
	if err != nil {
		return nil, err
	}
	return OpenBlob(kindKey, body, aad)
}
