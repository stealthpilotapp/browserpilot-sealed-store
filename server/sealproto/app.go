// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// Labels of the app's own files in a sealed profile's folder. Their key comes from the person root,
// not from D: the controller reads some of them while the profile is closed.
const (
	LabelAppFiles   = "bp/app/files/v1"
	LabelAppProfile = "bp/app/profile/v1"
	LabelAppName    = "bp/app/name/v1"
	LabelAppAAD     = "bp/af/v1"
	AppHeaderBytes  = 64
	AppRecordMax    = 1 << 20
	appNameBytes    = 16
)

// AppKey is K_app: HKDF(P, info bp/app/files/v1), 32 bytes. The native code of the app's window gives it to the
// controller; a profile process never has it.
func AppKey(p []byte) ([]byte, error) {
	if err := need("P", p, KeyBytes); err != nil {
		return nil, err
	}
	return Derive(p, nil, Info(LabelAppFiles), KeyBytes)
}

// ProfileAppKey is K_prof, the key of one profile's app files: HKDF(K_app, info bp/app/profile/v1 ‖ 0 ‖ pid).
func ProfileAppKey(kApp, pid []byte) ([]byte, error) {
	if err := errors.Join(need("K_app", kApp, KeyBytes), need("pid", pid, IDBytes)); err != nil {
		return nil, err
	}
	return Derive(kApp, nil, Info(LabelAppProfile, pid), KeyBytes)
}

// AppNameKey is the key that names a profile's app files where today's name is a site's: HKDF(K_prof, bp/app/name/v1).
func AppNameKey(kProf []byte) ([]byte, error) {
	if err := need("K_prof", kProf, KeyBytes); err != nil {
		return nil, err
	}
	return Derive(kProf, nil, Info(LabelAppName), KeyBytes)
}

// AppFileName is the name of an app file whose plain name would be a site's (an icon): the first 16 bytes of
// HMAC-SHA256 under the name key of the site's name, in hex, with .bpaf.
func AppFileName(nameKey []byte, site string) (string, error) {
	if err := need("the name key", nameKey, KeyBytes); err != nil {
		return "", err
	}
	if site == "" {
		return "", errors.New("an app file is named for a site, not for nothing")
	}
	return hex.EncodeToString(mac(nameKey, []byte(site))[:appNameBytes]) + ".bpaf", nil
}

// AppHeader is a BPAF1 file's own 64-byte header: magic, version, kind 9, the file's salt, pid, and the key check of
// the root its key comes from.
type AppHeader struct {
	Salt     []byte
	Pid      []byte
	KeyCheck []byte
}

// BuildAppHeader writes the 64 bytes. There is no MAC: the app has no header MAC key, and each record's AAD carries
// the whole header.
func BuildAppHeader(h AppHeader) ([]byte, error) {
	if err := errors.Join(need("file salt", h.Salt, SaltBytes), need("pid", h.Pid, IDBytes), need("key check", h.KeyCheck, KeyCheckBytes)); err != nil {
		return nil, err
	}
	out := Magic("BPAF1")
	out = binary.BigEndian.AppendUint32(out, HeaderVersion)
	out = binary.BigEndian.AppendUint32(out, KindApp)
	out = append(out, h.Salt...)
	out = append(out, h.Pid...)
	out = append(out, h.KeyCheck...)
	return append(out, make([]byte, 8)...), nil
}

// ParseAppHeader reads the 64 bytes back; anything BuildAppHeader would not write is refused.
func ParseAppHeader(raw []byte) (AppHeader, error) {
	if err := need("an app file's header", raw, AppHeaderBytes); err != nil {
		return AppHeader{}, err
	}
	if !bytes.Equal(raw[:magicBytes], Magic("BPAF1")) || binary.BigEndian.Uint32(raw[12:]) != KindApp {
		return AppHeader{}, errors.New("not an app file")
	}
	if v := binary.BigEndian.Uint32(raw[8:]); v < 1 || v > HeaderVersion {
		return AppHeader{}, fmt.Errorf("the app file's version %d is unknown", v)
	}
	if !allZero(raw[56:]) {
		return AppHeader{}, errors.New("the app file header's reserved bytes are not zero")
	}
	return AppHeader{Salt: bytes.Clone(raw[16:32]), Pid: bytes.Clone(raw[32:48]), KeyCheck: bytes.Clone(raw[48:56])}, nil
}

// AppRecordAAD is bp/af/v1 ‖ 0 ‖ the 64 header bytes ‖ the record's number (8) ‖ the logical name's length (2) ‖ the
// logical name: one file of a profile cannot stand in for another.
func AppRecordAAD(header []byte, record uint64, name string) ([]byte, error) {
	if err := need("an app file's header", header, AppHeaderBytes); err != nil {
		return nil, err
	}
	if len(name) == 0 || len(name) > 0xffff {
		return nil, errors.New("an app file's logical name is 1 to 65535 bytes")
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] > 0x7e {
			return nil, errors.New("an app file's logical name is printable ASCII")
		}
	}
	return Info(LabelAppAAD, header, binary.BigEndian.AppendUint64(nil, record), binary.BigEndian.AppendUint16(nil, uint16(len(name))), []byte(name)), nil
}

// SealAppRecord is one record after the header: length (4, ciphertext with its tag) ‖ ciphertext ‖ tag, nonce 4 zero
// bytes ‖ the record's number, under the file's key (FileKey of K_prof with the header's salt).
func SealAppRecord(fileKey, header []byte, record uint64, name string, plain []byte) ([]byte, error) {
	if len(plain) > AppRecordMax {
		return nil, fmt.Errorf("an app record holds at most %d bytes", AppRecordMax)
	}
	aad, err := AppRecordAAD(header, record, name)
	if err != nil {
		return nil, err
	}
	sealed, err := Seal(fileKey, ChunkNonce(record), plain, aad)
	if err != nil {
		return nil, err
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(sealed))), sealed...), nil
}

// OpenAppRecord reads the record at the start of `data` and returns its plaintext and the bytes it took.
func OpenAppRecord(fileKey, header []byte, record uint64, name string, data []byte) ([]byte, int, error) {
	if len(data) < 4 {
		return nil, 0, errors.New("an app record is cut short")
	}
	size := int(binary.BigEndian.Uint32(data))
	if size < TagBytes || size > AppRecordMax+TagBytes || len(data)-4 < size {
		return nil, 0, errors.New("an app record's length does not fit")
	}
	aad, err := AppRecordAAD(header, record, name)
	if err != nil {
		return nil, 0, err
	}
	plain, err := Open(fileKey, ChunkNonce(record), data[4:4+size], aad)
	if err != nil {
		return nil, 0, err
	}
	return plain, 4 + size, nil
}
