// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// Package sealproto is the sealed-profile protocol as pure functions: the key derivations, wraps, the server's key field
// of a ticket, the proof's release seal, the store-format crypto the vectors pin, and the rules the server applies to a
// store record. It has no database, no network and nothing outside the standard library, so the server, the test ticket
// server and the sealed layer can be held to the same bytes by one vectors file.
package sealproto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Sizes of the format's fixed fields.
const (
	KeyBytes        = 32
	IDBytes         = 16
	BranchBytes     = 16
	TokenBytes      = 16
	SaltBytes       = 16
	RootBytes       = 32
	KeyCheckBytes   = 8
	TokenHashBytes  = 32
	PublicKeyBytes  = 65
	XTSKeyBytes     = 64
	NonceBytes      = 12
	TagBytes        = 16
	WrapBytes       = NonceBytes + KeyBytes + TagBytes
	defaultSaltSize = sha256.Size
)

// HKDF labels. Each is a contract with the sealed layer and the app: changing one makes every existing key unreadable.
const (
	LabelKeyCheck       = "bp/person/check/v1"
	LabelPersonHalf     = "bp/person/half/v1"
	LabelWrap           = "bp/wrap/v1"
	LabelWrapTransfer   = "bp/wrap-transfer/v1"
	LabelFile           = "bp/file/v1"
	LabelCard           = "bp/card/v1"
	LabelSyncManifest   = "bp/sync-manifest/v1"
	LabelProxyFPSalt    = "bp/proxy-fp-salt/v1"
	LabelServerKeyField = "bp/sk/v2"
)

// StoreKind names a key the store derives from its data key D; Label is its HKDF info label.
type StoreKind struct {
	Name  string
	Label string
	Size  int
}

// StoreKinds are every store key of the format, each with its own label and size; a 64-byte key is two AES-256 keys
// for XTS, data key first.
var StoreKinds = []StoreKind{
	{"db", "bp/store/db/v1", 32},
	{"walhdr", "bp/store/walhdr/v1", 64},
	{"blob", "bp/store/blob/v1", 32},
	{"opfs", "bp/store/opfs/v1", 64},
	{"jar", "bp/store/jar/v1", 32},
	{"manifest_enc", "bp/store/manifest/enc/v1", 32},
	{"manifest_mac", "bp/store/manifest/mac/v1", 32},
	{"header_mac", "bp/store/header/mac/v1", 32},
	{"webcrypto", "bp/store/webcrypto/v1", 32},
	{"proxy", "bp/store/proxy/v1", 32},
	{"digest", "bp/store/digest/v1", 32},
	{"hsts", "bp/store/hsts/v1", 32},
}

// StoreKindNamed returns the store kind called name.
func StoreKindNamed(name string) (StoreKind, error) {
	for _, kind := range StoreKinds {
		if kind.Name == name {
			return kind, nil
		}
	}
	return StoreKind{}, fmt.Errorf("no store key is called %q", name)
}

// Info is an HKDF info: the ASCII label, one zero byte, then the fixed-length fields without separators.
func Info(label string, fields ...[]byte) []byte {
	out := append([]byte(label), 0)
	for _, field := range fields {
		out = append(out, field...)
	}
	return out
}

// Derive is HKDF-SHA256. A nil salt is the format's default, 32 zero bytes.
func Derive(ikm, salt, info []byte, size int) ([]byte, error) {
	if salt == nil {
		salt = make([]byte, defaultSaltSize)
	}
	return hkdf.Key(sha256.New, ikm, salt, string(info), size)
}

func need(name string, value []byte, size int) error {
	if len(value) != size {
		return fmt.Errorf("%s is %d bytes, not %d", name, len(value), size)
	}
	return nil
}

// Gen is a generation as the derivations and the wrap's AAD carry it: 4 bytes big-endian.
func Gen(gen uint32) []byte { return binary.BigEndian.AppendUint32(nil, gen) }

// KeyCheck is the person root's mark: HKDF(P, info bp/person/check/v1), 8 bytes.
func KeyCheck(p []byte) ([]byte, error) {
	if err := need("P", p, KeyBytes); err != nil {
		return nil, err
	}
	return Derive(p, nil, Info(LabelKeyCheck), KeyCheckBytes)
}

// PersonHalf is P_k: HKDF(P, info bp/person/half/v1 ‖ 0 ‖ key_id ‖ gen), 32 bytes.
func PersonHalf(p, keyID []byte, gen uint32) ([]byte, error) {
	if err := errors.Join(need("P", p, KeyBytes), need("key_id", keyID, IDBytes)); err != nil {
		return nil, err
	}
	return Derive(p, nil, Info(LabelPersonHalf, keyID, Gen(gen)), KeyBytes)
}

// WrapKey is K: HKDF(S ‖ P_k, info bp/wrap/v1 ‖ 0 ‖ key_id ‖ gen), 32 bytes. Neither half alone gives it.
func WrapKey(s, pk, keyID []byte, gen uint32) ([]byte, error) {
	if err := errors.Join(need("S", s, KeyBytes), need("P_k", pk, KeyBytes), need("key_id", keyID, IDBytes)); err != nil {
		return nil, err
	}
	return Derive(append(append([]byte{}, s...), pk...), nil, Info(LabelWrap, keyID, Gen(gen)), KeyBytes)
}

// TransferWrapKey is K_t: HKDF(S_t ‖ T, info bp/wrap-transfer/v1 ‖ 0 ‖ SHA-256 of the transfer token), 32 bytes.
func TransferWrapKey(st, t, tokenHash []byte) ([]byte, error) {
	if err := errors.Join(need("S_t", st, KeyBytes), need("T", t, KeyBytes), need("token hash", tokenHash, TokenHashBytes)); err != nil {
		return nil, err
	}
	return Derive(append(append([]byte{}, st...), t...), nil, Info(LabelWrapTransfer, tokenHash), KeyBytes)
}

// StoreKey is a store key from the data key: HKDF(D, salt br, info the kind's label), the kind's size.
func StoreKey(d, br []byte, kind StoreKind) ([]byte, error) {
	if err := errors.Join(need("D", d, KeyBytes), need("br", br, BranchBytes)); err != nil {
		return nil, err
	}
	return Derive(d, br, Info(kind.Label), kind.Size)
}

// FileKey is one file's key: HKDF(the kind's key, salt the file's salt, info bp/file/v1), as long as the kind's key.
func FileKey(kindKey, fileSalt []byte) ([]byte, error) {
	if len(kindKey) != KeyBytes && len(kindKey) != XTSKeyBytes {
		return nil, fmt.Errorf("a kind key is 32 or 64 bytes, not %d", len(kindKey))
	}
	if err := need("file salt", fileSalt, SaltBytes); err != nil {
		return nil, err
	}
	return Derive(kindKey, fileSalt, Info(LabelFile), len(kindKey))
}

// CardKey is K_card: HKDF(P_k, info bp/card/v1), 32 bytes.
func CardKey(pk []byte) ([]byte, error) { return personDerived(pk, LabelCard) }

// SyncManifestKey is K_sm: HKDF(P_k, info bp/sync-manifest/v1), 32 bytes.
func SyncManifestKey(pk []byte) ([]byte, error) { return personDerived(pk, LabelSyncManifest) }

func personDerived(pk []byte, label string) ([]byte, error) {
	if err := need("P_k", pk, KeyBytes); err != nil {
		return nil, err
	}
	return Derive(pk, nil, Info(label), KeyBytes)
}

// ProxyFingerprintSalt is the salt of proxy fingerprints: HKDF(P, info bp/proxy-fp-salt/v1), 32 bytes.
func ProxyFingerprintSalt(p []byte) ([]byte, error) {
	if err := need("P", p, KeyBytes); err != nil {
		return nil, err
	}
	return Derive(p, nil, Info(LabelProxyFPSalt), KeyBytes)
}
