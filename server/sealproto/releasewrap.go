// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// The wrap a release's K_rel leaves the build machine in (the release tooling makes it): sealed
// to the server's registration key, so the key itself is never printed, written or sent, and only the server opens
// it. The construction is sk's: version 1 ‖ the build's one-time P-256 public key ‖ AES-256-GCM of K_rel
// ‖ tag, under HKDF-SHA256(the ECDH X coordinate, salt SHA-256 of rel, info bp/relseal/v1 ‖ 0 ‖ rel), nonce 12 zero
// bytes because the key is used once, AAD rel. rel is the release's 16-byte id, the first 16 bytes of
// HMAC-SHA256(K_rel, "bp-rel-id"), which a proof names in base64url; a wrap opens only for the id of its own key.
const (
	ReleaseWrapVersion      = 1
	LabelReleaseWrap        = "bp/relseal/v1"
	ReleaseIDBytes          = 16
	ReleaseWrapBytes        = 1 + PublicKeyBytes + KeyBytes + TagBytes
	ReleaseFingerprintBytes = 8
)

// ReleaseID is the release's id for K_rel: the first 16 bytes of HMAC-SHA256(K_rel, "bp-rel-id").
func ReleaseID(kRel []byte) []byte {
	mac := hmac.New(sha256.New, kRel)
	mac.Write([]byte("bp-rel-id"))
	return mac.Sum(nil)[:ReleaseIDBytes]
}

// releaseIDBytes reads a proof's rel: base64url without padding of 16 bytes.
func releaseIDBytes(rel string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(rel)
	if err != nil || len(raw) != ReleaseIDBytes {
		return nil, errors.New("the release id is not 16 bytes of base64url")
	}
	return raw, nil
}

func releaseWrapKey(sharedX, rel []byte) ([]byte, error) {
	if err := need("the shared secret", sharedX, KeyBytes); err != nil {
		return nil, err
	}
	salt := sha256.Sum256(rel)
	return Derive(sharedX, salt[:], Info(LabelReleaseWrap, rel), KeyBytes)
}

// WrapReleaseKey seals kRel for the registration public key reg (65 bytes X9.63) under the release id rel with the
// one-time key pair eph, as the build does.
func WrapReleaseKey(eph *ecdh.PrivateKey, reg []byte, rel string, kRel []byte) ([]byte, error) {
	if err := need("K_rel", kRel, KeyBytes); err != nil {
		return nil, err
	}
	id, err := releaseIDBytes(rel)
	if err != nil {
		return nil, err
	}
	peer, err := ecdh.P256().NewPublicKey(reg)
	if err != nil {
		return nil, fmt.Errorf("the registration key is not a P-256 point: %w", err)
	}
	shared, err := eph.ECDH(peer)
	if err != nil {
		return nil, err
	}
	key, err := releaseWrapKey(shared, id)
	if err != nil {
		return nil, err
	}
	sealed, err := Seal(key, make([]byte, NonceBytes), kRel, id)
	if err != nil {
		return nil, err
	}
	out := append([]byte{ReleaseWrapVersion}, eph.PublicKey().Bytes()...)
	return append(out, sealed...), nil
}

// UnwrapReleaseKey opens a release key's wrap with the registration private key. A wrap of another version or size, of
// another release, for another registration key, or holding a key whose id is not rel is refused; the error never
// carries a byte of the key.
func UnwrapReleaseKey(reg *ecdh.PrivateKey, rel string, wrap []byte) ([]byte, error) {
	if len(wrap) != ReleaseWrapBytes || wrap[0] != ReleaseWrapVersion {
		return nil, fmt.Errorf("the wrap is not %d bytes of version %d", ReleaseWrapBytes, ReleaseWrapVersion)
	}
	id, err := releaseIDBytes(rel)
	if err != nil {
		return nil, err
	}
	peer, err := ecdh.P256().NewPublicKey(wrap[1 : 1+PublicKeyBytes])
	if err != nil {
		return nil, errors.New("the wrap's one-time key is not a P-256 point")
	}
	shared, err := reg.ECDH(peer)
	if err != nil {
		return nil, err
	}
	key, err := releaseWrapKey(shared, id)
	if err != nil {
		return nil, err
	}
	kRel, err := Open(key, make([]byte, NonceBytes), wrap[1+PublicKeyBytes:], id)
	if err != nil {
		return nil, errors.New("the wrap does not open for this release and this registration key")
	}
	if !hmac.Equal(ReleaseID(kRel), id) {
		return nil, errors.New("the wrapped key is not the key of this release id")
	}
	return kRel, nil
}

// ReleaseFingerprint is the first 8 bytes of SHA-256 of K_rel: what the build and the server show to say they hold the
// same key, from which the key cannot be recovered.
func ReleaseFingerprint(kRel []byte) []byte {
	digest := sha256.Sum256(kRel)
	return digest[:ReleaseFingerprintBytes]
}
