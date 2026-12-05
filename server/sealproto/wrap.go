// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

// LabelWrapAAD opens the AAD of a data key's wrap W.
const LabelWrapAAD = "bp/w/v1"

func gcm(key []byte) (cipher.AEAD, error) {
	if err := need("an AES-256-GCM key", key, KeyBytes); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal is AES-256-GCM: ciphertext ‖ tag.
func Seal(key, nonce, plain, aad []byte) ([]byte, error) {
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if err := need("a GCM nonce", nonce, NonceBytes); err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plain, aad), nil
}

// Open undoes Seal; a wrong key, nonce or AAD fails authentication.
func Open(key, nonce, sealed, aad []byte) ([]byte, error) {
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if err := need("a GCM nonce", nonce, NonceBytes); err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, sealed, aad)
}

// SealBlob is a GCM blob outside the store's files: nonce ‖ ciphertext ‖ tag.
func SealBlob(key, nonce, plain, aad []byte) ([]byte, error) {
	sealed, err := Seal(key, nonce, plain, aad)
	if err != nil {
		return nil, err
	}
	return append(append([]byte{}, nonce...), sealed...), nil
}

// OpenBlob undoes SealBlob.
func OpenBlob(key, blob, aad []byte) ([]byte, error) {
	if len(blob) < NonceBytes+TagBytes {
		return nil, errors.New("a GCM blob is shorter than its nonce and tag")
	}
	return Open(key, blob[:NonceBytes], blob[NonceBytes:], aad)
}

// WrapAAD is W's AAD: bp/w/v1 ‖ 0 ‖ key_id ‖ gen ‖ br.
func WrapAAD(keyID []byte, gen uint32, br []byte) ([]byte, error) {
	if err := errors.Join(need("key_id", keyID, IDBytes), need("br", br, BranchBytes)); err != nil {
		return nil, err
	}
	return Info(LabelWrapAAD, keyID, Gen(gen), br), nil
}

// Wrap is W with a given nonce: the GCM blob of D under K. NewWrap draws the nonce; the vectors fix it.
func Wrap(k, d, keyID []byte, gen uint32, br, nonce []byte) ([]byte, error) {
	if err := need("D", d, KeyBytes); err != nil {
		return nil, err
	}
	aad, err := WrapAAD(keyID, gen, br)
	if err != nil {
		return nil, err
	}
	return SealBlob(k, nonce, d, aad)
}

// NewWrap is W with a random nonce. K encrypts exactly once, so a random nonce cannot repeat under it.
func NewWrap(k, d, keyID []byte, gen uint32, br []byte) ([]byte, error) {
	nonce := make([]byte, NonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return Wrap(k, d, keyID, gen, br, nonce)
}

// Unwrap opens W with K; a K from a wrong half fails authentication.
func Unwrap(k, w, keyID []byte, gen uint32, br []byte) ([]byte, error) {
	if err := need("W", w, WrapBytes); err != nil {
		return nil, err
	}
	aad, err := WrapAAD(keyID, gen, br)
	if err != nil {
		return nil, err
	}
	return OpenBlob(k, w, aad)
}

// LabelTransferWrapAAD opens the AAD of a transfer wrap W_t.
const LabelTransferWrapAAD = "bp/wt/v1"

// TransferWrapAAD is W_t's AAD: bp/wt/v1 ‖ 0 ‖ SHA-256 of the transfer token ‖ the sender's br.
func TransferWrapAAD(tokenHash, br []byte) ([]byte, error) {
	if err := errors.Join(need("token hash", tokenHash, TokenHashBytes), need("br", br, BranchBytes)); err != nil {
		return nil, err
	}
	return Info(LabelTransferWrapAAD, tokenHash, br), nil
}

// WrapTransfer is W_t: the sender's D under K_t, a 60-byte GCM blob. The token is single-use, so K_t encrypts once.
func WrapTransfer(kt, d, tokenHash, br, nonce []byte) ([]byte, error) {
	if err := need("D", d, KeyBytes); err != nil {
		return nil, err
	}
	aad, err := TransferWrapAAD(tokenHash, br)
	if err != nil {
		return nil, err
	}
	return SealBlob(kt, nonce, d, aad)
}

// UnwrapTransfer opens W_t with K_t.
func UnwrapTransfer(kt, wt, tokenHash, br []byte) ([]byte, error) {
	if err := need("W_t", wt, WrapBytes); err != nil {
		return nil, err
	}
	aad, err := TransferWrapAAD(tokenHash, br)
	if err != nil {
		return nil, err
	}
	return OpenBlob(kt, wt, aad)
}

// MaxLaneCounter is the last value of a lane's counter: 6 bytes. A lane never wraps; at its end the session ends.
const MaxLaneCounter = 1<<48 - 1

// SessionNonce is the nonce of the store's session keys: ssn (4) ‖ lane (2) ‖ counter (6), big-endian. The server gives
// a new ssn to every accepted open, so a crash, a restored copy or a rolled-back folder cannot bring a nonce back; within
// one ssn every launch of a process that encrypts has its own lane, so two launches never share a counter.
func SessionNonce(ssn uint32, lane uint16, counter uint64) ([]byte, error) {
	if counter > MaxLaneCounter {
		return nil, fmt.Errorf("a lane's counter is 6 bytes; %d does not fit", counter)
	}
	out := binary.BigEndian.AppendUint32(nil, ssn)
	out = binary.BigEndian.AppendUint16(out, lane)
	return append(out, binary.BigEndian.AppendUint64(nil, counter)[2:]...), nil
}

// ParseSessionNonce splits a session nonce into its ssn, lane and counter.
func ParseSessionNonce(nonce []byte) (ssn uint32, lane uint16, counter uint64, err error) {
	if err := need("a session nonce", nonce, NonceBytes); err != nil {
		return 0, 0, 0, err
	}
	return binary.BigEndian.Uint32(nonce), binary.BigEndian.Uint16(nonce[4:]), binary.BigEndian.Uint64(append([]byte{0, 0}, nonce[6:]...)), nil
}

// ChunkNonce is the nonce of an immutable file's chunk: 4 zero bytes ‖ chunk number (8). The file's key is its own and
// the file is written once.
func ChunkNonce(chunk uint64) []byte {
	return binary.BigEndian.AppendUint64(make([]byte, 4), chunk)
}
