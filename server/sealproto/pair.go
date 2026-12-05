// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// The pairing that brings the person's root to a new Mac of the account, as numeric comparison in Bluetooth
// SSP and ZRTP: the new Mac commits to its agreement key and a fresh nonce before it sees the giving Mac's, so whoever
// relays the messages cannot try key pairs until the six digits match. The window host computes both; the server only
// carries the messages and this package fixes their bytes for the vectors.

const (
	LabelPairCommit = "bp/pair-commit/v1"
	LabelPairCode   = "bp/pair-code/v1"
	// PairNonceBytes is each Mac's nonce.
	PairNonceBytes = 32
	// PairCodeModulus makes the six digits both Macs show.
	PairCodeModulus = 1_000_000
)

// PairCommit is C = SHA-256(bp/pair-commit/v1 ‖ 0 ‖ pub_new ‖ nonce_new).
func PairCommit(pubNew, nonceNew []byte) ([]byte, error) {
	if err := need("pub_new", pubNew, PublicKeyBytes); err != nil {
		return nil, err
	}
	if err := need("nonce_new", nonceNew, PairNonceBytes); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(Info(LabelPairCommit, pubNew, nonceNew))
	return sum[:], nil
}

// PairCode is the first 32 bits, big-endian, of SHA-256(bp/pair-code/v1 ‖ 0 ‖ pub_new ‖ pub_giver ‖ nonce_new ‖
// nonce_giver) modulo one million, as six digits with leading zeros.
func PairCode(pubNew, pubGiver, nonceNew, nonceGiver []byte) (string, error) {
	for _, f := range []struct {
		name  string
		value []byte
		size  int
	}{{"pub_new", pubNew, PublicKeyBytes}, {"pub_giver", pubGiver, PublicKeyBytes}, {"nonce_new", nonceNew, PairNonceBytes}, {"nonce_giver", nonceGiver, PairNonceBytes}} {
		if err := need(f.name, f.value, f.size); err != nil {
			return "", err
		}
	}
	sum := sha256.Sum256(Info(LabelPairCode, pubNew, pubGiver, nonceNew, nonceGiver))
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[:4])%PairCodeModulus), nil
}
