// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import "crypto/ecdh"

// PHVersion is the first byte of a person-half transfer.
const PHVersion = 1

// LabelPersonHalfTransfer is the HKDF label of a person-half transfer's key.
const LabelPersonHalfTransfer = "bp/ph/v1"

// Record types of a person-half transfer, in the order they must appear.
const (
	PHPersonHalf       byte = 0x01
	PHNextPersonHalf   byte = 0x02
	PHSourcePersonHalf byte = 0x03
	PHTransferSecret   byte = 0x04
)

// phField is sk's construction with the app's native code as the sender, bound to the open ticket, whose kx the server
// named after checking the proof's seal.
var phField = sealedField{version: PHVersion, label: LabelPersonHalfTransfer, rules: recordRules{maxType: PHTransferSecret, ascending: true}}

// PHKey is the key of a person-half transfer: HKDF(ECDH X, salt SHA-256 of the ticket, info bp/ph/v1 ‖ 0 ‖ pid).
func PHKey(sharedX []byte, ticket string, pid []byte) ([]byte, error) {
	return phField.key(sharedX, ticket, pid)
}

// EncodePHRecords is a transfer's plaintext: records in increasing type order, each at most once.
func EncodePHRecords(records []FieldRecord) ([]byte, error) { return phField.rules.encode(records) }

// DecodePHRecords reads a transfer's plaintext.
func DecodePHRecords(plain []byte) ([]FieldRecord, error) { return phField.rules.decode(plain) }

// SealPH wraps person halves for the profile process whose agreement key the ticket names, with a new one-time pair.
func SealPH(sender *ecdh.PrivateKey, kx []byte, ticket string, pid []byte, records []FieldRecord) ([]byte, error) {
	return phField.seal(sender, kx, ticket, pid, records)
}

// OpenPH opens a person-half transfer with the process's agreement key for the ticket it is bound to.
func OpenPH(kx *ecdh.PrivateKey, ticket string, pid, ph []byte) ([]FieldRecord, error) {
	return phField.open(kx, ticket, pid, ph)
}
