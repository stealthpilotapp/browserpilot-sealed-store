// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// SKVersion is the first byte of a ticket's sk field.
const SKVersion = 2

// Record types of sk's plaintext.
const (
	SKServerHalf       byte = 0x01
	SKWrap             byte = 0x02
	SKNextServerHalf   byte = 0x03
	SKTransferHalf     byte = 0x04
	SKTransferWrap     byte = 0x05
	SKSourceServerHalf byte = 0x06
	SKSourceWrap       byte = 0x07
	maxRecordValueSize      = 0xffff
)

// FieldRecord is one type-length-value record of a sealed field's plaintext.
type FieldRecord struct {
	Type  byte
	Value []byte
}

// SKRecord is a record of sk.
type SKRecord = FieldRecord

// recordRules is what a sealed field's plaintext may hold: types 1 to maxType, each once, and for some fields in
// increasing order.
type recordRules struct {
	maxType   byte
	ascending bool
}

func (r recordRules) check(t byte, previous int, seen map[byte]bool) error {
	if t < 1 || t > r.maxType || seen[t] {
		return fmt.Errorf("record type %#x is unknown or repeated", t)
	}
	if r.ascending && int(t) <= previous {
		return fmt.Errorf("record type %#x is out of order", t)
	}
	return nil
}

func (r recordRules) encode(records []FieldRecord) ([]byte, error) {
	var out []byte
	seen := map[byte]bool{}
	previous := 0
	for _, record := range records {
		if err := r.check(record.Type, previous, seen); err != nil {
			return nil, err
		}
		if len(record.Value) > maxRecordValueSize {
			return nil, errors.New("a record is longer than 65535 bytes")
		}
		seen[record.Type], previous = true, int(record.Type)
		out = append(out, record.Type)
		out = binary.BigEndian.AppendUint16(out, uint16(len(record.Value)))
		out = append(out, record.Value...)
	}
	return out, nil
}

// decode reads the records; a truncated record, an unknown, repeated or misplaced type is refused: the sealed code acts
// only on what it fully understands.
func (r recordRules) decode(plain []byte) ([]FieldRecord, error) {
	var records []FieldRecord
	seen := map[byte]bool{}
	previous := 0
	for len(plain) > 0 {
		if len(plain) < 3 {
			return nil, errors.New("a record is cut short")
		}
		t, size := plain[0], int(binary.BigEndian.Uint16(plain[1:3]))
		if len(plain) < 3+size {
			return nil, errors.New("a record is cut short")
		}
		if err := r.check(t, previous, seen); err != nil {
			return nil, err
		}
		seen[t], previous = true, int(t)
		records = append(records, FieldRecord{Type: t, Value: bytes.Clone(plain[3 : 3+size])})
		plain = plain[3+size:]
	}
	return records, nil
}

var skRules = recordRules{maxType: SKSourceWrap}

// EncodeSKRecords is sk's plaintext: type (1) ‖ length (2) ‖ value, per record, in the given order.
func EncodeSKRecords(records []SKRecord) ([]byte, error) { return skRules.encode(records) }

// DecodeSKRecords reads sk's plaintext.
func DecodeSKRecords(plain []byte) ([]SKRecord, error) { return skRules.decode(plain) }

// sealedField is the construction sk and ph share: version ‖ the sender's one-time public key ‖ ciphertext ‖ tag, under
// HKDF(ECDH X, salt SHA-256 of the ticket, info label ‖ 0 ‖ pid), nonce 12 zero bytes because the key is used once, AAD
// SHA-256 of the ticket so the field cannot be moved to another ticket.
type sealedField struct {
	version byte
	label   string
	rules   recordRules
}

func (f sealedField) key(sharedX []byte, ticket string, pid []byte) ([]byte, error) {
	if err := errors.Join(need("the shared secret", sharedX, KeyBytes), need("pid", pid, IDBytes)); err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(ticket))
	return Derive(sharedX, digest[:], Info(f.label, pid), KeyBytes)
}

func (f sealedField) seal(sender *ecdh.PrivateKey, kx []byte, ticket string, pid []byte, records []FieldRecord) ([]byte, error) {
	peer, err := ecdh.P256().NewPublicKey(kx)
	if err != nil {
		return nil, fmt.Errorf("kx is not a P-256 point: %w", err)
	}
	shared, err := sender.ECDH(peer)
	if err != nil {
		return nil, err
	}
	key, err := f.key(shared, ticket, pid)
	if err != nil {
		return nil, err
	}
	plain, err := f.rules.encode(records)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(ticket))
	sealed, err := Seal(key, make([]byte, NonceBytes), plain, digest[:])
	if err != nil {
		return nil, err
	}
	out := append([]byte{f.version}, sender.PublicKey().Bytes()...)
	return append(out, sealed...), nil
}

func (f sealedField) open(kx *ecdh.PrivateKey, ticket string, pid, field []byte) ([]FieldRecord, error) {
	if len(field) < 1+PublicKeyBytes+TagBytes || field[0] != f.version {
		return nil, fmt.Errorf("the field is not version %d or is cut short", f.version)
	}
	peer, err := ecdh.P256().NewPublicKey(field[1 : 1+PublicKeyBytes])
	if err != nil {
		return nil, fmt.Errorf("the sender's key is not a P-256 point: %w", err)
	}
	shared, err := kx.ECDH(peer)
	if err != nil {
		return nil, err
	}
	key, err := f.key(shared, ticket, pid)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(ticket))
	plain, err := Open(key, make([]byte, NonceBytes), field[1+PublicKeyBytes:], digest[:])
	if err != nil {
		return nil, errors.New("the field does not open for this ticket")
	}
	return f.rules.decode(plain)
}

var skField = sealedField{version: SKVersion, label: LabelServerKeyField, rules: skRules}

// SKKey is the key of sk: HKDF(the ECDH shared X coordinate, salt SHA-256 of the ticket, info bp/sk/v2 ‖ 0 ‖ pid).
func SKKey(sharedX []byte, ticket string, pid []byte) ([]byte, error) {
	return skField.key(sharedX, ticket, pid)
}

// SealSK makes a ticket's sk for the process whose agreement key is kx (65 bytes X9.63), with the server's one-time
// key pair eph.
func SealSK(eph *ecdh.PrivateKey, kx []byte, ticket string, pid []byte, records []SKRecord) ([]byte, error) {
	return skField.seal(eph, kx, ticket, pid, records)
}

// OpenSK opens sk with the process's agreement key for the ticket it came with.
func OpenSK(kx *ecdh.PrivateKey, ticket string, pid, sk []byte) ([]SKRecord, error) {
	return skField.open(kx, ticket, pid, sk)
}
