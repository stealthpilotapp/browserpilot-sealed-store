// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"bytes"
	"crypto/sha256"
	"time"
)

// OpTTL is how long the server keeps an operation's result for a repeat.
const OpTTL = 30 * 24 * time.Hour

// Operation kinds, as the request hash names them.
const (
	OpKindIssue    = "issue"
	OpKindDelete   = "delete"
	OpKindReset    = "reset"
	OpKindRestore  = "restore"
	OpKindRekey    = "rekey"
	OpKindTransfer = "transfer"
	// OpKindTransferCancel is the sender's cancel of a move that waits for the recipient.
	OpKindTransferCancel = "transfer_cancel"
	// OpKindPersonKeyReplace is the person's «Start with a New Key».
	OpKindPersonKeyReplace = "person_key_replace"
)

// OpKinds are all the kinds, in one list for the vectors and every implementation.
var OpKinds = []string{OpKindIssue, OpKindDelete, OpKindReset, OpKindRestore, OpKindRekey, OpKindTransfer, OpKindPersonKeyReplace,
	OpKindTransferCancel}

// Decisions on an operation id.
const (
	OpFresh    = "fresh"
	OpReplay   = "replay"
	OpMismatch = "mismatch"
)

// Op is a stored operation: what kind it was, the hash of the request and when it was made.
type Op struct {
	Kind        string
	RequestHash []byte
	CreatedAt   time.Time
}

// RequestHash binds an operation to its request: SHA-256 of the kind, a zero byte and the request body
// exactly as it came; a request without a body sends {"op": …} as its body.
func RequestHash(kind string, body []byte) []byte {
	digest := sha256.Sum256(append(append([]byte(kind), 0), body...))
	return digest[:]
}

// DecideOp says what an operation id means: fresh when the server keeps no live record of it; replay, the stored
// result, when the same kind and request come again; mismatch (409 OP_MISMATCH) when anything else reuses the id.
func DecideOp(stored *Op, kind string, requestHash []byte, now time.Time) string {
	if stored == nil || !now.Before(stored.CreatedAt.Add(OpTTL)) {
		return OpFresh
	}
	if stored.Kind == kind && bytes.Equal(stored.RequestHash, requestHash) {
		return OpReplay
	}
	return OpMismatch
}
