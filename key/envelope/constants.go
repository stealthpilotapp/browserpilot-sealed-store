// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package envelope

// The format's numbers. Changing any of them makes envelopes the other
// implementation cannot open.
const (
	Version        = 1
	Suite          = 1
	KeyBytes       = 32
	NonceBytes     = 12
	TagBytes       = 16
	KidBytes       = 8
	SignatureBytes = 64
	MaxRecipients  = 64
	// Text fields are limited in UTF-16 code units, as JavaScript counts a
	// string's length.
	MaxTextLength = 256
	// A transfer's token and its secret are 32 bytes each.
	TransferBytes = 32
	MaxTransfers  = 1000
	// 80 bits: a forger who swaps a key in the channel would have to grind one
	// until it shows the real Mac's fingerprint, and 2^80 is out of reach.
	FingerprintBytes = 10
)

// HKDF info strings: one per key the content key or a shared secret derives.
const (
	WrapInfo      = "wm-secure-transfer-wrap-v1"
	TransfersInfo = "wm-secure-transfer-transfers-v1"
)

// The members of each JSON object, in the order the signed text writes them.
const (
	fieldVersion    = "v"
	fieldSuite      = "suite"
	fieldPackageID  = "packageId"
	fieldCreatedAt  = "createdAt"
	fieldSender     = "sender"
	fieldRecipients = "recipients"
	fieldTransfers  = "transfers"
	fieldSignature  = "signature"
	fieldEncPublic  = "encPublic"
	fieldSigPublic  = "sigPublic"
	fieldKid        = "kid"
	fieldEphemeral  = "ephemeral"
	fieldNonce      = "nonce"
	fieldWrapped    = "wrapped"
	fieldSealed     = "sealed"
	fieldIndex      = "index"
	fieldToken      = "token"
	fieldSecret     = "secret"
)

var (
	envelopeFields              = []string{fieldVersion, fieldSuite, fieldPackageID, fieldCreatedAt, fieldSender, fieldRecipients, fieldSignature}
	envelopeFieldsWithTransfers = append(append([]string{}, envelopeFields...), fieldTransfers)
	senderFields                = []string{fieldEncPublic, fieldSigPublic}
	recipientFields             = []string{fieldKid, fieldEphemeral, fieldNonce, fieldWrapped}
	transfersFields             = []string{fieldNonce, fieldSealed}
	transferFields              = []string{fieldIndex, fieldToken, fieldSecret}
)

// The largest integer a JavaScript number holds exactly: a transfer's index
// above it is not the same number on both sides.
const maxSafeInteger = 1<<53 - 1

// JSON nesting deeper than this is refused as damaged. A valid envelope nests
// three levels, so any limit of three or more gives the same verdict.
const maxJSONDepth = 64
