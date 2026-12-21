// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package envelope

import "strconv"

// The parts of an envelope the signature covers, as JavaScript strings.
type unsignedEnvelope struct {
	packageID  []uint16
	createdAt  []uint16
	encPublic  []uint16
	sigPublic  []uint16
	recipients []wrappedEntry
	transfers  *sealedBlock
}

type wrappedEntry struct {
	kid, ephemeral, nonce, wrapped []uint16
}

type sealedBlock struct {
	nonce, sealed []uint16
}

// canonical is the JSON text of the signed object, rebuilt from named fields in
// a fixed order and never from the received object, so the verifier and the
// signer cannot disagree on layout.
func (u *unsignedEnvelope) canonical() []byte {
	out := make([]byte, 0, 256+len(u.recipients)*200)
	out = append(out, '{')
	out = appendQuotedASCII(out, fieldVersion)
	out = append(out, ':')
	out = strconv.AppendInt(out, Version, 10)
	out = appendMember(out, fieldSuite)
	out = strconv.AppendInt(out, Suite, 10)
	out = appendMember(out, fieldPackageID)
	out = appendQuoted(out, u.packageID)
	out = appendMember(out, fieldCreatedAt)
	out = appendQuoted(out, u.createdAt)
	out = appendMember(out, fieldSender)
	out = append(out, '{')
	out = appendQuotedASCII(out, fieldEncPublic)
	out = append(out, ':')
	out = appendQuoted(out, u.encPublic)
	out = appendMember(out, fieldSigPublic)
	out = appendQuoted(out, u.sigPublic)
	out = append(out, '}')
	out = appendMember(out, fieldRecipients)
	out = append(out, '[')
	for at, entry := range u.recipients {
		if at > 0 {
			out = append(out, ',')
		}
		out = append(out, '{')
		out = appendQuotedASCII(out, fieldKid)
		out = append(out, ':')
		out = appendQuoted(out, entry.kid)
		out = appendMember(out, fieldEphemeral)
		out = appendQuoted(out, entry.ephemeral)
		out = appendMember(out, fieldNonce)
		out = appendQuoted(out, entry.nonce)
		out = appendMember(out, fieldWrapped)
		out = appendQuoted(out, entry.wrapped)
		out = append(out, '}')
	}
	out = append(out, ']')
	if u.transfers != nil {
		out = appendMember(out, fieldTransfers)
		out = append(out, '{')
		out = appendQuotedASCII(out, fieldNonce)
		out = append(out, ':')
		out = appendQuoted(out, u.transfers.nonce)
		out = appendMember(out, fieldSealed)
		out = appendQuoted(out, u.transfers.sealed)
		out = append(out, '}')
	}
	return append(out, '}')
}

// appendMember starts the next member of an object: a comma, the name, a colon.
func appendMember(out []byte, name string) []byte {
	out = append(out, ',')
	out = appendQuotedASCII(out, name)
	return append(out, ':')
}

func signedBytes(fixedHeader []byte, u *unsignedEnvelope) []byte {
	return append(append([]byte(nil), fixedHeader...), u.canonical()...)
}

// envelopeText is the canonical object with the signature as its last member.
func envelopeText(u *unsignedEnvelope, signature string) []byte {
	out := u.canonical()
	out = out[:len(out)-1]
	out = appendMember(out, fieldSignature)
	out = appendQuotedASCII(out, signature)
	return append(out, '}')
}

// transfersText is the plaintext the transfers block seals: each transfer's
// three members in a fixed order, a never-opened profile's secret as null.
func transfersText(transfers []Transfer) []byte {
	out := []byte{'['}
	for at, transfer := range transfers {
		if at > 0 {
			out = append(out, ',')
		}
		out = append(out, '{')
		out = appendQuotedASCII(out, fieldIndex)
		out = append(out, ':')
		out = strconv.AppendInt(out, transfer.Index, 10)
		out = appendMember(out, fieldToken)
		out = appendQuotedASCII(out, transfer.Token)
		out = appendMember(out, fieldSecret)
		if transfer.Secret == nil {
			out = append(out, "null"...)
		} else {
			out = appendQuotedASCII(out, *transfer.Secret)
		}
		out = append(out, '}')
	}
	return append(out, ']')
}
