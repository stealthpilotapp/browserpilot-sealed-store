// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package envelope

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Identity is a Mac's public half: X25519 to receive, Ed25519 to sign.
type Identity struct {
	Suite     int
	EncPublic []byte
	SigPublic []byte
}

const fingerprintGroup = 4
const fingerprintSeparator = "-"

func identityBytes(identity Identity) []byte {
	out := make([]byte, 0, 1+len(identity.EncPublic)+len(identity.SigPublic))
	out = append(out, byte(identity.Suite))
	out = append(out, identity.EncPublic...)
	return append(out, identity.SigPublic...)
}

// IdentityHash is what trust and the inspect-to-import binding compare: all of
// SHA-256, never the display fingerprint, whose length is chosen for reading
// aloud.
func IdentityHash(identity Identity) string {
	sum := sha256.Sum256(identityBytes(identity))
	return hex.EncodeToString(sum[:])
}

// Fingerprint is short enough to read over the phone; it is for display and
// voice checks only.
func Fingerprint(identity Identity) string {
	head := strings.ToUpper(IdentityHash(identity)[:FingerprintBytes*2])
	groups := make([]string, 0, len(head)/fingerprintGroup)
	for at := 0; at+fingerprintGroup <= len(head); at += fingerprintGroup {
		groups = append(groups, head[at:at+fingerprintGroup])
	}
	return strings.Join(groups, fingerprintSeparator)
}
