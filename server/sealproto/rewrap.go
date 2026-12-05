// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import "bytes"

// Where the wrap a rewrap session makes goes.
const (
	// RewrapNext is the next generation's W: a generation change has begun, and the session was given its half.
	RewrapNext = "next"
	// RewrapTransfer is W_t of the profile's pending transfer: the session was given the transfer's half.
	RewrapTransfer = "transfer"
)

// RewrapTarget says which wrap a rewrap session is opened to make. A begun generation change goes first, so a transfer
// made during one waits for the session after it; with neither under way there is nothing to wrap
// (PROFILE_KEY_MISSING). The server refuses a new generation change or transfer while a rewrap session is live, so the
// target cannot change under the session.
func RewrapTarget(rekeyBegun, transferPending bool) (target, code string) {
	switch {
	case rekeyBegun:
		return RewrapNext, ""
	case transferPending:
		return RewrapTransfer, ""
	}
	return "", CodeKeyMissing
}

// RewrapWrap says where the wrap w a rewrap session returns goes, by the same order as RewrapTarget. With neither under
// way, the wrap the newest answered transfer already holds is a repeat (no target, no code); any other wrap is
// PROFILE_WRAP_CONFLICT.
func RewrapWrap(rekeyBegun, transferPending bool, answered, w []byte) (target, code string) {
	if target, _ := RewrapTarget(rekeyBegun, transferPending); target != "" {
		return target, ""
	}
	if len(answered) > 0 && bytes.Equal(answered, w) {
		return "", ""
	}
	return "", CodeWrapConflict
}
