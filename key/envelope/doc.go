// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// Package envelope seals a profile package's content key for the Macs it is
// addressed to and opens it on one of them.
//
// An envelope is JSON: the sender's two public keys, one wrapped copy of the
// content key per recipient Mac, optionally the sealed transfers of the
// package's sealed profiles, and the sender's Ed25519 signature over the
// file's fixed header followed by the canonical JSON of all of it.
//
// The format was first implemented in JavaScript. The bytes this package writes
// and the verdicts it gives are that implementation's, byte for byte, so a file
// sealed by either opens in the other: where a comment names JavaScript or the
// other implementation, that is why.
//
// The package imports only the standard library, so it can be read and built
// on its own.
package envelope
