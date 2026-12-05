// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

const crypto = require("node:crypto");

// 80 bits: a forger who swaps a key in the channel would have to grind one
// until it shows the real Mac's fingerprint, and 2^80 is out of reach.
const FINGERPRINT_BYTES = 10;
const sha256 = (data) => crypto.createHash("sha256").update(data).digest();
const identityBytes = ({ suite, encPublic, sigPublic }) => Buffer.concat([Buffer.from([suite]), encPublic, sigPublic]);

// What trust and the inspect-to-import binding compare: all of SHA-256, never
// the display fingerprint, whose length is chosen for reading aloud.
const identityHash = (identity) => sha256(identityBytes(identity)).toString("hex");

// Short enough to read over the phone; for display and voice checks only.
function fingerprint(identity) {
  return identityHash(identity).slice(0, FINGERPRINT_BYTES * 2).toUpperCase().match(/.{4}/g).join("-");
}

module.exports = { fingerprint, identityHash };
