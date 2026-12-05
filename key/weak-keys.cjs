// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

const crypto = require("node:crypto");
const KEY_BYTES = 32;

// Little-endian y of the points whose order divides 8 on the Ed25519 curve:
// 0, 1, p-1, the two of order 8, and the non-canonical encodings p and p+1 of
// 0 and 1. The sign bit is not part of the list because both signs are weak.
const SMALL_ORDER_Y = new Set([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]);

// OpenSSL verifies without the cofactor, so with a small-order public key or
// nonce point a signature exists for any message without any private key.
function isSmallOrderEd25519Point(encoded) {
  if (!Buffer.isBuffer(encoded) || encoded.length !== KEY_BYTES) return true;
  const y = Buffer.from(encoded);
  y[KEY_BYTES - 1] &= 0x7f;
  return SMALL_ORDER_Y.has(y.toString("hex"));
}

const P = 2n ** 255n - 19n;
const powMod = (base, exponent) => {
  let result = 1n;
  let b = base % P;
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * b) % P;
    b = (b * b) % P;
  }
  return result;
};
const D = ((P - 121665n) * powMod(121666n, P - 2n)) % P;

// RFC 8032 5.1.3 decoding without recovering x: the y must be canonical and
// x² = (y² - 1) / (d·y² + 1) must have a square root. OpenSSL imports any 32
// bytes as an Ed25519 public key, so this is the only place that says no.
function isEd25519Point(encoded) {
  if (!Buffer.isBuffer(encoded) || encoded.length !== KEY_BYTES) return false;
  const bytes = Buffer.from(encoded);
  const negative = bytes[KEY_BYTES - 1] >> 7;
  bytes[KEY_BYTES - 1] &= 0x7f;
  const y = BigInt("0x" + bytes.reverse().toString("hex"));
  if (y >= P) return false;
  const y2 = (y * y) % P;
  const x2 = (((y2 - 1n + P) % P) * powMod((D * y2 + 1n) % P, P - 2n)) % P;
  // x = 0 has no negative spelling.
  if (x2 === 0n) return negative === 0;
  return powMod(x2, (P - 1n) / 2n) === 1n;
}

const probe = crypto.generateKeyPairSync("x25519").privateKey;

// Every low-order X25519 point, in any encoding, gives an all-zero shared
// secret whatever the private scalar, and OpenSSL refuses to return that.
function isLowOrderX25519Point(encoded) {
  if (!Buffer.isBuffer(encoded) || encoded.length !== KEY_BYTES) return true;
  try {
    const publicKey = crypto.createPublicKey({ key: { kty: "OKP", crv: "X25519", x: encoded.toString("base64url") }, format: "jwk" });
    crypto.diffieHellman({ privateKey: probe, publicKey }).fill(0);
    return false;
  } catch {
    return true;
  }
}

module.exports = { isEd25519Point, isSmallOrderEd25519Point, isLowOrderX25519Point };
