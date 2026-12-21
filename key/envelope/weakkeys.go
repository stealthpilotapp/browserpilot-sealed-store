// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package envelope

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
)

// Little-endian y of the points whose order divides 8 on the Ed25519 curve:
// 0, 1, p-1, the two of order 8, and the non-canonical encodings p and p+1 of
// 0 and 1. The sign bit is not part of the list because both signs are weak.
var smallOrderY = map[string]bool{
	"0000000000000000000000000000000000000000000000000000000000000000": true,
	"0100000000000000000000000000000000000000000000000000000000000000": true,
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05": true,
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a": true,
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true,
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true,
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true,
}

const signBit = 0x80

// IsSmallOrderEd25519Point reports whether a public key or a signature's nonce
// point has an order dividing 8. Verification without the cofactor, which both
// this package and OpenSSL do, accepts a signature with such a point for any
// message without any private key, so it is refused before verifying. Anything
// that is not 32 bytes counts as weak.
func IsSmallOrderEd25519Point(encoded []byte) bool {
	if len(encoded) != KeyBytes {
		return true
	}
	y := append([]byte(nil), encoded...)
	y[KeyBytes-1] &^= signBit
	return smallOrderY[hex.EncodeToString(y)]
}

var (
	fieldPrime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	// d = -121665/121666 mod p.
	curveD = func() *big.Int {
		inverse := new(big.Int).Exp(big.NewInt(121666), new(big.Int).Sub(fieldPrime, big.NewInt(2)), fieldPrime)
		d := new(big.Int).Sub(fieldPrime, big.NewInt(121665))
		return d.Mod(d.Mul(d, inverse), fieldPrime)
	}()
	legendreExponent = new(big.Int).Rsh(new(big.Int).Sub(fieldPrime, big.NewInt(1)), 1)
)

// IsEd25519Point decodes as RFC 8032 5.1.3 does without recovering x: y must be
// canonical and x² = (y² - 1) / (d·y² + 1) must have a square root. Ed25519
// libraries differ in what they import as a public key, so this is the one
// place that says no.
func IsEd25519Point(encoded []byte) bool {
	if len(encoded) != KeyBytes {
		return false
	}
	negative := encoded[KeyBytes-1] >> 7
	bigEndian := make([]byte, KeyBytes)
	for at := range encoded {
		bigEndian[KeyBytes-1-at] = encoded[at]
	}
	bigEndian[0] &^= signBit
	y := new(big.Int).SetBytes(bigEndian)
	if y.Cmp(fieldPrime) >= 0 {
		return false
	}
	y2 := new(big.Int).Mod(new(big.Int).Mul(y, y), fieldPrime)
	numerator := new(big.Int).Mod(new(big.Int).Sub(y2, big.NewInt(1)), fieldPrime)
	denominator := new(big.Int).Mod(new(big.Int).Add(new(big.Int).Mul(curveD, y2), big.NewInt(1)), fieldPrime)
	inverse := new(big.Int).Exp(denominator, new(big.Int).Sub(fieldPrime, big.NewInt(2)), fieldPrime)
	x2 := numerator.Mod(numerator.Mul(numerator, inverse), fieldPrime)
	// x = 0 has no negative spelling.
	if x2.Sign() == 0 {
		return negative == 0
	}
	return new(big.Int).Exp(x2, legendreExponent, fieldPrime).Cmp(big.NewInt(1)) == 0
}

// Any fixed scalar works: after clamping it is a multiple of 8, so the product
// is zero exactly for the points of small order, whatever else it is.
var lowOrderProbe = func() *ecdh.PrivateKey {
	seed := sha256.Sum256([]byte("x25519 low-order probe"))
	key, err := ecdh.X25519().NewPrivateKey(seed[:])
	if err != nil {
		panic(err)
	}
	return key
}()

// IsLowOrderX25519Point reports whether a public key, in any of its encodings,
// gives an all-zero shared secret whatever the private scalar. Such a key
// carries no secret into the exchange, so it is never a real device key.
// Anything that is not 32 bytes counts as weak.
func IsLowOrderX25519Point(encoded []byte) bool {
	if len(encoded) != KeyBytes {
		return true
	}
	public, err := ecdh.X25519().NewPublicKey(encoded)
	if err != nil {
		return true
	}
	shared, err := lowOrderProbe.ECDH(public)
	if err != nil {
		return true
	}
	clear(shared)
	return false
}
