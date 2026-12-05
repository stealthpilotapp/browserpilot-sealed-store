// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Purposes of a proof and of the ticket it gets.
const (
	PurposeOpen   = "open"
	PurposeMaint  = "maint"
	PurposeRewrap = "rewrap"
	PurposeFork   = "fork"
	PurposePre    = "pre"
)

// Acts of a proof.
const (
	ActOpen  = "open"
	ActRenew = "renew"
	ActClose = "close"
)

// AttBytes is the size of a proof's release seal.
const AttBytes = sha256.Size

const proofSealSeparator = "~"

var releasePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func knownPurpose(p string) bool {
	switch p {
	case PurposeOpen, PurposeMaint, PurposeRewrap, PurposeFork, PurposePre:
		return true
	}
	return false
}

// SealedProof is a proof as it travels: the process's compact JWS and, after it, the release seal.
type SealedProof struct {
	JWS string
	// Att is the release seal; nil when the proof has none.
	Att []byte
}

// Sealed says whether the proof carries a release seal. A proof without one is a development proof, not a malformed
// one: whether it may get a server half is the server's rule.
func (p SealedProof) Sealed() bool { return p.Att != nil }

// SplitProof reads <JWS>~<base64url(att)>. Without "~" it is a proof without a seal.
func SplitProof(text string) (SealedProof, error) {
	jws, att, sealed := strings.Cut(text, proofSealSeparator)
	if strings.Count(jws, ".") != 2 {
		return SealedProof{}, errors.New("the proof is not a compact JWS")
	}
	if !sealed {
		return SealedProof{JWS: jws}, nil
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(att)
	if err != nil || len(raw) != AttBytes {
		return SealedProof{}, errors.New("the proof's seal is not 32 bytes of base64url")
	}
	return SealedProof{JWS: jws, Att: raw}, nil
}

// Att is a release seal: HMAC-SHA256 under K_rel of the ASCII bytes of the whole JWS, signature included.
func Att(kRel []byte, jws string) []byte {
	mac := hmac.New(sha256.New, kRel)
	mac.Write([]byte(jws))
	return mac.Sum(nil)
}

// VerifyAtt says, in constant time, whether the proof's seal was made with kRel.
func VerifyAtt(kRel []byte, proof SealedProof) bool {
	return proof.Att != nil && hmac.Equal(Att(kRel, proof.JWS), proof.Att)
}

// ProofState is the store's state as the process sees it (st).
type ProofState struct {
	Br   []byte
	Tok  []byte
	Next []byte
	Root []byte
	Rseq uint64
}

// Empty says whether the process has no store yet.
func (s ProofState) Empty() bool {
	return len(s.Br) == 0 && len(s.Tok) == 0 && len(s.Root) == 0 && s.Rseq == 0
}

// ProofFields are the fields a sealed proof carries beyond its act, profile, counter, challenge and Mac mark.
type ProofFields struct {
	Rel string
	Kx  []byte
	Pur string
	Op  []byte
	Lk  bool
	// Pi is the process's launch mark, in every open. Dp, only in an open that replaces a live session, is the launch
	// mark of the live session's process, which this process checked and found dead.
	Pi  []byte
	Dp  []byte
	St  ProofState
	W   []byte
	Up  string
	Upf string
	// Uc marks a close that could not durably write its last manifest; only a close carries it.
	Uc bool
}

type wireProofState struct {
	Br   string `json:"br"`
	Tok  string `json:"tok"`
	Next string `json:"next"`
	Root string `json:"root"`
	Rseq uint64 `json:"rseq"`
}

type wireProofFields struct {
	Act string         `json:"act"`
	Rel string         `json:"rel"`
	Kx  string         `json:"kx"`
	Pur string         `json:"pur"`
	Op  string         `json:"op"`
	Lk  bool           `json:"lk"`
	Pi  string         `json:"pi"`
	Dp  string         `json:"dp"`
	St  wireProofState `json:"st"`
	W   string         `json:"w"`
	Up  string         `json:"up"`
	Upf string         `json:"upf"`
	Uc  *bool          `json:"uc"`
}

// optionalBytes decodes an optional base64url field (no padding, one spelling) of a fixed size.
func optionalBytes(name, text string, size int) ([]byte, error) {
	if text == "" {
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || len(raw) != size {
		return nil, fmt.Errorf("the proof's %s is not %d bytes of base64url", name, size)
	}
	return raw, nil
}

// ParseProofFields reads the sealed fields from a proof's claims JSON. The JWS signature is the caller's to verify
// first; this checks only the fields' shapes. An open names its purpose and its agreement key.
func ParseProofFields(claims []byte) (ProofFields, error) {
	var wire wireProofFields
	if err := json.Unmarshal(claims, &wire); err != nil {
		return ProofFields{}, fmt.Errorf("the proof's claims: %w", err)
	}
	var f ProofFields
	var errs []error
	decode := func(name, text string, size int) []byte {
		raw, err := optionalBytes(name, text, size)
		errs = append(errs, err)
		return raw
	}
	f.Kx = decode("kx", wire.Kx, PublicKeyBytes)
	f.Op = decode("op", wire.Op, IDBytes)
	f.W = decode("w", wire.W, WrapBytes)
	f.Pi = decode("pi", wire.Pi, LaunchMarkBytes)
	f.Dp = decode("dp", wire.Dp, LaunchMarkBytes)
	f.St = ProofState{
		Br:   decode("st.br", wire.St.Br, BranchBytes),
		Tok:  decode("st.tok", wire.St.Tok, TokenBytes),
		Next: decode("st.next", wire.St.Next, TokenBytes),
		Root: decode("st.root", wire.St.Root, RootBytes),
		Rseq: wire.St.Rseq,
	}
	if err := errors.Join(errs...); err != nil {
		return ProofFields{}, err
	}
	if f.Kx != nil {
		if _, err := ecdh.P256().NewPublicKey(f.Kx); err != nil {
			return ProofFields{}, errors.New("the proof's kx is not a P-256 point")
		}
	}
	if wire.Rel != "" && !releasePattern.MatchString(wire.Rel) {
		return ProofFields{}, errors.New("the proof's rel is not 1 to 64 of A-Z, a-z, 0-9, ., _ and -")
	}
	if wire.Pur != "" && !knownPurpose(wire.Pur) {
		return ProofFields{}, fmt.Errorf("the proof's purpose %q is unknown", wire.Pur)
	}
	if wire.Act == ActOpen && (wire.Pur == "" || f.Kx == nil || f.St.Next == nil || f.Pi == nil) {
		return ProofFields{}, errors.New("an open proof names its purpose, its agreement key, its next token and its launch mark")
	}
	if wire.Act != ActOpen && (f.Pi != nil || f.Dp != nil) {
		return ProofFields{}, errors.New("only an open proof carries pi and dp")
	}
	if wire.Uc != nil {
		if wire.Act != ActClose {
			return ProofFields{}, errors.New("only a close proof carries uc")
		}
		f.Uc = *wire.Uc
	}
	f.Rel, f.Pur, f.Lk, f.Up, f.Upf = wire.Rel, wire.Pur, wire.Lk, wire.Up, wire.Upf
	return f, nil
}
