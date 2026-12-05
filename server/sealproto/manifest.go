// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Format versions of the store's state files.
const (
	ManifestVersion  = 1
	StateFileVersion = 1
	maxPathBytes     = 1024
	manifestHeadSize = 109
	passportOpenSize = 116
	stateFileHead    = 128
	OpNone           = 0
	OpBirth          = 1
)

// ManifestFile is a protected file's record. A database carries its pages, tag table root and WAL state; a file
// encrypted once carries its body's nonce and tag.
type ManifestFile struct {
	Salt         []byte
	Kind         uint32
	BirthSsn     uint32
	BirthLane    uint16
	BirthCounter uint64
	Path         string
	Pages        uint64
	TableRoot    []byte
	WAL          bool
	WALSalt1     uint32
	WALSalt2     uint32
	Frames       uint64
	FrameChain   []byte
	Nonce        []byte
	Tag          []byte
}

// Manifest is what the store's root commits to.
type Manifest struct {
	Rseq      uint64
	Prev      []byte
	Ssn       uint32
	Wg        uint32
	HwSsn     uint32
	HwLane    uint16
	HwCounter uint64
	Hw0       uint64
	Cur       []byte
	Hrev      uint64
	Dirty     bool
	Files     []ManifestFile
}

func fixed(name string, value []byte, size int) ([]byte, error) {
	if len(value) == 0 {
		return make([]byte, size), nil
	}
	if err := need(name, value, size); err != nil {
		return nil, err
	}
	return value, nil
}

func flagByte(v bool) byte {
	if v {
		return 1
	}
	return 0
}

func readFlag(b byte) (bool, error) {
	switch b {
	case 0:
		return false, nil
	case 1:
		return true, nil
	}
	return false, fmt.Errorf("a flag is %d, not 0 or 1", b)
}

// checkPath holds a path to the store's rule: relative, '/'-separated, no empty, '.' or '..' part, 1 to 1024 bytes.
func checkPath(path string) error {
	if len(path) < 1 || len(path) > maxPathBytes {
		return errors.New("a path is 1 to 1024 bytes")
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("the path %q has an empty, . or .. part", path)
		}
	}
	return nil
}

// WALFrameChain is one step of a WAL's frame chain: SHA-256(previous ‖ the frame header's offset ‖ the last 32 bytes
// of the frame's page on disk). The chain starts at 32 zero bytes.
func WALFrameChain(previous []byte, offset uint64, pageTail []byte) ([]byte, error) {
	if err := errors.Join(need("the previous chain value", previous, RootBytes), need("a page's tail", pageTail, TagRecordBytes)); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(slices.Concat(previous, binary.BigEndian.AppendUint64(nil, offset), pageTail))
	return digest[:], nil
}

// NewerThanCut says whether a write that took the session nonce `nonce` came after the cut of a manifest of session
// `ssn` with thresholds `hw` and `hw0`, each author by its own field: a network-process nonce (lane 1 and
// up) is newer when it is above `hw` as 12 unsigned bytes; a lane-0 nonce when its (ssn, counter) is above (`ssn`,
// `hw0`), ssn first. A lane-0 counter starts again at 1 in each session, so counters of two sessions are never compared.
func NewerThanCut(ssn uint32, hw []byte, hw0 uint64, nonce []byte) (bool, error) {
	if err := errors.Join(need("hw", hw, NonceBytes), need("the nonce", nonce, NonceBytes)); err != nil {
		return false, err
	}
	nonceSsn, lane, counter, _ := ParseSessionNonce(nonce)
	if lane != 0 {
		return bytes.Compare(nonce, hw) > 0, nil
	}
	return nonceSsn > ssn || (nonceSsn == ssn && counter > hw0), nil
}

// EncodeManifest writes a manifest's deterministic bytes: the same data gives the same bytes in every language.
// Records are ordered by salt; two equal salts are an error.
func EncodeManifest(m Manifest) ([]byte, error) {
	prev, err := fixed("prev", m.Prev, RootBytes)
	if err != nil {
		return nil, err
	}
	cur, err := fixed("cur", m.Cur, TokenBytes)
	if err != nil {
		return nil, err
	}
	out := Magic("BPMF1")
	out = binary.BigEndian.AppendUint32(out, ManifestVersion)
	out = binary.BigEndian.AppendUint64(out, m.Rseq)
	out = append(out, prev...)
	out = binary.BigEndian.AppendUint32(out, m.Ssn)
	out = binary.BigEndian.AppendUint32(out, m.Wg)
	hw, err := SessionNonce(m.HwSsn, m.HwLane, m.HwCounter)
	if err != nil {
		return nil, err
	}
	if m.HwSsn != 0 && m.HwLane == 0 {
		return nil, errors.New("hw is the network process's: its lane is 1 or more")
	}
	if m.Hw0 > MaxLaneCounter {
		return nil, errors.New("hw0 is a lane's counter: 6 bytes")
	}
	out = append(out, hw...)
	out = binary.BigEndian.AppendUint64(out, m.Hw0)
	out = append(out, cur...)
	out = binary.BigEndian.AppendUint64(out, m.Hrev)
	out = append(out, flagByte(m.Dirty))
	out = binary.BigEndian.AppendUint32(out, uint32(len(m.Files)))
	files := slices.Clone(m.Files)
	slices.SortFunc(files, func(a, b ManifestFile) int { return bytes.Compare(a.Salt, b.Salt) })
	for i, f := range files {
		if err := need("a file's salt", f.Salt, SaltBytes); err != nil {
			return nil, err
		}
		if i > 0 && bytes.Equal(files[i-1].Salt, f.Salt) {
			return nil, errors.New("two files have the same salt")
		}
		if err := checkPath(f.Path); err != nil {
			return nil, err
		}
		out = append(out, f.Salt...)
		out = binary.BigEndian.AppendUint32(out, f.Kind)
		birth, err := SessionNonce(f.BirthSsn, f.BirthLane, f.BirthCounter)
		if err != nil {
			return nil, err
		}
		out = append(out, birth...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(f.Path)))
		out = append(out, f.Path...)
		switch f.Kind {
		case KindDatabase:
			if err := need("a tag table root", f.TableRoot, RootBytes); err != nil {
				return nil, err
			}
			out = binary.BigEndian.AppendUint64(out, f.Pages)
			out = append(out, f.TableRoot...)
			out = append(out, flagByte(f.WAL))
			if f.WAL {
				chain, err := fixed("frame chain", f.FrameChain, RootBytes)
				if err != nil {
					return nil, err
				}
				out = binary.BigEndian.AppendUint32(out, f.WALSalt1)
				out = binary.BigEndian.AppendUint32(out, f.WALSalt2)
				out = binary.BigEndian.AppendUint64(out, f.Frames)
				out = append(out, chain...)
			}
		case KindJar, KindWebCrypto, KindProxy, KindHSTS:
			if err := errors.Join(need("a body's nonce", f.Nonce, NonceBytes), need("a body's tag", f.Tag, TagBytes)); err != nil {
				return nil, err
			}
			out = append(out, f.Nonce...)
			out = append(out, f.Tag...)
		default:
			return nil, fmt.Errorf("kind %d has no manifest record", f.Kind)
		}
	}
	return out, nil
}

type reader struct {
	data []byte
	err  error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return make([]byte, n)
	}
	if len(r.data) < n {
		r.err = errors.New("the bytes are cut short")
		return make([]byte, n)
	}
	out := bytes.Clone(r.data[:n])
	r.data = r.data[n:]
	return out
}

func (r *reader) u16() uint16 { return binary.BigEndian.Uint16(r.take(2)) }
func (r *reader) u32() uint32 { return binary.BigEndian.Uint32(r.take(4)) }
func (r *reader) u64() uint64 { return binary.BigEndian.Uint64(r.take(8)) }

func (r *reader) nonce() (uint32, uint16, uint64) {
	ssn, lane, counter, _ := ParseSessionNonce(r.take(NonceBytes))
	return ssn, lane, counter
}

func (r *reader) flag() bool {
	v, err := readFlag(r.take(1)[0])
	if err != nil && r.err == nil {
		r.err = err
	}
	return v
}

func (r *reader) magic(mark string) {
	if got := r.take(magicBytes); r.err == nil && !bytes.Equal(got, Magic(mark)) {
		r.err = fmt.Errorf("the magic is not %s", mark)
	}
}

func (r *reader) end() error {
	if r.err == nil && len(r.data) != 0 {
		return errors.New("bytes follow the last field")
	}
	return r.err
}

// DecodeManifest reads a manifest strictly: anything EncodeManifest would not write is refused.
func DecodeManifest(data []byte) (Manifest, error) {
	r := &reader{data: data}
	r.magic("BPMF1")
	if v := r.u32(); r.err == nil && v != ManifestVersion {
		return Manifest{}, fmt.Errorf("manifest version %d is unknown", v)
	}
	m := Manifest{Rseq: r.u64(), Prev: r.take(RootBytes), Ssn: r.u32(), Wg: r.u32()}
	m.HwSsn, m.HwLane, m.HwCounter = r.nonce()
	m.Hw0 = r.u64()
	m.Cur, m.Hrev, m.Dirty = r.take(TokenBytes), r.u64(), r.flag()
	if r.err == nil && ((m.HwSsn != 0 && m.HwLane == 0) || m.Hw0 > MaxLaneCounter) {
		return Manifest{}, errors.New("hw or hw0 is not a value its author can have")
	}
	count := r.u32()
	for i := uint32(0); i < count && r.err == nil; i++ {
		f := ManifestFile{Salt: r.take(SaltBytes), Kind: r.u32()}
		f.BirthSsn, f.BirthLane, f.BirthCounter = r.nonce()
		f.Path = string(r.take(int(r.u16())))
		if r.err == nil {
			if err := checkPath(f.Path); err != nil {
				return Manifest{}, err
			}
			if i > 0 && bytes.Compare(m.Files[i-1].Salt, f.Salt) >= 0 {
				return Manifest{}, errors.New("the records are not in strictly increasing salt order")
			}
		}
		switch f.Kind {
		case KindDatabase:
			f.Pages, f.TableRoot, f.WAL = r.u64(), r.take(RootBytes), r.flag()
			if f.WAL {
				f.WALSalt1, f.WALSalt2, f.Frames, f.FrameChain = r.u32(), r.u32(), r.u64(), r.take(RootBytes)
			}
		case KindJar, KindWebCrypto, KindProxy, KindHSTS:
			f.Nonce, f.Tag = r.take(NonceBytes), r.take(TagBytes)
		default:
			if r.err == nil {
				return Manifest{}, fmt.Errorf("kind %d has no manifest record", f.Kind)
			}
		}
		m.Files = append(m.Files, f)
	}
	if err := r.end(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// RootEntry is a manifest root the server has not confirmed yet.
type RootEntry struct {
	Rseq uint64
	Root []byte
}

// Passport is the passport's open part.
type Passport struct {
	Format    uint32
	MinReader uint32
	Br        []byte
	KeyID     []byte
	Gen       uint32
	W         []byte
}

func passportOpenPart(p Passport, sealedLen int) ([]byte, error) {
	if err := errors.Join(need("br", p.Br, BranchBytes), need("key_id", p.KeyID, IDBytes), need("W", p.W, WrapBytes)); err != nil {
		return nil, err
	}
	out := Magic("BPPS1")
	out = binary.BigEndian.AppendUint32(out, p.Format)
	out = binary.BigEndian.AppendUint32(out, p.MinReader)
	out = append(out, p.Br...)
	out = append(out, p.KeyID...)
	out = binary.BigEndian.AppendUint32(out, p.Gen)
	out = append(out, p.W...)
	return binary.BigEndian.AppendUint32(out, uint32(sealedLen)), nil
}

// PassportPlain is the passport's sealed content: the count of unconfirmed roots ‖ each rseq and root, rseq strictly
// increasing ‖ the current manifest's bytes.
func PassportPlain(pending []RootEntry, manifest []byte) ([]byte, error) {
	if len(pending) > 0xffff {
		return nil, errors.New("too many unconfirmed roots")
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(len(pending)))
	for i, entry := range pending {
		if err := need("a root", entry.Root, RootBytes); err != nil {
			return nil, err
		}
		if i > 0 && entry.Rseq <= pending[i-1].Rseq {
			return nil, errors.New("unconfirmed roots are not in increasing rseq order")
		}
		out = binary.BigEndian.AppendUint64(out, entry.Rseq)
		out = append(out, entry.Root...)
	}
	return append(out, manifest...), nil
}

// SealPassport writes store.bppass: the open part, then nonce ‖ ciphertext ‖ tag under the bp/store/manifest/enc/v1
// key with the session nonce, AAD SHA-256 of bytes 0–115.
func SealPassport(encKey []byte, p Passport, nonce []byte, pending []RootEntry, manifest []byte) ([]byte, error) {
	plain, err := PassportPlain(pending, manifest)
	if err != nil {
		return nil, err
	}
	open, err := passportOpenPart(p, NonceBytes+len(plain)+TagBytes)
	if err != nil {
		return nil, err
	}
	aad := sha256.Sum256(open)
	sealed, err := SealBlob(encKey, nonce, plain, aad[:])
	if err != nil {
		return nil, err
	}
	return append(open, sealed...), nil
}

// OpenPassport reads store.bppass: its open part, the unconfirmed roots and the current manifest's bytes.
func OpenPassport(encKey, data []byte) (Passport, []RootEntry, []byte, error) {
	r := &reader{data: data}
	r.magic("BPPS1")
	p := Passport{Format: r.u32(), MinReader: r.u32(), Br: r.take(BranchBytes), KeyID: r.take(IDBytes), Gen: r.u32(), W: r.take(WrapBytes)}
	sealedLen := int(r.u32())
	if r.err != nil {
		return Passport{}, nil, nil, r.err
	}
	if sealedLen != len(r.data) || sealedLen < NonceBytes+TagBytes {
		return Passport{}, nil, nil, errors.New("the passport's sealed part does not end the file")
	}
	aad := sha256.Sum256(data[:passportOpenSize])
	plain, err := OpenBlob(encKey, r.data, aad[:])
	if err != nil {
		return Passport{}, nil, nil, errors.New("the passport's sealed part does not open")
	}
	pr := &reader{data: plain}
	count := int(pr.u16())
	var pending []RootEntry
	for i := 0; i < count && pr.err == nil; i++ {
		entry := RootEntry{Rseq: pr.u64(), Root: pr.take(RootBytes)}
		if i > 0 && entry.Rseq <= pending[i-1].Rseq {
			return Passport{}, nil, nil, errors.New("unconfirmed roots are not in increasing rseq order")
		}
		pending = append(pending, entry)
	}
	if pr.err != nil {
		return Passport{}, nil, nil, pr.err
	}
	return p, pending, pr.data, nil
}

// StateFile is store.bpstate, the open file the process writes before it has D.
type StateFile struct {
	Br      []byte
	Cur     []byte
	Next    []byte
	Root    []byte
	Rseq    uint64
	Hrev    uint64
	Dirty   bool
	OpKind  byte
	Op      []byte
	OpBytes []byte
}

// EncodeStateFile writes store.bpstate. Absent fixed fields are zeros; a birth carries its unconfirmed W.
func EncodeStateFile(s StateFile) ([]byte, error) {
	out := Magic("BPST1")
	out = binary.BigEndian.AppendUint32(out, StateFileVersion)
	for _, field := range []struct {
		name  string
		value []byte
		size  int
	}{{"br", s.Br, BranchBytes}, {"cur", s.Cur, TokenBytes}, {"next", s.Next, TokenBytes}, {"root", s.Root, RootBytes}} {
		v, err := fixed(field.name, field.value, field.size)
		if err != nil {
			return nil, err
		}
		out = append(out, v...)
	}
	out = binary.BigEndian.AppendUint64(out, s.Rseq)
	out = binary.BigEndian.AppendUint64(out, s.Hrev)
	out = append(out, flagByte(s.Dirty), s.OpKind)
	switch s.OpKind {
	case OpNone:
		if len(s.Op) != 0 || len(s.OpBytes) != 0 {
			return nil, errors.New("no operation carries no op and no bytes")
		}
	case OpBirth:
		if err := errors.Join(need("op", s.Op, IDBytes), need("a birth's W", s.OpBytes, WrapBytes)); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("operation kind %d is unknown", s.OpKind)
	}
	op, _ := fixed("op", s.Op, IDBytes)
	out = append(out, op...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(s.OpBytes)))
	return append(out, s.OpBytes...), nil
}

// DecodeStateFile reads store.bpstate strictly.
func DecodeStateFile(data []byte) (StateFile, error) {
	r := &reader{data: data}
	r.magic("BPST1")
	if v := r.u32(); r.err == nil && v != StateFileVersion {
		return StateFile{}, fmt.Errorf("state file version %d is unknown", v)
	}
	s := StateFile{Br: r.take(BranchBytes), Cur: r.take(TokenBytes), Next: r.take(TokenBytes), Root: r.take(RootBytes), Rseq: r.u64(), Hrev: r.u64(), Dirty: r.flag(), OpKind: r.take(1)[0], Op: r.take(IDBytes)}
	s.OpBytes = r.take(int(r.u16()))
	if err := r.end(); err != nil {
		return StateFile{}, err
	}
	switch {
	case s.OpKind == OpNone && allZero(s.Op) && len(s.OpBytes) == 0:
		s.Op = nil
	case s.OpKind == OpBirth && len(s.OpBytes) == WrapBytes:
	default:
		return StateFile{}, errors.New("the state file's operation is not none or a birth with its W")
	}
	return s, nil
}
