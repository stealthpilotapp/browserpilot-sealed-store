// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// PHRecordNames are the inputs a ph vector names its records by, in type order.
var PHRecordNames = []string{"r1", "r2", "r3", "r4"}

func runStoreCrypto(kind string, in inputs) (map[string]string, error) {
	switch kind {
	case "blob_chunk":
		last := in["last"] == "1"
		plain := Pattern(int(in.uint("plain_len")))
		chunk, err := SealChunk(in.bytes("file_key"), in.bytes("salt"), in.uint("chunk"), last, plain)
		if err != nil {
			return nil, err
		}
		_, flipErr := OpenChunk(in.bytes("file_key"), in.bytes("salt"), in.uint("chunk"), !last, chunk)
		return map[string]string{"chunk": hex.EncodeToString(chunk), "flipped_opens": yesNo(flipErr == nil)}, nil
	case "header":
		h := Header{Kind: uint32(in.uint("kind")), Salt: in.bytes("salt"), Br: in.bytes("br"), BirthSsn: uint32(in.uint("birth_ssn")), BirthLane: uint16(in.uint("birth_lane")), BirthCounter: in.uint("birth_counter"), LengthCell: in.bytes("length_cell"), Place: in.bytes("place")}
		raw, err := BuildHeader(in.bytes("mac_key"), h)
		if err != nil {
			return nil, err
		}
		if _, err := ParseHeader(in.bytes("mac_key"), raw); err != nil {
			return nil, err
		}
		return hexOut("header", raw, "mac", raw[HeaderMACOffset:]), nil
	case "place":
		place, err := PlaceOf(in["path"])
		if err != nil {
			return nil, err
		}
		return hexOut("place", place), nil
	case "place_check":
		h, err := ParseHeader(in.bytes("mac_key"), in.bytes("header"))
		if err != nil {
			return nil, err
		}
		return map[string]string{"opens": yesNo(PlaceAdmits(h.Place, in["path"], in["required"] == "1"))}, nil
	case "tag_table_root":
		root, err := TagTableRoot(Pattern(int(in.uint("table_len"))))
		if err != nil {
			return nil, err
		}
		return hexOut("root", root), nil
	case "wrap_transfer":
		aad, err := TransferWrapAAD(in.bytes("token_hash"), in.bytes("br"))
		if err != nil {
			return nil, err
		}
		wt, err := WrapTransfer(in.bytes("kt"), in.bytes("d"), in.bytes("token_hash"), in.bytes("br"), in.bytes("nonce"))
		if err != nil {
			return nil, err
		}
		return hexOut("aad", aad, "wt", wt), nil
	case "ph":
		return runPH(in)
	case "single":
		k := uint32(in.uint("kind"))
		aad, err := SingleAAD(k, in.bytes("salt"), in.bytes("br"))
		if err != nil {
			return nil, err
		}
		birth, err := SessionNonce(uint32(in.uint("birth_ssn")), uint16(in.uint("birth_lane")), in.uint("birth_counter"))
		if err != nil {
			return nil, err
		}
		body, err := SealSingle(in.bytes("kind_key"), k, in.bytes("salt"), in.bytes("br"), birth, in.bytes("plain"))
		if err != nil {
			return nil, err
		}
		return hexOut("aad", aad, "body", body), nil
	case "blob_length":
		length, err := BlobContentLength(in.uint("file_size"))
		if err != nil {
			return map[string]string{"length": "invalid"}, nil
		}
		return map[string]string{"length": strconv.FormatUint(length, 10)}, nil
	case "passport_sealed":
		aad := sha256.Sum256(in.bytes("open"))
		nonce, err := SessionNonce(uint32(in.uint("ssn")), uint16(in.uint("lane")), in.uint("counter"))
		if err != nil {
			return nil, err
		}
		sealed, err := SealBlob(in.bytes("key"), nonce, in.bytes("plain"), aad[:])
		if err != nil {
			return nil, err
		}
		return hexOut("sealed", sealed), nil
	case "blob_file":
		h := Header{Kind: KindBlob, Salt: in.bytes("salt"), Br: in.bytes("br"), BirthSsn: uint32(in.uint("birth_ssn")), BirthLane: uint16(in.uint("birth_lane")), BirthCounter: in.uint("birth_counter")}
		file, err := SealBlobFile(in.bytes("file_key"), in.bytes("mac_key"), h, Pattern(int(in.uint("plain_len"))))
		if err != nil {
			return nil, err
		}
		length, err := BlobContentLength(uint64(len(file)))
		if err != nil {
			return nil, err
		}
		got, err := BlobRange(in.bytes("file_key"), in.bytes("mac_key"), file, in.uint("range_offset"), in.uint("range_length"))
		if err != nil {
			return nil, err
		}
		cut := file[:len(file)-int(length%ChunkPlainBytes)-TagBytes]
		_, cutErr := BlobRange(in.bytes("file_key"), in.bytes("mac_key"), cut, 0, 1)
		return map[string]string{"file": hex.EncodeToString(file), "length": strconv.FormatUint(length, 10), "range": hex.EncodeToString(got), "cut_opens": yesNo(cutErr == nil)}, nil
	case "app_file":
		return runAppFile(in)
	case "wal_frame_chain":
		chain, err := WALFrameChain(in.bytes("previous"), in.uint("offset"), in.bytes("page_tail"))
		if err != nil {
			return nil, err
		}
		return hexOut("chain", chain), nil
	case "request_hash":
		return hexOut("hash", RequestHash(in["kind"], in.bytes("body"))), nil
	}
	return nil, fmt.Errorf("no crypto vector kind %q", kind)
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func runPH(in inputs) (map[string]string, error) {
	kx, err := ecdh.P256().NewPrivateKey(in.bytes("kx_private"))
	if err != nil {
		return nil, err
	}
	sender, err := ecdh.P256().NewPrivateKey(in.bytes("sender_private"))
	if err != nil {
		return nil, err
	}
	var records []FieldRecord
	for i, name := range PHRecordNames {
		if _, ok := in[name]; ok {
			records = append(records, FieldRecord{Type: byte(i + 1), Value: in.bytes(name)})
		}
	}
	plain, err := EncodePHRecords(records)
	if err != nil {
		return nil, err
	}
	shared, err := sender.ECDH(kx.PublicKey())
	if err != nil {
		return nil, err
	}
	key, err := PHKey(shared, in["ticket"], in.bytes("pid"))
	if err != nil {
		return nil, err
	}
	ph, err := SealPH(sender, kx.PublicKey().Bytes(), in["ticket"], in.bytes("pid"), records)
	if err != nil {
		return nil, err
	}
	opened, err := OpenPH(kx, in["ticket"], in.bytes("pid"), ph)
	if err != nil {
		return nil, err
	}
	if again, _ := EncodePHRecords(opened); hex.EncodeToString(again) != hex.EncodeToString(plain) {
		return nil, errors.New("ph does not open to its records")
	}
	return hexOut("kx_public", kx.PublicKey().Bytes(), "sender_public", sender.PublicKey().Bytes(), "plain", plain, "key", key, "ph", ph), nil
}

func runAppFile(in inputs) (map[string]string, error) {
	header, err := BuildAppHeader(AppHeader{Salt: in.bytes("salt"), Pid: in.bytes("pid"), KeyCheck: in.bytes("key_check")})
	if err != nil {
		return nil, err
	}
	if _, err := ParseAppHeader(header); err != nil {
		return nil, err
	}
	fileKey, err := FileKey(in.bytes("k_prof"), in.bytes("salt"))
	if err != nil {
		return nil, err
	}
	name := in["name"]
	file := append([]byte{}, header...)
	out := map[string]string{"header": hex.EncodeToString(header), "file_key": hex.EncodeToString(fileKey)}
	for i, field := range []string{"plain0", "plain1"} {
		aad, err := AppRecordAAD(header, uint64(i), name)
		if err != nil {
			return nil, err
		}
		record, err := SealAppRecord(fileKey, header, uint64(i), name, in.bytes(field))
		if err != nil {
			return nil, err
		}
		file = append(file, record...)
		out[fmt.Sprintf("aad%d", i)] = hex.EncodeToString(aad)
	}
	at := AppHeaderBytes
	for i, field := range []string{"plain0", "plain1"} {
		plain, took, err := OpenAppRecord(fileKey, header, uint64(i), name, file[at:])
		if err != nil || hex.EncodeToString(plain) != in[field] {
			return nil, errors.New("an app file does not open to its records")
		}
		at += took
	}
	_, _, otherErr := OpenAppRecord(fileKey, header, 0, name+"x", file[AppHeaderBytes:])
	out["file"] = hex.EncodeToString(file)
	out["other_name_opens"] = yesNo(otherErr == nil)
	return out, nil
}

type vManifestFile struct {
	Salt         hexBytes `json:"salt"`
	Kind         uint32   `json:"kind"`
	BirthSsn     uint32   `json:"birth_ssn"`
	BirthLane    uint16   `json:"birth_lane"`
	BirthCounter uint64   `json:"birth_counter"`
	Path         string   `json:"path"`
	Pages        uint64   `json:"pages"`
	TableRoot    hexBytes `json:"table_root"`
	WAL          bool     `json:"wal"`
	WALSalt1     uint32   `json:"wal_salt1"`
	WALSalt2     uint32   `json:"wal_salt2"`
	Frames       uint64   `json:"frames"`
	FrameChain   hexBytes `json:"frame_chain"`
	Nonce        hexBytes `json:"nonce"`
	Tag          hexBytes `json:"tag"`
}

// VectorManifest is a manifest as rule vectors write it.
type VectorManifest struct {
	Rseq      uint64          `json:"rseq"`
	Prev      hexBytes        `json:"prev"`
	Ssn       uint32          `json:"ssn"`
	Wg        uint32          `json:"wg"`
	HwSsn     uint32          `json:"hw_ssn"`
	HwLane    uint16          `json:"hw_lane"`
	HwCounter uint64          `json:"hw_counter"`
	Hw0       uint64          `json:"hw0"`
	Cur       hexBytes        `json:"cur"`
	Hrev      uint64          `json:"hrev"`
	Dirty     bool            `json:"dirty"`
	Files     []vManifestFile `json:"files"`
}

// ToVectorManifest converts a manifest to its vector form.
func ToVectorManifest(m Manifest) VectorManifest {
	v := VectorManifest{m.Rseq, m.Prev, m.Ssn, m.Wg, m.HwSsn, m.HwLane, m.HwCounter, m.Hw0, m.Cur, m.Hrev, m.Dirty, []vManifestFile{}}
	for _, f := range m.Files {
		v.Files = append(v.Files, vManifestFile{f.Salt, f.Kind, f.BirthSsn, f.BirthLane, f.BirthCounter, f.Path, f.Pages, f.TableRoot, f.WAL, f.WALSalt1, f.WALSalt2, f.Frames, f.FrameChain, f.Nonce, f.Tag})
	}
	return v
}

func (v VectorManifest) manifest() Manifest {
	m := Manifest{Rseq: v.Rseq, Prev: v.Prev, Ssn: v.Ssn, Wg: v.Wg, HwSsn: v.HwSsn, HwLane: v.HwLane, HwCounter: v.HwCounter, Hw0: v.Hw0, Cur: v.Cur, Hrev: v.Hrev, Dirty: v.Dirty}
	for _, f := range v.Files {
		m.Files = append(m.Files, ManifestFile{f.Salt, f.Kind, f.BirthSsn, f.BirthLane, f.BirthCounter, f.Path, f.Pages, f.TableRoot, f.WAL, f.WALSalt1, f.WALSalt2, f.Frames, f.FrameChain, f.Nonce, f.Tag})
	}
	return m
}

// VectorStateFile is store.bpstate as rule vectors write it.
type VectorStateFile struct {
	Br      hexBytes `json:"br"`
	Cur     hexBytes `json:"cur"`
	Next    hexBytes `json:"next"`
	Root    hexBytes `json:"root"`
	Rseq    uint64   `json:"rseq"`
	Hrev    uint64   `json:"hrev"`
	Dirty   bool     `json:"dirty"`
	OpKind  byte     `json:"op_kind"`
	Op      hexBytes `json:"op"`
	OpBytes hexBytes `json:"op_bytes"`
}

// VectorPassport is the passport's open part as rule vectors write it.
type VectorPassport struct {
	Format    uint32   `json:"format"`
	MinReader uint32   `json:"min_reader"`
	Br        hexBytes `json:"br"`
	KeyID     hexBytes `json:"key_id"`
	Gen       uint32   `json:"gen"`
	W         hexBytes `json:"w"`
}

type vRootEntry struct {
	Rseq uint64   `json:"rseq"`
	Root hexBytes `json:"root"`
}

func okOrError(err error) any {
	return map[string]any{"ok": err == nil}
}

func runStoreRule(rule string, raw json.RawMessage) (any, error) {
	switch rule {
	case "manifest":
		var in struct {
			Manifest VectorManifest `json:"manifest"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		data, err := EncodeManifest(in.Manifest.manifest())
		if err != nil {
			return errorOut{true}, nil
		}
		decoded, err := DecodeManifest(data)
		if err != nil {
			return nil, fmt.Errorf("an encoded manifest does not decode: %w", err)
		}
		if again, _ := EncodeManifest(decoded); hex.EncodeToString(again) != hex.EncodeToString(data) {
			return nil, errors.New("a manifest does not survive decoding")
		}
		return map[string]any{"bytes": hexBytes(data)}, nil
	case "newer":
		var in struct {
			Ssn   uint32   `json:"ssn"`
			Hw    hexBytes `json:"hw"`
			Hw0   uint64   `json:"hw0"`
			Nonce hexBytes `json:"nonce"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		newer, err := NewerThanCut(in.Ssn, in.Hw, in.Hw0, in.Nonce)
		if err != nil {
			return nil, err
		}
		return map[string]any{"newer": newer}, nil
	case "manifest_decode", "state_file_decode":
		var in struct {
			Bytes hexBytes `json:"bytes"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if rule == "manifest_decode" {
			_, err := DecodeManifest(in.Bytes)
			return okOrError(err), nil
		}
		_, err := DecodeStateFile(in.Bytes)
		return okOrError(err), nil
	case "passport":
		var in struct {
			Key      hexBytes       `json:"key"`
			Ssn      uint32         `json:"ssn"`
			Lane     uint16         `json:"lane"`
			Counter  uint64         `json:"counter"`
			Passport VectorPassport `json:"passport"`
			Pending  []vRootEntry   `json:"pending"`
			Manifest hexBytes       `json:"manifest"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		q := in.Passport
		p := Passport{q.Format, q.MinReader, q.Br, q.KeyID, q.Gen, q.W}
		var pending []RootEntry
		for _, e := range in.Pending {
			pending = append(pending, RootEntry{e.Rseq, e.Root})
		}
		nonce, err := SessionNonce(in.Ssn, in.Lane, in.Counter)
		if err != nil {
			return errorOut{true}, nil
		}
		data, err := SealPassport(in.Key, p, nonce, pending, in.Manifest)
		if err != nil {
			return errorOut{true}, nil
		}
		if _, gotPending, gotManifest, err := OpenPassport(in.Key, data); err != nil || len(gotPending) != len(pending) || hex.EncodeToString(gotManifest) != hex.EncodeToString(in.Manifest) {
			return nil, errors.New("a passport does not open to what it sealed")
		}
		return map[string]any{"bytes": hexBytes(data), "open_part": hexBytes(data[:passportOpenSize])}, nil
	case "state_file":
		var in struct {
			State VectorStateFile `json:"state"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		s := in.State
		data, err := EncodeStateFile(StateFile{s.Br, s.Cur, s.Next, s.Root, s.Rseq, s.Hrev, s.Dirty, s.OpKind, s.Op, s.OpBytes})
		if err != nil {
			return errorOut{true}, nil
		}
		if _, err := DecodeStateFile(data); err != nil {
			return nil, fmt.Errorf("an encoded state file does not decode: %w", err)
		}
		return map[string]any{"bytes": hexBytes(data)}, nil
	case "ph_records":
		var in struct {
			Plain hexBytes `json:"plain"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		_, err := DecodePHRecords(in.Plain)
		return okOrError(err), nil
	case "source":
		var in struct {
			Record vRecord  `json:"record"`
			Key    string   `json:"key"`
			Device string   `json:"device"`
			Lk     bool     `json:"lk"`
			Dp     hexBytes `json:"dp"`
			Now    int64    `json:"now"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return map[string]any{"code": DecideSource(in.Record.record(), in.Key, in.Device, in.Lk, in.Dp, time.Unix(in.Now, 0).UTC())}, nil
	}
	return nil, fmt.Errorf("no rule %q", rule)
}
