// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// VectorsFormat names the vectors file's layout.
const VectorsFormat = "bp-seal-vectors/v1"

// ErrOutsidePackage marks a vector this package does not compute: AES-XTS is not in the standard library, so the
// generator and the other languages check those.
var ErrOutsidePackage = errors.New("computed outside sealproto")

// VectorFile is the one file every language's tests read. Crypto vectors are strings only (hex bytes, decimal numbers,
// ASCII text), so the C++ test reads them with the smallest parser; rule vectors are JSON objects for Go and Node.
type VectorFile struct {
	Format string         `json:"format"`
	Note   string         `json:"note"`
	Crypto []CryptoVector `json:"crypto"`
	Rules  []RuleVector   `json:"rules"`
}

// CryptoVector is inputs and the bytes they must give.
type CryptoVector struct {
	Name string            `json:"name"`
	Kind string            `json:"kind"`
	In   map[string]string `json:"in"`
	Out  map[string]string `json:"out"`
}

// RuleVector is a rule's input and the decision it must give.
type RuleVector struct {
	Name string          `json:"name"`
	Rule string          `json:"rule"`
	In   json.RawMessage `json:"in"`
	Out  json.RawMessage `json:"out"`
}

// Pattern is a vector's long plaintext: byte i is i mod 256.
func Pattern(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i)
	}
	return out
}

type inputs map[string]string

func (in inputs) bytes(name string) []byte {
	raw, err := hex.DecodeString(in[name])
	if err != nil {
		panic(fmt.Errorf("vector input %s is not hex", name))
	}
	return raw
}

func (in inputs) uint(name string) uint64 {
	n, err := strconv.ParseUint(in[name], 10, 64)
	if err != nil {
		panic(fmt.Errorf("vector input %s is not a number", name))
	}
	return n
}

func hexOut(pairs ...any) map[string]string {
	out := map[string]string{}
	for i := 0; i < len(pairs); i += 2 {
		out[pairs[i].(string)] = hex.EncodeToString(pairs[i+1].([]byte))
	}
	return out
}

// RunCrypto computes a crypto vector's outputs from its inputs.
func RunCrypto(kind string, raw map[string]string) (out map[string]string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	in := inputs(raw)
	one := func(name string, value []byte, err error) (map[string]string, error) {
		if err != nil {
			return nil, err
		}
		return hexOut(name, value), nil
	}
	switch kind {
	case "key_check":
		v, err := KeyCheck(in.bytes("p"))
		return one("check", v, err)
	case "person_half":
		v, err := PersonHalf(in.bytes("p"), in.bytes("key_id"), uint32(in.uint("gen")))
		return one("pk", v, err)
	case "wrap_key":
		v, err := WrapKey(in.bytes("s"), in.bytes("pk"), in.bytes("key_id"), uint32(in.uint("gen")))
		return one("k", v, err)
	case "transfer_wrap_key":
		v, err := TransferWrapKey(in.bytes("st"), in.bytes("t"), in.bytes("token_hash"))
		return one("kt", v, err)
	case "store_key":
		storeKind, err := StoreKindNamed(in["kind"])
		if err != nil {
			return nil, err
		}
		v, err := StoreKey(in.bytes("d"), in.bytes("br"), storeKind)
		return one("key", v, err)
	case "file_key":
		v, err := FileKey(in.bytes("kind_key"), in.bytes("salt"))
		return one("key", v, err)
	case "card_key":
		v, err := CardKey(in.bytes("pk"))
		return one("key", v, err)
	case "sync_manifest_key":
		v, err := SyncManifestKey(in.bytes("pk"))
		return one("key", v, err)
	case "proxy_fp_salt":
		v, err := ProxyFingerprintSalt(in.bytes("p"))
		return one("salt", v, err)
	case "session_nonce":
		nonce, err := SessionNonce(uint32(in.uint("ssn")), uint16(in.uint("lane")), in.uint("counter"))
		if err != nil {
			return map[string]string{"nonce": "invalid"}, nil
		}
		return hexOut("nonce", nonce), nil
	case "chunk_nonce":
		return hexOut("nonce", ChunkNonce(in.uint("chunk"))), nil
	case "wrap":
		gen := uint32(in.uint("gen"))
		aad, err := WrapAAD(in.bytes("key_id"), gen, in.bytes("br"))
		if err != nil {
			return nil, err
		}
		w, err := Wrap(in.bytes("k"), in.bytes("d"), in.bytes("key_id"), gen, in.bytes("br"), in.bytes("nonce"))
		if err != nil {
			return nil, err
		}
		return hexOut("aad", aad, "w", w), nil
	case "sk":
		return runSK(in)
	case "att":
		return hexOut("att", Att(in.bytes("k_rel"), in["jws"])), nil
	case "db_page":
		nonce, err := SessionNonce(uint32(in.uint("ssn")), uint16(in.uint("lane")), in.uint("counter"))
		if err != nil {
			return nil, err
		}
		v, err := EncryptPage(in.bytes("file_key"), in.bytes("salt"), byte(in.uint("place")), in.uint("index"), nonce, Pattern(int(in.uint("plain_len"))))
		return one("page", v, err)
	case "app_key":
		v, err := AppKey(in.bytes("p"))
		return one("key", v, err)
	case "profile_app_key":
		v, err := ProfileAppKey(in.bytes("k_app"), in.bytes("pid"))
		return one("key", v, err)
	case "app_name_key":
		v, err := AppNameKey(in.bytes("k_prof"))
		return one("key", v, err)
	case "app_file_name":
		name, err := AppFileName(in.bytes("name_key"), in["site"])
		if err != nil {
			return nil, err
		}
		return map[string]string{"name": name}, nil
	case "blob_chunk", "header", "place", "place_check", "blob_file", "app_file", "tag_table_root", "wrap_transfer", "ph", "single", "blob_length", "passport_sealed", "request_hash", "wal_frame_chain":
		return runStoreCrypto(kind, in)
	case "manifest_root":
		v, err := ManifestRoot(in.bytes("key"), in.bytes("manifest"))
		return one("root", v, err)
	case "pair_commit":
		v, err := PairCommit(in.bytes("pub_new"), in.bytes("nonce_new"))
		return one("commit", v, err)
	case "pair_code":
		code, err := PairCode(in.bytes("pub_new"), in.bytes("pub_giver"), in.bytes("nonce_new"), in.bytes("nonce_giver"))
		if err != nil {
			return nil, err
		}
		return map[string]string{"code": code}, nil
	case "opfs_sector", "wal_header", "wal_frame_header", "opfs_length_cell":
		return nil, ErrOutsidePackage
	}
	return nil, fmt.Errorf("no crypto vector kind %q", kind)
}

func runSK(in inputs) (map[string]string, error) {
	kx, err := ecdh.P256().NewPrivateKey(in.bytes("kx_private"))
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.P256().NewPrivateKey(in.bytes("eph_private"))
	if err != nil {
		return nil, err
	}
	records := []SKRecord{{SKServerHalf, in.bytes("s")}, {SKWrap, in.bytes("w")}}
	plain, err := EncodeSKRecords(records)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(kx.PublicKey())
	if err != nil {
		return nil, err
	}
	key, err := SKKey(shared, in["ticket"], in.bytes("pid"))
	if err != nil {
		return nil, err
	}
	sk, err := SealSK(eph, kx.PublicKey().Bytes(), in["ticket"], in.bytes("pid"), records)
	if err != nil {
		return nil, err
	}
	opened, err := OpenSK(kx, in["ticket"], in.bytes("pid"), sk)
	if err != nil {
		return nil, err
	}
	if again, _ := EncodeSKRecords(opened); hex.EncodeToString(again) != hex.EncodeToString(plain) {
		return nil, errors.New("sk does not open to its records")
	}
	return hexOut("kx_public", kx.PublicKey().Bytes(), "eph_public", eph.PublicKey().Bytes(), "plain", plain, "key", key, "sk", sk), nil
}

type hexBytes []byte

func (h hexBytes) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(h)) }

func (h *hexBytes) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	raw, err := hex.DecodeString(text)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		raw = nil
	}
	*h = raw
	return nil
}

type vSession struct {
	Purpose   string   `json:"purpose"`
	Key       string   `json:"key"`
	Device    string   `json:"device"`
	ExpiresAt int64    `json:"expires_at"`
	Closed    bool     `json:"closed"`
	Activated bool     `json:"activated"`
	Wg        uint32   `json:"wg"`
	Pi        hexBytes `json:"pi"`
}

type vRestore struct {
	Br   hexBytes `json:"br"`
	Root hexBytes `json:"root"`
	Rseq uint64   `json:"rseq"`
}

type vRecord struct {
	State   string    `json:"state"`
	Br      hexBytes  `json:"br"`
	Tok     hexBytes  `json:"tok"`
	Root    hexBytes  `json:"root"`
	Rseq    uint64    `json:"rseq"`
	Clean   bool      `json:"clean"`
	Ssn     uint32    `json:"ssn"`
	Wg      uint32    `json:"wg"`
	W       hexBytes  `json:"w"`
	Restore *vRestore `json:"restore"`
	Session *vSession `json:"session"`
}

type vProofState struct {
	Br   hexBytes `json:"br"`
	Tok  hexBytes `json:"tok"`
	Next hexBytes `json:"next"`
	Root hexBytes `json:"root"`
	Rseq uint64   `json:"rseq"`
}

func (s vProofState) state() ProofState {
	return ProofState{Br: s.Br, Tok: s.Tok, Next: s.Next, Root: s.Root, Rseq: s.Rseq}
}

func fromRecord(r Record) vRecord {
	v := vRecord{State: r.State, Br: r.Br, Tok: r.Tok, Root: r.Root, Rseq: r.Rseq, Clean: r.Clean, Ssn: r.Ssn, Wg: r.Wg, W: r.W}
	if r.Restore != nil {
		v.Restore = &vRestore{Br: r.Restore.Br, Root: r.Restore.Root, Rseq: r.Restore.Rseq}
	}
	if s := r.Session; s != nil {
		v.Session = &vSession{s.Purpose, s.Key, s.Device, s.ExpiresAt.Unix(), s.Closed, s.Activated, s.Wg, s.Pi}
	}
	return v
}

func (v vRecord) record() Record {
	r := Record{State: v.State, Br: v.Br, Tok: v.Tok, Root: v.Root, Rseq: v.Rseq, Clean: v.Clean, Ssn: v.Ssn, Wg: v.Wg, W: v.W}
	if v.Restore != nil {
		r.Restore = &Restore{Br: v.Restore.Br, Root: v.Restore.Root, Rseq: v.Restore.Rseq}
	}
	if s := v.Session; s != nil {
		r.Session = &Session{s.Purpose, s.Key, s.Device, time.Unix(s.ExpiresAt, 0).UTC(), s.Closed, s.Activated, s.Wg, s.Pi}
	}
	return r
}

// VectorRecord is a record as rule vectors write it: bytes in hex, times in Unix seconds.
func VectorRecord(r Record) any { return fromRecord(r) }

// VectorProofState is a proof's st as rule vectors write it.
func VectorProofState(s ProofState) any { return vProofState{s.Br, s.Tok, s.Next, s.Root, s.Rseq} }

// VectorHex is bytes as rule vectors write them.
func VectorHex(b []byte) any { return hexBytes(b) }

type errorOut struct {
	Error bool `json:"error"`
}

// RunRule computes a rule vector's decision from its input.
func RunRule(rule string, raw json.RawMessage) (any, error) {
	switch rule {
	case "open":
		var in struct {
			Record  vRecord `json:"record"`
			Request struct {
				Pur    string      `json:"pur"`
				Key    string      `json:"key"`
				Device string      `json:"device"`
				Lk     bool        `json:"lk"`
				Pi     hexBytes    `json:"pi"`
				Dp     hexBytes    `json:"dp"`
				St     vProofState `json:"st"`
				Ssn    uint32      `json:"ssn"`
			} `json:"request"`
			Now int64 `json:"now"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		q := in.Request
		d := DecideOpen(in.Record.record(), OpenRequest{Pur: q.Pur, Key: q.Key, Device: q.Device, Lk: q.Lk, Pi: q.Pi, Dp: q.Dp, St: q.St.state(), Ssn: q.Ssn},
			time.Unix(in.Now, 0).UTC())
		out := map[string]any{"code": d.Code, "open_until": int64(0), "live_pi": hexBytes(d.LivePi), "reopen": d.Reopen, "closed_unclean": d.ClosedUnclean,
			"record": fromRecord(d.Record), "ticket": nil, "sk_server_half": d.SKServerHalf, "sk_wrap": d.SKWrap}
		if d.Code == CodeStillOpen {
			out["open_until"] = d.OpenUntil.Unix()
		}
		if d.Code == "" {
			out["ticket"] = d.Ticket
		}
		return out, nil
	case "commit":
		var in struct {
			Record  vRecord `json:"record"`
			Request struct {
				Act     string      `json:"act"`
				Key     string      `json:"key"`
				St      vProofState `json:"st"`
				W       hexBytes    `json:"w"`
				Unclean bool        `json:"unclean"`
			} `json:"request"`
			Now int64 `json:"now"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		q := in.Request
		d := DecideCommit(in.Record.record(), CommitRequest{q.Act, q.Key, q.St.state(), q.W, q.Unclean}, time.Unix(in.Now, 0).UTC())
		out := map[string]any{"code": d.Code, "record": fromRecord(d.Record), "ticket": nil, "wv": d.Wv, "activated": d.Activated}
		if d.Code == "" {
			out["ticket"] = d.Ticket
		}
		return out, nil
	case "reset":
		var in struct {
			Record vRecord `json:"record"`
			Now    int64   `json:"now"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		rec, closed := Reset(in.Record.record(), time.Unix(in.Now, 0).UTC())
		return map[string]any{"record": fromRecord(rec), "closed_unclean": closed}, nil
	case "restore":
		var in struct {
			Record vRecord  `json:"record"`
			Target vRestore `json:"target"`
			Now    int64    `json:"now"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		rec, code, closed := DecideRestore(in.Record.record(), Restore{in.Target.Br, in.Target.Root, in.Target.Rseq}, time.Unix(in.Now, 0).UTC())
		return map[string]any{"code": code, "record": fromRecord(rec), "closed_unclean": closed}, nil
	case "seals":
		var in struct {
			Releases []Release `json:"releases"`
			Rel      string    `json:"rel"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return map[string]any{"current": CurrentSeals(in.Releases), "status": SealStatus(in.Releases, in.Rel)}, nil
	case "op":
		var in struct {
			Stored *struct {
				Kind        string   `json:"kind"`
				RequestHash hexBytes `json:"request_hash"`
				CreatedAt   int64    `json:"created_at"`
			} `json:"stored"`
			Kind string   `json:"kind"`
			Body hexBytes `json:"body"`
			Now  int64    `json:"now"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		var stored *Op
		if in.Stored != nil {
			stored = &Op{in.Stored.Kind, in.Stored.RequestHash, time.Unix(in.Stored.CreatedAt, 0).UTC()}
		}
		hash := RequestHash(in.Kind, in.Body)
		return map[string]any{"request_hash": hexBytes(hash), "decision": DecideOp(stored, in.Kind, hash, time.Unix(in.Now, 0).UTC())}, nil
	case "rewrap_target", "rewrap_wrap":
		var in struct {
			RekeyBegun      bool     `json:"rekey_begun"`
			TransferPending bool     `json:"transfer_pending"`
			Answered        hexBytes `json:"answered"`
			W               hexBytes `json:"w"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		var target, code string
		if rule == "rewrap_target" {
			target, code = RewrapTarget(in.RekeyBegun, in.TransferPending)
		} else {
			target, code = RewrapWrap(in.RekeyBegun, in.TransferPending, in.Answered, in.W)
		}
		return map[string]any{"target": target, "code": code}, nil
	case "policy":
		var in struct {
			Pur string `json:"pur"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		policy, err := PolicyOf(in.Pur)
		if err != nil {
			return errorOut{true}, nil
		}
		return policy, nil
	case "proof_split":
		var in struct {
			Proof string `json:"proof"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		proof, err := SplitProof(in.Proof)
		if err != nil {
			return errorOut{true}, nil
		}
		return map[string]any{"jws": proof.JWS, "att": hexBytes(proof.Att), "sealed": proof.Sealed()}, nil
	case "proof_fields":
		var in struct {
			Claims string `json:"claims"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		f, err := ParseProofFields([]byte(in.Claims))
		if err != nil {
			return errorOut{true}, nil
		}
		return map[string]any{"rel": f.Rel, "kx": hexBytes(f.Kx), "pur": f.Pur, "op": hexBytes(f.Op), "lk": f.Lk, "pi": hexBytes(f.Pi), "dp": hexBytes(f.Dp),
			"st": vProofState{f.St.Br, f.St.Tok, f.St.Next, f.St.Root, f.St.Rseq}, "w": hexBytes(f.W), "up": f.Up, "upf": f.Upf, "uc": f.Uc}, nil
	case "ticket_check":
		var in struct {
			Fields      TicketFields `json:"fields"`
			KnownFormat int          `json:"known_format"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return map[string]any{"ok": CheckTicketFields(in.Fields, in.KnownFormat) == nil}, nil
	case "release_seal_wrap":
		// A rule vector rather than a crypto one: only the build script (Node) and the server (Go) wrap or open K_rel;
		// the sealed layer never sees a wrap.
		var in struct {
			RegPrivate hexBytes `json:"reg_private"`
			EphPrivate hexBytes `json:"eph_private"`
			Rel        string   `json:"rel"`
			KRel       hexBytes `json:"k_rel"`
			OpenAs     string   `json:"open_as"`
			Wrap       hexBytes `json:"wrap"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		reg, err := ecdh.P256().NewPrivateKey(in.RegPrivate)
		if err != nil {
			return nil, err
		}
		wrap := []byte(in.Wrap)
		if wrap == nil {
			eph, err := ecdh.P256().NewPrivateKey(in.EphPrivate)
			if err != nil {
				return nil, err
			}
			if wrap, err = WrapReleaseKey(eph, reg.PublicKey().Bytes(), in.Rel, in.KRel); err != nil {
				return nil, err
			}
		}
		out := map[string]any{"reg_public": hexBytes(reg.PublicKey().Bytes()), "wrap": hexBytes(wrap), "opens": false, "fingerprint": hexBytes(nil)}
		if kRel, err := UnwrapReleaseKey(reg, in.OpenAs, wrap); err == nil {
			out["opens"], out["fingerprint"] = true, hexBytes(ReleaseFingerprint(kRel))
		}
		return out, nil
	case "sk_records":
		var in struct {
			Plain hexBytes `json:"plain"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		records, err := DecodeSKRecords(in.Plain)
		if err != nil {
			return errorOut{true}, nil
		}
		list := []map[string]any{}
		for _, record := range records {
			list = append(list, map[string]any{"type": int(record.Type), "value": hexBytes(record.Value)})
		}
		return map[string]any{"records": list}, nil
	}
	return runStoreRule(rule, raw)
}

// CanonicalJSON is a value's JSON with object keys sorted, so two decisions compare byte for byte.
func CanonicalJSON(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var generic any
	if err := json.Unmarshal(data, &generic); err != nil {
		return nil, err
	}
	return json.Marshal(generic)
}
