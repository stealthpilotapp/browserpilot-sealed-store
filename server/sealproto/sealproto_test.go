// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package sealproto

import (
	"bytes"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

const vectorsPath = "testdata/v1.json"

func loadVectors(t *testing.T) VectorFile {
	t.Helper()
	data, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var file VectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if file.Format != VectorsFormat {
		t.Fatalf("format = %q", file.Format)
	}
	return file
}

func TestCryptoVectors(t *testing.T) {
	for _, v := range loadVectors(t).Crypto {
		got, err := RunCrypto(v.Kind, v.In)
		if errors.Is(err, ErrOutsidePackage) {
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		for name, want := range v.Out {
			if got[name] != want {
				t.Errorf("%s: %s = %s, want %s", v.Name, name, got[name], want)
			}
		}
	}
}

func TestRuleVectors(t *testing.T) {
	for _, v := range loadVectors(t).Rules {
		got, err := RunRule(v.Rule, v.In)
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		gotJSON, err := CanonicalJSON(got)
		if err != nil {
			t.Fatal(err)
		}
		wantJSON, err := CanonicalJSON(v.Out)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Errorf("%s:\n got %s\nwant %s", v.Name, gotJSON, wantJSON)
		}
	}
}

func key(start byte) []byte {
	out := make([]byte, KeyBytes)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func TestWrapNeedsBothHalves(t *testing.T) {
	keyID, br := key(0xa0)[:IDBytes], key(0xb0)[:BranchBytes]
	pk, err := PersonHalf(key(0), keyID, 1)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := WrapKey(key(0x20), pk, keyID, 1)
	w, err := NewWrap(k, key(0x40), keyID, 1, br)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := Unwrap(k, w, keyID, 1, br); err != nil || !bytes.Equal(d, key(0x40)) {
		t.Fatalf("unwrap = %x, %v", d, err)
	}
	wrongPerson, _ := PersonHalf(key(1), keyID, 1)
	wrongK, _ := WrapKey(key(0x20), wrongPerson, keyID, 1)
	if _, err := Unwrap(wrongK, w, keyID, 1, br); err == nil {
		t.Fatal("a wrong person half opened W")
	}
	if _, err := Unwrap(k, w, keyID, 2, br); err == nil {
		t.Fatal("W opened under another generation")
	}
}

func TestSKIsBoundToItsTicket(t *testing.T) {
	kx, _ := ecdh.P256().NewPrivateKey(key(1))
	eph, _ := ecdh.P256().NewPrivateKey(key(0x21))
	pid := key(0xf0)[:IDBytes]
	sk, err := SealSK(eph, kx.PublicKey().Bytes(), "a.b.c", pid, []SKRecord{{SKServerHalf, key(0x20)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSK(kx, "a.b.d", pid, sk); err == nil {
		t.Fatal("sk opened with another ticket")
	}
	otherPid := key(0xe0)[:IDBytes]
	if _, err := OpenSK(kx, "a.b.c", otherPid, sk); err == nil {
		t.Fatal("sk opened for another profile")
	}
	records, err := OpenSK(kx, "a.b.c", pid, sk)
	if err != nil || len(records) != 1 || !bytes.Equal(records[0].Value, key(0x20)) {
		t.Fatalf("records = %v, %v", records, err)
	}
}

func TestSealCoversTheWholeJWS(t *testing.T) {
	kRel := key(0x70)
	proof, err := SplitProof("h.c.s~" + b64(Att(kRel, "h.c.s")))
	if err != nil || !VerifyAtt(kRel, proof) {
		t.Fatalf("seal does not verify: %v", err)
	}
	if VerifyAtt(kRel, SealedProof{JWS: "h.c.t", Att: proof.Att}) {
		t.Fatal("the seal verified another signature")
	}
	unsealed, err := SplitProof("h.c.s")
	if err != nil || unsealed.Sealed() || VerifyAtt(kRel, unsealed) {
		t.Fatal("a proof without a seal is not a development proof")
	}
}

func TestPageAndChunkRefuseTampering(t *testing.T) {
	fileKey, salt := key(0x40), key(0xd0)[:SaltBytes]
	nonce, err := SessionNonce(7, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	page, err := EncryptPage(fileKey, salt, PlaceMain, 3, nonce, Pattern(PagePlainBytes))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := DecryptPage(fileKey, salt, PlaceMain, 3, page); err != nil || !bytes.Equal(plain, Pattern(PagePlainBytes)) {
		t.Fatalf("page does not open: %v", err)
	}
	if _, err := DecryptPage(fileKey, salt, PlaceMain, 4, page); err == nil {
		t.Fatal("a page opened at another index")
	}
	if _, err := DecryptPage(fileKey, salt, PlaceWAL, 3, page); err == nil {
		t.Fatal("a main-file page opened in the WAL")
	}
	chunk, err := SealChunk(fileKey, salt, 1, true, Pattern(10))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenChunk(fileKey, salt, 2, true, chunk); err == nil {
		t.Fatal("a chunk opened at another place")
	}
	if _, err := SealChunk(fileKey, salt, 0, false, Pattern(10)); err == nil {
		t.Fatal("a short chunk that is not last was sealed")
	}
	if _, err := SealChunk(fileKey, salt, 1, true, nil); err == nil {
		t.Fatal("an empty last chunk after chunk 0 was sealed")
	}
}

func TestHeaderRefusesWhatItDoesNotWrite(t *testing.T) {
	macKey := key(0x30)
	h := Header{Kind: KindOPFS, Salt: key(0xd0)[:SaltBytes], Br: key(0xb0)[:BranchBytes], BirthSsn: 7, BirthCounter: 1, LengthCell: key(0x60)[:16]}
	raw, err := BuildHeader(macKey, h)
	if err != nil {
		t.Fatal(err)
	}
	moved := bytes.Clone(raw)
	moved[70] ^= 1
	if _, err := ParseHeader(macKey, moved); err != nil {
		t.Fatalf("a moved length cell broke the MAC: %v", err)
	}
	for _, at := range []int{0, 9, 20, 62, 100, 4070} {
		bad := bytes.Clone(raw)
		bad[at] ^= 1
		if _, err := ParseHeader(macKey, bad); err == nil {
			t.Fatalf("a header changed at %d was accepted", at)
		}
	}
	h.Kind, h.LengthCell = KindJar, nil
	jar, _ := BuildHeader(macKey, h)
	jar[70] = 1
	if _, err := ParseHeader(macKey, jar); err == nil {
		t.Fatal("a cookie snapshot with a length cell was accepted")
	}
}

func TestBlobLengthFromSize(t *testing.T) {
	for size, want := range map[uint64]int64{4096: -1, 4096 + 16: 0, 4096 + 116: 100, 4096 + 65552: 65536, 4096 + 65552 + 17: 65537, 4096 + 65552 + 15: -1} {
		got, err := BlobContentLength(size)
		if (want < 0) != (err != nil) || (err == nil && int64(got) != want) {
			t.Errorf("size %d: %d, %v; want %d", size, got, err, want)
		}
	}
}

func TestManifestDecodesOnlyWhatItEncodes(t *testing.T) {
	m := Manifest{Rseq: 1, Files: []ManifestFile{
		{Salt: key(0x90)[:16], Kind: KindJar, Path: "Cookies.bpjar", Nonce: key(1)[:12], Tag: key(2)[:16]},
		{Salt: key(0x10)[:16], Kind: KindDatabase, Path: "IndexedDB/a.sqlite3", TableRoot: key(3), WAL: true},
	}}
	data, err := EncodeManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeManifest(append(bytes.Clone(data), 0)); err == nil {
		t.Fatal("a manifest with a trailing byte decoded")
	}
	for _, path := range []string{"", "/a", "a//b", "a/./b", "../a"} {
		m.Files[0].Path = path
		if _, err := EncodeManifest(m); err == nil {
			t.Fatalf("path %q was accepted", path)
		}
	}
}

func TestRevokingTheNewestDoesNotBringBackTheThird(t *testing.T) {
	all := []Release{{Rel: "r1", Seq: 1}, {Rel: "r2", Seq: 2}, {Rel: "r3", Seq: 3, Revoked: true}}
	if got := CurrentSeals(all); len(got) != 1 || got[0] != "r2" {
		t.Fatalf("current = %v", got)
	}
	if got := SealStatus(all, "r1"); got != SealRetired {
		t.Fatalf("r1 = %s", got)
	}
}

func TestDevSealsNeverRetireReleasesAndHaveNoWindow(t *testing.T) {
	all := []Release{{Rel: "r1", Seq: 1}, {Rel: "r2", Seq: 2}}
	for i := 3; i <= 7; i++ {
		all = append(all, Release{Rel: "d" + string(rune('0'+i)), Seq: int64(i), Kind: KindDev})
	}
	for _, rel := range []string{"r1", "r2"} {
		if got := SealStatus(all, rel); got != SealCurrent {
			t.Fatalf("%s = %s after dev registrations", rel, got)
		}
	}
	for i := 3; i <= 7; i++ {
		if got := SealStatus(all, "d"+string(rune('0'+i))); got != SealCurrent {
			t.Fatalf("dev seal %d = %s", i, got)
		}
	}
	if got := len(CurrentSeals(all)); got != 7 {
		t.Fatalf("current seals = %d", got)
	}
}

func TestReleasesRetireByReleaseOrderOnly(t *testing.T) {
	all := []Release{{Rel: "r1", Seq: 1}, {Rel: "d2", Seq: 2, Kind: KindDev}, {Rel: "r2", Seq: 3}, {Rel: "r3", Seq: 4}}
	if got := SealStatus(all, "r1"); got != SealRetired {
		t.Fatalf("r1 = %s", got)
	}
	if got := SealStatus(all, "d2"); got != SealCurrent {
		t.Fatalf("d2 = %s", got)
	}
}

func TestRevokedDevSealIsRevokedNotRetired(t *testing.T) {
	all := []Release{{Rel: "d1", Seq: 1, Kind: KindDev, Revoked: true}, {Rel: "r1", Seq: 2}}
	if got := SealStatus(all, "d1"); got != SealRevoked {
		t.Fatalf("d1 = %s", got)
	}
	if got := SealStatus(all, "nope"); got != SealUnknown {
		t.Fatalf("nope = %s", got)
	}
}

func TestOpExpiresAfterThirtyDays(t *testing.T) {
	created := time.Unix(1_800_000_000, 0)
	stored := &Op{"mint", RequestHash("mint", nil), created}
	if got := DecideOp(stored, "mint", RequestHash("mint", []byte("x")), created.Add(OpTTL-time.Second)); got != OpMismatch {
		t.Fatalf("inside 30 days = %s", got)
	}
	if got := DecideOp(stored, "mint", RequestHash("mint", []byte("x")), created.Add(OpTTL)); got != OpFresh {
		t.Fatalf("after 30 days = %s", got)
	}
}
