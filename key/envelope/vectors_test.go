// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package envelope

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

// Envelopes the format's first implementation, in JavaScript, sealed, and the
// verdicts it gave. They are frozen, so this package cannot drift from it.
// A row's "case" names the case of that implementation's own suite it proves.
const vectorsPath = "testdata/vectors.json"

const vectorsFormat = "envelope-vectors/v1"

type vectorFile struct {
	Format   string           `json:"format"`
	Devices  []vectorDevice   `json:"devices"`
	Open     []openVector     `json:"open"`
	Seal     []sealVector     `json:"seal"`
	Refusals []refusalVector  `json:"refusals"`
	Identity []identityVector `json:"identity"`
	Weak     []weakVector     `json:"weak"`
	UTF8     []utf8Vector     `json:"utf8"`
}

type sealInput struct {
	FixedHeader string           `json:"fixedHeader"`
	Recipients  []vectorIdentity `json:"recipients"`
	Sender      string           `json:"sender"`
	Signer      string           `json:"signer"`
	PackageID   string           `json:"packageId"`
	CreatedAt   string           `json:"createdAt"`
	Transfers   []vectorTransfer `json:"transfers"`
}

type vectorIdentity struct {
	Suite     int    `json:"suite"`
	EncPublic string `json:"encPublic"`
	SigPublic string `json:"sigPublic"`
}

type sealVector struct {
	Name   string    `json:"name"`
	Case   string    `json:"case"`
	Input  sealInput `json:"input"`
	Random string    `json:"random"`
	Want   struct {
		Key      string `json:"key"`
		Envelope string `json:"envelope"`
	} `json:"want"`
}

type refusalVector struct {
	Name  string    `json:"name"`
	Case  string    `json:"case"`
	Input sealInput `json:"input"`
	Want  struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"want"`
}

type identityVector struct {
	vectorIdentity
	IdentityHash string `json:"identityHash"`
	Fingerprint  string `json:"fingerprint"`
}

type weakVector struct {
	Check string `json:"check"`
	Input string `json:"input"`
	Want  bool   `json:"want"`
}

type utf8Vector struct {
	Input string `json:"input"`
	Units string `json:"units"`
}

type vectorDevice struct {
	Name       string `json:"name"`
	EncPrivate string `json:"encPrivate"`
	SigSeed    string `json:"sigSeed"`
	EncPublic  string `json:"encPublic"`
	SigPublic  string `json:"sigPublic"`
}

type openVector struct {
	Name        string     `json:"name"`
	Case        string     `json:"case"`
	FixedHeader string     `json:"fixedHeader"`
	Envelope    string     `json:"envelope"`
	Device      string     `json:"device"`
	Want        openResult `json:"want"`
	// The content key the envelope was sealed with, for a refusal that must
	// not show it.
	SealedKey string `json:"sealedKey"`
}

type openResult struct {
	Code      string           `json:"code"`
	Message   string           `json:"message"`
	Key       string           `json:"key"`
	Transfers []vectorTransfer `json:"transfers"`
	Sender    *vectorSender    `json:"sender"`
	PackageID string           `json:"packageId"`
	CreatedAt string           `json:"createdAt"`
}

type vectorTransfer struct {
	Index  int64   `json:"index"`
	Token  string  `json:"token"`
	Secret *string `json:"secret"`
}

type vectorSender struct {
	IdentityHash string `json:"identityHash"`
	Fingerprint  string `json:"fingerprint"`
	SigPublic    string `json:"sigPublic"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	data, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var file vectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if file.Format != vectorsFormat {
		t.Fatalf("format = %q", file.Format)
	}
	return file
}

func decode(t *testing.T, text string) []byte {
	t.Helper()
	out, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		t.Fatalf("base64 %q: %v", text, err)
	}
	return out
}

func devicesOf(t *testing.T, file vectorFile) map[string]Device {
	t.Helper()
	out := map[string]Device{}
	for _, row := range file.Devices {
		enc, err := ecdh.X25519().NewPrivateKey(decode(t, row.EncPrivate))
		if err != nil {
			t.Fatal(err)
		}
		device := Device{
			Identity:   Identity{Suite: Suite, EncPublic: decode(t, row.EncPublic), SigPublic: decode(t, row.SigPublic)},
			EncPrivate: enc,
			SigPrivate: ed25519.NewKeyFromSeed(decode(t, row.SigSeed)),
		}
		if !bytes.Equal(enc.PublicKey().Bytes(), device.Identity.EncPublic) || !bytes.Equal(device.SigPrivate.Public().(ed25519.PublicKey), device.Identity.SigPublic) {
			t.Fatalf("device %s: public keys differ from the private ones", row.Name)
		}
		out[row.Name] = device
	}
	return out
}

func checkOpened(t *testing.T, name string, opened Opened, err error, want openResult) {
	t.Helper()
	if want.Code != "" {
		var refusal *Error
		if !errors.As(err, &refusal) || refusal.Code != want.Code || refusal.Message != want.Message {
			t.Errorf("%s: error = %v, want %s (%s)", name, err, want.Code, want.Message)
		}
		return
	}
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	if got := base64.StdEncoding.EncodeToString(opened.Key); got != want.Key {
		t.Errorf("%s: key = %s, want %s", name, got, want.Key)
	}
	if got := base64.StdEncoding.EncodeToString([]byte(opened.PackageID)); got != want.PackageID {
		t.Errorf("%s: packageId = %s, want %s", name, got, want.PackageID)
	}
	if got := base64.StdEncoding.EncodeToString([]byte(opened.CreatedAt)); got != want.CreatedAt {
		t.Errorf("%s: createdAt = %s, want %s", name, got, want.CreatedAt)
	}
	if want.Sender == nil || opened.Sender.IdentityHash != want.Sender.IdentityHash || opened.Sender.Fingerprint != want.Sender.Fingerprint ||
		base64.StdEncoding.EncodeToString(opened.Sender.SigPublic) != want.Sender.SigPublic {
		t.Errorf("%s: sender = %+v, want %+v", name, opened.Sender, want.Sender)
	}
	gotTransfers, _ := json.Marshal(opened.Transfers)
	wantTransfers := make([]Transfer, 0, len(want.Transfers))
	for _, transfer := range want.Transfers {
		wantTransfers = append(wantTransfers, Transfer(transfer))
	}
	wantJSON, _ := json.Marshal(wantTransfers)
	if opened.Transfers == nil || !bytes.Equal(gotTransfers, wantJSON) {
		t.Errorf("%s: transfers = %s, want %s", name, gotTransfers, wantJSON)
	}
}

func TestOpenGivesTheJavaScriptVerdict(t *testing.T) {
	file := loadVectors(t)
	devices := devicesOf(t, file)
	if len(file.Open) == 0 {
		t.Fatal("no open vectors")
	}
	for _, row := range file.Open {
		device, ok := devices[row.Device]
		if !ok {
			t.Fatalf("%s: no device %q", row.Name, row.Device)
		}
		opened, err := Open(decode(t, row.FixedHeader), decode(t, row.Envelope), device)
		checkOpened(t, row.Name, opened, err, row.Want)
	}
}

func TestRefusalsCarryNoKeyMaterial(t *testing.T) {
	file := loadVectors(t)
	devices := devicesOf(t, file)
	checked := 0
	for _, row := range file.Open {
		if row.SealedKey == "" {
			continue
		}
		device := devices[row.Device]
		_, err := Open(decode(t, row.FixedHeader), decode(t, row.Envelope), device)
		if err == nil {
			t.Fatalf("%s: opened", row.Name)
		}
		key := decode(t, row.SealedKey)
		text := fmt.Sprintf("%v %+v %#v", err, err, err)
		for _, secret := range []string{hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key), base64.StdEncoding.EncodeToString(device.Identity.EncPublic)} {
			if strings.Contains(text, secret) {
				t.Errorf("%s: the error shows %s", row.Name, secret)
			}
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no vector names a sealed key")
	}
}

func identitiesOf(t *testing.T, rows []vectorIdentity) []Identity {
	t.Helper()
	out := make([]Identity, 0, len(rows))
	for _, row := range rows {
		out = append(out, Identity{Suite: row.Suite, EncPublic: decode(t, row.EncPublic), SigPublic: decode(t, row.SigPublic)})
	}
	return out
}

func sealInputOf(t *testing.T, devices map[string]Device, input sealInput) SealInput {
	t.Helper()
	sender := devices[input.Sender]
	if input.Signer != "" {
		sender.SigPrivate = devices[input.Signer].SigPrivate
	}
	out := SealInput{
		FixedHeader: decode(t, input.FixedHeader),
		Recipients:  identitiesOf(t, input.Recipients),
		Sender:      sender,
		PackageID:   input.PackageID,
		CreatedAt:   input.CreatedAt,
	}
	if input.Transfers != nil {
		out.Transfers = make([]Transfer, 0, len(input.Transfers))
		for _, transfer := range input.Transfers {
			out.Transfers = append(out.Transfers, Transfer(transfer))
		}
	}
	return out
}

// Fed the random bytes the first implementation drew, Seal writes the same
// envelope byte for byte: the canonical text, the wrapping and the order of the
// draws are the same.
func TestSealWritesTheJavaScriptBytes(t *testing.T) {
	file := loadVectors(t)
	devices := devicesOf(t, file)
	if len(file.Seal) == 0 {
		t.Fatal("no seal vectors")
	}
	for _, row := range file.Seal {
		random := bytes.NewReader(decode(t, row.Random))
		sealed, err := Seal(random, sealInputOf(t, devices, row.Input))
		if err != nil {
			t.Errorf("%s: %v", row.Name, err)
			continue
		}
		if random.Len() != 0 {
			t.Errorf("%s: %d random bytes left over", row.Name, random.Len())
		}
		if got := base64.StdEncoding.EncodeToString(sealed.Key); got != row.Want.Key {
			t.Errorf("%s: key = %s, want %s", row.Name, got, row.Want.Key)
		}
		if want := decode(t, row.Want.Envelope); !bytes.Equal(sealed.Envelope, want) {
			t.Errorf("%s: envelope\n got %s\nwant %s", row.Name, sealed.Envelope, want)
		}
	}
}

func TestSealRefusesWhatTheJavaScriptRefuses(t *testing.T) {
	file := loadVectors(t)
	devices := devicesOf(t, file)
	if len(file.Refusals) == 0 {
		t.Fatal("no refusal vectors")
	}
	for _, row := range file.Refusals {
		_, err := Seal(rand.Reader, sealInputOf(t, devices, row.Input))
		var refusal *Error
		if !errors.As(err, &refusal) || refusal.Code != row.Want.Code || refusal.Message != row.Want.Message {
			t.Errorf("%s: error = %v, want %s (%s)", row.Name, err, row.Want.Code, row.Want.Message)
		}
	}
}

func TestIdentityHashAndFingerprintMatch(t *testing.T) {
	file := loadVectors(t)
	if len(file.Identity) == 0 {
		t.Fatal("no identity vectors")
	}
	for _, row := range file.Identity {
		identity := identitiesOf(t, []vectorIdentity{row.vectorIdentity})[0]
		if got := IdentityHash(identity); got != row.IdentityHash {
			t.Errorf("identity hash of %+v = %s, want %s", row.vectorIdentity, got, row.IdentityHash)
		}
		if got := Fingerprint(identity); got != row.Fingerprint {
			t.Errorf("fingerprint of %+v = %s, want %s", row.vectorIdentity, got, row.Fingerprint)
		}
	}
}

func TestWeakKeyChecksMatch(t *testing.T) {
	file := loadVectors(t)
	checks := map[string]func([]byte) bool{
		"isSmallOrderEd25519Point": IsSmallOrderEd25519Point,
		"isEd25519Point":           IsEd25519Point,
		"isLowOrderX25519Point":    IsLowOrderX25519Point,
	}
	seen := map[string]int{}
	for _, row := range file.Weak {
		check, ok := checks[row.Check]
		if !ok {
			t.Fatalf("unknown check %q", row.Check)
		}
		input, err := hex.DecodeString(row.Input)
		if err != nil {
			t.Fatal(err)
		}
		if got := check(input); got != row.Want {
			t.Errorf("%s(%s) = %v, want %v", row.Check, row.Input, got, row.Want)
		}
		seen[row.Check]++
	}
	for name := range checks {
		if seen[name] == 0 {
			t.Errorf("no vector of %s", name)
		}
	}
}

func TestUTF8DecodingMatches(t *testing.T) {
	file := loadVectors(t)
	if len(file.UTF8) == 0 {
		t.Fatal("no UTF-8 vectors")
	}
	for _, row := range file.UTF8 {
		input, err := hex.DecodeString(row.Input)
		if err != nil {
			t.Fatal(err)
		}
		var got strings.Builder
		for _, unit := range decodeUTF8(input) {
			fmt.Fprintf(&got, "%04x", unit)
		}
		if got.String() != row.Units {
			t.Errorf("%s: units %s, want %s", row.Input, got.String(), row.Units)
		}
	}
}
