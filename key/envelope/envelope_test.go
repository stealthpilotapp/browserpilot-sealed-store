// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package envelope

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

var testHeader = append([]byte("ENVTEST1"), bytes.Repeat([]byte{0x5a}, 33)...)

func testTransfers() []Transfer {
	secret := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, TransferBytes))
	return []Transfer{
		{Index: 0, Token: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, TransferBytes)), Secret: &secret},
		{Index: 2, Token: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, TransferBytes))},
	}
}

func refusalCode(err error) string {
	var refusal *Error
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	return ""
}

func TestSealedOpensForEveryRecipientAndNoOneElse(t *testing.T) {
	devices := devicesOf(t, loadVectors(t))
	sender, recipient, stranger := devices["sender"], devices["recipient"], devices["stranger"]
	sealed, err := Seal(rand.Reader, SealInput{
		FixedHeader: testHeader,
		Recipients:  []Identity{recipient.Identity, stranger.Identity},
		Sender:      sender,
		PackageID:   "pkg",
		CreatedAt:   "now",
		Transfers:   testTransfers(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range []Device{recipient, stranger} {
		opened, err := Open(testHeader, sealed.Envelope, device)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(opened.Key, sealed.Key) || opened.PackageID != "pkg" || opened.CreatedAt != "now" {
			t.Fatalf("opened %+v", opened)
		}
		got, _ := json.Marshal(opened.Transfers)
		want, _ := json.Marshal(testTransfers())
		if !bytes.Equal(got, want) {
			t.Fatalf("transfers %s, want %s", got, want)
		}
		if opened.Sender.Fingerprint != Fingerprint(sender.Identity) || opened.Sender.IdentityHash != IdentityHash(sender.Identity) {
			t.Fatalf("sender %+v", opened.Sender)
		}
	}
	if _, err := Open(testHeader, sealed.Envelope, sender); refusalCode(err) != CodeNotForThisMac {
		t.Fatalf("the sender opened: %v", err)
	}
	for _, token := range testTransfers() {
		if bytes.Contains(sealed.Envelope, []byte(token.Token)) {
			t.Fatal("a token is in clear")
		}
	}
}

func TestEachSealDrawsAFreshKeyAndWrapping(t *testing.T) {
	devices := devicesOf(t, loadVectors(t))
	in := SealInput{FixedHeader: testHeader, Recipients: []Identity{devices["recipient"].Identity}, Sender: devices["sender"], PackageID: "p", CreatedAt: "c"}
	a, err := Seal(rand.Reader, in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Seal(rand.Reader, in)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Key, b.Key) || bytes.Equal(a.Envelope, b.Envelope) {
		t.Fatal("two seals are the same")
	}
}

func TestSealStopsWhenRandomnessRunsOut(t *testing.T) {
	devices := devicesOf(t, loadVectors(t))
	in := SealInput{FixedHeader: testHeader, Recipients: []Identity{devices["recipient"].Identity}, Sender: devices["sender"], PackageID: "p", CreatedAt: "c"}
	for _, size := range []int{0, KeyBytes, 2 * KeyBytes} {
		if _, err := Seal(bytes.NewReader(make([]byte, size)), in); err == nil || refusalCode(err) != "" {
			t.Fatalf("%d bytes: %v", size, err)
		}
	}
}

func TestOpenRefusesADeviceWithoutAnX25519Key(t *testing.T) {
	devices := devicesOf(t, loadVectors(t))
	recipient := devices["recipient"]
	sealed, err := Seal(rand.Reader, SealInput{FixedHeader: testHeader, Recipients: []Identity{recipient.Identity}, Sender: devices["sender"], PackageID: "p", CreatedAt: "c"})
	if err != nil {
		t.Fatal(err)
	}
	recipient.EncPrivate = nil
	if _, err := Open(testHeader, sealed.Envelope, recipient); refusalCode(err) != CodeInvalid {
		t.Fatalf("error = %v", err)
	}
	if _, err := Open(nil, sealed.Envelope, devices["recipient"]); refusalCode(err) != CodeInvalidArgument {
		t.Fatalf("no header: %v", err)
	}
}

func TestTransfersUpToTheLimitRoundTrip(t *testing.T) {
	devices := devicesOf(t, loadVectors(t))
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, TransferBytes))
	transfers := make([]Transfer, MaxTransfers)
	for at := range transfers {
		transfers[at] = Transfer{Index: int64(at), Token: token}
	}
	in := SealInput{FixedHeader: testHeader, Recipients: []Identity{devices["recipient"].Identity}, Sender: devices["sender"], PackageID: "p", CreatedAt: "c", Transfers: transfers}
	sealed, err := Seal(rand.Reader, in)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := Open(testHeader, sealed.Envelope, devices["recipient"])
	if err != nil || len(opened.Transfers) != MaxTransfers {
		t.Fatalf("%d transfers, %v", len(opened.Transfers), err)
	}
	in.Transfers = append(transfers, Transfer{Index: MaxTransfers, Token: token})
	if _, err := Seal(rand.Reader, in); refusalCode(err) != CodeInvalidArgument {
		t.Fatalf("over the limit: %v", err)
	}
}

// Each escape class of JSON.stringify, written out.
func TestQuotedTextIsJavaScriptsSpelling(t *testing.T) {
	for _, row := range []struct {
		units []uint16
		want  string
	}{
		{unitsOf(`a"b\c/d`), `"a\"b\\c/d"`},
		{unitsOf("\b\f\n\r\t"), `"\b\f\n\r\t"`},
		{unitsOf("\x00\x01\x1f\x7f"), "\"\\u0000\\u0001\\u001f\x7f\""},
		{unitsOf("<>&  "), "\"<>&  \""},
		{unitsOf("é中😀"), "\"é中😀\""},
		{[]uint16{0xd800}, `"\ud800"`},
		{[]uint16{0xdc00, 0xd83d}, `"\udc00\ud83d"`},
		{[]uint16{'x', 0xd83d, 0xde00, 0xdbff}, "\"x😀\\udbff\""},
	} {
		if got := string(appendQuoted(nil, row.units)); got != row.want {
			t.Errorf("%x: %s, want %s", row.units, got, row.want)
		}
	}
}

// Texts with every kind of escape and of the greatest length come back as they
// went in, for each recipient.
func TestSealedTextsOpenAsTheyWere(t *testing.T) {
	devices := devicesOf(t, loadVectors(t))
	for _, c := range []struct {
		name       string
		recipients []string
		packageID  string
		createdAt  string
	}{
		{"three recipients", []string{"recipient", "second", "third"}, "pkg-three", "2026-10-27T10:00:00.000Z"},
		{"escapes", []string{"recipient"}, "a\"b\\c/<>&\u2028\u2029\x00\x1f\x7f é中😀", "\b\f\n\r\t"},
		{"longest texts", []string{"recipient"}, strings.Repeat("😀", MaxTextLength/2), strings.Repeat("x", MaxTextLength)},
	} {
		recipients := make([]Identity, 0, len(c.recipients))
		for _, name := range c.recipients {
			recipients = append(recipients, devices[name].Identity)
		}
		sealed, err := Seal(rand.Reader, SealInput{FixedHeader: testHeader, Recipients: recipients, Sender: devices["sender"], PackageID: c.packageID, CreatedAt: c.createdAt})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, name := range c.recipients {
			opened, err := Open(testHeader, sealed.Envelope, devices[name])
			if err != nil || !bytes.Equal(opened.Key, sealed.Key) || opened.PackageID != c.packageID || opened.CreatedAt != c.createdAt {
				t.Fatalf("%s: %s opened %+v, %v", c.name, name, opened, err)
			}
		}
	}
}
