// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"unicode/utf8"
)

// Device is a Mac's key pairs. Seal reads Identity and SigPrivate of the
// sender; Open reads Identity and EncPrivate of the Mac opening.
type Device struct {
	Identity   Identity
	EncPrivate *ecdh.PrivateKey
	SigPrivate ed25519.PrivateKey
}

// Transfer is one sealed profile's transfer: its place in the package, the
// token the server gave and the secret the server never sees. A profile that
// was never opened has no secret (nil): its store has no data key to hand over.
// Token and Secret are unpadded base64url of 32 bytes.
type Transfer struct {
	Index  int64
	Token  string
	Secret *string
}

// SealInput is what Seal seals. Transfers nil means a package without sealed
// profiles; a non-nil empty list is refused, as an empty list is on the other
// side.
type SealInput struct {
	FixedHeader []byte
	Recipients  []Identity
	Sender      Device
	PackageID   string
	CreatedAt   string
	Transfers   []Transfer
}

// Sealed is a fresh content key and the envelope that carries it.
type Sealed struct {
	Key      []byte
	Envelope []byte
}

// Sender names who signed an opened envelope. IdentityHash is what trust
// compares; Fingerprint is only shown.
type Sender struct {
	IdentityHash string
	Fingerprint  string
	SigPublic    []byte
}

// Opened is what one recipient learns from an envelope. Transfers is empty, not
// nil, for a package without sealed profiles. A text field that held a lone
// surrogate reads U+FFFD in its place.
type Opened struct {
	Key       []byte
	Transfers []Transfer
	Sender    Sender
	PackageID string
	CreatedAt string
}

// Key material is overwritten where the other implementation wipes it. Go may
// have copied it elsewhere (the garbage collector, the crypto packages'
// internal state), so this narrows how long it stays in memory and promises
// nothing more.
func wipe(buffers ...[]byte) {
	for _, buffer := range buffers {
		clear(buffer)
	}
}

func kidOf(encPublic []byte) string {
	sum := sha256.Sum256(encPublic)
	return hex.EncodeToString(sum[:KidBytes])
}

func headerSalt(fixedHeader []byte) []byte {
	sum := sha256.Sum256(fixedHeader)
	return sum[:]
}

// The wrap key is bound to the file's fixed header through the HKDF salt, so an
// entry lifted into another file does not unwrap there. A low-order public key
// gives an all-zero shared secret, which ECDH refuses on either side.
func deriveWrapKey(private *ecdh.PrivateKey, public, fixedHeader []byte) ([]byte, error) {
	publicKey, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	shared, err := private.ECDH(publicKey)
	if err != nil {
		return nil, err
	}
	defer wipe(shared)
	return hkdf.Key(sha256.New, shared, headerSalt(fixedHeader), WrapInfo, KeyBytes)
}

// Each sealed profile's transfer is readable only by a Mac that unwraps the
// content key, and the signature covers it.
func transfersKey(contentKey, fixedHeader []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, contentKey, headerSalt(fixedHeader), TransfersInfo, KeyBytes)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func draw(random io.Reader, size int) ([]byte, error) {
	out := make([]byte, size)
	if _, err := io.ReadFull(random, out); err != nil {
		return nil, fmt.Errorf("envelope: reading randomness: %w", err)
	}
	return out, nil
}

var (
	standard = base64.StdEncoding.Strict()
	urlSafe  = base64.RawURLEncoding.Strict()
)

// Base64 that does not survive a decode and re-encode is a different string
// for the same bytes: refused, so the signed text has exactly one spelling.
func canonicalBytes(encoding *base64.Encoding, units []uint16) ([]byte, bool) {
	text, ok := asciiString(units)
	if !ok {
		return nil, false
	}
	decoded, err := encoding.DecodeString(text)
	if err != nil || encoding.EncodeToString(decoded) != text {
		return nil, false
	}
	return decoded, true
}

func transferBytesValid(text string) bool {
	decoded, ok := canonicalBytes(urlSafe, unitsOf(text))
	return ok && len(decoded) == TransferBytes
}

func usableIdentity(identity Identity) bool {
	return identity.Suite == Suite && len(identity.EncPublic) == KeyBytes && len(identity.SigPublic) == KeyBytes
}

func usableText(text string) bool {
	return utf8.ValidString(text) && text != "" && len(unitsOf(text)) <= MaxTextLength
}

func validTransfers(transfers []Transfer) bool {
	if len(transfers) == 0 || len(transfers) > MaxTransfers {
		return false
	}
	indexes := make(map[int64]bool, len(transfers))
	for _, transfer := range transfers {
		if transfer.Index < 0 || transfer.Index > maxSafeInteger || indexes[transfer.Index] {
			return false
		}
		if !transferBytesValid(transfer.Token) || (transfer.Secret != nil && !transferBytesValid(*transfer.Secret)) {
			return false
		}
		indexes[transfer.Index] = true
	}
	return true
}

func checkSealInput(in SealInput) error {
	if len(in.FixedHeader) == 0 {
		return badArgument(messageFixedHeader)
	}
	if len(in.Recipients) == 0 || len(in.Recipients) > MaxRecipients {
		return badArgument(messageRecipientCount)
	}
	for _, recipient := range in.Recipients {
		if !usableIdentity(recipient) {
			return badArgument(messageIdentity)
		}
	}
	if len(in.Sender.SigPrivate) != ed25519.PrivateKeySize {
		return badArgument(messageSenderDevice)
	}
	if !usableIdentity(in.Sender.Identity) {
		return badArgument(messageIdentity)
	}
	if !usableText(in.PackageID) {
		return badArgument(messagePackageID)
	}
	if !usableText(in.CreatedAt) {
		return badArgument(messageCreatedAt)
	}
	if in.Transfers != nil && !validTransfers(in.Transfers) {
		return badArgument(messageTransfers)
	}
	return nil
}

func encode(data []byte) []uint16 { return unitsOf(base64.StdEncoding.EncodeToString(data)) }

// Seal makes a fresh content key and an envelope that gives it to each
// recipient. Every random byte comes from random, in a fixed order (the content
// key, then per recipient the ephemeral X25519 private key and the nonce, then
// the transfers' nonce); production passes crypto/rand.Reader.
func Seal(random io.Reader, in SealInput) (Sealed, error) {
	if err := checkSealInput(in); err != nil {
		return Sealed{}, err
	}
	kids := make(map[string]bool, len(in.Recipients))
	for _, recipient := range in.Recipients {
		kids[kidOf(recipient.EncPublic)] = true
	}
	if len(kids) != len(in.Recipients) {
		return Sealed{}, badArgument(messageRecipientTwice)
	}
	key, err := draw(random, KeyBytes)
	if err != nil {
		return Sealed{}, err
	}
	envelope, err := sealKey(random, in, key)
	if err != nil {
		wipe(key)
		return Sealed{}, err
	}
	return Sealed{Key: key, Envelope: envelope}, nil
}

func sealKey(random io.Reader, in SealInput, key []byte) ([]byte, error) {
	unsigned := &unsignedEnvelope{
		packageID: unitsOf(in.PackageID),
		createdAt: unitsOf(in.CreatedAt),
		encPublic: encode(in.Sender.Identity.EncPublic),
		sigPublic: encode(in.Sender.Identity.SigPublic),
	}
	for _, recipient := range in.Recipients {
		entry, err := wrapContentKey(random, key, recipient, in.FixedHeader)
		if err != nil {
			return nil, err
		}
		unsigned.recipients = append(unsigned.recipients, entry)
	}
	if in.Transfers != nil {
		block, err := sealTransfers(random, in.Transfers, key, in.FixedHeader)
		if err != nil {
			return nil, err
		}
		unsigned.transfers = block
	}
	data := signedBytes(in.FixedHeader, unsigned)
	// The signing key is rebuilt from its seed: Go signs with the public half
	// stored beside the seed, and a stale one would sign a different message.
	signer := ed25519.NewKeyFromSeed(in.Sender.SigPrivate.Seed())
	signature := ed25519.Sign(signer, data)
	wipe(signer)
	// A sender whose private key does not match its public identity would
	// produce a file nobody can verify; stop here, not at the recipient.
	if !ed25519.Verify(in.Sender.Identity.SigPublic, data, signature) {
		return nil, badArgument(messageSenderMismatch)
	}
	return envelopeText(unsigned, base64.StdEncoding.EncodeToString(signature)), nil
}

func wrapContentKey(random io.Reader, contentKey []byte, recipient Identity, fixedHeader []byte) (wrappedEntry, error) {
	raw, err := draw(random, KeyBytes)
	if err != nil {
		return wrappedEntry{}, err
	}
	defer wipe(raw)
	ephemeral, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return wrappedEntry{}, err
	}
	derived, err := deriveWrapKey(ephemeral, recipient.EncPublic, fixedHeader)
	if err != nil {
		return wrappedEntry{}, badArgument(messageRecipientKey)
	}
	defer wipe(derived)
	nonce, err := draw(random, NonceBytes)
	if err != nil {
		return wrappedEntry{}, err
	}
	aead, err := newGCM(derived)
	if err != nil {
		return wrappedEntry{}, err
	}
	return wrappedEntry{
		kid:       unitsOf(kidOf(recipient.EncPublic)),
		ephemeral: encode(ephemeral.PublicKey().Bytes()),
		nonce:     encode(nonce),
		wrapped:   encode(aead.Seal(nil, nonce, contentKey, nil)),
	}, nil
}

func sealTransfers(random io.Reader, transfers []Transfer, contentKey, fixedHeader []byte) (*sealedBlock, error) {
	key, err := transfersKey(contentKey, fixedHeader)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	nonce, err := draw(random, NonceBytes)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	plain := transfersText(transfers)
	defer wipe(plain)
	return &sealedBlock{nonce: encode(nonce), sealed: encode(aead.Seal(nil, nonce, plain, nil))}, nil
}

// What parseEnvelope found: the signed fields as text and, for the fields that
// are bytes, the bytes.
type parsedEnvelope struct {
	unsigned  unsignedEnvelope
	entries   []parsedEntry
	encPublic []byte
	sigPublic []byte
	signature []byte
}

type parsedEntry struct {
	ephemeral, nonce, wrapped []byte
}

func hasExactly(value *jsonValue, names []string) bool {
	if value == nil || value.kind != jsonObject || len(value.members) != len(names) {
		return false
	}
	for _, name := range names {
		if _, ok := value.member(name); !ok {
			return false
		}
	}
	return true
}

func memberOf(value *jsonValue, name string) *jsonValue {
	member, _ := value.member(name)
	return member
}

func bytesOf(value *jsonValue, length int) ([]byte, bool) {
	if value == nil || value.kind != jsonString {
		return nil, false
	}
	decoded, ok := canonicalBytes(standard, value.text)
	return decoded, ok && len(decoded) == length
}

func textOf(value *jsonValue) ([]uint16, bool) {
	if value == nil || value.kind != jsonString || len(value.text) == 0 || len(value.text) > MaxTextLength {
		return nil, false
	}
	return value.text, true
}

func isOne(value *jsonValue) bool {
	return value != nil && value.kind == jsonNumber && value.number == 1
}

func validKid(value *jsonValue) bool {
	if value == nil || value.kind != jsonString || len(value.text) != 2*KidBytes {
		return false
	}
	for _, unit := range value.text {
		if !(unit >= '0' && unit <= '9' || unit >= 'a' && unit <= 'f') {
			return false
		}
	}
	return true
}

func parseEnvelope(data []byte) (*parsedEnvelope, error) {
	body, err := parseJSON(data)
	if err != nil {
		return nil, invalid()
	}
	_, carries := body.member(fieldTransfers)
	carries = carries && body.kind == jsonObject
	fields := envelopeFields
	if carries {
		fields = envelopeFieldsWithTransfers
	}
	if !hasExactly(body, fields) {
		return nil, invalid()
	}
	if !isOne(memberOf(body, fieldVersion)) || !isOne(memberOf(body, fieldSuite)) {
		return nil, invalid()
	}
	sender := memberOf(body, fieldSender)
	if !hasExactly(sender, senderFields) {
		return nil, invalid()
	}
	list := memberOf(body, fieldRecipients)
	if list.kind != jsonArray || len(list.items) == 0 || len(list.items) > MaxRecipients {
		return nil, invalid()
	}
	out := &parsedEnvelope{}
	for _, item := range list.items {
		if !hasExactly(item, recipientFields) || !validKid(memberOf(item, fieldKid)) {
			return nil, invalid()
		}
		ephemeral, okEphemeral := bytesOf(memberOf(item, fieldEphemeral), KeyBytes)
		nonce, okNonce := bytesOf(memberOf(item, fieldNonce), NonceBytes)
		wrapped, okWrapped := bytesOf(memberOf(item, fieldWrapped), KeyBytes+TagBytes)
		if !okEphemeral || !okNonce || !okWrapped {
			return nil, invalid()
		}
		out.entries = append(out.entries, parsedEntry{ephemeral: ephemeral, nonce: nonce, wrapped: wrapped})
		out.unsigned.recipients = append(out.unsigned.recipients, wrappedEntry{
			kid:       memberOf(item, fieldKid).text,
			ephemeral: memberOf(item, fieldEphemeral).text,
			nonce:     memberOf(item, fieldNonce).text,
			wrapped:   memberOf(item, fieldWrapped).text,
		})
	}
	var okEnc, okSig bool
	out.encPublic, okEnc = bytesOf(memberOf(sender, fieldEncPublic), KeyBytes)
	out.sigPublic, okSig = bytesOf(memberOf(sender, fieldSigPublic), KeyBytes)
	if !okEnc || !okSig {
		return nil, invalid()
	}
	// The sender's encPublic is never used to encrypt, only to name the sender,
	// so it must be a key a real device could have, not bytes ground to a name.
	if IsLowOrderX25519Point(out.encPublic) {
		return nil, invalid()
	}
	out.unsigned.encPublic = memberOf(sender, fieldEncPublic).text
	out.unsigned.sigPublic = memberOf(sender, fieldSigPublic).text
	if carries {
		block := memberOf(body, fieldTransfers)
		if !hasExactly(block, transfersFields) {
			return nil, invalid()
		}
		if _, ok := bytesOf(memberOf(block, fieldNonce), NonceBytes); !ok {
			return nil, invalid()
		}
		sealed := memberOf(block, fieldSealed)
		if sealed.kind != jsonString {
			return nil, invalid()
		}
		if _, ok := canonicalBytes(standard, sealed.text); !ok {
			return nil, invalid()
		}
		out.unsigned.transfers = &sealedBlock{nonce: memberOf(block, fieldNonce).text, sealed: sealed.text}
	}
	var okPackage, okCreated, okSignature bool
	out.unsigned.packageID, okPackage = textOf(memberOf(body, fieldPackageID))
	out.unsigned.createdAt, okCreated = textOf(memberOf(body, fieldCreatedAt))
	out.signature, okSignature = bytesOf(memberOf(body, fieldSignature), SignatureBytes)
	if !okPackage || !okCreated || !okSignature {
		return nil, invalid()
	}
	return out, nil
}

func signatureValid(fixedHeader []byte, parsed *parsedEnvelope) bool {
	if IsSmallOrderEd25519Point(parsed.sigPublic) || IsSmallOrderEd25519Point(parsed.signature[:KeyBytes]) {
		return false
	}
	return ed25519.Verify(parsed.sigPublic, signedBytes(fixedHeader, &parsed.unsigned), parsed.signature)
}

func unwrapContentKey(entry parsedEntry, device Device, fixedHeader []byte) ([]byte, error) {
	if device.EncPrivate == nil || device.EncPrivate.Curve() != ecdh.X25519() {
		return nil, invalid()
	}
	derived, err := deriveWrapKey(device.EncPrivate, entry.ephemeral, fixedHeader)
	if err != nil {
		return nil, invalid()
	}
	defer wipe(derived)
	aead, err := newGCM(derived)
	if err != nil {
		return nil, invalid()
	}
	key, err := aead.Open(nil, entry.nonce, entry.wrapped, nil)
	if err != nil {
		return nil, invalid()
	}
	return key, nil
}

func safeIndex(value *jsonValue) (int64, bool) {
	if value == nil || value.kind != jsonNumber {
		return 0, false
	}
	n := value.number
	if math.IsInf(n, 0) || math.IsNaN(n) || n != math.Trunc(n) || math.Abs(n) > maxSafeInteger || n < 0 {
		return 0, false
	}
	return int64(n), true
}

func transferText(value *jsonValue) (string, bool) {
	if value == nil || value.kind != jsonString {
		return "", false
	}
	decoded, ok := canonicalBytes(urlSafe, value.text)
	if !ok || len(decoded) != TransferBytes {
		return "", false
	}
	return stringOf(value.text), true
}

func transfersOf(list *jsonValue) ([]Transfer, bool) {
	if list.kind != jsonArray || len(list.items) == 0 || len(list.items) > MaxTransfers {
		return nil, false
	}
	indexes := make(map[int64]bool, len(list.items))
	out := make([]Transfer, 0, len(list.items))
	for _, item := range list.items {
		if !hasExactly(item, transferFields) {
			return nil, false
		}
		index, ok := safeIndex(memberOf(item, fieldIndex))
		if !ok || indexes[index] {
			return nil, false
		}
		token, ok := transferText(memberOf(item, fieldToken))
		if !ok {
			return nil, false
		}
		transfer := Transfer{Index: index, Token: token}
		if secret := memberOf(item, fieldSecret); secret.kind != jsonNull {
			text, ok := transferText(secret)
			if !ok {
				return nil, false
			}
			transfer.Secret = &text
		}
		indexes[index] = true
		out = append(out, transfer)
	}
	return out, true
}

func openTransfers(block *sealedBlock, contentKey, fixedHeader []byte) ([]Transfer, error) {
	key, err := transfersKey(contentKey, fixedHeader)
	if err != nil {
		return nil, invalid()
	}
	defer wipe(key)
	sealed, _ := canonicalBytes(standard, block.sealed)
	nonce, _ := canonicalBytes(standard, block.nonce)
	if len(sealed) <= TagBytes {
		return nil, invalid()
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, invalid()
	}
	plain, err := aead.Open(nil, nonce, sealed, nil)
	if err != nil {
		return nil, invalid()
	}
	defer wipe(plain)
	list, err := parseJSON(plain)
	if err != nil {
		return nil, invalid()
	}
	transfers, ok := transfersOf(list)
	if !ok {
		return nil, invalid()
	}
	return transfers, nil
}

// Open checks an envelope and gives this Mac the content key. Order is the
// contract: shape, then signature, then who it was for. Nothing from an
// envelope is used before its signature is checked, and an unsigned one never
// says whom it was addressed to.
func Open(fixedHeader, envelope []byte, device Device) (Opened, error) {
	if len(fixedHeader) == 0 {
		return Opened{}, badArgument(messageFixedHeader)
	}
	parsed, err := parseEnvelope(envelope)
	if err != nil {
		return Opened{}, err
	}
	if !signatureValid(fixedHeader, parsed) {
		return Opened{}, fault(CodeSignatureInvalid, messageSignature)
	}
	kid := kidOf(device.Identity.EncPublic)
	found := -1
	for at, entry := range parsed.unsigned.recipients {
		if text, ok := asciiString(entry.kid); ok && text == kid {
			found = at
			break
		}
	}
	if found < 0 {
		return Opened{}, fault(CodeNotForThisMac, messageNotForThisMac)
	}
	key, err := unwrapContentKey(parsed.entries[found], device, fixedHeader)
	if err != nil {
		return Opened{}, err
	}
	transfers := []Transfer{}
	if parsed.unsigned.transfers != nil {
		transfers, err = openTransfers(parsed.unsigned.transfers, key, fixedHeader)
		if err != nil {
			wipe(key)
			return Opened{}, err
		}
	}
	identity := Identity{Suite: Suite, EncPublic: parsed.encPublic, SigPublic: parsed.sigPublic}
	return Opened{
		Key:       key,
		Transfers: transfers,
		Sender: Sender{
			IdentityHash: IdentityHash(identity),
			Fingerprint:  Fingerprint(identity),
			SigPublic:    parsed.sigPublic,
		},
		PackageID: stringOf(parsed.unsigned.packageID),
		CreatedAt: stringOf(parsed.unsigned.createdAt),
	}, nil
}
