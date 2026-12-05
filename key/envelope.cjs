// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// Free of the app's other modules, so it is published as it is: an error is a
// stable code with an English message, and the app gives the message in the
// interface's language where it shows it.
const crypto = require("node:crypto");
const { fingerprint, identityHash } = require("./address.cjs");
const { isLowOrderX25519Point, isSmallOrderEd25519Point } = require("./weak-keys.cjs");
const VERSION = 1;
const SUITE = 1;
const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const KID_BYTES = 8;
const SIGNATURE_BYTES = 64;
const MAX_RECIPIENTS = 64;
const MAX_TEXT_LENGTH = 256;
const WRAP_INFO = Buffer.from("wm-secure-transfer-wrap-v1");
const TRANSFERS_INFO = Buffer.from("wm-secure-transfer-transfers-v1");
const ENVELOPE_KEYS = ["v", "suite", "packageId", "createdAt", "sender", "recipients", "signature"];
// A package of sealed profiles adds the transfers block; one of other profiles has none, as before it existed.
const ENVELOPE_KEYS_WITH_TRANSFERS = [...ENVELOPE_KEYS, "transfers"];
const TRANSFERS_KEYS = ["nonce", "sealed"];
const TRANSFER_KEYS = ["index", "token", "secret"];
// The token the server gave and the transfer secret T are 32 bytes each.
const TRANSFER_BYTES = 32;
const MAX_TRANSFERS = 1000;
const SENDER_KEYS = ["encPublic", "sigPublic"];
const RECIPIENT_KEYS = ["kid", "ephemeral", "nonce", "wrapped"];

const sha256 = (data) => crypto.createHash("sha256").update(data).digest();
const kidOf = (encPublic) => sha256(encPublic).subarray(0, KID_BYTES).toString("hex");
const x25519Public = (raw) => crypto.createPublicKey({ key: { kty: "OKP", crv: "X25519", x: raw.toString("base64url") }, format: "jwk" });
const ed25519Public = (raw) => crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: raw.toString("base64url") }, format: "jwk" });
const rawPublicOf = (key) => Buffer.from(key.export({ format: "jwk" }).x, "base64url");

const fault = (code, message) => Object.assign(new Error(message), { code });
const invalid = () => fault("ENVELOPE_INVALID", "The package header is damaged");
const badArgument = (text) => fault("INVALID_ARGUMENT", text);

function wipe(...buffers) {
  for (const buffer of buffers) buffer.fill(0);
}

// The wrap key is bound to the file's fixed header through the HKDF salt, so an
// entry lifted into another file does not unwrap there.
function wrapKey(sharedSecret, fixedHeader) {
  return Buffer.from(crypto.hkdfSync("sha256", sharedSecret, sha256(fixedHeader), WRAP_INFO, KEY_BYTES));
}

// Both ends derive the wrap key here; OpenSSL refuses a degenerate public key
// (all-zero shared secret), so it throws on either side.
function deriveWrapKey(privateKey, publicKey, fixedHeader) {
  const shared = crypto.diffieHellman({ privateKey, publicKey });
  try {
    return wrapKey(shared, fixedHeader);
  } finally {
    wipe(shared);
  }
}

function wrapContentKey(contentKey, recipient, fixedHeader) {
  const ephemeral = crypto.generateKeyPairSync("x25519");
  let derived;
  try {
    derived = deriveWrapKey(ephemeral.privateKey, x25519Public(recipient.encPublic), fixedHeader);
  } catch {
    throw badArgument("A recipient key is not usable");
  }
  try {
    const nonce = crypto.randomBytes(NONCE_BYTES);
    const cipher = crypto.createCipheriv("aes-256-gcm", derived, nonce);
    const parts = [cipher.update(contentKey), cipher.final(), cipher.getAuthTag()];
    const wrapped = Buffer.concat(parts);
    wipe(parts[0]);
    return {
      kid: kidOf(recipient.encPublic),
      ephemeral: rawPublicOf(ephemeral.publicKey).toString("base64"),
      nonce: nonce.toString("base64"),
      wrapped: wrapped.toString("base64"),
    };
  } finally {
    wipe(derived);
  }
}

// The signed bytes are rebuilt from named fields in a fixed order, never from
// the received object, so the verifier and the signer cannot disagree on layout.
function canonicalObject({ packageId, createdAt, sender, recipients, transfers }) {
  return {
    v: VERSION,
    suite: SUITE,
    packageId,
    createdAt,
    sender: { encPublic: sender.encPublic, sigPublic: sender.sigPublic },
    recipients: recipients.map(({ kid, ephemeral, nonce, wrapped }) => ({ kid, ephemeral, nonce, wrapped })),
    ...(transfers ? { transfers: { nonce: transfers.nonce, sealed: transfers.sealed } } : {}),
  };
}

const signedBytes = (fixedHeader, unsigned) => Buffer.concat([fixedHeader, Buffer.from(JSON.stringify(canonicalObject(unsigned)))]);

// Each sealed profile's transfer token and its transfer secret T , for the recipient's Macs only: encrypted
// under a key derived from the package's content key and bound to the file's fixed header, so only a Mac that unwraps
// the content key reads them, and the signature covers them. The server knows the token but never T.
const transfersKey = (contentKey, fixedHeader) =>
  Buffer.from(crypto.hkdfSync("sha256", contentKey, sha256(fixedHeader), TRANSFERS_INFO, KEY_BYTES));
const transferBytes = (value) => {
  if (typeof value !== "string") return null;
  const bytes = Buffer.from(value, "base64url");
  return bytes.length === TRANSFER_BYTES && bytes.toString("base64url") === value ? bytes : null;
};
function validTransfers(list) {
  if (!Array.isArray(list) || list.length === 0 || list.length > MAX_TRANSFERS) return false;
  const indexes = new Set();
  for (const entry of list) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) return false;
    const names = Object.keys(entry);
    if (names.length !== TRANSFER_KEYS.length || !TRANSFER_KEYS.every((key) => names.includes(key))) return false;
    if (!Number.isSafeInteger(entry.index) || entry.index < 0 || indexes.has(entry.index)) return false;
    // A never-opened profile's transfer has no T: its store has no data key to hand over.
    if (!transferBytes(entry.token) || (entry.secret !== null && !transferBytes(entry.secret))) return false;
    indexes.add(entry.index);
  }
  return true;
}
function sealTransfers(transfers, contentKey, fixedHeader) {
  const key = transfersKey(contentKey, fixedHeader);
  try {
    const nonce = crypto.randomBytes(NONCE_BYTES);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
    const plain = Buffer.from(JSON.stringify(transfers.map(({ index, token, secret }) => ({ index, token, secret }))));
    const sealed = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
    wipe(plain);
    return { nonce: nonce.toString("base64"), sealed: sealed.toString("base64") };
  } finally {
    wipe(key);
  }
}
function openTransfers(block, contentKey, fixedHeader) {
  const key = transfersKey(contentKey, fixedHeader);
  let plain;
  try {
    const sealed = Buffer.from(block.sealed, "base64");
    if (sealed.length <= TAG_BYTES) throw invalid();
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(block.nonce, "base64"));
    decipher.setAuthTag(sealed.subarray(sealed.length - TAG_BYTES));
    plain = Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - TAG_BYTES)), decipher.final()]);
  } catch {
    throw invalid();
  } finally {
    wipe(key);
  }
  let list;
  try {
    list = JSON.parse(plain.toString("utf8"));
  } catch {
    throw invalid();
  } finally {
    wipe(plain);
  }
  if (!validTransfers(list)) throw invalid();
  return list;
}

function assertIdentity(identity) {
  const valid =
    identity &&
    identity.suite === SUITE &&
    Buffer.isBuffer(identity.encPublic) &&
    identity.encPublic.length === KEY_BYTES &&
    Buffer.isBuffer(identity.sigPublic) &&
    identity.sigPublic.length === KEY_BYTES;
  if (!valid) throw badArgument("An identity is not usable");
}

function assertSealArguments({ fixedHeader, recipients, sender, packageId, createdAt, transfers }) {
  if (!Buffer.isBuffer(fixedHeader) || fixedHeader.length === 0) throw badArgument("The fixed header is required");
  if (!Array.isArray(recipients) || recipients.length === 0 || recipients.length > MAX_RECIPIENTS)
    throw badArgument("The envelope needs from 1 to 64 recipients");
  recipients.forEach(assertIdentity);
  if (!sender || !sender.sigPrivate) throw badArgument("The sender device is required");
  assertIdentity(sender.identity);
  if (typeof packageId !== "string" || !packageId || packageId.length > MAX_TEXT_LENGTH) throw badArgument("The package id is not usable");
  if (typeof createdAt !== "string" || !createdAt || createdAt.length > MAX_TEXT_LENGTH) throw badArgument("The creation time is not usable");
  if (transfers !== undefined && !validTransfers(transfers)) throw badArgument("The transfers are not usable");
}

async function seal(args) {
  assertSealArguments(args);
  const { fixedHeader, recipients, sender, packageId, createdAt, transfers } = args;
  const kids = new Set(recipients.map(({ encPublic }) => kidOf(encPublic)));
  if (kids.size !== recipients.length) throw badArgument("A recipient is listed twice");

  const key = crypto.randomBytes(KEY_BYTES);
  try {
    const unsigned = {
      packageId,
      createdAt,
      sender: { encPublic: sender.identity.encPublic.toString("base64"), sigPublic: sender.identity.sigPublic.toString("base64") },
      recipients: recipients.map((recipient) => wrapContentKey(key, recipient, fixedHeader)),
      ...(transfers ? { transfers: sealTransfers(transfers, key, fixedHeader) } : {}),
    };
    const data = signedBytes(fixedHeader, unsigned);
    const signature = crypto.sign(null, data, sender.sigPrivate);
    // A sender whose private key does not match its public identity would
    // produce a file nobody can verify; stop here, not at the recipient.
    if (!crypto.verify(null, data, ed25519Public(sender.identity.sigPublic), signature))
      throw badArgument("The sender signing key does not match its identity");
    const envelope = Buffer.from(JSON.stringify({ ...canonicalObject(unsigned), signature: signature.toString("base64") }));
    return { key, envelope };
  } catch (error) {
    wipe(key);
    throw error;
  }
}

// Base64 that does not survive a decode and re-encode is a different string for
// the same bytes: refused, so the signed text has exactly one spelling.
function bytesOf(value, length) {
  if (typeof value !== "string") throw invalid();
  const bytes = Buffer.from(value, "base64");
  if (bytes.length !== length || bytes.toString("base64") !== value) throw invalid();
  return bytes;
}

function objectWithKeys(value, keys) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw invalid();
  const names = Object.keys(value);
  if (names.length !== keys.length || !keys.every((key) => names.includes(key))) throw invalid();
  return value;
}

function text(value) {
  if (typeof value !== "string" || !value || value.length > MAX_TEXT_LENGTH) throw invalid();
  return value;
}

function parseEnvelope(envelope) {
  if (!Buffer.isBuffer(envelope)) throw invalid();
  let body;
  try {
    body = JSON.parse(envelope.toString("utf8"));
  } catch {
    throw invalid();
  }
  const carries = !!body && typeof body === "object" && Object.hasOwn(body, "transfers");
  objectWithKeys(body, carries ? ENVELOPE_KEYS_WITH_TRANSFERS : ENVELOPE_KEYS);
  if (body.v !== VERSION || body.suite !== SUITE) throw invalid();
  const sender = objectWithKeys(body.sender, SENDER_KEYS);
  if (!Array.isArray(body.recipients) || body.recipients.length === 0 || body.recipients.length > MAX_RECIPIENTS) throw invalid();
  const recipients = body.recipients.map((entry) => {
    objectWithKeys(entry, RECIPIENT_KEYS);
    if (typeof entry.kid !== "string" || !/^[0-9a-f]{16}$/.test(entry.kid)) throw invalid();
    bytesOf(entry.ephemeral, KEY_BYTES);
    bytesOf(entry.nonce, NONCE_BYTES);
    bytesOf(entry.wrapped, KEY_BYTES + TAG_BYTES);
    return entry;
  });
  const senderKeys = { encPublic: bytesOf(sender.encPublic, KEY_BYTES), sigPublic: bytesOf(sender.sigPublic, KEY_BYTES) };
  // The sender's encPublic is never used to encrypt, only to name the sender,
  // so it must be a key a real device could have, not bytes ground to a name.
  if (isLowOrderX25519Point(senderKeys.encPublic)) throw invalid();
  let transfers;
  if (carries) {
    transfers = objectWithKeys(body.transfers, TRANSFERS_KEYS);
    bytesOf(transfers.nonce, NONCE_BYTES);
    if (typeof transfers.sealed !== "string" || Buffer.from(transfers.sealed, "base64").toString("base64") !== transfers.sealed) throw invalid();
  }
  return {
    unsigned: {
      packageId: text(body.packageId),
      createdAt: text(body.createdAt),
      sender: { encPublic: sender.encPublic, sigPublic: sender.sigPublic },
      recipients,
      ...(transfers ? { transfers } : {}),
    },
    senderKeys,
    signature: bytesOf(body.signature, SIGNATURE_BYTES),
  };
}

function signatureValid(fixedHeader, parsed) {
  // Small-order points make a "valid" signature that needs no private key.
  if (isSmallOrderEd25519Point(parsed.senderKeys.sigPublic) || isSmallOrderEd25519Point(parsed.signature.subarray(0, KEY_BYTES))) return false;
  let valid = false;
  try {
    valid = crypto.verify(null, signedBytes(fixedHeader, parsed.unsigned), ed25519Public(parsed.senderKeys.sigPublic), parsed.signature);
  } catch {
    valid = false;
  }
  return valid;
}

function unwrapContentKey(entry, device, fixedHeader) {
  let derived;
  try {
    derived = deriveWrapKey(device.encPrivate, x25519Public(Buffer.from(entry.ephemeral, "base64")), fixedHeader);
  } catch {
    throw invalid();
  }
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", derived, Buffer.from(entry.nonce, "base64"));
    const wrapped = Buffer.from(entry.wrapped, "base64");
    decipher.setAuthTag(wrapped.subarray(KEY_BYTES));
    const head = decipher.update(wrapped.subarray(0, KEY_BYTES));
    const tail = decipher.final();
    const key = Buffer.concat([head, tail]);
    wipe(head, tail);
    return key;
  } catch {
    throw invalid();
  } finally {
    wipe(derived);
  }
}

// Order is the contract: shape, then signature, then who it was for. Nothing
// from an envelope is used before its signature is checked, and an unsigned
// one never says whom it was addressed to.
async function open({ fixedHeader, envelope, device }) {
  if (!Buffer.isBuffer(fixedHeader) || fixedHeader.length === 0) throw badArgument("The fixed header is required");
  const parsed = parseEnvelope(envelope);
  if (!signatureValid(fixedHeader, parsed))
    throw fault("ENVELOPE_SIGNATURE_INVALID", "The sender's signature is not valid. The file may have been changed.");
  const kid = kidOf(device.identity.encPublic);
  const entry = parsed.unsigned.recipients.find((candidate) => candidate.kid === kid);
  if (!entry) throw fault("ENVELOPE_NOT_FOR_THIS_MAC", "This file was made for another Mac");
  const key = unwrapContentKey(entry, device, fixedHeader);
  let transfers = [];
  try {
    if (parsed.unsigned.transfers) transfers = openTransfers(parsed.unsigned.transfers, key, fixedHeader);
  } catch (error) {
    wipe(key);
    throw error;
  }
  const identity = { suite: SUITE, ...parsed.senderKeys };
  return {
    key,
    // `[{index, token, secret}]`: the package's sealed profiles by their place in it; none for other profiles.
    transfers,
    sender: {
      // `identityHash` is what trust compares; `fingerprint` is only shown.
      identityHash: identityHash(identity),
      fingerprint: fingerprint(identity),
      sigPublic: parsed.senderKeys.sigPublic,
    },
    packageId: parsed.unsigned.packageId,
    createdAt: parsed.unsigned.createdAt,
  };
}

module.exports = { seal, open };
