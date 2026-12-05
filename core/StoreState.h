// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The store's state files: store.bpstate, the passport store.bppass and the manifest it carries, and
 * the data key from the ticket's server half and the person's half. Encoders are strict:
 * what one would not write the decoder refuses. The bytes are pinned by tests/vectors/v1.json.
 *
 * Part of the layer's core: no WebKit type.
 */
#pragma once
#include "SealCrypto.h"

namespace BP::Seal {

constexpr size_t tokenBytes = 16;
constexpr size_t rootBytes = 32;
constexpr size_t passportOpenBytes = 116;
// store.bpstate's operation kinds.
constexpr uint8_t stateNoOperation = 0;
constexpr uint8_t stateBirth = 1;

// Empty fixed fields are written as zeros and read back as zeros.
struct StateFile {
    Bytes branch;
    Bytes cur;
    Bytes next;
    Bytes root;
    uint64_t rseq { 0 };
    uint64_t hrev { 0 };
    bool dirty { false };
    uint8_t operation { stateNoOperation };
    Bytes op;
    Bytes operationBytes;
};
std::optional<Bytes> encodeStateFile(const StateFile&);
std::optional<StateFile> decodeStateFile(ByteSpan);

struct ManifestFile {
    Bytes salt;
    FileKind kind { FileKind::Database };
    SessionNonceFields birth;
    std::string path;
    // A database.
    uint64_t pages { 0 };
    Bytes tableRoot;
    bool wal { false };
    uint32_t walSalt1 { 0 };
    uint32_t walSalt2 { 0 };
    uint64_t frames { 0 };
    Bytes frameChain;
    // A file encrypted once.
    Bytes nonce;
    Bytes tag;
};
struct Manifest {
    uint64_t rseq { 0 };
    Bytes prev;
    uint32_t ssn { 0 };
    uint32_t wg { 0 };
    SessionNonceFields hw;
    uint64_t hw0 { 0 };
    Bytes cur;
    uint64_t hrev { 0 };
    bool dirty { false };
    std::vector<ManifestFile> files;
};
// The records go in salt order whatever order `files` has; two of one salt or a path the manifest may not name is an error.
std::optional<Bytes> encodeManifest(const Manifest&);
std::optional<Manifest> decodeManifest(ByteSpan);

// Whether a write that took the session nonce `nonce` came after the cut of a manifest of session `ssn` with thresholds
// `hw` and `hw0`: a network-process nonce (lane 1 and up) above `hw` as 12 unsigned bytes; a lane-0 nonce
// whose (ssn, counter) is above (`ssn`, `hw0`). Lane 0's counters of two sessions are never compared. nullopt for a
// nonce or `hw` of another size.
std::optional<bool> newerThanCut(uint32_t ssn, ByteSpan hw, uint64_t hw0, ByteSpan nonce);

struct PassportOpen {
    uint32_t format { 1 };
    uint32_t minReader { 1 };
    Bytes branch;
    Bytes keyID;
    uint32_t generation { 0 };
    Bytes wrap;
};
struct PendingRoot {
    uint64_t rseq { 0 };
    Bytes root;
};
struct Passport {
    PassportOpen open;
    std::vector<PendingRoot> pending;
    Bytes manifest;
};
// The whole file: its open part, then nonce ‖ ciphertext ‖ tag under the manifest key, AAD SHA-256 of bytes 0–115.
std::optional<Bytes> sealPassport(ByteSpan encryptionKey, const PassportOpen&, ByteSpan nonce, std::span<const PendingRoot>, ByteSpan manifest);
std::optional<Passport> openPassport(ByteSpan encryptionKey, ByteSpan file);

enum class DataKeyResult : int {
    Opened = 0,
    ServerKeyFieldInvalid = 1,
    PersonHalfInvalid = 2,
    PersonHalfWrong = 3,
    NoWrap = 4,
};
// D from the ticket's sk and the person's half ph: S and W from sk, P_k for (key_id, gen) from ph,
// K = HKDF(S ‖ P_k), D = W opened with K. `skShared` and `phShared` are the X coordinates of the agreement of the
// process's key with each sender's one-time key. S, P_k and K never leave this function and are wiped before it
// returns; `wrap` is W as sk carried it, empty for an unborn store.
DataKeyResult openDataKey(ByteSpan skShared, ByteSpan phShared, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField, ByteSpan personHalfTransfer, ByteSpan keyID, uint32_t generation, ByteSpan branch, Bytes& dataKey, Bytes& wrap);

// The birth of a store whose record is unborn: sk carries S and no W, ph P_k. With `keptWrap`, a birth
// store.bpstate kept and the server did not answer, under `branch`, D is that wrap opened: the key of the earlier birth.
// Otherwise, or when the kept wrap does not open (a reset gave the record a new S), D and `branch` are new and `born` is
// true. `wrapped` is W of D under `branch`. An sk that carries a W is refused as ServerKeyFieldInvalid: that store opens
// with its own wrap. S, P_k and K never leave this function.
DataKeyResult birthDataKey(ByteSpan skShared, ByteSpan phShared, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField, ByteSpan personHalfTransfer, ByteSpan keyID, uint32_t generation, ByteSpan keptWrap, Bytes& branch, Bytes& dataKey, Bytes& wrapped, bool& born);

// Overwrites the bytes with zeros in a way the compiler keeps.
void wipe(Bytes&);

} // namespace BP::Seal
