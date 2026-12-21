// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The cut of a store's protected files: what this process wrote or opened of them, described at one
 * moment with the last nonce it gave before it, and the manifest the profile process composes from its own cut and the
 * network process's. A write of a protected file holds a ProtectedWrite from before its nonce until its bytes and their
 * description are in place, so a cut never sees a nonce whose write it does not describe. What changes a database's
 * files without a nonce (a truncation, a new WAL header, a WAL's removal) holds one too.
 *
 * Part of the layer's core: no WebKit type.
 */
#pragma once

#include "SealSession.h"
#include "StoreState.h"

#include <functional>
#include <shared_mutex>

namespace BP::Seal {

class ProtectedWrite {
public:
    ProtectedWrite();
    ProtectedWrite(const ProtectedWrite&) = delete;
    ProtectedWrite& operator=(const ProtectedWrite&) = delete;

private:
    std::shared_lock<std::shared_mutex> m_lock;
};

// A file encrypted once whose write just took its place at `path`, `body` its nonce ‖ ciphertext ‖ tag: its record
// replaces the one at that path.
void noteSingleFile(const StoreSession&, const std::string& path, FileKind, ByteSpan salt, const SessionNonceFields& birth, ByteSpan body);
// A folder whose sync failed after a protected file was renamed into it: the next cut syncs it first, and fails while
// it does not sync, so no passport names a file whose name the disk may not keep.
void noteUnsyncedFolder(const StoreSession&, const std::string& folder);
// A protected file the store's check found on disk (StoreVerify.h), its record as described there: this process's
// cuts name it from now on, as if this process had written it.
void noteDescribed(const StoreSession&, ManifestFile);
// The store's check refused the store in this process (StoreVerify.h): its lane is spent and its cuts give nothing.
void refuseStore(const StoreSession&);
// A protected file that went from `path`.
void noteRemoved(const StoreSession&, const std::string& path);
// An open database describes itself at a cut (`sync`: its main file and WAL synced and its tag table's journal made
// durable first, and the table's blocks as described held for the cut numbered `cut`); nothing when it cannot. It
// leaves its last description when it closes. Once a passport that carries the cut numbered `cut` is durable, its
// adopter moves the blocks held for it from the journal into the table (the passport row).
using DatabaseDescriber = std::function<std::optional<ManifestFile>(bool sync, uint64_t cut)>;
using DatabaseAdopter = std::function<void(uint64_t cut)>;
void registerDatabase(const StoreSession&, const std::string& path, DatabaseDescriber, DatabaseAdopter);
// `afterClose`, when given, runs once a passport from a cut taken after the close is durable.
void databaseClosed(const StoreSession&, const std::string& path, std::optional<ManifestFile> last, std::function<void()> afterClose = { });

// What one process's cut gives: `hw`, the last nonce its lane gave (on lane 0 absent when it gave none; on a network
// lane (ssn, lane, 0) then: a launch whose store started may name files an earlier lane left), the records of every
// protected file it wrote or opened, and the paths from the root of those that went. Bytes: SPEC.md, "The cut".
struct Cut {
    std::optional<SessionNonceFields> hw;
    std::vector<ManifestFile> files;
    std::vector<std::string> removed;
    // This process's number of the cut, never encoded: what noteCutBytes ties the cut's bytes to.
    uint64_t sequence { 0 };
};
std::optional<Bytes> encodeCut(const Cut&);
std::optional<Cut> decodeCut(ByteSpan);

// This process's cut of the store `session`: writes held off, the last nonce and every description taken, the files
// synced, writes let go. `final` spends the lane: after its last cut the process writes nothing more in any store.
std::optional<Cut> cutStore(const StoreSession&, bool final);
// The SHA-256 of the bytes the cut numbered `sequence` was given out as, so the profile process can name it once its
// passport is durable.
void noteCutBytes(const StoreSession&, uint64_t sequence, ByteSpan digest);
// The passport that carries the cut whose bytes hash to `digest` is durable: every open database moves the tag table
// blocks it held for that cut into its table, and the cuts before it are forgotten. False for a cut this process did
// not give (another launch's, or one already forgotten).
bool cutDurable(const StoreSession&, ByteSpan digest);

// The profile process's manifest of a store as its last durable passport carries it.
struct HeldManifest {
    uint64_t rseq { 0 };
    Bytes root;
    std::vector<PendingRoot> pending;
    SessionNonceFields hw;
    std::vector<ManifestFile> files;
    // This process's own cut the manifest carries, never encoded: adoptComposed lets its tag tables take what it described.
    uint64_t ownCut { 0 };
    // The manifest's session and hw0: "newer" for a lane-0 nonce is the pair (ssn, counter) against them.
    uint32_t ssn { 0 };
    uint64_t hw0 { 0 };
    // The published head's revision and whether the store holds changes it does not.
    uint64_t hrev { 0 };
    bool dirty { false };
};
// Keeps the manifest the passport `file` carries for the store `session`; false when the passport does not open.
bool loadPassport(const StoreSession&, ByteSpan file);
// What the server's signed ticket says of the store: its branch, its committed root and rseq (an
// empty root: it committed none), and whether the open is exact (a clean close, or a restore's target) or a crash's.
struct ServerState {
    Bytes branch;
    Bytes root;
    uint64_t rseq { 0 };
    bool exact { false };
};
enum class PassportBinding { Bound, DoesNotOpen, NotTheServers, TooNew };
// The newest store format this core reads.
constexpr uint32_t formatRead = 1;
// Keeps the manifest of `file` (nothing: no passport on disk) only when it is the server's state: of the ticket's branch,
// and with no committed root any passport, or a missing one; exactly the committed root and rseq on an exact open; that
// root or a successor that names it among its pending roots after a crash. Anything else refuses the whole store before
// a file of it is judged, and keeps nothing. A passport whose min_reader is above formatRead is TooNew, read no further.
// A writing session refuses (NotTheServers) a passport written under a later ssn than its own, or under its own unless
// this process wrote it.
PassportBinding loadBoundPassport(const StoreSession&, const ByteSpan* file, const ServerState&);
// The roots kept once the server committed `committedRseq`: the committed one and every later one.
std::vector<PendingRoot> prunedRoots(std::span<const PendingRoot>, uint64_t committedRseq);

// The next passport: the held records with `network`'s cut (taken only from `networkLane`, the lane this process gave
// the network process that cut, and only as SPEC.md "The passport" admits it) and this process's own (`final` spends lane 0 after it),
// records whose file is gone dropped, rseq one above the held one, `prev` its root. Its pending roots are the held
// pending and held root pruned at `committedRseq`. Held only once `adoptComposed` says the passport is on disk.
struct Composed {
    Bytes passport;
    HeldManifest manifest;
    // Whether its records or hw differ from the held manifest's: a passport that only moves rseq need not be written.
    bool changed { true };
};
std::optional<Composed> composePassport(const StoreSession&, const PassportOpen&, uint32_t wg, ByteSpan cur, const std::optional<Cut>& network, uint16_t networkLane, bool final, uint64_t committedRseq);
void adoptComposed(const StoreSession&, HeldManifest);
// The head revision and unpublished-changes flag every later passport of the store carries. Without
// one a passport carries what the held manifest does: 0 and false for a store never given one.
struct PassportHead {
    uint64_t hrev { 0 };
    bool dirty { false };
};
void setPassportHead(const StoreSession&, PassportHead);
std::optional<PassportHead> passportHead(const StoreSession&);
// The held manifest of the store, or nothing before the first load or adoption.
std::optional<HeldManifest> heldManifest(const StoreSession&);

} // namespace BP::Seal
