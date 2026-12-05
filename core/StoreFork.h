// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The windowless purposes that change a store's key: `rewrap`, which only computes a
 * new wrap of the data key D, and `fork`, which writes a store again under a new D in a folder beside it and puts it in
 * the store's place. The process that does either has no window and starts no network process.
 *
 * A fork never writes in the store it reads: the source is read through an APFS clone of its folder (`<dir>.fork-read`)
 * by a reader that takes no nonce, the new store is written in `<dir>.fork`, and only a complete new store (its passport
 * on disk) takes the folder's name. An interrupted fork leaves the source as it was and starts again from the beginning;
 * a fork interrupted after its store took the folder's name only waits for its activation (`Stage::Written`).
 *
 * Part of the layer's core: no WebKit type.
 */

#pragma once

#include "SealCrypto.h"
#include "StoreCut.h"

#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace BP::Seal::Fork {

enum class KeyResult : int {
    Done = 0,
    ServerKeyFieldInvalid = 1,
    PersonHalfInvalid = 2,
    PersonHalfWrong = 3,
    // sk carries no wrap where the purpose needs one: a rewrap of a store that has none.
    NoWrap = 4,
    // sk carries nothing to wrap for: a rewrap with neither the next generation's S nor S_t, a fork of a transfer
    // without S_t and W_t.
    NoTarget = 5,
    // The transfer's secret T or token does not open W_t, or a transfer purpose came without them.
    TransferWrong = 6,
    // A copy's source does not open: sk's source S and W with ph's source P_k under the ticket's `src` and the copied
    // store's branch (the backup is of another branch than the source's wrap, or another person's half).
    SourceWrong = 7,
};

// Whether a ticket whose signed purpose is `ticketPurpose` and whose end is `expires` (seconds since 1970) admits the
// job `purpose` at `now`: rewrap or fork, the same as the ticket's, and not ended.
bool ticketAdmits(std::string_view purpose, std::string_view ticketPurpose, double expires, double now);

// rewrap ("where a rewrap's wrap goes"): D from sk's S and W and ph's P_k for (`keyID`, `generation`) under
// the store's `branch`, then the wrap sk names a target for. With the next generation's S (0x03), W of (`keyID`,
// `generation` + 1) under ph's next P_k (0x02), `nextGeneration` true; otherwise with S_t (0x04), W_t under
// K_t = HKDF(S_t ‖ T) for the transfer token hashed as `tokenHash` (32 bytes), T from ph (0x04). `wrap` is 60 bytes.
// D, S, P_k, K, S_t, T and K_t never leave the function.
KeyResult rewrap(ByteSpan skShared, ByteSpan phShared, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField, ByteSpan personHalfTransfer,
    ByteSpan keyID, uint32_t generation, ByteSpan branch, ByteSpan tokenHash, Bytes& wrap, bool& nextGeneration);

// fork of a transfer: the sender's D from sk's S_t and W_t, ph's T, the token hashed as
// `tokenHash` and the sender's store branch `sourceBranch`, into `sourceKey`; and this record's D' into `targetKey`
// with its wrap W' into `targetWrap`: from sk's W when the record has one (prepared, under the record's
// `targetBranch`), else from `keptWrap`, a birth store.bpstate kept from an earlier attempt under `targetBranch`, else
// new, with a new `targetBranch` and `born` true. K = HKDF(S ‖ P_k) from sk's S and ph's P_k for (`keyID`,
// `generation`). A kept wrap that does not open under K is a birth under another S (the record was reset since): a new
// one is made. A wrap from sk that does not open is the wrong person half.
KeyResult forkKeys(ByteSpan skShared, ByteSpan phShared, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField, ByteSpan personHalfTransfer,
    ByteSpan keyID, uint32_t generation, ByteSpan tokenHash, ByteSpan sourceBranch, ByteSpan keptWrap, Bytes& targetBranch, Bytes& sourceKey,
    Bytes& targetKey, Bytes& targetWrap, bool& born);

// fork of a copy of an own profile (a backup restored as a copy): the source's D from sk's source S
// (0x06) and W (0x07) with ph's source P_k (0x03) for the ticket's `src` (`sourceKeyID`, `sourceGeneration`) under the
// copied store's branch `sourceBranch`; the target as forkKeys makes it. No transfer secret or token takes part.
KeyResult copyKeys(ByteSpan skShared, ByteSpan phShared, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField, ByteSpan personHalfTransfer,
    ByteSpan sourceKeyID, uint32_t sourceGeneration, ByteSpan sourceBranch, ByteSpan keyID, uint32_t generation, ByteSpan keptWrap, Bytes& targetBranch,
    Bytes& sourceKey, Bytes& targetKey, Bytes& targetWrap, bool& born);

// The folders of a fork of the profile folder `directory`.
std::string workFolder(const std::string& directory);
std::string readFolder(const std::string& directory);
std::string oldFolder(const std::string& directory);

enum class Stage : int {
    // Nothing of a fork is on disk, or only a work folder being written: the source is at `directory`.
    Source = 0,
    // The new store took the folder's name; the source waits in the old folder for the store's activation.
    Written = 1,
};
// Where a fork of `directory` stands. A swap a crash cut between its two renames (the source moved away, the new store
// not yet in place) is finished here first. Nothing when the folders are in no state a fork leaves.
std::optional<Stage> stage(const std::string& directory);

// Whether `path` names a place under a store's root: relative, its every component neither empty, `.` nor `..`. A fork
// writes no file elsewhere, whatever names the received folder holds.
bool insideRoot(std::string_view path);

// The new store in the work folder: the source at `sourceRoot` (the folder itself for a transfer) cloned into the read
// folder and read there under `sourceKey`, `sourceBranch`; written in the work folder under `targetKey`, `targetBranch`
// and `ssn`, which this function starts as the process's fork target. Every protected file is written again under a
// new salt, on the side its source record was born on: lane 0's on lane 0, a network lane's on forkNetworkLane; the databases through SQLite's backup into bpvfs, so the new store holds what
// SQLite committed, WAL included; the files a person put there (downloads, extensions) are copied as they are; the
// store's own state files are not (the new store has its own), nor the app's files under the person's root (BPAF1),
// nor what a process staged and never named. Whatever the work folder held besides store.lock and store.bpstate goes
// first: a fork starts again from the beginning. The received folder comes from another person: a symbolic link, a FIFO,
// a device or a socket anywhere in it, or a name that leaves the root, refuses the fork, never skipped, so no write of
// the new store goes through a link out of the profile. `progress(done, total)` after each file. False with `failure`
// naming the file on any file that does not read or write: no half store passes.
// With `sourceState` the source's passport must also be the state the server committed for the source, by the rule of
// loadBoundPassport (the open's); without it any passport that opens under the source's key, as before.
bool writeStore(const std::string& sourceRoot, const std::string& directory, ByteSpan sourceKey, ByteSpan sourceBranch, ByteSpan targetKey,
    ByteSpan targetBranch, uint32_t ssn, const std::function<void(uint64_t done, uint64_t total)>& progress, std::string& failure,
    const ServerState* sourceState = nullptr);

// The written store takes the folder's name (after its passport is on disk): `directory` to the old folder, the work
// folder to `directory`, the parent synced. A `directory` that is not there (a copy's new id) only takes the work folder.
// False, and nothing renamed, unless the work folder passes the exact check of a clean close against the passport this
// process holds for it: a write the fork lost is the fork's failure, never an activated store.
bool swap(const std::string& directory);
// Once the new store is active: the old and read folders go.
bool finish(const std::string& directory);

} // namespace BP::Seal::Fork
