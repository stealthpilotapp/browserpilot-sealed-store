// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * bpvfs: the SQLite VFS of a sealed store. Every page of a database is AES-256-GCM in place, with its
 * nonce and tag in the 32 bytes SQLite reserves at the end of the page; WAL headers are XTS; a rollback journal is
 * never opened and transient files stay in memory.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a against the
 * system SQLite.
 */

#pragma once

#include "StoreState.h"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace BP::Seal {
class StoreSession;
}

struct sqlite3;

namespace BP::SealedVFS {

constexpr int reservedBytes = 32;
constexpr const char* name = "bpvfs";

// Makes bpvfs this process's default VFS (outside sealed stores it is the system's) and prepares every connection to
// a store database as it opens. Called when the process starts a sealed store.
bool install();
// The VFS to open `path` with: bpvfs when a sealed store holds the path, null (the system's) otherwise. Registers
// bpvfs on first use.
const char* vfsFor(const std::string& path);
// Called right after sqlite3_open_v2 with bpvfs, before any statement: a new database gets its reserved bytes.
bool prepare(sqlite3*);
// The files beside a sealed database that the VFS owns (its tag table, its journal and its held cut), removed with the
// database.
void removeCompanions(const std::string& databasePath);

// What the store's check (StoreVerify.h) reads of a closed database, before a process opens it.
// The tag table at `databasePath` against `root`, the root of its record in the last durable passport: it is that
// root; or its last cut's held blocks (`.bpt-held`) make it that root, and the table takes them now; or it differs.
enum class TableCheck { Matches, TookHeld, Differs, Unreadable };
TableCheck checkTable(const std::string& databasePath, const Seal::StoreSession&, Seal::ByteSpan root);
// A database no connection of this process holds, described as it lies on disk: its header genuine; every page that
// differs from its table as written (every page, for one the manifest does not name: `named` false) authentic and
// `newer` by its nonce; for one not named, its birth `newer` too. The table is not written: the entries its pages give
// are held beside it (`.bpt-held`) for takeHeldTable once a passport carrying this description is durable. Nothing
// when any of it does not hold.
std::optional<Seal::ManifestFile> describeOnDisk(const std::string& databasePath, const Seal::StoreSession&, bool named, const std::function<bool(const Seal::SessionNonceFields&)>& newer);
bool takeHeldTable(const std::string& databasePath, const Seal::StoreSession&);
// After a clean close (VerifyMode::Exact): a database no connection of this process holds, described as it lies on
// disk with nothing written, when its header is genuine and every page's last 32 bytes are its entry in the table as
// written, the table no longer than its pages' blocks. Its record's root then names the pages themselves, so an older
// copy of the pages (authentic, of the same salt) under the current table does not pass. Nothing otherwise.
std::optional<Seal::ManifestFile> describeAsWritten(const std::string& databasePath, const Seal::StoreSession&);

struct Counters {
    uint64_t mainOpens;
    uint64_t walOpens;
    uint64_t rollbackJournalRefusals;
    uint64_t memoryFiles;
    uint64_t otherOpens;
    uint64_t pageWrites;
    uint64_t walHeaderWrites;
    uint64_t walFrameHeaderWrites;
    uint64_t walPageWrites;
    uint64_t walFrameWrites;
    uint64_t otherWrites;
    uint64_t subPageReads;
    uint64_t otherReads;
    uint64_t authenticationFailures;
    uint64_t reservedNotZero;
    uint64_t pageSizeMismatches;
    uint64_t concurrentConnections;
};
Counters counters();
// Probe only: the counters as JSON in the store's directory, so a test reads them from outside the process.
void writeCounters();

} // namespace BP::SealedVFS
