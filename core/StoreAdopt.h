// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * adopt: a profile from before sealing, its folder in WebKit's own open format, written again as a sealed
 * store under a data key its record was born with, and put in the folder's place. The process that does it has no
 * window and starts no network process; its ticket is an open of a record born on the server as any new one is, which
 * carries `adopt` while the account's adopt grant runs.
 *
 * The open folder is never written: it is read through an APFS clone (`<dir>.adopt-read`), the sealed store is written
 * in `<dir>.adopt`, every file of it is read back and compared with what it came from, and only then, its passport on
 * disk, it takes the folder's name, the open folder going to `<dir>.adopt-old`. A crash before that leaves the open
 * folder whole and the next try writes everything again; a crash after it leaves a whole sealed store, whose activation
 * then removes `<dir>.adopt-old` and `<dir>.adopt-read` (Folders::Stage, as a fork's).
 *
 * What a file becomes. The person's downloads and the app's own files (Bookmarks.plist, visits.jsonl, Extensions but
 * its storage, …; OpenNames.h lists them) are copied as they are, whatever their names or bytes. Then a page's places,
 * by WebKit's place alone, whatever the names or bytes a page gave:
 *   a file of an origin's FileSystem folder (OPFS)     → an OPFS file (BPOF1)
 *   every file of a CacheStorage folder, of a
 *   ServiceWorkers folder but its registrations'
 *   database, IndexedDB `<n>.blob`                    → an immutable file (BPBL1) at its final place
 * Outside them nothing stays in the clear:
 *   a file with SQLite's header, whatever its name     → a bpvfs database (VACUUM INTO a page layout with the cipher's
 *                                                       reserved bytes, then SQLite's backup), WAL commits included,
 *                                                       WebKit's IDBKEY collation on every connection
 *                                                       (IDBKeyCollation.h); one that does not seal fails the job,
 *                                                       never copied open
 *   cookie.db (CFNetwork's cookie file)               → Cookies.bpjar (BPCJ1), the cookies that outlive a session
 *   WebCryptoMasterKey (32 bytes)                      → WebCryptoMasterKey.bpk (BPWK1)
 *   NetworkCache, MediaCache, HSTS, a database's WAL,
 *   shared memory and journal, cookie.db temporaries  → left out: caches WebKit fills again, or read through SQLite
 *   any other file of the extensions' storage         → copied as it is: WebKit's own state of an extension, which
 *                                                       it reads and writes in the clear in a sealed store too
 *   any other file (salts, origin files, WebKit's
 *   files no hook names)                               → an immutable file (BPBL1)
 * A sealed store's own file by name outside a page's places (store.bpstate, Cookies.bpjar, a tag table, …) refuses the
 * job: the folder is not an open profile's. No name or bytes a page chose refuse it.
 *
 * Part of the layer's core: no WebKit type.
 */

#pragma once

#include "SealCrypto.h"

#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace BP::Seal::Adopt {

// Whether a ticket whose signed purpose is `ticketPurpose`, with the `adopt` field `adopt` and the end `expires`
// (seconds since 1970), admits the job at `now`: an open's ticket, not ended, with the grant's field, or without it once
// this Mac began the job (`begun`: a birth is kept in the work folder, or the sealed store took the folder's name), so
// a grant that ended halfway never strands a profile between its two forms.
bool ticketAdmits(std::string_view ticketPurpose, bool adopt, bool begun, double expires, double now);

// The folders of the adopt of the profile folder `directory`.
std::string workFolder(const std::string& directory);
std::string readFolder(const std::string& directory);
std::string oldFolder(const std::string& directory);

enum class Stage : int {
    // The open folder is in its place; a work folder may be being written.
    Source = 0,
    // The sealed store took the folder's name; the open folder waits in the old folder for the store's activation.
    Written = 1,
};
// Where an adopt of `directory` stands. A swap a crash cut between its two renames is finished here first. Nothing when
// the folders are in no state an adopt leaves.
std::optional<Stage> stage(const std::string& directory);

// The sealed store in the work folder from the open folder `directory`, read through a new clone in the read folder;
// written on lane 0 under `targetKey`, `targetBranch` and `ssn`, which this function starts as the process's fork target
// (the only lane of the session, every kind its own). Whatever the work folder held besides store.lock and store.bpstate
// goes first. Every file written is read back under the new key and compared with its source: a database by its
// integrity check, its user_version and each table's rows; a cookie jar, a key, an immutable or OPFS file by its bytes.
// A symbolic link or another entry that is no file or folder is left out: a sealed store refuses one anywhere.
// `progress(done, total)` after each file. False with `failure` naming the file on any that does not read, write or
// compare: no half store passes.
bool writeStore(const std::string& directory, ByteSpan targetKey, ByteSpan targetBranch, uint32_t ssn,
    const std::function<void(uint64_t done, uint64_t total)>& progress, std::string& failure);

// The written store takes the folder's name (after its passport is on disk): `directory` to the old folder, the work
// folder to `directory`, the parent synced. False, and nothing renamed, unless the work folder passes the exact check
// of a clean close against the passport this process holds for it (Folders::swap).
bool swap(const std::string& directory);
// Once the sealed store is active: the open folder (old) and its clone (read) go.
bool finish(const std::string& directory);

} // namespace BP::Seal::Adopt
