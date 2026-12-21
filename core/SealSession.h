// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The sealed store a process writes in: where it lies, the keys derived from its data key and the nonce lane of this
 * process. Within one session number every launch of a process that encrypts has its own lane: the
 * profile process lane 0, each launch of the network process the lane its handshake gave it. The process has one
 * counter on its lane for every key it encrypts with, so the counter lives here and not in each file.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include "OpenNames.h"
#include "SealCrypto.h"

#include <array>
#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

namespace BP::Seal {

// One lane's counter: from `first`, up to the last 6-byte value, and never again from the start. Taking a value spends
// it; past the last there is nothing to take, and the process encrypts nothing more under this session number.
class LaneCounter {
public:
    explicit LaneCounter(uint64_t first = 1)
        : m_next(first)
    {
    }
    std::optional<uint64_t> take();
    // The last value taken, 0 before the first; never past the counter's end.
    uint64_t last() const;
    // Nothing more is taken from now on; `last` stays what it was.
    void spend() { m_spent.store(true); }
    bool spent() const { return m_spent.load(); }

private:
    std::atomic<uint64_t> m_next;
    std::atomic<bool> m_spent { false };
};

// A test build's record of every session-nonce encryption: the first 8 bytes of
// the key's SHA-256 and the 12-byte nonce. The seal gives it (bp_seal_trace); a release's seal records nothing.
using NonceTrace = void (*)(const uint8_t* keyPrint, const uint8_t* nonce);
void setNonceTrace(NonceTrace);

// The folder in a store's root where a network process stages IndexedDB blobs before WebKit names them, one folder of
// its own per process (ProcessFolder), and the prefix of those folders.
constexpr const char* stagingFolderName = "bp-staging";
constexpr const char* stagingPrefix = "p-";

// What a started store lets this process do in it. A process's lane is its one writer of a session number, so
// a store has one writing role per process: a profile process's lane 0 or a network process's lane (`Lane`); a
// fork's target (`Fork`), the only store a windowless fork writes, with no network process launched, so it writes
// every kind: on lane 0 what the profile process owns, on forkNetworkLane what a network process owns; or a fork's
// source (`Reader`), read and never written: no nonce, no birth mark, no lane, under no session number.
enum class StoreRole : uint8_t { Lane, Fork, Reader };

// The lane a fork writes the files a network process owns on. A file's birth lane says which process
// continues it in later sessions: a network cut never replaces a record born on lane 0 (SPEC.md, "The passport"), so
// a fork that wrote the cookie snapshot or a network database on lane 0 would leave every later session without a
// passport. The fork's session number has no network process, so this lane's nonces meet no other writer's.
constexpr uint16_t forkNetworkLane = 1;

// The databases WebKit's UI process keeps itself (`relative` from the store's root): its two lists of sites and the
// extensions' storage. The profile process opens them, never a network process, so adopt and fork bear them on lane 0
// as any profile-process file. A store born with them on a network lane still opens; the store check vouches for that
// birth below the cut.
inline bool profileProcessDatabase(std::string_view relative)
{
    return relative == "EnhancedSecurity/EnhancedSecuritySites.db" || relative == "IsolatedSites/IsolatedSites.db" || extensionStorage(relative);
}

// While one lives, this thread's encryptions in a fork's target take forkNetworkLane and its own counter: a fork
// writes one file at a time on one thread, and SQLite's backup into bpvfs calls back on that thread.
class ForkNetworkWrites {
public:
    explicit ForkNetworkWrites(bool network);
    ~ForkNetworkWrites();
    ForkNetworkWrites(const ForkNetworkWrites&) = delete;
    ForkNetworkWrites& operator=(const ForkNetworkWrites&) = delete;

private:
    bool m_was;
};

class StoreSession {
public:
    // Starts the store at `root` in this process on its nonce lane. Without a session number or a lane nothing starts:
    // a process encrypts only on a lane it was given. A second start for the same root with the same keys is a no-op;
    // with other keys, or on another lane than the process already has, it is refused, so two keys never write one
    // store and one process never has two lanes. A store's first start in a process removes the blobs processes that
    // are gone left staged in it.
    static std::shared_ptr<const StoreSession> start(std::string_view root, ByteSpan dataKey, ByteSpan branch, uint32_t ssn, std::optional<uint16_t> lane);
    // A fork's target: started as `start` on lane 0, with every kind this process's to encrypt.
    static std::shared_ptr<const StoreSession> startFork(std::string_view root, ByteSpan dataKey, ByteSpan branch, uint32_t ssn);
    // A fork's source, read only: it takes no lane and no session number, encrypts nothing and makes no file header.
    // Refused where a store with other keys is started at `root`.
    static std::shared_ptr<const StoreSession> startReader(std::string_view root, ByteSpan dataKey, ByteSpan branch);
    // The store whose directory holds `path`, or null: a path outside every sealed root is not sealed.
    static std::shared_ptr<const StoreSession> forPath(std::string_view path);
    // The store started at `root` itself (as given or as the file system resolves it), or null.
    static std::shared_ptr<const StoreSession> forRoot(std::string_view root);
    // The one store this process has started; null when it has none or more than one.
    static std::shared_ptr<const StoreSession> only();

    const std::string& root() const { return m_root; }
    // `path` from the store's root, without the root and its '/': what an immutable file's place is made of.
    // Nothing for a path outside the store.
    std::optional<std::string> pathFromRoot(std::string_view path) const;
    ByteSpan branch() const { return m_branch; }
    uint32_t ssn() const { return m_ssn; }
    uint16_t lane() const { return m_lane; }
    StoreRole role() const { return m_role; }
    ByteSpan key(StoreKind kind) const { return m_keys[static_cast<size_t>(kind)]; }

    // Whether this process may encrypt under `kind` with a session nonce: lane 0, the profile process,
    // the WebCrypto key, the proxy, the passport's sealed part and the pages of the databases it opens; a network lane
    // the pages of its databases, the cookie and HSTS snapshots. No other key, and no other process.
    bool encrypts(StoreKind) const;
    // ssn ‖ lane ‖ counter for one encryption under `key`, a key of `kind`; nothing when this process may not encrypt
    // under `kind` or its lane is spent. A test build records the key's print and the nonce (bp_seal_trace).
    std::optional<std::array<uint8_t, nonceBytes>> nextNonce(StoreKind, ByteSpan key) const;
    // A new file's header with a new salt and a birth mark the counter spends; nothing when the lane is spent.
    std::optional<FileHeader> newHeader(FileKind, Bytes salt, Bytes lengthCell = { }) const;

    // A file encrypted once (cookie and HSTS snapshots, WebCrypto key, proxy): a new file with a new salt, written in
    // this process's staging folder, synced and renamed over `path`, then the directory synced. Once renamed its record
    // is noted, as the disk now holds it; a directory sync that failed leaves the next cut to sync it (or to fail), and
    // the write answers false. A process killed before the rename leaves the file only in its own staging folder,
    // which the store's check does not judge and the next start sweeps.
    bool writeSingleFile(const std::string& path, FileKind, ByteSpan plain) const;
    // This process's own folder in the store's `stagingFolderName` (ProcessFolder), made on its first use: where it
    // writes what has no name in the store yet. Nothing when it cannot be made.
    std::optional<std::string> stagingFolder() const;
    // After the process's last cut: nothing staged can be put in place any more, so its folder goes with what it holds
    // and none is made again, and the folders gone processes left beside it go too. A store at rest then keeps no
    // process's folder; one a killed process left, or one whose write right ended, goes at the next start.
    void releaseStagingFolder() const;
    // Its content, or nothing when the file is absent, not of this kind, of another branch or altered.
    std::optional<Bytes> readSingleFile(const std::string& path, FileKind) const;

    static Bytes random(size_t);
    // The last counter value this process's lane has taken, 0 before the first: a manifest's hw0 at its cut.
    uint64_t lastCounter() const;
    // A fork's target: the last nonce its network lane gave, a manifest's hw; nothing before the first or in any other role.
    std::optional<SessionNonceFields> forkNetworkHigh() const;
    // After the process's last cut (the close): its lane gives no nonce and no birth mark again, so it
    // encrypts nothing more in any store.
    void spendLane() const;
    // The same for a process that started no store: no store it starts later gives a nonce or a birth mark.
    static void spendProcessLane();
    // Whether this process's lane is spent: after its last cut, or once its write right ended (WriteRight.h), nothing of
    // a store it holds changes on disk.
    static bool laneSpent();
    // Whether this process's write right ended (WriteRight.h); its lane is spent then. A lane spent by the last cut alone
    // still lets what follows that cut's passport happen (the tag tables taking it, a fork's swap).
    static bool writeRightEnded();

    StoreSession(std::string root, Bytes branch, uint32_t ssn, uint16_t lane, std::array<Bytes, storeKindCount> keys, Bytes dataKeyHash, StoreRole = StoreRole::Lane);

private:
    bool onForkNetworkLane() const;
    static std::shared_ptr<const StoreSession> startAs(std::string_view root, ByteSpan dataKey, ByteSpan branch, uint32_t ssn, std::optional<uint16_t> lane, StoreRole);

    std::string m_root;
    std::string m_resolvedRoot;
    Bytes m_branch;
    uint32_t m_ssn;
    uint16_t m_lane;
    std::array<Bytes, storeKindCount> m_keys;
    Bytes m_dataKeyHash;
    StoreRole m_role;
    mutable std::mutex m_stagingLock;
    mutable std::optional<std::string> m_stagingFolder;
    mutable bool m_stagingReleased { false };
};

// The size WebKit counts for a file of a sealed store: what the file would take without the layer.
uint64_t logicalFileSize(std::string_view path, uint64_t physicalSize);

} // namespace BP::Seal
