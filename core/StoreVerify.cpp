// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "StoreVerify.h"

#include "OpenNames.h"
#include "SealSession.h"
#include "SealedVFS.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <functional>
#include <map>
#include <mutex>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

// Byte layouts are walked with spans and pointers checked against the format's fixed sizes.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-container"

namespace BP::Seal {

namespace {

constexpr uint64_t passportLimit = 16 << 20;

// What the person set aside ("Open Without the Damaged Data") keeps its bytes under this suffix and is never read again.
constexpr std::string_view setAsideSuffix = ".bpstale";

// A database's own files beside it: renamed with it, so a new database made at its path starts without them.
constexpr const char* databaseCompanions[] = { "-wal", "-shm", "-journal", ".bpt", ".bpt-new", ".bpt-new.tmp", ".bpt-held", ".bpt-held.tmp" };

// A name setAsideDamaged gives: a name of the store's, or one of a database's companions, with the suffix once.
bool setAsideName(const std::string& name)
{
    if (name.size() <= setAsideSuffix.size() || !name.ends_with(setAsideSuffix))
        return false;
    return !std::string_view(name).substr(0, name.size() - setAsideSuffix.size()).ends_with(setAsideSuffix);
}

bool regularFile(const std::string& path)
{
    struct stat info;
    return !lstat(path.c_str(), &info) && S_ISREG(info.st_mode);
}

// The kinds a manifest names (the protected files): a file that starts with one of their magics is the
// store's protected file, whether or not a manifest names it.
constexpr std::pair<const char*, FileKind> protectedKinds[] = {
    { "BPDB1", FileKind::Database },
    { "BPCJ1", FileKind::Jar },
    { "BPWK1", FileKind::WebCrypto },
    { "BPPX1", FileKind::Proxy },
    { "BPHS1", FileKind::HSTS },
};

bool exists(const std::string& path)
{
    struct stat info;
    return !lstat(path.c_str(), &info);
}

int64_t sizeOf(const std::string& path)
{
    struct stat info;
    return stat(path.c_str(), &info) ? -1 : static_cast<int64_t>(info.st_size);
}

std::optional<Bytes> readPrefix(const std::string& path, size_t size)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return std::nullopt;
    Bytes out(size);
    ssize_t got = pread(fd, out.data(), out.size(), 0);
    close(fd);
    if (got < 0)
        return std::nullopt;
    out.resize(static_cast<size_t>(got));
    return out;
}

std::optional<Bytes> readWhole(const std::string& path, uint64_t limit)
{
    struct stat info;
    if (stat(path.c_str(), &info) || !S_ISREG(info.st_mode) || static_cast<uint64_t>(info.st_size) > limit)
        return std::nullopt;
    return readPrefix(path, static_cast<size_t>(info.st_size));
}

// Whether the file at `path` starts as a protected file does, and which kind it says.
std::optional<FileKind> protectedKind(const std::string& path)
{
    auto magic = readPrefix(path, 8);
    if (!magic || magic->size() < 8)
        return std::nullopt;
    for (auto& [text, kind] : protectedKinds) {
        if (!std::memcmp(magic->data(), text, std::strlen(text)) && !magic->at(5) && !magic->at(6) && !magic->at(7))
            return kind;
    }
    return std::nullopt;
}

// The header of a protected file, genuine and of this store's branch. A header read while its writer is still writing
// it may be torn: one that does not read is read once more before it counts.
std::optional<FileHeader> headerOf(const StoreSession& session, const std::string& path)
{
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (attempt)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        auto raw = readPrefix(path, headerBytes);
        auto header = raw && raw->size() == headerBytes ? parseHeader(session.key(StoreKind::HeaderMAC), *raw) : std::nullopt;
        if (header && constantTimeEqual(header->branch, session.branch()))
            return header;
    }
    return std::nullopt;
}

// A file encrypted once as it lies on disk: its record, when it opens under its kind's key.
std::optional<ManifestFile> describeSingle(const StoreSession& session, const std::string& path, const std::string& relative, const FileHeader& header)
{
    if (!session.readSingleFile(path, header.kind))
        return std::nullopt;
    auto raw = readWhole(path, uint64_t { 64 } << 20);
    if (!raw || raw->size() < headerBytes + nonceBytes + tagBytes)
        return std::nullopt;
    ManifestFile file;
    file.salt = header.salt;
    file.kind = header.kind;
    file.birth = header.birth;
    file.path = relative;
    file.nonce.assign(raw->begin() + headerBytes, raw->begin() + headerBytes + nonceBytes);
    file.tag.assign(raw->end() - tagBytes, raw->end());
    return file;
}

bool sameRecord(const ManifestFile& a, const ManifestFile& b)
{
    Manifest one, other;
    one.prev = other.prev = Bytes(rootBytes, 0);
    one.cur = other.cur = Bytes(tokenBytes, 0);
    one.files = { a };
    other.files = { b };
    return encodeManifest(one) == encodeManifest(other);
}

bool nonceAbove(const SessionNonceFields& a, const SessionNonceFields& b)
{
    auto x = sessionNonce(a);
    auto y = sessionNonce(b);
    return x && y && std::lexicographical_compare(y->begin(), y->end(), x->begin(), x->end());
}

class Check {
public:
    Check(const StoreSession& session, const HeldManifest& manifest, VerifyMode mode)
        : m_session(session)
        , m_manifest(manifest)
        , m_mode(mode)
    {
    }

    std::vector<std::string> run()
    {
        std::map<std::string, const ManifestFile*> named;
        for (auto& file : m_manifest.files) {
            named[file.path] = &file;
            later([this, &file] { checkNamed(file); });
        }
        std::vector<std::string> folders { m_session.root() };
        while (!folders.empty()) {
            auto folder = folders.back();
            folders.pop_back();
            DIR* directory = opendir(folder.c_str());
            // A folder gone meanwhile holds nothing. One that does not open (a sandbox without the root's extension,
            // a folder's mode) is not a folder without protected files: the store does not pass.
            if (!directory) {
                if (errno != ENOENT)
                    damage(m_session.pathFromRoot(folder).value_or("."));
                continue;
            }
            while (auto* entry = readdir(directory)) {
                std::string name = entry->d_name;
                if (name == "." || name == "..")
                    continue;
                auto place = folder + "/" + name;
                // What an entry is, lstat says: d_type may be DT_UNKNOWN, and a link is never followed. Only folders and
                // regular files belong in a store (StoreFork::writeStore refuses the rest too); a link, a FIFO, a
                // device or a socket is damage wherever it is, since a reader opening its path would reach what the
                // check never saw.
                struct stat info;
                if (lstat(place.c_str(), &info))
                    continue;
                auto relative = m_session.pathFromRoot(place);
                if (!S_ISDIR(info.st_mode) && !S_ISREG(info.st_mode)) {
                    if (relative)
                        damage(*relative);
                    continue;
                }
                // Only a regular file can be what the person set aside; a folder under such a name is walked as any.
                if (setAsideName(name) && S_ISREG(info.st_mode))
                    continue;
                if (S_ISDIR(info.st_mode)) {
                    // The staging folder holds each process's own files before a name in the store takes them (a blob,
                    // a file encrypted once): never named by a manifest, never read under a store's name, and swept with
                    // its process's folder once that process is gone.
                    if (folder != m_session.root() || name != stagingFolderName)
                        folders.push_back(place);
                    continue;
                }
                // The person's downloads and the app's own files are theirs whatever their bytes: a download that
                // starts as a file of the store does is not one.
                if (!relative || named.contains(*relative) || openInStore(*relative))
                    continue;
                later([this, place, relative = *relative] {
                    if (auto kind = protectedKind(place))
                        checkUnnamed(place, relative, *kind);
                });
            }
            closedir(directory);
        }
        runLater();
        std::sort(m_damaged.begin(), m_damaged.end());
        m_damaged.erase(std::unique(m_damaged.begin(), m_damaged.end()), m_damaged.end());
        return m_damaged;
    }

private:
    // In the exact mode (the open after a clean close) a file's check only reads, a database's table and the leftovers
    // beside it being its own, so the files are checked side by side: the store is hundreds of small files, and
    // opening and reading them one after another was half a second of an open. The crash mode notes what it finds in
    // the process's own records, in order, and runs each at once.
    void later(std::function<void()> work)
    {
        if (m_mode == VerifyMode::Exact)
            m_later.push_back(std::move(work));
        else
            work();
    }

    void runLater()
    {
        if (m_later.empty())
            return;
        size_t workers = std::min<size_t>({ std::max<size_t>(std::thread::hardware_concurrency(), 1), 8, m_later.size() });
        std::atomic<size_t> next { 0 };
        auto drain = [this, &next] {
            for (size_t at = next++; at < m_later.size(); at = next++)
                m_later[at]();
        };
        std::vector<std::thread> threads;
        for (size_t worker = 1; worker < workers; ++worker)
            threads.emplace_back(drain);
        drain();
        for (auto& thread : threads)
            thread.join();
        m_later.clear();
    }

    bool ownLaneZero() const { return !m_session.lane(); }

    // Whose a file is: the profile process writes lane 0's and the two databases WebKit's UI process keeps, a network
    // process the network lanes'. Those two are the profile process's by their place, as stores born with them on a network lane exist.
    bool mine(const std::string& relative, const SessionNonceFields& birth) const
    {
        return ownLaneZero() == (profileProcessDatabase(relative) || !birth.lane);
    }

    // A birth this process vouches for in a file of its own: one on its own side. Of the two profile-process databases
    // a network lane's only at or below the cut, the birth such an adopt or fork gave them; a network lane's after the
    // cut was written by a process that never opens them.
    bool vouched(const std::string& relative, const SessionNonceFields& birth) const
    {
        if (!mine(relative, birth))
            return false;
        if (!profileProcessDatabase(relative) || !birth.lane)
            return true;
        auto bytes = sessionNonce(birth);
        auto hw = sessionNonce(m_manifest.hw);
        auto above = bytes && hw ? newerThanCut(m_manifest.ssn, *hw, m_manifest.hw0, *bytes) : std::nullopt;
        return above && !*above;
    }

    // Born in this session: the live session's own, never a previous state's (only the profile process's check meets one).
    bool live(const SessionNonceFields& birth) const { return birth.ssn == m_session.ssn(); }

    // "Newer" than the manifest, and given before this process's own lane: a network lane's nonce as 12
    // bytes against hw; lane 0's as the pair (ssn, counter) against (the manifest's ssn, hw0).
    bool newer(const SessionNonceFields& nonce) const
    {
        auto bytes = sessionNonce(nonce);
        auto hw = sessionNonce(m_manifest.hw);
        auto above = bytes && hw ? newerThanCut(m_manifest.ssn, *hw, m_manifest.hw0, *bytes) : std::nullopt;
        if (!above || !*above)
            return false;
        if (!nonce.lane)
            return nonce.ssn < m_session.ssn() || (nonce.ssn == m_session.ssn() && nonce.counter <= m_session.lastCounter());
        return nonceAbove(SessionNonceFields { m_session.ssn(), m_session.lane(), 0 }, nonce);
    }

    void damage(const std::string& relative)
    {
        std::lock_guard lock(m_damagedLock);
        m_damaged.push_back(relative);
    }

    void checkNamed(const ManifestFile& file)
    {
        auto place = m_session.root() + "/" + file.path;
        if (m_mode == VerifyMode::Crash && !mine(file.path, file.birth))
            return;
        if (!exists(place)) {
            // Gone after a crash: removed, when its writer may remove it. After a clean close the manifest is the store.
            if (m_mode == VerifyMode::Crash && file.birth.lane && !profileProcessDatabase(file.path))
                noteRemoved(m_session, place);
            else
                damage(file.path);
            return;
        }
        if (file.kind == FileKind::Database)
            return checkNamedDatabase(file, place);
        auto header = headerOf(m_session, place);
        auto described = header && header->kind == file.kind ? describeSingle(m_session, place, file.path, *header) : std::nullopt;
        if (described && sameRecord(*described, file))
            return;
        if (m_mode == VerifyMode::Crash && described && newer(described->birth) && vouched(file.path, described->birth))
            return noteDescribed(m_session, std::move(*described));
        damage(file.path);
    }

    void checkNamedDatabase(const ManifestFile& file, const std::string& place)
    {
        auto table = SealedVFS::checkTable(place, m_session, file.tableRoot);
        if (table != SealedVFS::TableCheck::Matches && table != SealedVFS::TableCheck::TookHeld)
            return damage(file.path);
        if (m_mode == VerifyMode::Exact)
            return checkExactDatabase(file, place);
        auto header = headerOf(m_session, place);
        if (!header || header->kind != FileKind::Database)
            return damage(file.path);
        // A database made again at its path has another salt: then all of it is new.
        bool continues = header->salt == file.salt;
        auto newerNonce = [this](const SessionNonceFields& nonce) { return newer(nonce); };
        auto described = SealedVFS::describeOnDisk(place, m_session, continues, newerNonce);
        if (!described || !vouched(file.path, described->birth))
            return damage(file.path);
        if (!sameRecord(*described, file))
            adoptDatabase(place, std::move(*described));
    }

    // After a clean close the table is its record's root (checkTable), and the pages and the WAL must be what that
    // record names: every page's tail its table entry, the header's salt and birth, the WAL's salts and frames. A
    // table left as it is over an older copy of the pages, or another database of the store put at this path, differs.
    void checkExactDatabase(const ManifestFile& file, const std::string& place)
    {
        auto described = SealedVFS::describeAsWritten(place, m_session);
        if (!described)
            return damage(file.path);
        // No WAL, or an empty one, holds no frame: it passes only where the record names none. After the last cut
        // bpvfs keeps the WAL as described (no delete, no truncate), so a record's frames gone from disk were removed,
        // whether or not the main file holds them.
        if (sizeOf(place + "-wal") <= 0 && !file.frames) {
            described->wal = file.wal;
            described->walSalt1 = file.walSalt1;
            described->walSalt2 = file.walSalt2;
            described->frames = file.frames;
            described->frameChain = file.frameChain;
        }
        if (!sameRecord(*described, file))
            damage(file.path);
    }

    void checkUnnamed(const std::string& place, const std::string& relative, FileKind kind)
    {
        auto header = headerOf(m_session, place);
        if (!header || header->kind != kind)
            return damage(relative);
        if (m_mode == VerifyMode::Exact) {
            if (!live(header->birth))
                damage(relative);
            return;
        }
        if (!mine(relative, header->birth))
            return;
        if (!vouched(relative, header->birth))
            return damage(relative);
        if (kind == FileKind::Database) {
            auto newerNonce = [this](const SessionNonceFields& nonce) { return newer(nonce); };
            auto described = SealedVFS::describeOnDisk(place, m_session, false, newerNonce);
            if (!described)
                return damage(relative);
            return adoptDatabase(place, std::move(*described));
        }
        auto described = newer(header->birth) ? describeSingle(m_session, place, relative, *header) : std::nullopt;
        if (!described)
            return damage(relative);
        noteDescribed(m_session, std::move(*described));
    }

    // The database's record is this process's from now on, as one it closed: its table takes the held entries once a
    // passport from a later cut is durable.
    void adoptDatabase(const std::string& place, ManifestFile described)
    {
        auto session = StoreSession::forRoot(m_session.root());
        databaseClosed(m_session, place, std::move(described), [session, place] {
            if (session)
                SealedVFS::takeHeldTable(place, *session);
        });
    }

    const StoreSession& m_session;
    const HeldManifest& m_manifest;
    VerifyMode m_mode;
    std::mutex m_damagedLock;
    std::vector<std::function<void()>> m_later;
    std::vector<std::string> m_damaged;
};

} // namespace

std::vector<std::string> verifyStore(const StoreSession& session, const HeldManifest& manifest, VerifyMode mode)
{
    return Check(session, manifest, mode).run();
}

std::optional<size_t> setAsideDamaged(const StoreSession& session, const HeldManifest& manifest, VerifyMode mode)
{
    auto damaged = verifyStore(session, manifest, mode);
    if (damaged.empty())
        return 0;
    std::vector<std::vector<std::string>> moves;
    for (auto& relative : damaged) {
        auto place = session.root() + "/" + relative;
        std::vector<std::string> moved { place };
        for (auto* suffix : databaseCompanions)
            moved.push_back(place + suffix);
        // Nothing moves unless every one of them that is there is a regular file: a link or a folder left in place
        // would go on into the store, and a link is never followed or moved.
        for (auto& path : moved) {
            if (exists(path) && !regularFile(path))
                return std::nullopt;
        }
        moves.push_back(std::move(moved));
    }
    auto remaining = manifest;
    for (size_t i = 0; i < damaged.size(); ++i) {
        auto& relative = damaged[i];
        auto place = session.root() + "/" + relative;
        for (auto& path : moves[i]) {
            if (exists(path) && rename(path.c_str(), (path + std::string(setAsideSuffix)).c_str()))
                return std::nullopt;
        }
        // The next passport drops its record: a lane-0 file gone without a word would be damage.
        if (std::erase_if(remaining.files, [&](const ManifestFile& file) { return file.path == relative; }))
            noteRemoved(session, place);
    }
    if (!verifyStore(session, remaining, mode).empty())
        return std::nullopt;
    return damaged.size();
}

std::vector<std::string> verifyNetworkStart(const StoreSession& session)
{
    HeldManifest manifest;
    auto passport = session.root() + "/" + passportFileName;
    std::vector<std::string> damaged;
    if (exists(passport)) {
        auto bytes = readWhole(passport, passportLimit);
        auto held = bytes && loadPassport(session, *bytes) ? heldManifest(session) : std::nullopt;
        if (held)
            manifest = std::move(*held);
        else
            damaged.push_back(passportFileName);
    }
    if (damaged.empty())
        damaged = verifyStore(session, manifest, VerifyMode::Crash);
    if (!damaged.empty())
        refuseStore(session);
    return damaged;
}

} // namespace BP::Seal

#pragma clang diagnostic pop
