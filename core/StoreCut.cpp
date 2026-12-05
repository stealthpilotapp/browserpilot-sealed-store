// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "StoreCut.h"

#include <CoreFoundation/CoreFoundation.h>
#include <algorithm>
#include <atomic>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <set>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

// Byte layouts are walked with spans and pointers checked against the format's fixed sizes.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-container"

namespace BP::Seal {

namespace {

std::shared_mutex& cutLock()
{
    static auto* lock = new std::shared_mutex;
    return *lock;
}

// What one process knows of one store's protected files since it started it, by path from the root.
struct Known {
    std::map<std::string, ManifestFile> files;
    std::map<std::string, DatabaseDescriber> open;
    std::map<std::string, DatabaseAdopter> adopters;
    std::set<std::string> removed;
    std::set<std::string> unsynced;
    uint64_t cuts { 0 };
    // Refused by the store's check: no cut describes anything this process holds of it.
    bool refused { false };
    // The cuts given out and not yet durable, by the digest of their bytes. A profile process names only its newest,
    // so a few are enough: one older than those is never named.
    std::map<Bytes, uint64_t> given;
};
constexpr size_t givenCutsKept = 8;

std::mutex& knownLock()
{
    static auto* lock = new std::mutex;
    return *lock;
}

std::map<std::string, Known>& known()
{
    static auto* map = new std::map<std::string, Known>;
    return *map;
}

std::map<std::string, HeldManifest>& held()
{
    static auto* map = new std::map<std::string, HeldManifest>;
    return *map;
}

class Out {
public:
    void u8(uint8_t value) { m_out.push_back(value); }
    void number(uint64_t value, size_t size)
    {
        for (size_t i = size; i > 0; --i)
            m_out.push_back(static_cast<uint8_t>(value >> (8 * (i - 1))));
    }
    void bytes(ByteSpan value) { m_out.insert(m_out.end(), value.begin(), value.end()); }
    Bytes take() { return std::move(m_out); }

private:
    Bytes m_out;
};

class In {
public:
    explicit In(ByteSpan data)
        : m_data(data)
    {
    }
    bool take(size_t size, ByteSpan& out)
    {
        if (m_data.size() - m_at < size)
            return false;
        out = m_data.subspan(m_at, size);
        m_at += size;
        return true;
    }
    bool number(size_t size, uint64_t& out)
    {
        ByteSpan bytes;
        if (!take(size, bytes))
            return false;
        out = 0;
        for (uint8_t byte : bytes)
            out = out << 8 | byte;
        return true;
    }
    bool done() const { return m_at == m_data.size(); }

private:
    ByteSpan m_data;
    size_t m_at { 0 };
};

constexpr uint8_t cutMagic[8] = { 'B', 'P', 'C', 'T', '1', 0, 0, 0 };

// A path as APFS compares it: its default volumes ignore case and Unicode normalisation, so two spellings that differ
// only so name one file. Nothing for bytes that are not UTF-8, which then match only themselves.
std::string canonicalPath(const std::string& path)
{
    CFStringRef text = CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(path.data()), static_cast<CFIndex>(path.size()), kCFStringEncodingUTF8, false);
    if (!text)
        return path;
    CFMutableStringRef folded = CFStringCreateMutableCopy(nullptr, 0, text);
    CFRelease(text);
    CFStringNormalize(folded, kCFStringNormalizationFormD);
    CFStringFold(folded, kCFCompareCaseInsensitive, nullptr);
    CFStringNormalize(folded, kCFStringNormalizationFormD);
    CFIndex length = CFStringGetLength(folded), bytes = 0;
    CFStringGetBytes(folded, CFRangeMake(0, length), kCFStringEncodingUTF8, 0, false, nullptr, 0, &bytes);
    std::string out(static_cast<size_t>(bytes), '\0');
    CFStringGetBytes(folded, CFRangeMake(0, length), kCFStringEncodingUTF8, 0, false, reinterpret_cast<UInt8*>(out.data()), bytes, nullptr);
    CFRelease(folded);
    return out;
}

bool exists(const std::string& path)
{
    struct stat info;
    return !lstat(path.c_str(), &info);
}

// Everything this process knows of the store now, the open databases described (and synced with `sync`). The
// describers run outside the lock: the last reference a describer lets go closes its database, which says so here.
// A path WebKit asked to remove is decided here, by the disk: one whose file is gone loses its record, one whose file
// is still there keeps it, and an open database still on disk is no removal at all (a reopen at its path, or a removal of
// its companions only) and describes itself as any other.
std::optional<std::vector<ManifestFile>> describeKnown(const StoreSession& session, bool sync, uint64_t cut, std::vector<std::string>& removed)
{
    std::vector<std::pair<std::string, DatabaseDescriber>> open;
    {
        std::lock_guard lock(knownLock());
        auto& store = known()[session.root()];
        for (auto& [path, describe] : store.open) {
            if (!store.removed.count(path) || exists(session.root() + "/" + path))
                open.emplace_back(path, describe);
        }
    }
    std::vector<std::pair<std::string, ManifestFile>> described;
    std::vector<std::string> failed;
    for (auto& [path, describe] : open) {
        if (auto description = describe(sync, cut))
            described.emplace_back(path, std::move(*description));
        else
            failed.push_back(path);
    }
    // One closing meanwhile no longer describes itself, and its last description comes from its destructor a moment
    // later: it is waited for. One still open after that did not describe itself and fails the cut.
    auto stillOpen = [&] {
        std::lock_guard lock(knownLock());
        auto& store = known()[session.root()];
        return std::any_of(failed.begin(), failed.end(), [&](const std::string& path) { return store.open.count(path) > 0; });
    };
    for (int wait = 0; !failed.empty() && stillOpen() && wait < 200; ++wait)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    std::lock_guard lock(knownLock());
    auto& store = known()[session.root()];
    for (auto& path : failed) {
        if (store.open.count(path))
            return std::nullopt;
    }
    for (auto& [path, file] : described) {
        store.removed.erase(path);
        store.files[path] = std::move(file);
    }
    for (auto& path : store.removed) {
        if (!exists(session.root() + "/" + path))
            store.files.erase(path);
    }
    std::vector<ManifestFile> files;
    for (auto& [path, file] : store.files)
        files.push_back(file);
    removed.assign(store.removed.begin(), store.removed.end());
    return files;
}

// Every open database's tag table takes what the cut numbered `sequence` described; that cut and the ones before it
// are forgotten. The adopters run outside the lock, as the describers: the last reference one lets go closes its
// database.
void adoptSequence(const StoreSession& session, uint64_t sequence)
{
    std::vector<DatabaseAdopter> adopters;
    {
        std::lock_guard lock(knownLock());
        auto& store = known()[session.root()];
        std::erase_if(store.given, [&](auto& entry) { return entry.second <= sequence; });
        for (auto& [path, adopt] : store.adopters)
            adopters.push_back(adopt);
    }
    for (auto& adopt : adopters)
        adopt(sequence);
}

} // namespace

ProtectedWrite::ProtectedWrite()
    : m_lock(cutLock())
{
}

void noteSingleFile(const StoreSession& session, const std::string& path, FileKind kind, ByteSpan salt, const SessionNonceFields& birth, ByteSpan body)
{
    auto relative = session.pathFromRoot(path);
    if (!relative || body.size() < nonceBytes + tagBytes)
        return;
    ManifestFile file;
    file.salt.assign(salt.begin(), salt.end());
    file.kind = kind;
    file.birth = birth;
    file.path = *relative;
    file.nonce.assign(body.begin(), body.begin() + nonceBytes);
    file.tag.assign(body.end() - tagBytes, body.end());
    std::lock_guard lock(knownLock());
    auto& store = known()[session.root()];
    store.removed.erase(*relative);
    store.files[*relative] = std::move(file);
}

void noteUnsyncedFolder(const StoreSession& session, const std::string& folder)
{
    std::lock_guard lock(knownLock());
    known()[session.root()].unsynced.insert(folder);
}

void noteDescribed(const StoreSession& session, ManifestFile file)
{
    std::lock_guard lock(knownLock());
    auto& store = known()[session.root()];
    store.removed.erase(file.path);
    auto path = file.path;
    store.files[path] = std::move(file);
}

void refuseStore(const StoreSession& session)
{
    {
        std::lock_guard lock(knownLock());
        known()[session.root()].refused = true;
    }
    session.spendLane();
}

void noteRemoved(const StoreSession& session, const std::string& path)
{
    auto relative = session.pathFromRoot(path);
    if (!relative)
        return;
    // Only noted: whether the file went is the disk's to say at the next cut (describeKnown). An open database keeps
    // its describer, so one whose companions alone went, or that WebKit opens again, is still described.
    std::lock_guard lock(knownLock());
    auto& store = known()[session.root()];
    // A closed one's journal went with its companions: nothing is left for the table to take.
    if (!store.open.count(*relative))
        store.adopters.erase(*relative);
    store.removed.insert(*relative);
}

void registerDatabase(const StoreSession& session, const std::string& path, DatabaseDescriber describe, DatabaseAdopter adopt)
{
    auto relative = session.pathFromRoot(path);
    if (!relative)
        return;
    std::lock_guard lock(knownLock());
    auto& store = known()[session.root()];
    store.removed.erase(*relative);
    store.open[*relative] = std::move(describe);
    store.adopters[*relative] = std::move(adopt);
}

void databaseClosed(const StoreSession& session, const std::string& path, std::optional<ManifestFile> last, std::function<void()> afterClose)
{
    auto relative = session.pathFromRoot(path);
    if (!relative)
        return;
    std::lock_guard lock(knownLock());
    auto& store = known()[session.root()];
    store.open.erase(*relative);
    store.adopters.erase(*relative);
    if (afterClose)
        store.adopters[*relative] = [afterClose = std::move(afterClose), closedAt = store.cuts, done = std::make_shared<std::atomic<bool>>(false)](uint64_t cut) {
            if (cut > closedAt && !done->exchange(true))
                afterClose();
        };
    if (last)
        store.files[*relative] = std::move(*last);
}

std::optional<Bytes> encodeCut(const Cut& cut)
{
    Manifest records;
    records.prev = Bytes(rootBytes, 0);
    records.cur = Bytes(tokenBytes, 0);
    records.files = cut.files;
    auto manifest = encodeManifest(records);
    auto hw = cut.hw ? sessionNonce(*cut.hw) : std::optional<std::array<uint8_t, nonceBytes>>(std::array<uint8_t, nonceBytes> { });
    if (!manifest || !hw || cut.removed.size() > UINT32_MAX)
        return std::nullopt;
    Out out;
    out.bytes(cutMagic);
    out.u8(cut.hw ? 1 : 0);
    out.bytes(*hw);
    out.number(manifest->size(), 4);
    out.bytes(*manifest);
    out.number(cut.removed.size(), 4);
    for (auto& path : cut.removed) {
        if (path.empty() || path.size() > 1024)
            return std::nullopt;
        out.number(path.size(), 2);
        out.bytes(ByteSpan(reinterpret_cast<const uint8_t*>(path.data()), path.size()));
    }
    return out.take();
}

std::optional<Cut> decodeCut(ByteSpan data)
{
    In in(data);
    ByteSpan magic, hw, manifestBytes;
    uint64_t flag, manifestLength, removedCount;
    if (!in.take(sizeof cutMagic, magic) || !std::equal(magic.begin(), magic.end(), cutMagic) || !in.number(1, flag) || flag > 1 || !in.take(nonceBytes, hw)
        || !in.number(4, manifestLength) || !in.take(manifestLength, manifestBytes) || !in.number(4, removedCount))
        return std::nullopt;
    auto manifest = decodeManifest(manifestBytes);
    auto fields = parseSessionNonce(hw);
    if (!manifest || !fields || (flag && !fields->lane) || (!flag && (fields->ssn || fields->lane || fields->counter)))
        return std::nullopt;
    Cut cut;
    if (flag)
        cut.hw = *fields;
    cut.files = std::move(manifest->files);
    for (uint64_t i = 0; i < removedCount; ++i) {
        uint64_t length;
        ByteSpan path;
        if (!in.number(2, length) || !length || length > 1024 || !in.take(length, path))
            return std::nullopt;
        cut.removed.emplace_back(path.begin(), path.end());
    }
    if (!in.done())
        return std::nullopt;
    return cut;
}

namespace {

bool syncFolder(const std::string& folder)
{
    int fd = ::open(folder.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    bool synced = !fsync(fd);
    close(fd);
    return synced;
}

// The folders a write renamed a file into and could not sync, synced now; false while one still does not.
bool syncUnsyncedFolders(const StoreSession& session)
{
    std::set<std::string> folders;
    {
        std::lock_guard lock(knownLock());
        folders = known()[session.root()].unsynced;
    }
    std::set<std::string> synced;
    for (auto& folder : folders) {
        if (syncFolder(folder))
            synced.insert(folder);
    }
    std::lock_guard lock(knownLock());
    auto& unsynced = known()[session.root()].unsynced;
    for (auto& folder : synced)
        unsynced.erase(folder);
    return synced.size() == folders.size();
}

// The cut with the cut lock held exclusively by the caller.
std::optional<Cut> cutHeld(const StoreSession& session, bool final)
{
    uint64_t last = session.lastCounter();
    Cut cut;
    {
        std::lock_guard lock(knownLock());
        auto& store = known()[session.root()];
        if (store.refused)
            return std::nullopt;
        cut.sequence = ++store.cuts;
    }
    // A network lane always states its place: a launch that wrote nothing yet may still name the files an earlier lane
    // left (StoreVerify), and its cut is told from one of a process that never started a store by this hw.
    if (last || session.lane())
        cut.hw = SessionNonceFields { session.ssn(), session.lane(), last };
    // The lane is spent only after the open databases synced: flushing a tag table takes nonces of its own (the table is
    // not a protected file, so they may follow hw), and a spent lane would leave the final cut without them.
    bool synced = syncUnsyncedFolders(session);
    auto files = describeKnown(session, true, cut.sequence, cut.removed);
    if (final) {
        session.spendLane();
        session.releaseStagingFolder();
    }
    if (!synced || !files)
        return std::nullopt;
    cut.files = std::move(*files);
    return cut;
}

// A path from the root that stays under it: relative, no empty, `.` or `..` component.
bool underRoot(const std::string& path)
{
    if (path.empty() || path.front() == '/' || path.find('\0') != std::string::npos)
        return false;
    size_t start = 0;
    while (start <= path.size()) {
        size_t end = path.find('/', start);
        if (end == std::string::npos)
            end = path.size();
        auto part = std::string_view(path).substr(start, end - start);
        if (part.empty() || part == "." || part == "..")
            return false;
        start = end + 1;
    }
    return true;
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

// The network process's cut as the profile process takes it, against `existing`, the kept records with
// lane 0's own cut over them. Its hw is of this session, on `networkLane` (the lane this process gave the network
// process that answered), and not older than the kept hw on that lane. A cut without hw wrote nothing: its records are
// the existing ones unchanged. Every path is under the root. It describes or removes only
// files born on a network lane, never lane 0's; a file it continues keeps its salt and birth, a new one is born after the
// kept hw and not after the cut's; no salt is named twice or taken from another path.
bool networkCutAdmissible(const StoreSession& session, const Cut& cut, uint16_t networkLane, const HeldManifest& previous, const std::map<std::string, ManifestFile>& existing)
{
    // An empty cut says nothing, whoever sent it; any other needs the lane this process gave.
    if (!cut.hw && cut.files.empty() && cut.removed.empty())
        return true;
    if (!networkLane)
        return false;
    if (cut.hw) {
        if (cut.hw->ssn != session.ssn() || cut.hw->lane != networkLane)
            return false;
        if (previous.hw.ssn == cut.hw->ssn && previous.hw.lane == cut.hw->lane && cut.hw->counter < previous.hw.counter)
            return false;
    }
    std::map<Bytes, std::string> saltPaths;
    // Every comparison of paths is made as the file system makes it (canonicalPath): a lane-0 file named in another
    // case or Unicode form is still lane 0's, and a kept file is never named by a second spelling.
    std::map<std::string, std::string> spellings;
    std::set<std::string> laneZero;
    for (auto& [path, file] : existing) {
        saltPaths[file.salt] = path;
        spellings[canonicalPath(path)] = path;
        if (!file.birth.lane)
            laneZero.insert(canonicalPath(path));
    }
    auto bornOnLaneZero = [&](const std::string& path) {
        return laneZero.contains(canonicalPath(path));
    };
    auto respells = [&](const std::string& path) {
        auto found = spellings.find(canonicalPath(path));
        return found != spellings.end() && found->second != path;
    };
    for (auto& path : cut.removed) {
        if (!underRoot(path) || bornOnLaneZero(path) || respells(path))
            return false;
    }
    std::set<Bytes> named;
    std::set<std::string> namedPaths;
    for (auto& file : cut.files) {
        if (!underRoot(file.path) || !file.birth.lane || bornOnLaneZero(file.path) || respells(file.path) || !named.insert(file.salt).second
            || !namedPaths.insert(canonicalPath(file.path)).second)
            return false;
        auto owner = saltPaths.find(file.salt);
        if (owner != saltPaths.end() && owner->second != file.path)
            return false;
        auto kept = existing.find(file.path);
        bool continues = kept != existing.end() && kept->second.salt == file.salt;
        if (!cut.hw) {
            if (!continues || !sameRecord(kept->second, file))
                return false;
            continue;
        }
        if (continues) {
            auto& birth = kept->second.birth;
            if (birth.ssn != file.birth.ssn || birth.lane != file.birth.lane || birth.counter != file.birth.counter)
                return false;
        } else {
            // A file the kept manifest does not name was born after its cut and not after this cut: as
            // nonces of network lanes, kept hw < birth <= hw. One born in an earlier session or an earlier launch of
            // this one after the last passport (a crash) is so; one older than the kept cut, or from a later lane, is not.
            auto birth = sessionNonce(file.birth);
            auto after = sessionNonce(previous.hw);
            auto upTo = sessionNonce(*cut.hw);
            if (!birth || !after || !upTo || !std::lexicographical_compare(after->begin(), after->end(), birth->begin(), birth->end())
                || std::lexicographical_compare(upTo->begin(), upTo->end(), birth->begin(), birth->end()))
                return false;
        }
    }
    return true;
}

} // namespace

std::optional<Cut> cutStore(const StoreSession& session, bool final)
{
    std::unique_lock lock(cutLock());
    return cutHeld(session, final);
}

void noteCutBytes(const StoreSession& session, uint64_t sequence, ByteSpan digest)
{
    std::lock_guard lock(knownLock());
    auto& given = known()[session.root()].given;
    given[Bytes(digest.begin(), digest.end())] = sequence;
    while (given.size() > givenCutsKept)
        given.erase(std::min_element(given.begin(), given.end(), [](auto& a, auto& b) { return a.second < b.second; }));
}

bool cutDurable(const StoreSession& session, ByteSpan digest)
{
    uint64_t sequence;
    {
        std::lock_guard lock(knownLock());
        auto& store = known()[session.root()];
        auto found = store.given.find(Bytes(digest.begin(), digest.end()));
        if (found == store.given.end())
            return false;
        sequence = found->second;
    }
    adoptSequence(session, sequence);
    return true;
}

bool loadPassport(const StoreSession& session, ByteSpan file)
{
    auto passport = openPassport(session.key(StoreKind::ManifestEncryption), file);
    auto manifest = passport ? decodeManifest(passport->manifest) : std::nullopt;
    auto root = manifest ? manifestRoot(session.key(StoreKind::ManifestMAC), passport->manifest) : std::nullopt;
    if (!root)
        return false;
    HeldManifest kept { manifest->rseq, std::move(*root), std::move(passport->pending), manifest->hw, std::move(manifest->files), 0, manifest->ssn, manifest->hw0, manifest->hrev, manifest->dirty };
    std::lock_guard lock(knownLock());
    held()[session.root()] = std::move(kept);
    return true;
}

PassportBinding loadBoundPassport(const StoreSession& session, const ByteSpan* file, const ServerState& server)
{
    auto branch = session.branch();
    if (server.branch.size() != branchBytes || !std::equal(branch.begin(), branch.end(), server.branch.begin(), server.branch.end()))
        return PassportBinding::NotTheServers;
    bool committed = !server.root.empty();
    if (committed && server.root.size() != rootBytes)
        return PassportBinding::NotTheServers;
    if (!file)
        return committed ? PassportBinding::NotTheServers : PassportBinding::Bound;
    // min_reader is in the open part, bytes 12–15 big-endian after the 8-byte magic and the format: a store a newer
    // reader wrote is not opened at all.
    if (file->size() >= 16 && std::equal(file->begin(), file->begin() + 5, "BPPS1")) {
        uint32_t minReader = static_cast<uint32_t>((*file)[12]) << 24 | static_cast<uint32_t>((*file)[13]) << 16 | static_cast<uint32_t>((*file)[14]) << 8 | (*file)[15];
        if (minReader > formatRead)
            return PassportBinding::TooNew;
    }
    auto passport = openPassport(session.key(StoreKind::ManifestEncryption), *file);
    auto manifest = passport ? decodeManifest(passport->manifest) : std::nullopt;
    auto root = manifest ? manifestRoot(session.key(StoreKind::ManifestMAC), passport->manifest) : std::nullopt;
    if (!root)
        return PassportBinding::DoesNotOpen;
    if (passport->open.branch != server.branch)
        return PassportBinding::NotTheServers;
    if (committed) {
        bool same = *root == server.root && manifest->rseq == server.rseq;
        bool successor = std::any_of(passport->pending.begin(), passport->pending.end(), [&](const PendingRoot& entry) {
            return entry.rseq == server.rseq && entry.root == server.root;
        });
        if (!same && (server.exact || !successor))
            return PassportBinding::NotTheServers;
    }
    // Lane counters start again in every process, so a session number its writer already used would give this
    // process's nonces again under the same keys: the server's number must be above the passport's, or equal only in
    // the process that wrote it, whose lane-0 counter is past that passport's cut. A reader takes no nonce.
    if (session.role() != StoreRole::Reader && (manifest->ssn > session.ssn() || (manifest->ssn == session.ssn() && session.lastCounter() <= manifest->hw0)))
        return PassportBinding::NotTheServers;
    HeldManifest kept { manifest->rseq, std::move(*root), std::move(passport->pending), manifest->hw, std::move(manifest->files), 0, manifest->ssn, manifest->hw0, manifest->hrev, manifest->dirty };
    std::lock_guard lock(knownLock());
    held()[session.root()] = std::move(kept);
    return PassportBinding::Bound;
}

std::vector<PendingRoot> prunedRoots(std::span<const PendingRoot> roots, uint64_t committedRseq)
{
    std::vector<PendingRoot> kept;
    for (auto& entry : roots) {
        if (entry.rseq >= committedRseq)
            kept.push_back(entry);
    }
    std::sort(kept.begin(), kept.end(), [](const PendingRoot& a, const PendingRoot& b) { return a.rseq < b.rseq; });
    return kept;
}

std::optional<Composed> composePassport(const StoreSession& session, const PassportOpen& open, uint32_t wg, ByteSpan cur, const std::optional<Cut>& network, uint16_t networkLane, bool final, uint64_t committedRseq)
{
    if (session.lane() || cur.size() != tokenBytes)
        return std::nullopt;
    // The final passport holds lane 0's writes off from its own cut until the lane is spent: no write takes a nonce
    // between the cut and the passport's own that the passport does not describe.
    std::unique_lock finalLock(cutLock(), std::defer_lock);
    if (final)
        finalLock.lock();
    auto own = final ? cutHeld(session, false) : cutStore(session, false);
    if (!own)
        return std::nullopt;
    HeldManifest previous;
    {
        std::lock_guard lock(knownLock());
        if (auto found = held().find(session.root()); found != held().end())
            previous = found->second;
    }
    std::map<std::string, ManifestFile> files;
    for (auto& file : previous.files)
        files[file.path] = file;
    // A removal is noted when WebKit asks for a deletion: a file still on disk keeps its record until a later cut finds
    // it gone.
    auto apply = [&](const Cut& cut) {
        for (auto& file : cut.files)
            files[file.path] = file;
        for (auto& path : cut.removed) {
            if (!exists(session.root() + "/" + path))
                files.erase(path);
        }
    };
    if (network) {
        auto existing = files;
        for (auto& file : own->files)
            existing[file.path] = file;
        if (!networkCutAdmissible(session, *network, networkLane, previous, existing))
            return std::nullopt;
        apply(*network);
    }
    apply(*own);
    // A network record whose file went without a word (a site's data removed with its folder) is gone from the manifest
    // too. A lane-0 file gone so is damage: no passport, so the close is unclean and the next open names it.
    for (auto it = files.begin(); it != files.end();) {
        if (exists(session.root() + "/" + it->first))
            ++it;
        else if (!it->second.birth.lane)
            return std::nullopt;
        else
            it = files.erase(it);
    }
    Manifest manifest;
    manifest.rseq = previous.rseq + 1;
    manifest.prev = previous.root.empty() ? Bytes(rootBytes, 0) : previous.root;
    manifest.ssn = session.ssn();
    manifest.wg = wg;
    manifest.hw = network && network->hw ? *network->hw : previous.hw;
    // A fork has no network process: what it wrote on its network lane is described up to that lane's last nonce.
    if (auto forked = session.forkNetworkHigh())
        manifest.hw = *forked;
    // hw0 counts only this session's lane 0: 0 when this session has given none before the cut.
    manifest.hw0 = own->hw ? own->hw->counter : 0;
    manifest.cur.assign(cur.begin(), cur.end());
    auto head = passportHead(session).value_or(PassportHead { previous.hrev, previous.dirty });
    manifest.hrev = head.hrev;
    manifest.dirty = head.dirty;
    for (auto& [path, file] : files)
        manifest.files.push_back(file);
    // Salts are the records' identity: two paths of one salt are one file the manifest cannot name twice.
    std::sort(manifest.files.begin(), manifest.files.end(), [](const ManifestFile& a, const ManifestFile& b) { return a.salt < b.salt; });
    manifest.files.erase(std::unique(manifest.files.begin(), manifest.files.end(), [](const ManifestFile& a, const ManifestFile& b) { return a.salt == b.salt; }), manifest.files.end());
    auto bytes = encodeManifest(manifest);
    auto root = bytes ? manifestRoot(session.key(StoreKind::ManifestMAC), *bytes) : std::nullopt;
    if (!root)
        return std::nullopt;
    std::vector<PendingRoot> chain = previous.pending;
    if (!previous.root.empty())
        chain.push_back({ previous.rseq, previous.root });
    auto pending = prunedRoots(chain, committedRseq);
    auto encryption = session.key(StoreKind::ManifestEncryption);
    auto nonce = session.nextNonce(StoreKind::ManifestEncryption, encryption);
    auto passport = nonce ? sealPassport(encryption, open, *nonce, pending, *bytes) : std::nullopt;
    if (final) {
        session.spendLane();
        session.releaseStagingFolder();
    }
    if (!passport)
        return std::nullopt;
    auto described = [](const std::vector<ManifestFile>& records, const SessionNonceFields& hw) {
        Manifest only;
        only.prev = Bytes(rootBytes, 0);
        only.cur = Bytes(tokenBytes, 0);
        only.hw = hw;
        only.files = records;
        return encodeManifest(only);
    };
    bool changed = previous.root.empty() || described(previous.files, previous.hw) != described(manifest.files, manifest.hw) || manifest.hrev != previous.hrev || manifest.dirty != previous.dirty;
    return Composed { std::move(*passport), HeldManifest { manifest.rseq, std::move(*root), std::move(pending), manifest.hw, std::move(manifest.files), own->sequence, manifest.ssn, manifest.hw0, manifest.hrev, manifest.dirty }, changed };
}

void adoptComposed(const StoreSession& session, HeldManifest manifest)
{
    uint64_t own = manifest.ownCut;
    {
        std::lock_guard lock(knownLock());
        held()[session.root()] = std::move(manifest);
    }
    if (own)
        adoptSequence(session, own);
}

namespace {

std::map<std::string, PassportHead>& heads()
{
    static auto* map = new std::map<std::string, PassportHead>;
    return *map;
}

} // namespace

void setPassportHead(const StoreSession& session, PassportHead head)
{
    std::lock_guard lock(knownLock());
    heads()[session.root()] = head;
}

std::optional<PassportHead> passportHead(const StoreSession& session)
{
    std::lock_guard lock(knownLock());
    auto found = heads().find(session.root());
    if (found == heads().end())
        return std::nullopt;
    return found->second;
}

std::optional<HeldManifest> heldManifest(const StoreSession& session)
{
    std::lock_guard lock(knownLock());
    auto found = held().find(session.root());
    if (found == held().end())
        return std::nullopt;
    return found->second;
}

} // namespace BP::Seal

#pragma clang diagnostic pop
