// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "SealSession.h"

#include "ProcessFolder.h"
#include "StoreCut.h"
#include "WriteRight.h"

#include <CommonCrypto/CommonRandom.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <limits.h>
#include <stdlib.h>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

// Byte layouts are walked with spans and pointers checked against the format's fixed sizes.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-container"

namespace BP::Seal {

namespace {

std::mutex& sessionsLock()
{
    static auto* lock = new std::mutex;
    return *lock;
}

std::vector<std::shared_ptr<const StoreSession>>& sessions()
{
    static auto* list = new std::vector<std::shared_ptr<const StoreSession>>;
    return *list;
}

// One counter for the process on its one lane: two keys may share a nonce, one key never does.
LaneCounter& counter()
{
    static auto* value = new LaneCounter;
    return *value;
}

// A fork's network lane (forkNetworkLane): its own counter, so lane 0's values and its own never meet.
LaneCounter& forkNetworkCounter()
{
    static auto* value = new LaneCounter;
    return *value;
}

// Whether this thread writes a fork's file a network process owns (ForkNetworkWrites).
thread_local bool forkNetworkWrites = false;

// The lane this process was given, or -1 before its first store starts.
std::atomic<int32_t>& processLane()
{
    static std::atomic<int32_t> lane { -1 };
    return lane;
}

// The write right's end spends the lane (WriteRight.h): from then on it gives nothing, as after the process's last cut.
bool rightEnded()
{
    if (WriteRight::allows(mach_continuous_time()))
        return false;
    counter().spend();
    return true;
}

std::atomic<NonceTrace>& trace()
{
    static std::atomic<NonceTrace> function { nullptr };
    return function;
}

std::string withoutTrailingSlash(std::string_view path)
{
    std::string out(path);
    while (out.size() > 1 && out.back() == '/')
        out.pop_back();
    return out;
}

bool under(const std::string& root, std::string_view path)
{
    return path.size() > root.size() && path.compare(0, root.size(), root) == 0 && path[root.size()] == '/';
}

// The root as given and as the file system resolves it: WebKit may name a store's files either way (/var or
// /private/var), and a file it names the other way must not escape the seal.
std::string resolved(const std::string& root)
{
    char buffer[PATH_MAX];
    return realpath(root.c_str(), buffer) ? std::string(buffer) : root;
}

bool writeAll(int fd, const uint8_t* data, size_t size)
{
    while (size) {
        ssize_t written = write(fd, data, size);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            return false;
        data += written;
        size -= static_cast<size_t>(written);
    }
    return true;
}

std::optional<Bytes> readWhole(const std::string& path)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return std::nullopt;
    struct stat info;
    std::optional<Bytes> out;
    // A file encrypted once is a cookie jar, a key, a proxy's description or an HSTS snapshot: none is near this size, and
    // the owner of the Mac could put a sparse file of any size here, read before its header is checked.
    static constexpr off_t largestSingleFile = off_t { 64 } << 20;
    if (!fstat(fd, &info) && info.st_size >= 0 && info.st_size <= largestSingleFile) {
        Bytes data(static_cast<size_t>(info.st_size));
        size_t done = 0;
        while (done < data.size()) {
            ssize_t got = read(fd, data.data() + done, data.size() - done);
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0)
                break;
            done += static_cast<size_t>(got);
        }
        if (done == data.size())
            out = std::move(data);
    }
    close(fd);
    return out;
}

bool syncDirectory(const std::string& path)
{
    auto slash = path.rfind('/');
    if (slash == std::string::npos)
        return false;
    int fd = ::open(path.substr(0, slash ? slash : 1).c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    bool synced = !fsync(fd);
    close(fd);
    return synced;
}

std::optional<StoreKind> singleFileKey(FileKind kind)
{
    switch (kind) {
    case FileKind::Jar:
        return StoreKind::Jar;
    case FileKind::WebCrypto:
        return StoreKind::WebCrypto;
    case FileKind::Proxy:
        return StoreKind::Proxy;
    case FileKind::HSTS:
        return StoreKind::HSTS;
    default:
        return std::nullopt;
    }
}

} // namespace

std::optional<uint64_t> LaneCounter::take()
{
    // The counter only grows: a value past the last stays past it, so nothing taken after the end is ever valid.
    if (m_spent.load())
        return std::nullopt;
    uint64_t value = m_next.fetch_add(1, std::memory_order_relaxed);
    if (!value || value > maxLaneCounter) {
        m_next.store(maxLaneCounter + 1, std::memory_order_relaxed);
        return std::nullopt;
    }
    return value;
}

void setNonceTrace(NonceTrace function)
{
    trace().store(function);
}

StoreSession::StoreSession(std::string root, Bytes branch, uint32_t ssn, uint16_t lane, std::array<Bytes, storeKindCount> keys, Bytes dataKeyHash, StoreRole role)
    : m_root(std::move(root))
    , m_resolvedRoot(resolved(m_root))
    , m_branch(std::move(branch))
    , m_ssn(ssn)
    , m_lane(lane)
    , m_keys(std::move(keys))
    , m_dataKeyHash(std::move(dataKeyHash))
    , m_role(role)
{
}

std::shared_ptr<const StoreSession> StoreSession::start(std::string_view rootPath, ByteSpan dataKey, ByteSpan branch, uint32_t ssn, std::optional<uint16_t> lane)
{
    return startAs(rootPath, dataKey, branch, ssn, lane, StoreRole::Lane);
}

std::shared_ptr<const StoreSession> StoreSession::startFork(std::string_view rootPath, ByteSpan dataKey, ByteSpan branch, uint32_t ssn)
{
    return startAs(rootPath, dataKey, branch, ssn, 0, StoreRole::Fork);
}

std::shared_ptr<const StoreSession> StoreSession::startReader(std::string_view rootPath, ByteSpan dataKey, ByteSpan branch)
{
    return startAs(rootPath, dataKey, branch, 0, std::nullopt, StoreRole::Reader);
}

std::shared_ptr<const StoreSession> StoreSession::startAs(std::string_view rootPath, ByteSpan dataKey, ByteSpan branch, uint32_t ssn, std::optional<uint16_t> lane, StoreRole role)
{
    bool reader = role == StoreRole::Reader;
    if (rootPath.empty() || rootPath.front() != '/' || dataKey.size() != keyBytes || branch.size() != branchBytes || (!reader && (!ssn || !lane)))
        return nullptr;
    auto root = withoutTrailingSlash(rootPath);
    auto dataKeyHash = sha256(dataKey);
    std::lock_guard lock(sessionsLock());
    int32_t expected = -1;
    if (!reader && !processLane().compare_exchange_strong(expected, *lane) && expected != *lane)
        return nullptr;
    for (auto& session : sessions()) {
        if (session->m_root != root)
            continue;
        bool same = constantTimeEqual(session->m_dataKeyHash, dataKeyHash) && constantTimeEqual(session->m_branch, branch) && session->m_ssn == ssn
            && session->m_role == role;
        return same ? session : nullptr;
    }
    // One lane belongs to one session number: a store of another ssn in this process would reuse the counter's values.
    // A reader takes no value of the counter.
    for (auto& session : sessions()) {
        if (!reader && session->m_role != StoreRole::Reader && session->m_ssn != ssn)
            return nullptr;
    }
    std::array<Bytes, storeKindCount> keys;
    for (size_t kind = 0; kind < keys.size(); ++kind) {
        auto key = storeKey(dataKey, branch, static_cast<StoreKind>(kind));
        if (!key)
            return nullptr;
        keys[kind] = std::move(*key);
    }
    auto session = std::make_shared<const StoreSession>(root, Bytes(branch.begin(), branch.end()), ssn, lane.value_or(0), std::move(keys), std::move(dataKeyHash), role);
    sessions().push_back(session);
    if (!reader)
        ProcessFolder::sweep(root + "/" + stagingFolderName, stagingPrefix);
    return session;
}

std::shared_ptr<const StoreSession> StoreSession::forPath(std::string_view path)
{
    std::lock_guard lock(sessionsLock());
    for (auto& session : sessions()) {
        if (under(session->m_root, path) || under(session->m_resolvedRoot, path))
            return session;
    }
    return nullptr;
}

std::shared_ptr<const StoreSession> StoreSession::forRoot(std::string_view rootPath)
{
    if (rootPath.empty())
        return nullptr;
    auto root = withoutTrailingSlash(rootPath);
    auto resolvedRoot = resolved(root);
    std::lock_guard lock(sessionsLock());
    for (auto& session : sessions()) {
        if (session->m_root == root || session->m_resolvedRoot == root || session->m_resolvedRoot == resolvedRoot)
            return session;
    }
    return nullptr;
}

std::shared_ptr<const StoreSession> StoreSession::only()
{
    std::lock_guard lock(sessionsLock());
    return sessions().size() == 1 ? sessions().front() : nullptr;
}

std::optional<std::string> StoreSession::pathFromRoot(std::string_view path) const
{
    for (auto* root : { &m_root, &m_resolvedRoot }) {
        if (under(*root, path))
            return std::string(path.substr(root->size() + 1));
    }
    return std::nullopt;
}

bool StoreSession::encrypts(StoreKind kind) const
{
    if (m_role == StoreRole::Reader)
        return false;
    if (m_role == StoreRole::Fork) {
        switch (kind) {
        case StoreKind::Database:
        case StoreKind::WebCrypto:
        case StoreKind::Proxy:
        case StoreKind::ManifestEncryption:
        case StoreKind::Jar:
        case StoreKind::HSTS:
            return true;
        default:
            return false;
        }
    }
    switch (kind) {
    case StoreKind::Database:
        return true;
    case StoreKind::WebCrypto:
    case StoreKind::Proxy:
    case StoreKind::ManifestEncryption:
        return !m_lane;
    case StoreKind::Jar:
    case StoreKind::HSTS:
        return !!m_lane;
    default:
        return false;
    }
}

ForkNetworkWrites::ForkNetworkWrites(bool network)
    : m_was(forkNetworkWrites)
{
    forkNetworkWrites = network;
}

ForkNetworkWrites::~ForkNetworkWrites()
{
    forkNetworkWrites = m_was;
}

bool StoreSession::onForkNetworkLane() const
{
    return m_role == StoreRole::Fork && forkNetworkWrites;
}

std::optional<std::array<uint8_t, nonceBytes>> StoreSession::nextNonce(StoreKind kind, ByteSpan key) const
{
    if (!encrypts(kind))
        return std::nullopt;
    bool network = onForkNetworkLane();
    auto value = rightEnded() ? std::nullopt : (network ? forkNetworkCounter() : counter()).take();
    auto nonce = value ? sessionNonce(m_ssn, network ? forkNetworkLane : m_lane, *value) : std::nullopt;
    if (auto function = trace().load(); function && nonce) {
        auto print = sha256(key);
        function(print.data(), nonce->data());
    }
    return nonce;
}

uint64_t LaneCounter::last() const
{
    uint64_t next = m_next.load(std::memory_order_relaxed);
    return next ? std::min(next - 1, maxLaneCounter) : 0;
}

uint64_t StoreSession::lastCounter() const
{
    return counter().last();
}

std::optional<SessionNonceFields> StoreSession::forkNetworkHigh() const
{
    uint64_t last = forkNetworkCounter().last();
    if (m_role != StoreRole::Fork || !last)
        return std::nullopt;
    return SessionNonceFields { m_ssn, forkNetworkLane, last };
}

void StoreSession::spendLane() const
{
    counter().spend();
    forkNetworkCounter().spend();
}

void StoreSession::spendProcessLane()
{
    counter().spend();
    forkNetworkCounter().spend();
}

bool StoreSession::writeRightEnded()
{
    return rightEnded();
}

bool StoreSession::laneSpent()
{
    return rightEnded() || counter().spent();
}

std::optional<FileHeader> StoreSession::newHeader(FileKind kind, Bytes salt, Bytes lengthCell) const
{
    if (m_role == StoreRole::Reader)
        return std::nullopt;
    bool network = onForkNetworkLane();
    auto value = rightEnded() ? std::nullopt : (network ? forkNetworkCounter() : counter()).take();
    if (!value)
        return std::nullopt;
    return FileHeader { kind, std::move(salt), m_branch, { m_ssn, network ? forkNetworkLane : m_lane, *value }, std::move(lengthCell) };
}

bool StoreSession::writeSingleFile(const std::string& path, FileKind kind, ByteSpan plain) const
{
    auto kindKey = singleFileKey(kind);
    if (!kindKey)
        return false;
    // From its nonce until its record is noted: a cut describes the write or comes before its nonce.
    ProtectedWrite span;
    // The birth mark is the body's nonce: one encryption under a counter value nothing else takes.
    auto nonce = nextNonce(*kindKey, key(*kindKey));
    auto fields = nonce ? parseSessionNonce(*nonce) : std::nullopt;
    if (!fields)
        return false;
    FileHeader fileHeader { kind, random(saltBytes), m_branch, *fields, { } };
    auto header = buildHeader(key(StoreKind::HeaderMAC), fileHeader);
    auto body = sealSingleFile(key(*kindKey), kind, fileHeader.salt, m_branch, *nonce, plain);
    if (!header || !body)
        return false;
    // Beside `path` a temporary file a kill left would be a protected file no manifest names; in the staging folder it
    // is the process's own, which the check never judges and the next start sweeps with the folder.
    static std::atomic<uint64_t> temporaries;
    auto folder = stagingFolder();
    if (!folder)
        return false;
    auto temporary = *folder + "/" + std::to_string(++temporaries) + ".single";
    int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    bool written = writeAll(fd, header->data(), header->size()) && writeAll(fd, body->data(), body->size()) && !fsync(fd);
    close(fd);
    // A write right that ended meanwhile puts nothing in place (WriteRight.h): the file stays staged and goes.
    if (!written || laneSpent() || ::rename(temporary.c_str(), path.c_str())) {
        unlink(temporary.c_str());
        return false;
    }
    // The disk holds the new file from the rename on: its record follows it whether or not the folder syncs, and a
    // folder that did not sync makes the next cut sync it or fail.
    noteSingleFile(*this, path, kind, fileHeader.salt, *fields, *body);
    if (syncDirectory(path))
        return true;
    noteUnsyncedFolder(*this, path.substr(0, path.rfind('/')));
    return false;
}

std::optional<std::string> StoreSession::stagingFolder() const
{
    std::lock_guard lock(m_stagingLock);
    if (m_stagingReleased)
        return std::nullopt;
    // A fork empties its folder before it writes again, staging folder and all: then a new one is made.
    if (m_stagingFolder && !access(m_stagingFolder->c_str(), F_OK))
        return m_stagingFolder;
    auto parent = m_root + "/" + stagingFolderName;
    if (mkdir(parent.c_str(), 0700) && errno != EEXIST)
        return std::nullopt;
    m_stagingFolder = ProcessFolder::make(parent, stagingPrefix);
    return m_stagingFolder;
}

void StoreSession::releaseStagingFolder() const
{
    std::lock_guard lock(m_stagingLock);
    m_stagingReleased = true;
    // After the write right ended nothing of the store changes on disk (WriteRight.h): the folder goes with the next
    // start's sweep.
    if (writeRightEnded())
        return;
    if (m_stagingFolder)
        ProcessFolder::release(*m_stagingFolder, stagingPrefix);
    else
        ProcessFolder::sweep(m_root + "/" + stagingFolderName, stagingPrefix);
    m_stagingFolder.reset();
}

std::optional<Bytes> StoreSession::readSingleFile(const std::string& path, FileKind kind) const
{
    auto kindKey = singleFileKey(kind);
    auto data = readWhole(path);
    if (!kindKey || !data || data->size() < headerBytes)
        return std::nullopt;
    auto fileHeader = parseHeader(key(StoreKind::HeaderMAC), ByteSpan(*data).first(headerBytes));
    if (!fileHeader || fileHeader->kind != kind || !constantTimeEqual(fileHeader->branch, m_branch))
        return std::nullopt;
    auto body = ByteSpan(*data).subspan(headerBytes);
    auto birth = sessionNonce(fileHeader->birth);
    if (!birth || body.size() < nonceBytes || !std::equal(birth->begin(), birth->end(), body.begin()))
        return std::nullopt;
    return openSingleFile(key(*kindKey), kind, fileHeader->salt, m_branch, body);
}

Bytes StoreSession::random(size_t size)
{
    Bytes out(size);
    // A failing system generator leaves nothing safe to write with.
    if (CCRandomGenerateBytes(out.data(), out.size()) != kCCSuccess)
        abort();
    return out;
}

uint64_t logicalFileSize(std::string_view path, uint64_t physicalSize)
{
    if (!StoreSession::forPath(path))
        return physicalSize;
    auto endsWith = [&](std::string_view suffix) {
        return path.size() > suffix.size() && path.substr(path.size() - suffix.size()) == suffix;
    };
    // A database's tag table and its journal have no counterpart in an unsealed store.
    if (endsWith(".bpt") || endsWith(".bpt-new"))
        return 0;
    int fd = ::open(std::string(path).c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return physicalSize;
    uint8_t magic[8] = { };
    bool got = pread(fd, magic, sizeof(magic), 0) == static_cast<ssize_t>(sizeof(magic));
    close(fd);
    static const uint8_t database[8] = { 'B', 'P', 'D', 'B', '1', 0, 0, 0 };
    static const uint8_t blob[8] = { 'B', 'P', 'B', 'L', '1', 0, 0, 0 };
    if (got && !std::memcmp(magic, database, sizeof(magic)) && physicalSize >= headerBytes)
        return physicalSize - headerBytes;
    if (got && !std::memcmp(magic, blob, sizeof(magic))) {
        if (auto length = blobContentLength(physicalSize))
            return *length;
    }
    return physicalSize;
}

} // namespace BP::Seal

#pragma clang diagnostic pop
