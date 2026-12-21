// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// The purposes rewrap and fork (core/StoreFork) and adopt (core/StoreAdopt). Builds without the engine:
//   make build/tests/store-fork
//   build/tests/store-fork <empty directory>
// A process has one lane and one session number, so the source store is written by two child processes (lane 0 and
// a network lane), and each fork runs in a child of its own; a crash is a child that ends itself mid-fork. The rows
// cover the first session after a fork and the faults a fork must fail on.

#include "IDBKeyCollation.h"
#include "OpenNames.h"
#include "SealSession.h"
#include "SealedFile.h"
#include "SealedOPFS.h"
#include "SealedVFS.h"
#include "StoreAdopt.h"
#include "StoreFork.h"
#include "StoreState.h"
#include "StoreCut.h"
#include "StoreVerify.h"
#include <bp/BPSealedABI.h>

#include <CoreFoundation/CoreFoundation.h>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <copyfile.h>
#include <csignal>
#include <dlfcn.h>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <sqlite3.h>
#include <string>
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <functional>
#include <unistd.h>

using namespace BP::Seal;
namespace fs = std::filesystem;

namespace {

int failures = 0;

// The faults of the write and sync rows: the core's own pwrite (a tag table, the core is linked into this executable, so its
// calls take this definition), and SQLite's own writes and syncs of a database through a VFS under bpvfs (installed as
// the default VFS before bpvfs first asks for it). Each fails its `at`-th call (1-based) on a path ending in its suffix.
namespace fault {
std::string pwriteSuffix, sqliteSuffix;
int pwriteAt = 0, sqliteWriteAt = 0, sqliteSyncAt = 0;
// The calls that met `sqliteSuffix`, failed or not: how many of them a whole fork makes.
int sqliteWrites = 0, sqliteSyncs = 0;

bool endsWith(const std::string& path, const std::string& suffix)
{
    return !suffix.empty() && path.size() >= suffix.size() && !path.compare(path.size() - suffix.size(), suffix.size(), suffix);
}

bool hits(const std::string& path, const std::string& suffix, int& at)
{
    return at && endsWith(path, suffix) && !--at;
}

void clear()
{
    pwriteSuffix.clear(), sqliteSuffix.clear();
    pwriteAt = sqliteWriteAt = sqliteSyncAt = 0;
}

struct ShimFile {
    sqlite3_file base;
    sqlite3_file* real;
    std::string* path;
};
sqlite3_vfs* lower = nullptr;
sqlite3_vfs shimVFS;
sqlite3_io_methods shimMethods;

sqlite3_file* realOf(sqlite3_file* file) { return reinterpret_cast<ShimFile*>(file)->real; }
int shimClose(sqlite3_file* file)
{
    auto* shim = reinterpret_cast<ShimFile*>(file);
    int result = shim->real->pMethods->xClose(shim->real);
    sqlite3_free(shim->real);
    delete shim->path;
    return result;
}
int shimRead(sqlite3_file* f, void* out, int amount, sqlite3_int64 at) { return realOf(f)->pMethods->xRead(realOf(f), out, amount, at); }
int shimWrite(sqlite3_file* f, const void* bytes, int amount, sqlite3_int64 at)
{
    sqliteWrites += endsWith(*reinterpret_cast<ShimFile*>(f)->path, sqliteSuffix);
    if (hits(*reinterpret_cast<ShimFile*>(f)->path, sqliteSuffix, sqliteWriteAt)) {
        if (amount > 1)
            realOf(f)->pMethods->xWrite(realOf(f), bytes, amount / 2, at);
        return SQLITE_FULL;
    }
    return realOf(f)->pMethods->xWrite(realOf(f), bytes, amount, at);
}
int shimTruncate(sqlite3_file* f, sqlite3_int64 size) { return realOf(f)->pMethods->xTruncate(realOf(f), size); }
int shimSync(sqlite3_file* f, int flags)
{
    sqliteSyncs += endsWith(*reinterpret_cast<ShimFile*>(f)->path, sqliteSuffix);
    if (hits(*reinterpret_cast<ShimFile*>(f)->path, sqliteSuffix, sqliteSyncAt))
        return SQLITE_IOERR_FSYNC;
    return realOf(f)->pMethods->xSync(realOf(f), flags);
}
int shimFileSize(sqlite3_file* f, sqlite3_int64* size) { return realOf(f)->pMethods->xFileSize(realOf(f), size); }
int shimLock(sqlite3_file* f, int level) { return realOf(f)->pMethods->xLock(realOf(f), level); }
int shimUnlock(sqlite3_file* f, int level) { return realOf(f)->pMethods->xUnlock(realOf(f), level); }
int shimReserved(sqlite3_file* f, int* out) { return realOf(f)->pMethods->xCheckReservedLock(realOf(f), out); }
int shimControl(sqlite3_file* f, int op, void* argument) { return realOf(f)->pMethods->xFileControl(realOf(f), op, argument); }
int shimSector(sqlite3_file* f) { return realOf(f)->pMethods->xSectorSize(realOf(f)); }
int shimDevice(sqlite3_file* f) { return realOf(f)->pMethods->xDeviceCharacteristics(realOf(f)); }
int shimShmMap(sqlite3_file* f, int page, int size, int extend, void volatile** out) { return realOf(f)->pMethods->xShmMap(realOf(f), page, size, extend, out); }
int shimShmLock(sqlite3_file* f, int offset, int n, int flags) { return realOf(f)->pMethods->xShmLock(realOf(f), offset, n, flags); }
void shimShmBarrier(sqlite3_file* f) { realOf(f)->pMethods->xShmBarrier(realOf(f)); }
int shimShmUnmap(sqlite3_file* f, int remove) { return realOf(f)->pMethods->xShmUnmap(realOf(f), remove); }

int shimOpen(sqlite3_vfs*, sqlite3_filename name, sqlite3_file* file, int flags, int* outFlags)
{
    auto* shim = reinterpret_cast<ShimFile*>(file);
    shim->base.pMethods = nullptr;
    shim->real = static_cast<sqlite3_file*>(sqlite3_malloc(lower->szOsFile));
    if (!shim->real)
        return SQLITE_NOMEM;
    std::memset(shim->real, 0, static_cast<size_t>(lower->szOsFile));
    int result = lower->xOpen(lower, name, shim->real, flags, outFlags);
    if (!shim->real->pMethods) {
        sqlite3_free(shim->real);
        return result;
    }
    shim->path = new std::string(name ? name : "");
    shim->base.pMethods = &shimMethods;
    return result;
}

void install()
{
    lower = sqlite3_vfs_find(nullptr);
    shimMethods = { 2, shimClose, shimRead, shimWrite, shimTruncate, shimSync, shimFileSize, shimLock, shimUnlock, shimReserved, shimControl, shimSector, shimDevice,
        shimShmMap, shimShmLock, shimShmBarrier, shimShmUnmap, nullptr, nullptr };
    shimVFS = *lower;
    shimVFS.szOsFile = sizeof(ShimFile);
    shimVFS.zName = "store-fork-faults";
    shimVFS.pNext = nullptr;
    shimVFS.xOpen = shimOpen;
    sqlite3_vfs_register(&shimVFS, 1);
}
} // namespace fault

} // namespace

extern "C" ssize_t pwrite(int fd, const void* bytes, size_t length, off_t offset)
{
    static auto real = reinterpret_cast<ssize_t (*)(int, const void*, size_t, off_t)>(dlsym(RTLD_NEXT, "pwrite"));
    char path[MAXPATHLEN];
    if (fault::pwriteAt && fcntl(fd, F_GETPATH, path) != -1 && fault::hits(path, fault::pwriteSuffix, fault::pwriteAt)) {
        errno = ENOSPC;
        return -1;
    }
    return real(fd, bytes, length, offset);
}

namespace {

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        failures++;
}

Bytes filled(size_t size, uint8_t value)
{
    return Bytes(size, value);
}

Bytes readFile(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(in), { });
}

void writePlain(const std::string& path, const std::string& text)
{
    fs::create_directories(fs::path(path).parent_path());
    std::ofstream(path, std::ios::binary) << text;
}

const Bytes sourceKey = filled(32, 0x11), sourceBranch = filled(16, 0x22);
const Bytes keyID = filled(16, 0x33), profileID = filled(16, 0x44);
const Bytes serverHalf = filled(32, 0x55), personHalf = filled(32, 0x66), transferHalf = filled(32, 0x77), transferSecret = filled(32, 0x88);
const Bytes nextServerHalf = filled(32, 0x99), nextPersonHalf = filled(32, 0xaa);
const Bytes skShared = filled(32, 0x01), phShared = filled(32, 0x02), senderPoint = [] {
    Bytes point(65, 0x05);
    point[0] = 0x04;
    return point;
}();
const std::string ticket = "header.claims.signature";
const uint32_t generation = 3;
const Bytes webCrypto = filled(48, 0xc1), proxy = filled(40, 0xc2), jar = filled(300, 0xc3), hsts = filled(90, 0xc4);
const Bytes blob = [] {
    Bytes content(200000);
    for (size_t i = 0; i < content.size(); ++i)
        content[i] = static_cast<uint8_t>(i * 7);
    return content;
}();
const Bytes opfs = [] {
    Bytes content(10000);
    for (size_t i = 0; i < content.size(); ++i)
        content[i] = static_cast<uint8_t>(i * 13 + 1);
    return content;
}();

Bytes tokenHash()
{
    std::string token = "transfer-token-for-the-test";
    return sha256(ByteSpan(reinterpret_cast<const uint8_t*>(token.data()), token.size()));
}

Bytes sealedSK(std::vector<ServerKeyField> fields)
{
    return *sealServerKeyField(skShared, senderPoint, ticket, profileID, fields);
}

Bytes sealedPH(std::vector<std::pair<uint8_t, Bytes>> records)
{
    std::vector<ServerKeyField> fields;
    for (auto& [type, value] : records)
        fields.push_back({ static_cast<ServerKeyRecord>(type), value });
    return *sealPersonHalfTransfer(phShared, senderPoint, ticket, profileID, fields);
}

Bytes wrapOf(ByteSpan dataKey, ByteSpan branch)
{
    auto key = *wrapKey(serverHalf, personHalf, keyID, generation);
    return *wrap(key, dataKey, keyID, generation, branch, filled(12, 0x0c));
}

Bytes transferWrapOf(ByteSpan dataKey, ByteSpan secret)
{
    auto key = *transferWrapKey(transferHalf, secret, tokenHash());
    return *wrapTransfer(key, dataKey, tokenHash(), sourceBranch, filled(12, 0x0d));
}

void rewrapRows()
{
    auto senderWrap = wrapOf(sourceKey, sourceBranch);
    Bytes made;
    bool next = true;
    auto sk = sealedSK({ { ServerKeyRecord::ServerHalf, serverHalf }, { ServerKeyRecord::Wrap, senderWrap }, { ServerKeyRecord::TransferHalf, transferHalf } });
    auto ph = sealedPH({ { 0x01, personHalf }, { 0x04, transferSecret } });
    auto result = Fork::rewrap(skShared, phShared, ticket, profileID, sk, ph, keyID, generation, sourceBranch, tokenHash(), made, next);
    check(result == Fork::KeyResult::Done && made.size() == wrapBytes && !next, "rewrap of a transfer makes a 60-byte W_t");
    auto opened = unwrapTransfer(*transferWrapKey(transferHalf, transferSecret, tokenHash()), made, tokenHash(), sourceBranch);
    check(opened && *opened == sourceKey, "W_t opens with S_t, T and the token to the sender's D (round trip)");
    auto otherSecret = filled(32, 0x89);
    check(!unwrapTransfer(*transferWrapKey(transferHalf, otherSecret, tokenHash()), made, tokenHash(), sourceBranch), "W_t does not open with another T");
    check(!unwrapTransfer(*transferWrapKey(transferHalf, transferSecret, tokenHash()), made, tokenHash(), filled(16, 0x23)), "W_t does not open under another branch");

    result = Fork::rewrap(skShared, phShared, ticket, profileID, sk, ph, keyID, generation, sourceBranch, { }, made, next);
    check(result == Fork::KeyResult::TransferWrong, "rewrap of a transfer without its token is refused");
    auto phNoSecret = sealedPH({ { 0x01, personHalf } });
    result = Fork::rewrap(skShared, phShared, ticket, profileID, sk, phNoSecret, keyID, generation, sourceBranch, tokenHash(), made, next);
    check(result == Fork::KeyResult::TransferWrong, "rewrap of a transfer without T is refused");
    auto phWrong = sealedPH({ { 0x01, filled(32, 0x67) }, { 0x04, transferSecret } });
    result = Fork::rewrap(skShared, phShared, ticket, profileID, sk, phWrong, keyID, generation, sourceBranch, tokenHash(), made, next);
    check(result == Fork::KeyResult::PersonHalfWrong, "rewrap with another person half: PERSON_HALF_WRONG");
    auto skNoTarget = sealedSK({ { ServerKeyRecord::ServerHalf, serverHalf }, { ServerKeyRecord::Wrap, senderWrap } });
    result = Fork::rewrap(skShared, phShared, ticket, profileID, skNoTarget, ph, keyID, generation, sourceBranch, tokenHash(), made, next);
    check(result == Fork::KeyResult::NoTarget, "rewrap with neither the next S nor S_t: no target");
    auto skNoWrap = sealedSK({ { ServerKeyRecord::ServerHalf, serverHalf }, { ServerKeyRecord::TransferHalf, transferHalf } });
    result = Fork::rewrap(skShared, phShared, ticket, profileID, skNoWrap, ph, keyID, generation, sourceBranch, tokenHash(), made, next);
    check(result == Fork::KeyResult::NoWrap, "rewrap of a store without W: no wrap");
    result = Fork::rewrap(filled(32, 0x03), phShared, ticket, profileID, sk, ph, keyID, generation, sourceBranch, tokenHash(), made, next);
    check(result == Fork::KeyResult::ServerKeyFieldInvalid, "an sk sealed to another key is refused");
    result = Fork::rewrap(skShared, phShared, "another.ticket.sig", profileID, sk, ph, keyID, generation, sourceBranch, tokenHash(), made, next);
    check(result == Fork::KeyResult::ServerKeyFieldInvalid, "an sk of another ticket is refused");

    auto skNext = sealedSK({ { ServerKeyRecord::ServerHalf, serverHalf }, { ServerKeyRecord::Wrap, senderWrap }, { ServerKeyRecord::NextServerHalf, nextServerHalf } });
    auto phNext = sealedPH({ { 0x01, personHalf }, { 0x02, nextPersonHalf } });
    result = Fork::rewrap(skShared, phShared, ticket, profileID, skNext, phNext, keyID, generation, sourceBranch, { }, made, next);
    opened = result == Fork::KeyResult::Done ? unwrap(*wrapKey(nextServerHalf, nextPersonHalf, keyID, generation + 1), made, keyID, generation + 1, sourceBranch) : std::nullopt;
    check(next && opened && *opened == sourceKey, "rewrap of a generation change: W of the next generation opens to the same D");
    result = Fork::rewrap(skShared, phShared, ticket, profileID, skNext, ph, keyID, generation, sourceBranch, tokenHash(), made, next);
    check(result == Fork::KeyResult::PersonHalfInvalid, "a generation change without the next P_k is refused");

    check(Fork::ticketAdmits("rewrap", "rewrap", 200, 100) && Fork::ticketAdmits("fork", "fork", 200, 100), "a ticket of the purpose admits it");
    check(!Fork::ticketAdmits("fork", "rewrap", 200, 100) && !Fork::ticketAdmits("rewrap", "open", 200, 100) && !Fork::ticketAdmits("open", "open", 200, 100),
        "a ticket of another purpose, or open, admits no purpose job");
    check(!Fork::ticketAdmits("fork", "fork", 200, 200) && !Fork::ticketAdmits("rewrap", "rewrap", 100, 150), "an ended ticket admits nothing");
}

void forkKeyRows()
{
    auto targetSK = [](std::optional<Bytes> targetWrap, Bytes wt) {
        std::vector<ServerKeyField> fields { { ServerKeyRecord::ServerHalf, serverHalf } };
        if (targetWrap)
            fields.push_back({ ServerKeyRecord::Wrap, *targetWrap });
        fields.push_back({ ServerKeyRecord::TransferHalf, transferHalf });
        fields.push_back({ ServerKeyRecord::TransferWrap, wt });
        return sealedSK(fields);
    };
    auto wt = transferWrapOf(sourceKey, transferSecret);
    auto ph = sealedPH({ { 0x01, personHalf }, { 0x04, transferSecret } });
    Bytes branch(16, 0), source, target, targetWrap;
    bool born = false;
    auto result = Fork::forkKeys(skShared, phShared, ticket, profileID, targetSK(std::nullopt, wt), ph, keyID, generation, tokenHash(), sourceBranch, { }, branch, source, target, targetWrap, born);
    check(result == Fork::KeyResult::Done && born && source == sourceKey, "fork of an unborn record: the sender's D from W_t, a new D'");
    check(target.size() == 32 && target != sourceKey && branch != Bytes(16, 0) && branch != sourceBranch, "the new D' and branch are not the sender's");
    auto opened = unwrap(*wrapKey(serverHalf, personHalf, keyID, generation), targetWrap, keyID, generation, branch);
    check(opened && *opened == target, "W' opens to D' with this record's S and P_k");

    Bytes keptBranch = branch, again, againTarget, againWrap;
    result = Fork::forkKeys(skShared, phShared, ticket, profileID, targetSK(std::nullopt, wt), ph, keyID, generation, tokenHash(), sourceBranch, targetWrap, keptBranch, again, againTarget, againWrap, born);
    check(result == Fork::KeyResult::Done && !born && againTarget == target && keptBranch == branch, "a kept birth gives the same D' again");
    Bytes preparedBranch = branch;
    result = Fork::forkKeys(skShared, phShared, ticket, profileID, targetSK(targetWrap, wt), ph, keyID, generation, tokenHash(), sourceBranch, { }, preparedBranch, again, againTarget, againWrap, born);
    check(result == Fork::KeyResult::Done && !born && againTarget == target && againWrap == targetWrap, "a prepared record's W gives D'");
    Bytes otherBranch = filled(16, 0x31);
    result = Fork::forkKeys(skShared, phShared, ticket, profileID, targetSK(targetWrap, wt), ph, keyID, generation, tokenHash(), sourceBranch, { }, otherBranch, again, againTarget, againWrap, born);
    check(result == Fork::KeyResult::PersonHalfWrong, "the server's W under another branch is refused");

    auto phWrongT = sealedPH({ { 0x01, personHalf }, { 0x04, filled(32, 0x87) } });
    result = Fork::forkKeys(skShared, phShared, ticket, profileID, targetSK(std::nullopt, wt), phWrongT, keyID, generation, tokenHash(), sourceBranch, { }, branch, source, target, targetWrap, born);
    check(result == Fork::KeyResult::TransferWrong && source.empty() && target.empty(), "a wrong T opens nothing: TRANSFER_WRONG");
    auto otherToken = sha256(filled(5, 0x01));
    result = Fork::forkKeys(skShared, phShared, ticket, profileID, targetSK(std::nullopt, wt), ph, keyID, generation, otherToken, sourceBranch, { }, branch, source, target, targetWrap, born);
    check(result == Fork::KeyResult::TransferWrong, "another transfer's token opens nothing");
    result = Fork::forkKeys(skShared, phShared, ticket, profileID, targetSK(std::nullopt, wt), ph, keyID, generation, tokenHash(), filled(16, 0x21), { }, branch, source, target, targetWrap, born);
    check(result == Fork::KeyResult::TransferWrong, "another source branch opens nothing");
    auto skNoTransfer = sealedSK({ { ServerKeyRecord::ServerHalf, serverHalf } });
    result = Fork::forkKeys(skShared, phShared, ticket, profileID, skNoTransfer, ph, keyID, generation, tokenHash(), sourceBranch, { }, branch, source, target, targetWrap, born);
    check(result == Fork::KeyResult::NoTarget, "a fork ticket without S_t and W_t: no target");
}

// A backup restored as a copy under a new id is forked from its own source, whose D the server's sk gives by
// its source S and W (0x06, 0x07) and the person's ph by the source's P_k (0x03), for the ticket's `src`, so a copy of an own sealed profile
// is written under its new key.
void copyKeyRows()
{
    const Bytes sourceKeyID = filled(16, 0x3a), sourceServerHalf = filled(32, 0x5a), sourcePersonHalf = filled(32, 0x6a);
    constexpr uint32_t sourceGeneration = 2;
    auto sourceWrap = *wrap(*wrapKey(sourceServerHalf, sourcePersonHalf, sourceKeyID, sourceGeneration), sourceKey, sourceKeyID, sourceGeneration, sourceBranch, filled(12, 0x0b));
    auto copySK = [&](std::optional<Bytes> targetWrap) {
        std::vector<ServerKeyField> fields { { ServerKeyRecord::ServerHalf, serverHalf } };
        if (targetWrap)
            fields.push_back({ ServerKeyRecord::Wrap, *targetWrap });
        fields.push_back({ ServerKeyRecord::SourceServerHalf, sourceServerHalf });
        fields.push_back({ ServerKeyRecord::SourceWrap, sourceWrap });
        return sealedSK(fields);
    };
    auto ph = sealedPH({ { 0x01, personHalf }, { 0x03, sourcePersonHalf } });
    Bytes branch(16, 0), source, target, targetWrap;
    bool born = false;
    auto result = Fork::copyKeys(skShared, phShared, ticket, profileID, copySK(std::nullopt), ph, sourceKeyID, sourceGeneration, sourceBranch, keyID, generation, { }, branch,
        source, target, targetWrap, born);
    check(result == Fork::KeyResult::Done && born && source == sourceKey, "copy of an own profile: the source's D from its S, W and P_k, a new D'");
    check(target.size() == 32 && target != sourceKey && branch != sourceBranch, "the copy's D' and branch are its own");
    auto opened = unwrap(*wrapKey(serverHalf, personHalf, keyID, generation), targetWrap, keyID, generation, branch);
    check(opened && *opened == target, "the copy's W' opens to D' with its record's S and P_k");
    Bytes prepared = branch, again, againTarget, againWrap;
    result = Fork::copyKeys(skShared, phShared, ticket, profileID, copySK(targetWrap), ph, sourceKeyID, sourceGeneration, sourceBranch, keyID, generation, { }, prepared, again,
        againTarget, againWrap, born);
    check(result == Fork::KeyResult::Done && !born && againTarget == target, "the copy's prepared record gives the same D' again");
    auto wrongPerson = sealedPH({ { 0x01, personHalf }, { 0x03, filled(32, 0x6b) } });
    result = Fork::copyKeys(skShared, phShared, ticket, profileID, copySK(std::nullopt), wrongPerson, sourceKeyID, sourceGeneration, sourceBranch, keyID, generation, { }, branch,
        source, target, targetWrap, born);
    check(result == Fork::KeyResult::SourceWrong && source.empty() && target.empty(), "another source P_k opens nothing: SOURCE_WRONG");
    result = Fork::copyKeys(skShared, phShared, ticket, profileID, copySK(std::nullopt), ph, sourceKeyID, sourceGeneration, filled(16, 0x21), keyID, generation, { }, branch,
        source, target, targetWrap, born);
    check(result == Fork::KeyResult::SourceWrong, "a copied store of another branch than the source's wrap opens nothing");
    result = Fork::copyKeys(skShared, phShared, ticket, profileID, copySK(std::nullopt), ph, filled(16, 0x3b), sourceGeneration, sourceBranch, keyID, generation, { }, branch,
        source, target, targetWrap, born);
    check(result == Fork::KeyResult::SourceWrong, "another source key record opens nothing");
    result = Fork::copyKeys(skShared, phShared, ticket, profileID, sealedSK({ { ServerKeyRecord::ServerHalf, serverHalf } }), ph, sourceKeyID, sourceGeneration, sourceBranch,
        keyID, generation, { }, branch, source, target, targetWrap, born);
    check(result == Fork::KeyResult::NoTarget, "a fork ticket without the source's S and W: no source");
    result = Fork::copyKeys(skShared, phShared, ticket, profileID, copySK(std::nullopt), sealedPH({ { 0x01, personHalf } }), sourceKeyID, sourceGeneration, sourceBranch, keyID,
        generation, { }, branch, source, target, targetWrap, born);
    check(result == Fork::KeyResult::NoTarget, "a ph without the source's P_k: no source");
}

// The source store, as a network process (lane 1) and the profile process (lane 0) of one session leave it at a clean
// close: the network process's final cut, then lane 0's final passport naming both lanes' files.
// A file that starts as a store's database does: the magic and a header's worth of bytes.
Bytes lookingSealed()
{
    Bytes bytes { 'B', 'P', 'D', 'B', '1', 0, 0, 0 };
    bytes.resize(4096, 0x5a);
    return bytes;
}

void writeSourceLaneZero(const std::string& root, const std::string& networkCut)
{
    auto session = StoreSession::start(root, sourceKey, sourceBranch, 7, 0);
    check(!!session && BP::SealedVFS::install(), "the source starts on lane 0");
    if (!session)
        return;
    check(session->writeSingleFile(root + "/WebCrypto.bpk", FileKind::WebCrypto, webCrypto), "source: WebCrypto key");
    check(session->writeSingleFile(root + "/Proxy.bpx", FileKind::Proxy, proxy), "source: proxy");
    fs::create_directories(root + "/IndexedDB/site");
    sqlite3* db = nullptr;
    auto path = root + "/IndexedDB/site/IndexedDB.sqlite3";
    bool made = sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, BP::SealedVFS::vfsFor(path)) == SQLITE_OK && BP::SealedVFS::prepare(db)
        && sqlite3_exec(db, "CREATE TABLE t(k INTEGER PRIMARY KEY, v BLOB); WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400) "
                            "INSERT INTO t SELECT i, randomblob(300) FROM n; INSERT INTO t VALUES (1000, 'the-mark');",
               nullptr, nullptr, nullptr)
            == SQLITE_OK;
    check(made && sqlite3_close(db) == SQLITE_OK, "source: a closed database");
    fs::create_directories(root + "/Cache");
    check(BP::SealedFile::write(root + "/Cache/record", blob), "source: an immutable file");
    // What the engine writes as immutable files outside any database (SPEC "Open"): a device-id salt under its one-way
    // name and an origin's empty `persisted` mark. A site sees the same device ids on every Mac of the profile only if
    // they travel.
    fs::create_directories(root + "/DeviceSalts/1");
    fs::create_directories(root + "/Origins/top/frame");
    check(BP::SealedFile::write(root + "/DeviceSalts/1/" + std::string(48, 'a'), blob) && BP::SealedFile::write(root + "/Origins/top/frame/persisted", { }),
        "source: a device-id salt's file and a site's mark");
    fs::create_directories(root + "/OPFS");
    auto file = root + "/OPFS/file";
    close(::open(file.c_str(), O_WRONLY | O_CREAT, 0600));
    auto key = BP::SealedOPFS::prepare(file);
    int fd = ::open(file.c_str(), O_RDWR);
    bool written = false;
    if (key && fd >= 0) {
        BP::SealedOPFS::File opened(fd, *key);
        auto count = opened.write(opfs, 0);
        written = count && *count == opfs.size() && opened.flush();
    }
    close(fd);
    check(written, "source: an OPFS file");
    writePlain(root + "/Downloads/a.txt", "a file the person downloaded");
    // The person's and the app's files are theirs whatever their bytes or names: a download that starts as a store's
    // database does, one named like a WAL, an extension's own file. The extensions' storage is the store's.
    auto looks = lookingSealed();
    writePlain(root + "/Downloads/looks-sealed.bin", std::string(looks.begin(), looks.end()));
    writePlain(root + "/Downloads/notes-wal", "a download named like a WAL");
    writePlain(root + "/Extensions/one/manifest.json", "an extension's own file");
    fs::create_directories(root + "/Extensions/Storage/one");
    auto storage = root + "/Extensions/Storage/one/LocalStorage.db";
    bool stored = sqlite3_open_v2(storage.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, BP::SealedVFS::vfsFor(storage)) == SQLITE_OK
        && sqlite3_exec(db, "CREATE TABLE kv(k TEXT, v TEXT); INSERT INTO kv VALUES ('secret', 'an extension keeps');", nullptr, nullptr, nullptr) == SQLITE_OK;
    check(stored && sqlite3_close(db) == SQLITE_OK, "source: an extension's storage, a database of the store");
    auto network = decodeCut(readFile(networkCut));
    PassportOpen open { 1, 1, sourceBranch, keyID, generation, wrapOf(sourceKey, sourceBranch) };
    auto composed = network ? composePassport(*session, open, 1, filled(16, 0x0f), network, 1, true, 0) : std::nullopt;
    check(!!composed, "source: the final passport names both lanes' files");
    if (composed) {
        std::ofstream(root + "/" + passportFileName, std::ios::binary).write(reinterpret_cast<const char*>(composed->passport.data()), static_cast<std::streamsize>(composed->passport.size()));
        adoptComposed(*session, composed->manifest);
    }
    writePlain(root + "/store.bpstate", "the sender's state");
    writePlain(root + "/app.bpaf", std::string("BPAF1") + std::string(59, '\0'));
    writePlain(root + "/bp-staging/p-0/staged", "never named");
}

void writeSourceNetworkLane(const std::string& root, const std::string& networkCut)
{
    auto session = StoreSession::start(root, sourceKey, sourceBranch, 7, 1);
    check(!!session && BP::SealedVFS::install(), "the source starts on lane 1");
    if (!session)
        return;
    check(session->writeSingleFile(root + "/Cookies.bpj", FileKind::Jar, jar), "source: cookies");
    check(session->writeSingleFile(root + "/HSTS.bphs", FileKind::HSTS, hsts), "source: HSTS");
    fs::create_directories(root + "/LocalStorage");
    sqlite3* db = nullptr;
    auto path = root + "/LocalStorage/site.sqlite3";
    bool made = sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, BP::SealedVFS::vfsFor(path)) == SQLITE_OK && BP::SealedVFS::prepare(db)
        && sqlite3_exec(db, "PRAGMA wal_autocheckpoint=0; CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT); INSERT INTO kv VALUES ('a', 'committed in the WAL');",
               nullptr, nullptr, nullptr)
            == SQLITE_OK;
    check(made, "source: a database whose last commit is only in its WAL");
    auto cut = cutStore(*session, true);
    auto bytes = cut ? encodeCut(*cut) : std::nullopt;
    check(!!bytes, "source: the network process's final cut");
    if (bytes)
        std::ofstream(networkCut, std::ios::binary).write(reinterpret_cast<const char*>(bytes->data()), static_cast<std::streamsize>(bytes->size()));
    // Ends without closing the database, as a network process leaves it at the profile's close: the WAL stays.
    std::fflush(stdout);
    _exit(failures ? 1 : 0);
}

std::map<std::string, Bytes> snapshot(const std::string& root)
{
    std::map<std::string, Bytes> files;
    std::error_code error;
    for (auto& entry : fs::recursive_directory_iterator(root, error)) {
        if (entry.is_regular_file())
            files[entry.path().string().substr(root.size() + 1)] = readFile(entry.path().string());
    }
    return files;
}

int runChild(const std::function<void()>& part)
{
    std::fflush(stdout);
    pid_t child = fork();
    if (!child) {
        failures = 0;
        part();
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    }
    int status = 0;
    waitpid(child, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}

void copyTree(const std::string& from, const std::string& to)
{
    copyfile(from.c_str(), to.c_str(), nullptr, COPYFILE_ALL | COPYFILE_RECURSIVE);
}

const Bytes targetKey = filled(32, 0xd1), targetBranch = filled(16, 0xd2);
constexpr uint32_t targetSsn = 9;

// A whole fork as the profile process does it: the store written, its first passport, the swap.
void forkWhole(const std::string& directory, std::function<void(uint64_t, uint64_t)> progress = [](uint64_t, uint64_t) { })
{
    std::string failure;
    bool written = Fork::writeStore(directory, directory, sourceKey, sourceBranch, targetKey, targetBranch, targetSsn, progress, failure);
    check(written, "the fork writes the new store" + (failure.empty() ? "" : ": " + failure));
    if (!written)
        return;
    auto work = Fork::workFolder(directory);
    auto writer = StoreSession::forRoot(work);
    // The system's SQLite keeps a WAL it checkpointed, empty.
    std::error_code none;
    check(fs::file_size(work + "/LocalStorage/site.sqlite3-wal", none) == 0 && fs::file_size(work + "/IndexedDB/site/IndexedDB.sqlite3-wal", none) == 0,
        "the new databases are closed with their WAL checkpointed into the main file");
    // What the new store holds, read under its own key before it takes the folder's name.
    sqlite3* db = nullptr;
    auto path = work + "/IndexedDB/site/IndexedDB.sqlite3";
    sqlite3_stmt* statement = nullptr;
    std::string mark;
    int rows = 0;
    if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY, BP::SealedVFS::name) == SQLITE_OK
        && sqlite3_prepare_v2(db, "SELECT count(*), (SELECT v FROM t WHERE k = 1000) FROM t", -1, &statement, nullptr) == SQLITE_OK && sqlite3_step(statement) == SQLITE_ROW) {
        rows = sqlite3_column_int(statement, 0);
        mark = reinterpret_cast<const char*>(sqlite3_column_text(statement, 1));
    }
    sqlite3_finalize(statement);
    sqlite3_close(db);
    check(rows == 401 && mark == "the-mark", "the new database holds every row of the source's");
    path = work + "/LocalStorage/site.sqlite3";
    std::string value;
    if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY, BP::SealedVFS::name) == SQLITE_OK
        && sqlite3_prepare_v2(db, "SELECT v FROM kv WHERE k = 'a'", -1, &statement, nullptr) == SQLITE_OK && sqlite3_step(statement) == SQLITE_ROW)
        value = reinterpret_cast<const char*>(sqlite3_column_text(statement, 0));
    sqlite3_finalize(statement);
    sqlite3_close(db);
    check(value == "committed in the WAL", "a commit the source held only in its WAL is in the new database");
    check(writer && writer->readSingleFile(work + "/WebCrypto.bpk", FileKind::WebCrypto) == webCrypto && writer->readSingleFile(work + "/Proxy.bpx", FileKind::Proxy) == proxy
            && writer->readSingleFile(work + "/Cookies.bpj", FileKind::Jar) == jar && writer->readSingleFile(work + "/HSTS.bphs", FileKind::HSTS) == hsts,
        "the files encrypted once read back under the new key");
    auto copied = BP::SealedFile::read(work + "/Cache/record", 1 << 20);
    check(copied && *copied == blob, "the immutable file reads back under the new key");
    auto salt = BP::SealedFile::read(work + "/DeviceSalts/1/" + std::string(48, 'a'), 1 << 20);
    auto persisted = BP::SealedFile::read(work + "/Origins/top/frame/persisted", 1 << 20);
    check(salt && *salt == blob && persisted && persisted->empty(), "the device-id salt's file and the site's mark read back under the new key");
    auto key = BP::SealedOPFS::keyOf(work + "/OPFS/file");
    int fd = ::open((work + "/OPFS/file").c_str(), O_RDONLY);
    Bytes back(opfs.size());
    bool same = false;
    if (key && fd >= 0) {
        BP::SealedOPFS::File opened(fd, *key);
        auto size = opened.size();
        auto got = opened.read(back, 0);
        same = size && *size == opfs.size() && got && *got == opfs.size() && back == opfs;
    }
    close(fd);
    check(same, "the OPFS file reads back under the new key");
    check(readFile(work + "/Downloads/a.txt") == readFile(directory + "/Downloads/a.txt"), "a file the person put there is copied as it is");
    // Nor a staging folder: not the source's, nor the fork process's own its files encrypted once went through.
    check(!fs::exists(work + "/store.bppass") && !fs::exists(work + "/app.bpaf") && !fs::exists(work + "/bp-staging"),
        "the sender's passport, the app's file under the sender's root and staged blobs stay behind");

    // The passport the profile process writes before the swap, final: lane 0 is spent after it.
    uint8_t passport[1 << 16], root[32];
    size_t length = 0;
    uint64_t rseq = 0;
    bool changed = false;
    Bytes cur = filled(16, 0x0e);
    bool composed = bp_sealed_passport_compose(work.c_str(), keyID.data(), generation, wrapOf(targetKey, targetBranch).data(), 1, cur.data(), nullptr, 0, 0, true, 0, passport,
        sizeof(passport), &length, root, &rseq, &changed);
    std::ofstream(work + "/store.bppass", std::ios::binary).write(reinterpret_cast<const char*>(passport), static_cast<std::streamsize>(length));
    check(composed && rseq == 1 && bp_sealed_passport_adopt(work.c_str(), root), "the new store's first passport is composed from the fork's own cut");
    auto held = heldManifest(*writer);
    size_t databases = 0, singles = 0;
    for (auto& file : held ? held->files : std::vector<ManifestFile> { }) {
        databases += file.kind == FileKind::Database;
        singles += file.kind != FileKind::Database;
    }
    check(databases == 3 && singles == 4, "its manifest names the three databases, an extension's storage among them, and the four files encrypted once");
    check(!writer->writeSingleFile(work + "/after", FileKind::WebCrypto, webCrypto), "after its final passport the fork writes nothing more");
    check(Fork::swap(directory) && Fork::stage(directory) == Fork::Stage::Written, "the new store takes the folder's name");
}

void sourceIsIntact(const std::map<std::string, Bytes>& before, const std::string& root, const std::string& what)
{
    auto after = snapshot(root);
    check(after == before, what + ": the source's every file is as it was, and nothing was added");
}

void checkTarget(const std::map<std::string, Bytes>& source, const std::string& directory)
{
    auto target = snapshot(directory);
    size_t sameBytes = 0;
    for (auto& [path, bytes] : target) {
        // The person's and the app's own files are copied as they are; a -shm or an empty WAL a reader leaves holds no content.
        if (openInStore(path) || path.ends_with("-shm") || bytes.empty())
            continue;
        for (auto& [sourcePath, sourceBytes] : source)
            sameBytes += sourceBytes == bytes;
    }
    check(sameBytes == 0, "no file of the new store but the person's own is byte for byte a file of the source");
    for (auto* open : { "Downloads/looks-sealed.bin", "Downloads/notes-wal", "Extensions/one/manifest.json" })
        check(target.count(open) && source.count(open) && target.at(open) == source.at(open), std::string("the person's or the app's ") + open + " is copied as it is");
    // Header salts and branch: every protected file of the new store has a header the source's key does not take.
    auto sourceMAC = *storeKey(sourceKey, sourceBranch, StoreKind::HeaderMAC);
    auto targetMAC = *storeKey(targetKey, targetBranch, StoreKind::HeaderMAC);
    size_t headers = 0, sourceTakes = 0;
    for (auto& [path, bytes] : target) {
        if (bytes.size() < headerBytes || !(bytes[0] == 'B' && bytes[1] == 'P') || path == "store.bppass")
            continue;
        headers += !!parseHeader(targetMAC, ByteSpan(bytes).first(headerBytes));
        sourceTakes += !!parseHeader(sourceMAC, ByteSpan(bytes).first(headerBytes));
    }
    check(headers >= 7 && !sourceTakes, "every protected file has the new store's header and none the source's");
    int status = runChild([&] {
        auto reader = StoreSession::startReader(directory, sourceKey, sourceBranch);
        check(reader && !reader->readSingleFile(directory + "/WebCrypto.bpk", FileKind::WebCrypto), "the new store does not open under the sender's key");
    });
    check(!status, "a reader with the sender's key reads nothing of the new store");
}

// adopt (core/StoreAdopt): a profile folder in WebKit's open format, as an unsealed profile leaves it. The rows ask
// what of an open folder a sealed store keeps, whether the open folder survives a crash halfway, and whether a cache or
// the plaintext of a site's data is left in the sealed store.
const std::string adoptMark = "adopt-mark-7d1c";
const Bytes adoptKey = filled(32, 0xe1), adoptBranch = filled(16, 0xe2);
constexpr uint32_t adoptSsn = 21;

void plainDatabase(const std::string& path, const std::string& sql, bool leaveWAL)
{
    fs::create_directories(fs::path(path).parent_path());
    sqlite3* db = nullptr;
    bool made = sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, "unix") == SQLITE_OK
        && sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK;
    check(made, "open folder: " + path.substr(path.rfind('/') + 1));
    if (leaveWAL) {
        // Ends without closing it, as a profile process killed with its last commit still in the WAL.
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    }
    sqlite3_close(db);
}

Bytes startingWith(std::string_view head, size_t size)
{
    Bytes bytes(size);
    for (size_t i = 0; i < size; ++i)
        bytes[i] = static_cast<uint8_t>(i * 31 + 7);
    std::copy(head.begin(), head.end(), bytes.begin());
    return bytes;
}

// A page's own files whose bytes look like the layer's or SQLite's : a site chooses
// them, so they must neither refuse the adopt nor be taken for a database. A file's kind is judged by WebKit's place
// first and by its bytes only after.
std::vector<std::pair<std::string, Bytes>> hostileFiles()
{
    using namespace std::string_view_literals;
    auto sqlite = "SQLite format 3\0"sv, sealed = "BPDB1\0\0\0"sv, jar = "BPCJ1\0\0\0"sv;
    return {
        { "FileSystem/sealed-magic.bin", startingWith(sealed, 20000) },
        { "FileSystem/IndexedDB.sqlite3", startingWith(sqlite, 12000) },
        { "FileSystem/notes-wal", startingWith(sqlite, 5000) },
        // A tag table's name after a database's, chosen by the page: no refusal there either.
        { "FileSystem/IndexedDB.sqlite3.bpt", startingWith(sealed, 4096) },
        { "CacheStorage/cache-a/Records/r2-blob", startingWith(sqlite, 70000) },
        { "CacheStorage/cache-a/Records/r3-blob", startingWith(jar, 3000) },
        { "IndexedDB/db1/4.blob", startingWith(sqlite, 9000) },
    };
}

void writeBytes(const std::string& path, const Bytes& bytes)
{
    fs::create_directories(fs::path(path).parent_path());
    std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

void writeOpenFolder(const std::string& root)
{
    auto site = root + "/Origins/top/frame";
    int status = runChild([&] {
        plainDatabase(site + "/IndexedDB/db1/IndexedDB.sqlite3",
            "PRAGMA journal_mode=WAL; PRAGMA user_version=7; CREATE TABLE Records(recordID INTEGER PRIMARY KEY, value BLOB); "
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 300) INSERT INTO Records SELECT i, randomblob(500) FROM n; "
            "INSERT INTO Records VALUES (1000, '" + adoptMark + "'); CREATE TABLE NoRow(k TEXT PRIMARY KEY, v) WITHOUT ROWID; INSERT INTO NoRow VALUES ('a', 1);",
            false);
    });
    status |= runChild([&] {
        plainDatabase(site + "/LocalStorage/localstorage.sqlite3",
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE ItemTable(key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB NOT NULL); "
            "INSERT INTO ItemTable VALUES ('mark', '" + adoptMark + " in the WAL');",
            true);
    });
    check(!status && fs::exists(site + "/LocalStorage/localstorage.sqlite3-wal"), "open folder: a database whose last commit is only in its WAL");
    fs::copy_file("tests/vectors/adopt-cookie.db", root + "/cookie.db");
    // An IndexedDB database as WebKit itself wrote it (see webkitIndexedDBRows): its schema names IDBKEY.
    fs::create_directories(site + "/IndexedDB/webkit");
    fs::copy_file("tests/vectors/adopt-indexeddb.sqlite3", site + "/IndexedDB/webkit/IndexedDB.sqlite3");
    writePlain(root + "/WebCryptoMasterKey", std::string(32, 'K'));
    writePlain(root + "/Origins/salt", "12345678");
    writePlain(site + "/origin", "origin of " + adoptMark);
    writePlain(site + "/IndexedDB/db1/3.blob", std::string(150000, 'b') + adoptMark);
    writePlain(site + "/CacheStorage/salt", "87654321");
    writePlain(site + "/CacheStorage/cache-a/Records/r1", "record " + adoptMark);
    writePlain(site + "/CacheStorage/cache-a/Records/r1-blob", std::string(70000, 'c') + adoptMark);
    writePlain(site + "/ServiceWorkers/Scripts/V1/reg/script", "self.x = '" + adoptMark + "';");
    writePlain(site + "/FileSystem/notes.txt", std::string(9000, 'o') + adoptMark);
    // What a page writes, with the bytes of a sealed file's magic or of SQLite's header, under names it chose.
    for (auto& [where, bytes] : hostileFiles())
        writeBytes(site + "/" + where, bytes);
    writePlain(root + "/NetworkCache/Version 17/Records/p/Resource/h", "cached " + adoptMark);
    writePlain(root + "/HSTS/HSTS.plist", "hosts " + adoptMark);
    writePlain(root + "/MediaCache/m", "media " + adoptMark);
    writePlain(root + "/cookie.db_tmp_123.dat", "a temporary of " + adoptMark);
    writePlain(root + "/Bookmarks.plist", "the app's own file");
    writePlain(root + "/Downloads/salt", "a download named salt " + adoptMark);
    writeBytes(root + "/Downloads/looks-sealed.bin", lookingSealed());
    writePlain(root + "/Downloads/notes-wal", "a download named like a WAL");
    // An extension's own files are the app's; its storage is WebKit's, whose state file WebKit keeps in the clear.
    writePlain(root + "/Extensions/open-extension/manifest.json", "an extension's own file");
    writePlain(root + "/Extensions/Storage/open-extension/State.plist", "an extension's state as WebKit keeps it");
    // In a child: the system SQLite logs through os_log, which a child of a process that used it before its fork may
    // crash in (seen in the adopt rows, os_signpost after fork).
    check(!runChild([&] { plainDatabase(root + "/Downloads/kept.sqlite", "CREATE TABLE t(x); INSERT INTO t VALUES (1);", false); }), "open folder: a download that is a database");
    check(!runChild([&] { plainDatabase(root + "/Extensions/open-extension/bundled.sqlite", "CREATE TABLE t(x); INSERT INTO t VALUES (1);", false); }),
        "open folder: an extension's own file that is a database");
    check(!runChild([&] {
        plainDatabase(root + "/Extensions/Storage/open-extension/LocalStorage.db",
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE kv(k TEXT, v TEXT); INSERT INTO kv VALUES ('secret', '" + adoptMark + "');", true);
    }), "open folder: an extension's storage, its last commit in its WAL");
    // A database of a name no list knows, and a file of WebKit's no hook names: neither may stay in
    // the clear, so a file of an unknown name is judged by its bytes, never copied as it is.
    check(!runChild([&] { plainDatabase(root + "/ResourceLoadStatistics/Something.db", "CREATE TABLE t(x); INSERT INTO t VALUES ('" + adoptMark + "');", false); }),
        "open folder: a database of an unknown name");
    writePlain(root + "/DeviceSalts/unknown-kind", "a WebKit file " + adoptMark);
}

std::string jarNames(const Bytes& plist)
{
    std::string names;
    auto data = CFDataCreate(nullptr, plist.data(), static_cast<CFIndex>(plist.size()));
    auto list = data ? CFPropertyListCreateWithData(nullptr, data, kCFPropertyListImmutable, nullptr, nullptr) : nullptr;
    if (list && CFGetTypeID(list) == CFArrayGetTypeID()) {
        for (CFIndex i = 0; i < CFArrayGetCount(static_cast<CFArrayRef>(list)); ++i) {
            auto cookie = static_cast<CFDictionaryRef>(CFArrayGetValueAtIndex(static_cast<CFArrayRef>(list), i));
            auto text = [&](const char* key) {
                auto name = CFStringCreateWithCString(nullptr, key, kCFStringEncodingUTF8);
                auto value = CFDictionaryGetValue(cookie, name);
                CFRelease(name);
                char out[256] = "";
                if (value && CFGetTypeID(value) == CFStringGetTypeID())
                    CFStringGetCString(static_cast<CFStringRef>(value), out, sizeof(out), kCFStringEncodingUTF8);
                return std::string(out);
            };
            names += text("Name") + "=" + text("Value") + ";" + text("SameSite") + ",";
        }
    }
    if (list)
        CFRelease(list);
    if (data)
        CFRelease(data);
    return names;
}

// Read through bpvfs with WebKit's IDBKEY collation, as WebKit's own IndexedDB connection has it.
std::string databaseText(const std::string& path, const std::string& sql)
{
    static std::atomic<uint64_t> legacy { 0 };
    sqlite3* db = nullptr;
    sqlite3_stmt* statement = nullptr;
    std::string value = "<none>";
    if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY, BP::SealedVFS::name) == SQLITE_OK && IDBKeyCollation::install(db, legacy)
        && sqlite3_prepare_v2(db, sql.c_str(), -1, &statement, nullptr) == SQLITE_OK
        && sqlite3_step(statement) == SQLITE_ROW)
        value = sqlite3_column_text(statement, 0) ? reinterpret_cast<const char*>(sqlite3_column_text(statement, 0)) : "";
    sqlite3_finalize(statement);
    sqlite3_close(db);
    return value;
}

bool containsMark(const Bytes& bytes)
{
    return std::search(bytes.begin(), bytes.end(), adoptMark.begin(), adoptMark.end()) != bytes.end();
}

// WebKit's IndexedDB database (without its collation every adopt would fail with PROFILE_ADOPT_FAILED). Its schema
// names the collation IDBKEY, which only WebKit registers; SQLite refuses VACUUM INTO, an index build and an integrity
// check on a connection without it ("no such collation sequence: IDBKEY"). tests/vectors/adopt-indexeddb.sqlite3 is
// such a database as the system WebKit of macOS 27.3 wrote it for a page (object stores with indexes, a multi-entry
// index, a blob, keys of every type: numbers, dates, strings with surrogates and U+FFFF, binaries, nested arrays).
// A database of the test's own making would name no collation and never ask the order of WebKit's keys.
Bytes serializedKey(uint8_t type, const Bytes& body)
{
    Bytes key { 0x00, type };
    key.insert(key.end(), body.begin(), body.end());
    return key;
}

template<typename T> Bytes littleEndian(T value)
{
    Bytes bytes(sizeof(T));
    std::memcpy(bytes.data(), &value, sizeof(T));
    return bytes;
}

Bytes numberKey(double value) { return serializedKey(0x20, littleEndian(value)); }

Bytes stringKey(const std::vector<uint16_t>& units)
{
    Bytes body = littleEndian(static_cast<uint32_t>(units.size()));
    for (auto unit : units) {
        auto bytes = littleEndian(unit);
        body.insert(body.end(), bytes.begin(), bytes.end());
    }
    return serializedKey(0x60, body);
}

Bytes binaryKey(const Bytes& bytes)
{
    Bytes body = littleEndian(static_cast<uint64_t>(bytes.size()));
    body.insert(body.end(), bytes.begin(), bytes.end());
    return serializedKey(0x80, body);
}

// An array of keys given serialized, without their version bytes.
Bytes arrayKey(const std::vector<Bytes>& keys)
{
    Bytes body = littleEndian(static_cast<uint64_t>(keys.size()));
    for (auto& key : keys)
        body.insert(body.end(), key.begin() + 1, key.end());
    return serializedKey(0xA0, body);
}

const std::string webkitRows = "117:240";

// Walks a WebKit-built index in its own order and counts neighbours IDBKeyCollation orders the other way.
int outOfOrder(sqlite3* db, const char* sql)
{
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK)
        return -1;
    Bytes previous;
    int64_t group = -1;
    int wrong = 0, rows = 0;
    while (sqlite3_step(statement) == SQLITE_ROW) {
        auto* bytes = static_cast<const uint8_t*>(sqlite3_column_blob(statement, 1));
        Bytes key(bytes, bytes + sqlite3_column_bytes(statement, 1));
        int64_t at = sqlite3_column_int64(statement, 0);
        if (at == group && IDBKeyCollation::compare(previous, key) > 0)
            wrong++;
        previous = key, group = at, rows++;
    }
    sqlite3_finalize(statement);
    return rows ? wrong : -1;
}

void webkitIndexedDBRows(const std::string& folder)
{
    auto order = [](const Bytes& a, const Bytes& b) { return IDBKeyCollation::compare(a, b); };
    std::vector<Bytes> ascending = { serializedKey(0x00, {}), numberKey(-1e300), numberKey(-1), numberKey(2), serializedKey(0x40, littleEndian(-5.0)),
        serializedKey(0x40, littleEndian(0.0)), stringKey({}), stringKey({ 'a' }), stringKey({ 'a', 0 }), stringKey({ 'b' }), stringKey({ 'b', 'a' }),
        stringKey({ 0xd83d, 0xde00 }), stringKey({ 0xffff }), binaryKey({}), binaryKey({ 1, 2 }), binaryKey({ 1, 2, 3 }), binaryKey({ 2 }), arrayKey({}),
        arrayKey({ numberKey(1) }), arrayKey({ numberKey(1), stringKey({ 'a' }) }), arrayKey({ stringKey({ 'a' }) }), arrayKey({ arrayKey({}) }),
        serializedKey(0xFF, {}) };
    bool sorted = true;
    for (size_t i = 0; i < ascending.size(); ++i) {
        for (size_t j = 0; j < ascending.size(); ++j) {
            int expected = i < j ? -1 : i > j ? 1 : 0, got = order(ascending[i], ascending[j]);
            if ((got > 0) - (got < 0) != expected)
                sorted = false, std::printf("  IDBKEY orders key %zu against %zu as %d\n", i, j, got);
        }
    }
    check(sorted, "IDBKEY orders keys as IDBKeyData does: Min, numbers, dates, strings by UTF-16 unit, binaries by byte, arrays by element, Max");
    Bytes cut = numberKey(1);
    cut.pop_back();
    check(order(cut, numberKey(1)) == 1 && order(numberKey(1), cut) == 1 && order(Bytes { 0x01, 0x20 }, numberKey(1)) == 1,
        "a key that does not decode sorts after the other one either way, as WebKit's collation answers");

    // Keys are a site's data, read as hostile: a size longer than what is left, a key cut short, arrays nested past
    // WebKit's 2000 levels. A binary key's size is checked against the rest, and an array reader moves past its bytes.
    Bytes cutBinary = binaryKey({ 1, 2, 3, 4, 5 });
    cutBinary.resize(cutBinary.size() - 2);
    Bytes longBinary = serializedKey(0x80, littleEndian(uint64_t(1) << 62));
    longBinary.push_back(7);
    check(order(cutBinary, binaryKey({ 1 })) == 1 && order(binaryKey({ 1 }), cutBinary) == 1 && order(longBinary, binaryKey({ 7 })) == 1
            && order(binaryKey({ 7 }), longBinary) == 1,
        "a binary key cut short, or whose size is past its end, does not decode and sorts after the other either way");
    check(order(arrayKey({ binaryKey({ 1, 2 }), numberKey(1) }), arrayKey({ binaryKey({ 1, 2 }), numberKey(2) })) < 0
            && order(arrayKey({ binaryKey({ 1, 2 }), numberKey(2) }), arrayKey({ binaryKey({ 1, 2 }), numberKey(1) })) > 0
            && order(arrayKey({ binaryKey({ 9 }), stringKey({ 'a' }) }), arrayKey({ binaryKey({ 9 }), stringKey({ 'a' }) })) == 0,
        "in an array, the element after equal binaries is read from its own place");
    auto nested = [](size_t levels) {
        Bytes key { 0x00 };
        for (size_t i = 0; i < levels; ++i) {
            key.push_back(0xA0);
            auto one = littleEndian(uint64_t(1));
            key.insert(key.end(), one.begin(), one.end());
        }
        key.push_back(0x00);
        return key;
    };
    check(order(nested(2000), nested(2000)) == 0 && order(nested(1999), nested(2000)) < 0, "arrays nested as deep as WebKit makes them (2000) decode and order");
    check(order(nested(2001), nested(2001)) == 1 && order(nested(100000), nested(1)) == 1 && order(nested(1), nested(100000)) == 1,
        "arrays nested deeper, 100000 levels among them, do not decode: no recursion past the limit, sorted after the other");

    // A short fuzz in every run: valid keys with bytes changed, cut or grown, ordered against each other and themselves.
    // It asks only that the comparator ends and answers; ASan runs of the same loop are in the merge request.
    std::vector<Bytes> seeds = ascending;
    seeds.push_back(arrayKey({ binaryKey({ 1, 2 }), stringKey({ 'x', 0xd800 }), arrayKey({ numberKey(3), binaryKey({}) }) }));
    uint64_t state = 0x9e3779b97f4a7c15;
    auto next = [&] { return state ^= state << 13, state ^= state >> 7, state ^= state << 17; };
    size_t answered = 0;
    for (int round = 0; round < 200000; ++round) {
        Bytes a = seeds[next() % seeds.size()], b = seeds[next() % seeds.size()];
        for (auto* key : { &a, &b }) {
            switch (next() % 4) {
            case 0:
                if (!key->empty())
                    (*key)[next() % key->size()] = uint8_t(next());
                break;
            case 1:
                key->resize(next() % (key->size() + 1));
                break;
            case 2:
                key->push_back(uint8_t(next()));
                break;
            default:
                break;
            }
        }
        int got = order(a, b);
        answered += got >= -1 && got <= 1;
        answered += order(a, a) >= -1;
    }
    check(answered == 400000, "the comparator answers for 200000 changed key pairs and itself, without a crash");

    // A copy: a WAL database opens only where SQLite may make its shared memory.
    auto copy = folder + "/webkit-indexeddb.sqlite3";
    fs::copy_file("tests/vectors/adopt-indexeddb.sqlite3", copy);
    int status = runChild([&] {
        std::atomic<uint64_t> legacy { 0 };
        sqlite3* db = nullptr;
        bool opened = sqlite3_open_v2(copy.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK && IDBKeyCollation::install(db, legacy);
        sqlite3_stmt* statement = nullptr;
        std::string integrity;
        if (opened && sqlite3_prepare_v2(db, "PRAGMA integrity_check", -1, &statement, nullptr) == SQLITE_OK && sqlite3_step(statement) == SQLITE_ROW)
            integrity = reinterpret_cast<const char*>(sqlite3_column_text(statement, 0));
        sqlite3_finalize(statement);
        check(integrity == "ok", "with IDBKEY registered, the database WebKit wrote checks whole: every row is found in its indexes by our order");
        check(outOfOrder(db, "SELECT objectStoreID, key FROM Records INDEXED BY RecordsIndex ORDER BY objectStoreID, key") == 0
                && outOfOrder(db, "SELECT indexID, key FROM IndexRecords INDEXED BY IndexRecordsIndex ORDER BY indexID, key, value") == 0,
            "WebKit's own index order is IDBKEY's, neighbour by neighbour, over keys of every type");
        sqlite3_close(db);
    });
    check(!status, "the rows over WebKit's database");

    // A key of the format before 2016 (a property list) is not decoded here: such a database refuses the adopt and
    // is left open, never sealed with an index in an order WebKit's would not keep.
    auto legacy = folder + "/legacy-keys";
    status = runChild([&] {
        auto path = legacy + "/Origins/top/frame/IndexedDB/old/IndexedDB.sqlite3";
        fs::create_directories(fs::path(path).parent_path());
        std::atomic<uint64_t> counted { 0 };
        sqlite3* db = nullptr;
        bool made = sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, "unix") == SQLITE_OK && IDBKeyCollation::install(db, counted)
            && sqlite3_exec(db, "CREATE TABLE Records (objectStoreID INTEGER, key TEXT COLLATE IDBKEY, value, recordID INTEGER PRIMARY KEY); "
                                "CREATE UNIQUE INDEX RecordsIndex ON Records (objectStoreID, key); "
                                "INSERT INTO Records VALUES (1, 'bplist00-first', 1, 1), (1, 'bplist00-second', 2, 2);",
                   nullptr, nullptr, nullptr) == SQLITE_OK;
        sqlite3_close(db);
        check(made, "a database whose keys are of the format before 2016");
    });
    status |= runChild([&] {
        std::string failure;
        bool written = Adopt::writeStore(legacy, adoptKey, adoptBranch, adoptSsn, [](uint64_t, uint64_t) { }, failure);
        check(!written && failure.find("IndexedDB/old/IndexedDB.sqlite3") != std::string::npos && failure.find("before 2016") != std::string::npos,
            "keys of the old format refuse the adopt, the failure naming the file and why (" + failure + ")");
    });
    check(!status && Adopt::stage(legacy) == Adopt::Stage::Source, "after the refusal the open folder is in its place");

    // The same for keys a site's file could hold but WebKit never writes: 100000 levels deep, a binary past its end.
    auto hostile = folder + "/hostile-keys";
    status = runChild([&] {
        auto path = hostile + "/Origins/top/frame/IndexedDB/deep/IndexedDB.sqlite3";
        fs::create_directories(fs::path(path).parent_path());
        std::atomic<uint64_t> counted { 0 };
        sqlite3* db = nullptr;
        sqlite3_stmt* insert = nullptr;
        bool made = sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, "unix") == SQLITE_OK && IDBKeyCollation::install(db, counted)
            && sqlite3_exec(db, "CREATE TABLE Records (objectStoreID INTEGER, key TEXT COLLATE IDBKEY, value, recordID INTEGER PRIMARY KEY); "
                                "CREATE UNIQUE INDEX RecordsIndex ON Records (objectStoreID, key);",
                   nullptr, nullptr, nullptr) == SQLITE_OK
            && sqlite3_prepare_v2(db, "INSERT INTO Records VALUES (1, ?, 1, NULL)", -1, &insert, nullptr) == SQLITE_OK;
        for (auto& key : { nested(100000), longBinary, numberKey(1) }) {
            made = made && sqlite3_bind_text(insert, 1, reinterpret_cast<const char*>(key.data()), int(key.size()), SQLITE_TRANSIENT) == SQLITE_OK
                && sqlite3_step(insert) == SQLITE_DONE && sqlite3_reset(insert) == SQLITE_OK;
        }
        sqlite3_finalize(insert);
        sqlite3_close(db);
        check(made, "a database whose keys WebKit never writes");
    });
    status |= runChild([&] {
        std::string failure;
        bool written = Adopt::writeStore(hostile, adoptKey, adoptBranch, adoptSsn, [](uint64_t, uint64_t) { }, failure);
        check(!written && failure.find("IndexedDB/deep/IndexedDB.sqlite3") != std::string::npos && failure.find("does not decode") != std::string::npos,
            "keys nested too deep or cut short stop the adopt without a crash, the failure naming the file and why (" + failure + ")");
    });
    check(!status && Adopt::stage(hostile) == Adopt::Stage::Source, "after that refusal too the open folder is in its place");
}

// A whole adopt as the profile process does it: the store written and read back, its first passport, the swap.
// The adopt's first passport, final, composed from its own cut and on disk, as the profile process writes it before the swap.
bool adoptPassport(const std::string& work)
{
    uint8_t passport[1 << 16], root[32];
    size_t length = 0;
    uint64_t rseq = 0;
    bool changed = false;
    Bytes cur = filled(16, 0x0f);
    bool composed = bp_sealed_passport_compose(work.c_str(), keyID.data(), generation, wrapOf(adoptKey, adoptBranch).data(), 1, cur.data(), nullptr, 0, 0, true, 0, passport,
        sizeof(passport), &length, root, &rseq, &changed);
    std::ofstream(work + "/" + passportFileName, std::ios::binary).write(reinterpret_cast<const char*>(passport), static_cast<std::streamsize>(length));
    return composed && bp_sealed_passport_adopt(work.c_str(), root);
}

void adoptWhole(const std::string& directory, std::function<void(uint64_t, uint64_t)> progress = [](uint64_t, uint64_t) { })
{
    std::string failure;
    bool written = Adopt::writeStore(directory, adoptKey, adoptBranch, adoptSsn, progress, failure);
    check(written, "adopt writes the sealed store" + (failure.empty() ? "" : ": " + failure));
    if (!written)
        return;
    auto work = Adopt::workFolder(directory);
    auto writer = StoreSession::forRoot(work);
    auto site = work + "/Origins/top/frame";
    check(databaseText(site + "/IndexedDB/db1/IndexedDB.sqlite3", "SELECT count(*) || ':' || (SELECT value FROM Records WHERE recordID = 1000) FROM Records") == "301:" + adoptMark,
        "a database holds every row of the open one, read through bpvfs");
    check(databaseText(site + "/IndexedDB/db1/IndexedDB.sqlite3", "PRAGMA user_version") == "7" && databaseText(site + "/IndexedDB/db1/IndexedDB.sqlite3", "SELECT v FROM NoRow") == "1",
        "its user_version and a WITHOUT ROWID table come along");
    check(databaseText(site + "/IndexedDB/webkit/IndexedDB.sqlite3", "PRAGMA integrity_check") == "ok"
            && databaseText(site + "/IndexedDB/webkit/IndexedDB.sqlite3", "SELECT count(*) || ':' || (SELECT count(*) FROM IndexRecords) FROM Records") == webkitRows,
        "WebKit's own IndexedDB database is a bpvfs database whose every record and index entry reads back in IDBKEY's order");
    check(databaseText(site + "/LocalStorage/localstorage.sqlite3", "SELECT value FROM ItemTable WHERE key = 'mark'") == adoptMark + " in the WAL",
        "a commit the open database held only in its WAL is in the sealed one");
    auto jar = writer ? writer->readSingleFile(work + "/Cookies.bpjar", FileKind::Jar) : std::nullopt;
    auto names = jar ? jarNames(*jar) : std::string();
    check(names.find("adopt-strict=kept-strict;strict") != std::string::npos && names.find("adopt-lax=kept-lax;lax") != std::string::npos,
        "the cookies of CFNetwork's file are in Cookies.bpjar with their SameSite (" + names + ")");
    check(writer && writer->readSingleFile(work + "/WebCryptoMasterKey.bpk", FileKind::WebCrypto) == Bytes(32, 'K'), "the WebCrypto key is WebCryptoMasterKey.bpk");
    auto blobOf = [](const std::string& path) { return BP::SealedFile::read(path, 1 << 20); };
    check(blobOf(work + "/Origins/salt") == Bytes { '1', '2', '3', '4', '5', '6', '7', '8' } && blobOf(site + "/CacheStorage/salt"), "salts are immutable files");
    check(blobOf(site + "/IndexedDB/db1/3.blob") && containsMark(*blobOf(site + "/IndexedDB/db1/3.blob")) && blobOf(site + "/CacheStorage/cache-a/Records/r1-blob")
            && blobOf(site + "/origin") && BP::SealedFile::Reader::open(site + "/ServiceWorkers/Scripts/V1/reg/script", true),
        "an IndexedDB blob, a Cache API record and body, an origin file and a script are immutable files at their place");
    auto opfsKey = BP::SealedOPFS::keyOf(site + "/FileSystem/notes.txt");
    int fd = ::open((site + "/FileSystem/notes.txt").c_str(), O_RDONLY);
    Bytes notes(9000 + adoptMark.size());
    bool opfsRead = false;
    if (opfsKey && fd >= 0) {
        BP::SealedOPFS::File file(fd, *opfsKey);
        auto got = file.read(notes, 0);
        opfsRead = got && *got == notes.size() && containsMark(notes);
    }
    close(fd);
    check(opfsRead, "an OPFS file reads back under the new key");
    for (auto& [where, bytes] : hostileFiles()) {
        auto at = site + "/" + where;
        std::optional<Bytes> back;
        if (where.starts_with("FileSystem/")) {
            auto key = BP::SealedOPFS::keyOf(at);
            int opened = ::open(at.c_str(), O_RDONLY);
            if (key && opened >= 0) {
                BP::SealedOPFS::File file(opened, *key);
                Bytes read(bytes.size());
                auto got = file.read(read, 0);
                auto size = file.size();
                if (got && *got == read.size() && size && *size == bytes.size())
                    back = read;
            }
            close(opened);
        } else
            back = BP::SealedFile::read(at, 1 << 20);
        check(back == bytes, "a page's " + where + ", its bytes a sealed file's or SQLite's, keeps its sealed file's plan and reads back byte for byte");
    }
    check(!fs::exists(work + "/NetworkCache") && !fs::exists(work + "/HSTS") && !fs::exists(work + "/MediaCache") && !fs::exists(work + "/cookie.db")
            && !fs::exists(work + "/WebCryptoMasterKey") && !fs::exists(work + "/cookie.db_tmp_123.dat") && !fs::exists(work + "/Downloads/link"),
        "caches, HSTS, the open cookie file and key, a temporary and a link are left out");
    check(readFile(work + "/Downloads/salt") == readFile(directory + "/Downloads/salt") && readFile(work + "/Downloads/kept.sqlite") == readFile(directory + "/Downloads/kept.sqlite")
            && readFile(work + "/Bookmarks.plist") == readFile(directory + "/Bookmarks.plist"),
        "the person's downloads, even one named salt or a database, and the app's own files are copied as they are");
    for (auto* open : { "Downloads/looks-sealed.bin", "Downloads/notes-wal", "Extensions/open-extension/manifest.json", "Extensions/open-extension/bundled.sqlite",
             "Extensions/Storage/open-extension/State.plist" })
        check(fs::exists(work + "/" + open) && readFile(work + "/" + open) == readFile(directory + "/" + open),
            std::string(open) + ", the person's, the app's or WebKit's state of an extension, is copied as it is whatever its bytes or name");
    check(databaseText(work + "/Extensions/Storage/open-extension/LocalStorage.db", "SELECT v FROM kv") == adoptMark,
        "an extension's storage is a bpvfs database, its WAL's commit included");
    size_t plain = 0, sqliteHeaders = 0;
    const std::string header("SQLite format 3\0", 16);
    for (auto& [path, bytes] : snapshot(work)) {
        if (openInStore(path))
            continue;
        plain += containsMark(bytes);
        sqliteHeaders += std::search(bytes.begin(), bytes.end(), header.begin(), header.end()) != bytes.end();
    }
    check(!plain, "no file of the sealed store but the person's and the app's holds a site's data in the clear");
    check(!sqliteHeaders, "no file of the sealed store but the person's and the app's holds SQLite's header in the clear");
    check(databaseText(work + "/ResourceLoadStatistics/Something.db", "SELECT x FROM t") == adoptMark, "a database of an unknown name is a bpvfs database and reads back");
    auto unknown = BP::SealedFile::read(work + "/DeviceSalts/unknown-kind", 1 << 20);
    check(unknown && containsMark(*unknown), "a WebKit file no hook names is sealed as an immutable file and reads back");

    check(!fs::exists(work + "/" + stagingFolderName), "the cookie jar and the key were staged, and no staging folder stays in the sealed store");

    check(adoptPassport(work), "the sealed store's first passport is composed from the adopt's own cut");
    check(Adopt::swap(directory) && Adopt::stage(directory) == Adopt::Stage::Written, "the sealed store takes the folder's name");
}

void adoptRows(const std::string& folder)
{
    check(Adopt::ticketAdmits("open", true, false, 200, 100), "an open ticket with the grant's adopt admits the job");
    check(Adopt::ticketAdmits("open", false, true, 200, 100), "without it, a job this Mac began goes on");
    check(!Adopt::ticketAdmits("open", false, false, 200, 100), "an open ticket without adopt does not start one");
    check(!Adopt::ticketAdmits("fork", true, true, 200, 100) && !Adopt::ticketAdmits("maint", true, false, 200, 100), "a ticket of another purpose admits none");
    check(!Adopt::ticketAdmits("open", true, true, 200, 200), "an ended ticket admits nothing");
    webkitIndexedDBRows(folder);

    auto made = folder + "/open-made";
    fs::create_directories(made);
    writeOpenFolder(made);
    auto profiles = folder + "/adopt";
    fs::create_directories(profiles);

    // A whole adopt, then a session that opens the store as an open does and checks it exactly against the passport.
    auto whole = profiles + "/whole";
    copyTree(made, whole);
    // cp(1)-like copies follow links, so the link is planted in the copy.
    symlink("salt", (whole + "/Downloads/link").c_str());
    auto before = snapshot(whole);
    int status = runChild([&] { adoptWhole(whole); });
    check(!status, "the whole adopt");
    sourceIsIntact(before, Adopt::oldFolder(whole), "after the adopt, the open folder");
    status = runChild([&] {
        auto session = StoreSession::start(whole, adoptKey, adoptBranch, adoptSsn + 1, 0);
        check(session && BP::SealedVFS::install(), "the next session starts on the sealed store");
        auto file = readFile(whole + "/store.bppass");
        check(bp_sealed_passport_load(whole.c_str(), file.data(), file.size()), "its passport loads");
        char damaged[4096] = "";
        long count = bp_sealed_store_verify(whole.c_str(), true, damaged, sizeof(damaged));
        check(count == 0, "the exact check after the adopt finds every file as its passport says (" + std::string(damaged) + ")");
        check(databaseText(whole + "/Origins/top/frame/IndexedDB/db1/IndexedDB.sqlite3", "SELECT value FROM Records WHERE recordID = 1000") == adoptMark,
            "the session reads the adopted database");
    });
    check(!status, "the session after the adopt");
    check(Adopt::finish(whole) && !fs::exists(Adopt::oldFolder(whole)) && !fs::exists(Adopt::readFolder(whole)), "after activation the open folder and its clone go");
    check(Adopt::stage(whole) == Adopt::Stage::Source, "with nothing left beside it, the folder stands at a start again");

    // A crash halfway: the open folder stays whole, and the next adopt writes everything again.
    auto crashed = profiles + "/crashed";
    copyTree(made, crashed);
    before = snapshot(crashed);
    status = runChild([&] {
        adoptWhole(crashed, [](uint64_t done, uint64_t) {
            if (done == 4)
                kill(getpid(), SIGKILL);
        });
    });
    check(status == 128 + SIGKILL, "the adopt is killed halfway");
    sourceIsIntact(before, crashed, "after the kill, the open folder");
    check(Adopt::stage(crashed) == Adopt::Stage::Source && fs::exists(Adopt::workFolder(crashed)), "the open folder is in its place, a half store beside it");
    writePlain(Adopt::workFolder(crashed) + "/Origins/stale", "what the killed adopt wrote");
    status = runChild([&] { adoptWhole(crashed); });
    check(!status && !fs::exists(crashed + "/Origins/stale"), "the next adopt writes everything again from the beginning");

    // A swap a crash cut between its renames: the open folder moved away, the sealed store not yet in place.
    auto cut = profiles + "/cut";
    copyTree(made, cut);
    status = runChild([&] {
        std::string failure;
        check(Adopt::writeStore(cut, adoptKey, adoptBranch, adoptSsn, [](uint64_t, uint64_t) { }, failure), "the store written before the cut swap");
    });
    check(!status && !rename(cut.c_str(), Adopt::oldFolder(cut).c_str()), "the first rename of the swap, then the crash");
    check(Adopt::stage(cut) == Adopt::Stage::Written && fs::exists(cut + "/Cookies.bpjar") && !fs::exists(Adopt::workFolder(cut)), "the next look finishes the swap");
    check(fs::exists(Adopt::oldFolder(cut) + "/cookie.db"), "the open folder waits beside it until the activation");

    // A profile never opened has no folder: its sealed store is an empty one, and the swap puts it in place.
    auto absent = profiles + "/absent";
    status = runChild([&] {
        std::string failure;
        check(Adopt::writeStore(absent, adoptKey, adoptBranch, adoptSsn, [](uint64_t, uint64_t) { }, failure) && adoptPassport(Adopt::workFolder(absent)) && Adopt::swap(absent),
            "an absent folder is adopted as an empty store (" + failure + ")");
    });
    auto left = snapshot(absent);
    check(!status && fs::is_directory(absent) && left.size() == 1 && left.count(passportFileName), "the empty sealed store, its passport alone, took the folder's place");

    // As a fork's: a write the adopt lost after its passport (here the cookie jar gone) is the adopt's failure;
    // the swap takes only a store the next open takes as cleanly closed, and renames nothing.
    auto lost = profiles + "/lost";
    copyTree(made, lost);
    before = snapshot(lost);
    status = runChild([&] {
        std::string failure;
        auto work = Adopt::workFolder(lost);
        check(Adopt::writeStore(lost, adoptKey, adoptBranch, adoptSsn, [](uint64_t, uint64_t) { }, failure) && adoptPassport(work), "the store and its passport written (" + failure + ")");
        check(!unlink((work + "/Cookies.bpjar").c_str()) && !Adopt::swap(lost), "a store its passport does not match is not swapped");
    });
    check(!status && Adopt::stage(lost) == Adopt::Stage::Source && !fs::exists(Adopt::oldFolder(lost)), "the open folder stays in its place");
    sourceIsIntact(before, lost, "after the refused swap, the folder");

    // A folder that holds a sealed store's own file, by name, is not an open profile's: refused, nothing written.
    auto mixed = profiles + "/mixed";
    copyTree(made, mixed);
    writePlain(mixed + "/Cookies.bpjar", std::string("BPCJ1") + std::string(100, '\0'));
    before = snapshot(mixed);
    status = runChild([&] {
        std::string failure;
        bool written = Adopt::writeStore(mixed, adoptKey, adoptBranch, adoptSsn, [](uint64_t, uint64_t) { }, failure);
        check(!written && failure.find("Cookies.bpjar is a sealed store's own file") != std::string::npos, "a sealed store's own file in the folder refuses the adopt (" + failure + ")");
    });
    check(!status, "the mixed folder is refused");
    sourceIsIntact(before, mixed, "after the refusal, the folder");
}


// A fork as the profile process does it, without forkWhole's checks: the store, its final passport, the swap. Empty
// when the new store took the folder's name, else where the fork stopped.
std::string forkOnce(const std::string& directory, const std::function<void()>& beforePassport = { }, const Bytes& fromKey = sourceKey, const Bytes& fromBranch = sourceBranch)
{
    std::string failure;
    if (!Fork::writeStore(directory, directory, fromKey, fromBranch, targetKey, targetBranch, targetSsn, [](uint64_t, uint64_t) { }, failure))
        return "the store: " + failure;
    if (beforePassport)
        beforePassport();
    auto work = Fork::workFolder(directory);
    uint8_t passport[1 << 16], root[32];
    size_t length = 0;
    uint64_t rseq = 0;
    bool changed = false;
    Bytes cur = filled(16, 0x0e);
    if (!bp_sealed_passport_compose(work.c_str(), keyID.data(), generation, wrapOf(targetKey, targetBranch).data(), 1, cur.data(), nullptr, 0, 0, true, 0, passport,
            sizeof(passport), &length, root, &rseq, &changed))
        return "the passport was not composed";
    std::ofstream(work + "/" + passportFileName, std::ios::binary).write(reinterpret_cast<const char*>(passport), static_cast<std::streamsize>(length));
    if (!bp_sealed_passport_adopt(work.c_str(), root))
        return "the passport was not adopted";
    if (!Fork::swap(directory))
        return "the swap refused the new store";
    return "";
}

// The open after a session of the store at `root`, under the new key: the exact check of a clean close finds nothing.
void nextOpenIsExact(const std::string& root, uint32_t ssn, const std::string& what, const std::function<void(const StoreSession&)>& more = { })
{
    int status = runChild([&] {
        auto session = StoreSession::start(root, targetKey, targetBranch, ssn, 0);
        char out[4096] = { };
        long damaged = session && BP::SealedVFS::install() && loadPassport(*session, readFile(root + "/" + passportFileName)) ? bp_sealed_store_verify(root.c_str(), true, out, sizeof out) : -2;
        check(damaged == 0, what + ": the next open passes the exact check (" + std::to_string(damaged) + (damaged > 0 ? std::string(": ") + out : "") + ")");
        if (session && more)
            more(*session);
    });
    check(!status, what + ": the next open");
}

// A network cut never replaces a record born on lane 0, so if the fork wrote every file there, the network process's
// first cookie snapshot or database write after a transfer would make every later passport refused. The files a
// network process owns are born on the fork's network lane; the first session after the fork closes clean.
void sessionAfterFork(const std::string& folder, const std::string& made)
{
    auto root = folder + "/profiles/after-fork";
    copyTree(made, root);
    int status = runChild([&] {
        auto why = forkOnce(root);
        check(why.empty(), "after-fork: the fork " + (why.empty() ? std::string("takes the folder") : why));
    });
    check(!status && Fork::finish(root), "after-fork: the transferred store is in place and active");
    const Bytes newJar = filled(310, 0xc5);
    auto networkCut = folder + "/after-fork.cut";
    status = runChild([&] {
        auto session = StoreSession::start(root, targetKey, targetBranch, 10, 1);
        check(!!session && BP::SealedVFS::install(), "after-fork: the next session's network process starts on lane 1");
        if (!session)
            return;
        auto damaged = verifyNetworkStart(*session);
        check(damaged.empty(), "after-fork: the network process's check at its start finds the store whole");
        check(session->writeSingleFile(root + "/Cookies.bpj", FileKind::Jar, newJar), "after-fork: the network process writes a new cookie snapshot");
        sqlite3* db = nullptr;
        auto path = root + "/LocalStorage/site.sqlite3";
        check(sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE, BP::SealedVFS::vfsFor(path)) == SQLITE_OK
                && sqlite3_exec(db, "INSERT INTO kv VALUES ('b', 'written after the fork')", nullptr, nullptr, nullptr) == SQLITE_OK,
            "after-fork: the network process writes into the database the fork wrote");
        auto cut = cutStore(*session, true);
        auto bytes = cut ? encodeCut(*cut) : std::nullopt;
        check(!!bytes, "after-fork: the network process's final cut");
        if (bytes)
            std::ofstream(networkCut, std::ios::binary).write(reinterpret_cast<const char*>(bytes->data()), static_cast<std::streamsize>(bytes->size()));
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    });
    check(!status, "after-fork: the network process's session");
    status = runChild([&] {
        auto session = StoreSession::start(root, targetKey, targetBranch, 10, 0);
        check(!!session && BP::SealedVFS::install() && loadPassport(*session, readFile(root + "/" + passportFileName)), "after-fork: the profile process opens the fork's passport");
        auto held = session ? heldManifest(*session) : std::nullopt;
        if (!held)
            return;
        bool sides = held->files.size() == 7;
        for (auto& file : held->files) {
            bool network = file.path == "Cookies.bpj" || file.path == "HSTS.bphs" || file.path == "LocalStorage/site.sqlite3";
            sides = sides && file.birth.ssn == targetSsn && file.birth.lane == (network ? forkNetworkLane : 0);
        }
        check(sides, "after-fork: the cookies, HSTS and the network's database are born on the fork's network lane, the rest on lane 0");
        check(databaseText(root + "/Extensions/Storage/one/LocalStorage.db", "SELECT v FROM kv") == "an extension keeps", "after-fork: an extension's storage reads back under the new key");
        check(held->hw.ssn == targetSsn && held->hw.lane == forkNetworkLane && held->hw.counter > 0, "after-fork: the fork's passport describes its network lane up to its last nonce");
        auto network = decodeCut(readFile(networkCut));
        PassportOpen open { 1, 1, targetBranch, keyID, generation, wrapOf(targetKey, targetBranch) };
        auto composed = network ? composePassport(*session, open, 1, filled(16, 0x0f), network, 1, true, 1) : std::nullopt;
        check(!!composed, "after-fork: the first session after the fork closes clean, its final passport taking the network process's cut");
        if (composed) {
            std::ofstream(root + "/" + passportFileName, std::ios::binary).write(reinterpret_cast<const char*>(composed->passport.data()), static_cast<std::streamsize>(composed->passport.size()));
            adoptComposed(*session, composed->manifest);
        }
    });
    check(!status, "after-fork: the profile process's session");
    nextOpenIsExact(root, 11, "after-fork", [&](const StoreSession& session) {
        check(session.readSingleFile(root + "/Cookies.bpj", FileKind::Jar) == newJar, "after-fork: the new cookie snapshot reads back");
    });
}

// The first session after an adopt: the adopted profile opens, a network process writes in it, it closes, and its
// next open is clean. A network cut never replaces a record born on lane 0, so if the adopt wrote every file there,
// the network process's first cookie snapshot or database write would make every later passport refused, the close
// would never be clean and the next exact check would name what the network process had written. The adopt writes
// the files a network process owns (the cookie snapshot and the databases) on its network lane, as a fork does.
void sessionAfterAdopt(const std::string& folder)
{
    auto made = folder + "/after-adopt-made";
    fs::create_directories(made);
    writeOpenFolder(made);
    auto root = folder + "/adopt/after-adopt";
    copyTree(made, root);
    int status = runChild([&] { adoptWhole(root); });
    check(!status && Adopt::finish(root), "after-adopt: the adopted store is in place and active");
    const Bytes newJar = filled(290, 0xa7);
    auto networkCut = folder + "/after-adopt.cut";
    auto database = root + "/Origins/top/frame/LocalStorage/localstorage.sqlite3";
    status = runChild([&] {
        auto session = StoreSession::start(root, adoptKey, adoptBranch, adoptSsn + 1, 1);
        check(!!session && BP::SealedVFS::install(), "after-adopt: the next session's network process starts on lane 1");
        if (!session)
            return;
        check(verifyNetworkStart(*session).empty(), "after-adopt: the network process's check at its start finds the store whole");
        check(session->writeSingleFile(root + "/Cookies.bpjar", FileKind::Jar, newJar), "after-adopt: the network process writes a new cookie snapshot");
        sqlite3* db = nullptr;
        check(sqlite3_open_v2(database.c_str(), &db, SQLITE_OPEN_READWRITE, BP::SealedVFS::vfsFor(database)) == SQLITE_OK
                && sqlite3_exec(db, "INSERT INTO ItemTable VALUES ('after', 'written after the adopt')", nullptr, nullptr, nullptr) == SQLITE_OK,
            "after-adopt: the network process writes into a database the adopt wrote");
        sqlite3_close(db);
        auto cut = cutStore(*session, true);
        auto bytes = cut ? encodeCut(*cut) : std::nullopt;
        check(!!bytes, "after-adopt: the network process's final cut");
        if (bytes)
            std::ofstream(networkCut, std::ios::binary).write(reinterpret_cast<const char*>(bytes->data()), static_cast<std::streamsize>(bytes->size()));
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    });
    check(!status, "after-adopt: the network process's session");
    status = runChild([&] {
        auto session = StoreSession::start(root, adoptKey, adoptBranch, adoptSsn + 1, 0);
        check(!!session && BP::SealedVFS::install() && loadPassport(*session, readFile(root + "/" + passportFileName)), "after-adopt: the profile process opens the adopt's passport");
        auto held = session ? heldManifest(*session) : std::nullopt;
        if (!held)
            return;
        bool sides = !held->files.empty();
        for (auto& file : held->files) {
            bool network = file.path == "Cookies.bpjar" || ((file.path.ends_with(".sqlite3") || file.path.ends_with(".db")) && !profileProcessDatabase(file.path));
            sides = sides && file.birth.ssn == adoptSsn && file.birth.lane == (network ? forkNetworkLane : 0);
        }
        check(sides, "after-adopt: the cookie snapshot and the network's databases are born on the adopt's network lane, an extension's storage and the WebCrypto key on lane 0");
        check(held->hw.ssn == adoptSsn && held->hw.lane == forkNetworkLane && held->hw.counter > 0, "after-adopt: the adopt's passport describes its network lane up to its last nonce");
        auto network = decodeCut(readFile(networkCut));
        PassportOpen open { 1, 1, adoptBranch, keyID, generation, wrapOf(adoptKey, adoptBranch) };
        auto composed = network ? composePassport(*session, open, 1, filled(16, 0x0d), network, 1, true, 1) : std::nullopt;
        check(!!composed, "after-adopt: the first session after the adopt closes clean, its final passport taking the network process's cut");
        if (composed) {
            std::ofstream(root + "/" + passportFileName, std::ios::binary).write(reinterpret_cast<const char*>(composed->passport.data()), static_cast<std::streamsize>(composed->passport.size()));
            adoptComposed(*session, composed->manifest);
        }
    });
    check(!status, "after-adopt: the profile process's session");
    status = runChild([&] {
        auto session = StoreSession::start(root, adoptKey, adoptBranch, adoptSsn + 2, 0);
        char out[4096] = { };
        long damaged = session && BP::SealedVFS::install() && loadPassport(*session, readFile(root + "/" + passportFileName)) ? bp_sealed_store_verify(root.c_str(), true, out, sizeof out) : -2;
        check(damaged == 0, "after-adopt: the next open passes the exact check (" + std::to_string(damaged) + (damaged > 0 ? std::string(": ") + out : "") + ")");
        check(session && session->readSingleFile(root + "/Cookies.bpjar", FileKind::Jar) == newJar, "after-adopt: the new cookie snapshot reads back");
        check(databaseText(database, "SELECT value FROM ItemTable WHERE key = 'after'") == "written after the adopt", "after-adopt: the database write reads back");
    });
    check(!status, "after-adopt: the next open");
}

// The databases WebKit's UI process keeps: its two lists of sites (`relative` and `other` of the "profile-db" rows) and
// the extensions' storage ("extension-db"). A store born with them on the network lane exists, and a write of the
// profile process's before the network process started made that process's start check refuse the whole store (they
// are taken as the profile process's by their place, whatever their birth). Adopt and fork bear them on lane 0 now; a
// store adopted with them on the network lane (`asBefore`) keeps opening; and a network lane's write at their place
// after the cut is damage, never a record the network process takes.
void profileDatabases(const std::string& folder, bool asBefore, const std::string& tag, const std::string& relative, const std::string& other)
{
    std::string name = asBefore ? tag + "-before" : tag;
    auto made = folder + "/" + name + "-made";
    fs::create_directories(made);
    writeOpenFolder(made);
    runChild([&] {
        plainDatabase(made + "/" + relative, "PRAGMA journal_mode=WAL; CREATE TABLE sites(host TEXT); INSERT INTO sites VALUES ('a');", false);
    });
    auto root = folder + "/adopt/" + name;
    copyTree(made, root);
    auto database = root + "/" + relative;
    int status = runChild([&] {
        if (!asBefore)
            return adoptWhole(root);
        std::string failure;
        check(Adopt::writeStore(root, adoptKey, adoptBranch, adoptSsn, [](uint64_t, uint64_t) { }, failure), name + ": adopt writes the store " + failure);
        // As an adopt that put them on the network lane left it: the database made again on the adopt's network lane before the first passport.
        auto work = Adopt::workFolder(root);
        auto place = work + "/" + relative;
        for (auto& entry : fs::directory_iterator(fs::path(place).parent_path()))
            fs::remove(entry.path());
        ForkNetworkWrites lane(true);
        sqlite3* db = nullptr;
        check(sqlite3_open_v2(place.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, BP::SealedVFS::vfsFor(place)) == SQLITE_OK
                && sqlite3_exec(db, "CREATE TABLE sites(host TEXT); INSERT INTO sites VALUES ('a');", nullptr, nullptr, nullptr) == SQLITE_OK,
            name + ": the database is made on the network lane");
        sqlite3_close(db);
        check(adoptPassport(work) && Adopt::swap(root), name + ": the passport and the swap");
    });
    check(!status && Adopt::finish(root), name + ": adopted");
    if (asBefore) {
        // A fork of such a store takes the database home to lane 0.
        auto copy = root + "-fork";
        copyTree(root, copy);
        status = runChild([&] {
            auto why = forkOnce(copy, { }, adoptKey, adoptBranch);
            check(why.empty(), name + ": the fork " + (why.empty() ? std::string("takes the store") : why));
        });
        check(!status && Fork::finish(copy), name + ": the fork is in place");
        status = runChild([&] {
            auto session = StoreSession::start(copy, targetKey, targetBranch, targetSsn + 1, 0);
            auto held = session && loadPassport(*session, readFile(copy + "/" + passportFileName)) ? heldManifest(*session) : std::nullopt;
            bool home = false;
            for (auto& file : held ? held->files : std::vector<ManifestFile> { })
                home = home || (file.path == relative && file.birth.ssn == targetSsn && !file.birth.lane);
            check(home, name + ": the fork bears the database on lane 0");
        });
        check(!status, name + ": the fork's passport");
    }
    status = runChild([&] {
        auto session = StoreSession::start(root, adoptKey, adoptBranch, adoptSsn + 1, 0);
        check(!!session && BP::SealedVFS::install() && loadPassport(*session, readFile(root + "/" + passportFileName)), name + ": the profile process opens the passport");
        auto held = session ? heldManifest(*session) : std::nullopt;
        auto record = held ? std::find_if(held->files.begin(), held->files.end(), [&](auto& file) { return file.path == relative; }) : std::vector<ManifestFile>::const_iterator();
        check(held && record != held->files.end() && record->birth.lane == (asBefore ? forkNetworkLane : 0),
            name + (asBefore ? ": the database is born on the network lane, as an earlier adopt bore it" : ": the adopt bears the database on lane 0"));
        sqlite3* db = nullptr;
        check(sqlite3_open_v2(database.c_str(), &db, SQLITE_OPEN_READWRITE, BP::SealedVFS::vfsFor(database)) == SQLITE_OK
                && sqlite3_exec(db, "INSERT INTO sites VALUES ('written by the profile process')", nullptr, nullptr, nullptr) == SQLITE_OK,
            name + ": the profile process writes its database");
        sqlite3_close(db);
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    });
    check(!status, name + ": the profile process's session");
    status = runChild([&] {
        auto session = StoreSession::start(root, adoptKey, adoptBranch, adoptSsn + 1, 1);
        check(!!session && BP::SealedVFS::install(), name + ": the network process starts");
        auto damaged = verifyNetworkStart(*session);
        check(damaged.empty(), name + ": the network process accepts the store " + (damaged.empty() ? std::string() : damaged[0]));
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    });
    check(!status, name + ": the network process's start");
    // After a crash the profile process's own check takes what it wrote.
    auto crashCheck = [&](uint32_t ssn, std::string& out) {
        auto file = folder + "/" + name + ".verify";
        int code = runChild([&] {
            auto session = StoreSession::start(root, adoptKey, adoptBranch, ssn, 0);
            char named[4096] = { };
            long damaged = session && BP::SealedVFS::install() && loadPassport(*session, readFile(root + "/" + passportFileName)) ? bp_sealed_store_verify(root.c_str(), false, named, sizeof named) : -2;
            // The paths come one after another, each ended by a zero byte.
            std::string paths;
            for (size_t at = 0; at < sizeof named && named[at]; at += std::strlen(named + at) + 1)
                paths += std::string(named + at) + " ";
            std::ofstream(file) << damaged << " " << paths;
            _exit(0);
        });
        std::ifstream in(file);
        out.assign(std::istreambuf_iterator<char>(in), { });
        return code;
    };
    std::string answer;
    check(!crashCheck(adoptSsn + 2, answer) && answer.starts_with("0 "), name + ": the next open after a crash passes (" + answer + ")");

    // A network process writes at both places after the cut: the database made again, and the other one made new.
    status = runChild([&] {
        auto session = StoreSession::start(root, adoptKey, adoptBranch, adoptSsn + 3, 1);
        check(!!session && BP::SealedVFS::install() && verifyNetworkStart(*session).empty(), name + ": a later network process starts");
        for (auto& entry : fs::directory_iterator(fs::path(database).parent_path()))
            fs::remove(entry.path());
        for (auto& path : { database, root + "/" + other }) {
            fs::create_directories(fs::path(path).parent_path());
            sqlite3* db = nullptr;
            check(sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, BP::SealedVFS::vfsFor(path)) == SQLITE_OK
                    && sqlite3_exec(db, "CREATE TABLE sites(host TEXT); INSERT INTO sites VALUES ('written by a network process');", nullptr, nullptr, nullptr) == SQLITE_OK,
                name + ": the network process writes at " + path.substr(root.size() + 1));
            sqlite3_close(db);
        }
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    });
    check(!status, name + ": the network process's writes");
    status = runChild([&] {
        auto session = StoreSession::start(root, adoptKey, adoptBranch, adoptSsn + 3, 2);
        auto damaged = session && BP::SealedVFS::install() ? verifyNetworkStart(*session) : std::vector<std::string> { "not started" };
        check(damaged.empty(), name + ": the next network launch leaves the profile process's places to it");
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    });
    check(!status, name + ": the next network launch");
    check(!crashCheck(adoptSsn + 4, answer) && answer.starts_with("2 ") && answer.find(relative) != std::string::npos && answer.find(other) != std::string::npos,
        name + ": the profile process's check names both network writes as damage (" + answer + ")");
}

// How many writes (or syncs) SQLite makes into the main file of the IndexedDB database in a whole fork: the last of
// them is its checkpoint's, which SQLite's close made and whose error it dropped.
int databaseCalls(const std::string& folder, const std::string& made, const std::string& name, bool syncs)
{
    auto root = folder + "/profiles/" + name + "-count";
    copyTree(made, root);
    auto counted = folder + "/" + name + ".count";
    int status = runChild([&] {
        fault::sqliteSuffix = ".fork/IndexedDB/site/IndexedDB.sqlite3";
        auto why = forkOnce(root);
        check(why.empty(), name + ": a whole fork counts the database's calls " + why);
        std::ofstream(counted) << (syncs ? fault::sqliteSyncs : fault::sqliteWrites);
    });
    int calls = 0;
    std::ifstream(counted) >> calls;
    check(!status && calls > 0, name + ": the database's " + (syncs ? "syncs" : "writes") + " in a fork: " + std::to_string(calls));
    return calls;
}

// SQLite drops the errors of the checkpoint at a database's close, so a swap that took any written folder would let a
// short write into a database or a full disk on a tag table activate a store the exact check refuses.
// Each fault fails the fork, the received folder stays as it came, and the fork done again opens exact. A full disk on
// the table when the passport's adoption replays a closed database's journal leaves that journal, which is the table
// the passport names: the swap's exact check takes it, as the next open after a session whose process ended first does,
// and the fork swaps a store that opens exact.
void forkWriteFaults(const std::string& folder, const std::string& made)
{
    int writes = databaseCalls(folder, made, "short-database", false), syncs = databaseCalls(folder, made, "sync-database", true);
    struct Row {
        std::string name;
        std::function<void(const std::string& work)> arm;
        bool afterStore;
        bool journalTaken = false;
    };
    std::vector<Row> rows {
        { "short-database", [&](const std::string& work) { fault::sqliteSuffix = work + "/IndexedDB/site/IndexedDB.sqlite3", fault::sqliteWriteAt = writes; }, false },
        { "sync-database", [&](const std::string& work) { fault::sqliteSuffix = work + "/IndexedDB/site/IndexedDB.sqlite3", fault::sqliteSyncAt = syncs; }, false },
        { "nospace-table", [](const std::string& work) { fault::pwriteSuffix = work + "/LocalStorage/site.sqlite3.bpt", fault::pwriteAt = 1; }, false },
        { "nospace-table-adoption", [](const std::string& work) { fault::pwriteSuffix = work + "/IndexedDB/site/IndexedDB.sqlite3.bpt", fault::pwriteAt = 1; }, true, true },
    };
    for (auto& row : rows) {
        auto root = folder + "/profiles/" + row.name;
        copyTree(made, root);
        auto before = snapshot(root);
        // The end of the work folder's path: SQLite names it as given, the kernel's F_GETPATH with /var resolved.
        auto work = "/profiles/" + row.name + ".fork";
        int status = runChild([&] {
            if (!row.afterStore)
                row.arm(work);
            auto why = forkOnce(root, [&] {
                if (row.afterStore)
                    row.arm(work);
            });
            bool met = !fault::pwriteAt && !fault::sqliteWriteAt && !fault::sqliteSyncAt;
            fault::clear();
            check(met, row.name + ": the planned fault was met");
            if (row.journalTaken)
                check(why.empty(), row.name + ": the swap's check takes the journal the failed adoption left, and the fork swaps (" + why + ")");
            else
                check(!why.empty(), row.name + ": the fork fails (" + (why.empty() ? std::string("it swapped") : why) + ")");
        });
        check(!status, row.name + ": the faulted fork");
        if (row.journalTaken) {
            nextOpenIsExact(root, 10, row.name);
            continue;
        }
        sourceIsIntact(before, root, row.name);
        check(Fork::stage(root) == Fork::Stage::Source && !fs::exists(Fork::oldFolder(root)), row.name + ": the folder stands at the fork's start");
        status = runChild([&] {
            auto why = forkOnce(root);
            check(why.empty(), row.name + ": the fork done again " + (why.empty() ? std::string("takes the folder") : why));
        });
        check(!status, row.name + ": the fork done again");
        nextOpenIsExact(root, 10, row.name);
    }
}
} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
        return 2;
    std::string folder = argv[1];
    fault::install();
    rewrapRows();
    forkKeyRows();
    copyKeyRows();

    auto made = folder + "/made";
    fs::create_directories(made);
    auto networkCut = folder + "/network.cut";
    int status = runChild([&] { writeSourceNetworkLane(made, networkCut); });
    status |= runChild([&] { writeSourceLaneZero(made, networkCut); });
    check(!status && fs::exists(made + "/LocalStorage/site.sqlite3-wal"), "the source store is written by its two lanes, a WAL left behind");
    check(!runChild([&] {
        auto session = StoreSession::start(made, sourceKey, sourceBranch, 8, 0);
        char out[4096];
        long damaged = session && loadPassport(*session, readFile(made + "/" + passportFileName)) ? bp_sealed_store_verify(made.c_str(), true, out, sizeof out) : -2;
        check(damaged == 0, "the source passes the exact check of its next open (" + std::to_string(damaged) + ")");
    }), "the source is closed clean");
    auto source = snapshot(made);

    // `src.st`: a fork bound to the state the server committed for its source takes the
    // source's passport only by bp_sealed_passport_load_bound's rule.
    auto committed = folder + "/committed";
    check(!runChild([&] {
        auto session = StoreSession::start(made, sourceKey, sourceBranch, 8, 0);
        auto held = session && loadPassport(*session, readFile(made + "/" + passportFileName)) ? heldManifest(*session) : std::nullopt;
        check(held && held->root.size() == 32, "the source's committed root is read");
        if (held) {
            Bytes record = held->root;
            for (int shift = 56; shift >= 0; shift -= 8)
                record.push_back(static_cast<uint8_t>(held->rseq >> shift));
            std::ofstream(committed, std::ios::binary).write(reinterpret_cast<const char*>(record.data()), static_cast<std::streamsize>(record.size()));
        }
    }), "the source's committed state");
    auto record = readFile(committed);
    Bytes committedRoot(record.begin(), record.begin() + std::min<size_t>(32, record.size()));
    uint64_t committedRseq = 0;
    for (size_t i = 32; i < record.size(); ++i)
        committedRseq = committedRseq << 8 | record[i];
    auto boundFork = [&](const std::string& name, const ServerState& state, std::string& failure) {
        auto directory = folder + "/bound-" + name;
        copyTree(made, directory);
        auto out = folder + "/bound-" + name + ".failure";
        int code = runChild([&] {
            std::string why;
            bool written = Fork::writeStore(directory, directory, sourceKey, sourceBranch, targetKey, targetBranch, targetSsn, [](uint64_t, uint64_t) { }, why, &state);
            std::ofstream(out) << why;
            std::fflush(stdout);
            _exit(written ? 0 : 3);
        });
        auto text = readFile(out);
        failure.assign(text.begin(), text.end());
        return code == 0;
    };
    {
        std::string failure;
        check(boundFork("right", ServerState { sourceBranch, committedRoot, committedRseq, true }, failure), "a fork bound to the source's committed root and rseq writes (" + failure + ")");
        check(boundFork("none", ServerState { sourceBranch, { }, 0, false }, failure), "a fork whose source has no committed root takes any passport (" + failure + ")");
        check(!boundFork("stranger", ServerState { sourceBranch, filled(32, 0x77), committedRseq, true }, failure) && failure.find("not the state the server committed") != std::string::npos,
            "a fork bound to a root its source's passport is not refuses it: " + failure);
        check(!boundFork("other-rseq", ServerState { sourceBranch, committedRoot, committedRseq + 1, true }, failure) && failure.find("not the state the server committed") != std::string::npos,
            "a fork bound to another rseq refuses it: " + failure);
    }

    // A whole fork of a transfer: the folder is the received source itself.
    auto whole = folder + "/profiles/whole";
    fs::create_directories(folder + "/profiles");
    copyTree(made, whole);
    auto before = snapshot(whole);
    uint64_t lastTotal = 0, calls = 0;
    status = runChild([&] { forkWhole(whole, [&](uint64_t done, uint64_t total) { calls++, lastTotal = total, (void)done; }); });
    check(!status, "the whole fork");
    sourceIsIntact(before, Fork::oldFolder(whole), "after the fork");
    check(!fs::exists(Fork::workFolder(whole)), "the work folder took the profile's name");
    checkTarget(source, whole);
    check(Fork::finish(whole) && !fs::exists(Fork::oldFolder(whole)) && !fs::exists(Fork::readFolder(whole)), "after activation the source and its clone go");
    check(Fork::stage(whole) == Fork::Stage::Source, "with nothing left, a fork stands at its start again");

    // A crash in the middle of writing: the source stays, the next fork starts again from the beginning.
    auto crashed = folder + "/profiles/crashed";
    copyTree(made, crashed);
    before = snapshot(crashed);
    status = runChild([&] {
        std::string failure;
        Fork::writeStore(crashed, crashed, sourceKey, sourceBranch, targetKey, targetBranch, targetSsn, [](uint64_t done, uint64_t) {
            if (done == 3)
                _exit(9);
        }, failure);
    });
    check(status == 9, "the fork is killed after three files");
    sourceIsIntact(before, crashed, "after a crash mid-fork");
    check(Fork::stage(crashed) == Fork::Stage::Source && fs::exists(Fork::workFolder(crashed)), "the crash leaves a work folder and the source in place");
    writePlain(Fork::workFolder(crashed) + "/store.bpstate", "the birth state");
    status = runChild([&] { forkWhole(crashed); });
    check(!status, "the fork done again from the beginning after the crash");
    std::string birth = "the birth state";
    check(readFile(crashed + "/store.bpstate") == Bytes(birth.begin(), birth.end()), "the work folder's lock and state were kept, and went with it");
    checkTarget(source, crashed);
    sourceIsIntact(before, Fork::oldFolder(crashed), "the retried fork");

    // A crash between the swap's two renames: the next look finishes the swap.
    auto cut = folder + "/profiles/cut";
    copyTree(made, cut);
    status = runChild([&] {
        std::string failure;
        if (Fork::writeStore(cut, cut, sourceKey, sourceBranch, targetKey, targetBranch, targetSsn, [](uint64_t, uint64_t) { }, failure))
            rename(cut.c_str(), Fork::oldFolder(cut).c_str());
    });
    check(!status && !fs::exists(cut) && fs::exists(Fork::workFolder(cut)), "a crash leaves the source moved away and the new store beside it");
    check(Fork::stage(cut) == Fork::Stage::Written && fs::exists(cut + "/IndexedDB/site/IndexedDB.sqlite3") && !fs::exists(Fork::workFolder(cut)),
        "the next look finishes the swap: the new store is in place, waiting for its activation");

    // A fork of a source that does not read under the key it was given writes nothing in its place.
    auto foreign = folder + "/profiles/foreign";
    copyTree(made, foreign);
    before = snapshot(foreign);
    status = runChild([&] {
        std::string failure;
        bool written = Fork::writeStore(foreign, foreign, filled(32, 0x12), sourceBranch, targetKey, targetBranch, targetSsn, [](uint64_t, uint64_t) { }, failure);
        check(!written && !failure.empty(), "a source under another key fails the fork: " + failure);
    });
    check(!status, "the fork of a foreign source");
    sourceIsIntact(before, foreign, "after a refused fork");
    check(Fork::stage(foreign) == Fork::Stage::Source, "a refused fork leaves the folder at its start");

    // What the fork writes is what it finds, so a source not whole as its last passport names it is refused, the
    // paths named: a named file lost on the way, a protected file beside the passport, a database whose tag table a
    // crash cut short (a source whose last close was not clean: the person opens and closes it once, which makes it
    // whole), and a source without its passport. The source stays as it came and nothing of the new store is written.
    // Blobs and OPFS files are not named by a passport, so the loss of one is not seen here.
    struct Incomplete {
        std::string name;
        std::function<void(const std::string&)> change;
        std::string fault;
    };
    std::vector<Incomplete> incomplete {
        { "lost-file", [](const std::string& root) { unlink((root + "/Cookies.bpj").c_str()); }, "Cookies.bpj" },
        { "lost-database", [](const std::string& root) { unlink((root + "/IndexedDB/site/IndexedDB.sqlite3").c_str()); }, "IndexedDB/site/IndexedDB.sqlite3" },
        { "added-file", [](const std::string& root) { fs::copy_file(root + "/WebCrypto.bpk", root + "/Extra.bpk"); }, "Extra.bpk" },
        { "cut-short-table", [](const std::string& root) { writePlain(root + "/IndexedDB/site/IndexedDB.sqlite3.bpt", ""); }, "IndexedDB/site/IndexedDB.sqlite3" },
        { "no-passport", [](const std::string& root) { unlink((root + "/" + passportFileName).c_str()); }, "has no passport" },
    };
    for (auto& row : incomplete) {
        auto root = folder + "/profiles/" + row.name;
        copyTree(made, root);
        row.change(root);
        before = snapshot(root);
        status = runChild([&] {
            std::string failure;
            bool written = Fork::writeStore(root, root, sourceKey, sourceBranch, targetKey, targetBranch, targetSsn, [](uint64_t, uint64_t) { }, failure);
            check(!written && failure.find(row.fault) != std::string::npos, row.name + ": the fork is refused, naming it (" + failure + ")");
        });
        check(!status, row.name + ": refused");
        sourceIsIntact(before, root, row.name);
        check(Fork::stage(root) == Fork::Stage::Source && !fs::exists(Fork::workFolder(root) + "/WebCrypto.bpk"), row.name + ": nothing of the new store is written");
    }

    // A received folder is another person's: a link, a FIFO or a name out of the root refuses the fork, never skipped.
    check(Fork::insideRoot("Downloads/a.txt") && Fork::insideRoot("a"), "a path under the root is one");
    check(!Fork::insideRoot("..") && !Fork::insideRoot("../x") && !Fork::insideRoot("a/../../x") && !Fork::insideRoot("/etc/hosts") && !Fork::insideRoot("a//b")
            && !Fork::insideRoot("./a") && !Fork::insideRoot("a/") && !Fork::insideRoot(""),
        "a `..`, absolute, empty or `.` component is not under the root");
    auto outside = folder + "/outside.txt";
    writePlain(outside, "not the profile's");
    auto outsideBefore = readFile(outside);
    struct Hostile {
        std::string name;
        std::function<void(const std::string&)> plant;
        std::string fault;
    };
    std::vector<Hostile> hostile {
        { "link-inside", [](const std::string& root) { symlink("a.txt", (root + "/Downloads/inner").c_str()); }, "Downloads/inner is a symbolic link" },
        { "link-outside", [&](const std::string& root) { symlink(outside.c_str(), (root + "/Downloads/escape").c_str()); }, "Downloads/escape is a symbolic link" },
        { "folder-link", [&](const std::string& root) { symlink(folder.c_str(), (root + "/Cache/up").c_str()); }, "Cache/up is a symbolic link" },
        { "fifo", [](const std::string& root) { mkfifo((root + "/Downloads/pipe").c_str(), 0600); }, "Downloads/pipe is not a file or a folder" },
        { "state-link", [&](const std::string& root) { unlink((root + "/store.bpstate").c_str()); symlink(outside.c_str(), (root + "/store.bpstate").c_str()); }, "store.bpstate is a symbolic link" },
    };
    for (auto& row : hostile) {
        auto root = folder + "/profiles/" + row.name;
        copyTree(made, root);
        row.plant(root);
        before = snapshot(root);
        status = runChild([&] {
            std::string failure;
            bool written = Fork::writeStore(root, root, sourceKey, sourceBranch, targetKey, targetBranch, targetSsn, [](uint64_t, uint64_t) { }, failure);
            check(!written && failure.find(row.fault) != std::string::npos, row.name + ": the fork is refused, naming it (" + failure + ")");
        });
        check(!status, row.name + ": refused");
        sourceIsIntact(before, root, row.name);
        check(Fork::stage(root) == Fork::Stage::Source && !fs::exists(root + "/../" + row.name + ".fork/Downloads/a.txt"), row.name + ": nothing of the new store is written");
        check(readFile(outside) == outsideBefore, row.name + ": nothing outside the profile changed");
    }

    adoptRows(folder);

    sessionAfterFork(folder, made);
    sessionAfterAdopt(folder);
    for (bool asBefore : { false, true }) {
        profileDatabases(folder, asBefore, "profile-db", "EnhancedSecurity/EnhancedSecuritySites.db", "IsolatedSites/IsolatedSites.db");
        profileDatabases(folder, asBefore, "extension-db", "Extensions/Storage/extension/LocalStorage.db", "Extensions/Storage/extension/SyncStorage.db");
    }
    forkWriteFaults(folder, made);

    std::printf("%s\n", failures ? "FAILED" : "all ok");
    return failures ? 1 : 0;
}
