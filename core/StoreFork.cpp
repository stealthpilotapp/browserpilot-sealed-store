// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "StoreFork.h"

#include "OpenNames.h"
#include "SealSession.h"
#include "SealedFile.h"
#include "SealedOPFS.h"
#include "SealedVFS.h"
#include "StoreCut.h"
#include "StoreFolders.h"
#include "StoreState.h"
#include "StoreVerify.h"

#include <algorithm>
#include <cerrno>
#include <copyfile.h>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <sqlite3.h>
#include <sys/clonefile.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

// Byte layouts are walked with spans and pointers checked against the format's fixed sizes.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-container"

namespace BP::Seal::Fork {

namespace fs = std::filesystem;
using namespace Folders;

namespace {

constexpr size_t tokenHashBytes = 32;
constexpr size_t copyPart = 1 << 20;
// A passport is a few records per file; one of this size is not a store's.
constexpr uintmax_t passportLimit = 16 << 20;

struct Records {
    Bytes serverHalf, wrap, nextServerHalf, transferHalf, transferWrap, sourceServerHalf, sourceWrap;
    Bytes personHalf, nextPersonHalf, sourcePersonHalf, transferSecret;
    ~Records()
    {
        for (auto* value : { &serverHalf, &wrap, &nextServerHalf, &transferHalf, &transferWrap, &sourceServerHalf, &sourceWrap, &personHalf, &nextPersonHalf,
                 &sourcePersonHalf, &transferSecret })
            wipe(*value);
    }
};

// sk's and ph's records by type. Nothing when either does not open.
std::optional<KeyResult> openRecords(ByteSpan skShared, ByteSpan phShared, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField,
    ByteSpan personHalfTransfer, Records& out)
{
    auto server = openServerKeyField(skShared, ticket, profileID, serverKeyField);
    if (!server)
        return KeyResult::ServerKeyFieldInvalid;
    for (auto& record : *server) {
        switch (record.type) {
        case ServerKeyRecord::ServerHalf:
            out.serverHalf = record.value;
            break;
        case ServerKeyRecord::Wrap:
            out.wrap = record.value;
            break;
        case ServerKeyRecord::NextServerHalf:
            out.nextServerHalf = record.value;
            break;
        case ServerKeyRecord::TransferHalf:
            out.transferHalf = record.value;
            break;
        case ServerKeyRecord::TransferWrap:
            out.transferWrap = record.value;
            break;
        case ServerKeyRecord::SourceServerHalf:
            out.sourceServerHalf = record.value;
            break;
        case ServerKeyRecord::SourceWrap:
            out.sourceWrap = record.value;
            break;
        default:
            break;
        }
        wipe(record.value);
    }
    auto person = openPersonHalfTransfer(phShared, ticket, profileID, personHalfTransfer);
    if (!person)
        return KeyResult::PersonHalfInvalid;
    // ph's types: 0x01 P_k, 0x02 the next generation's P_k, 0x03 a copy source's, 0x04 T.
    for (auto& record : *person) {
        switch (static_cast<uint8_t>(record.type)) {
        case 0x01:
            out.personHalf = record.value;
            break;
        case 0x02:
            out.nextPersonHalf = record.value;
            break;
        case 0x03:
            out.sourcePersonHalf = record.value;
            break;
        case 0x04:
            out.transferSecret = record.value;
            break;
        default:
            break;
        }
        wipe(record.value);
    }
    if (out.serverHalf.size() != keyBytes)
        return KeyResult::ServerKeyFieldInvalid;
    if (out.personHalf.size() != keyBytes)
        return KeyResult::PersonHalfInvalid;
    return std::nullopt;
}

std::optional<Bytes> openWrap(ByteSpan serverHalf, ByteSpan personHalf, ByteSpan keyID, uint32_t generation, ByteSpan branch, ByteSpan wrapped)
{
    auto wrapping = wrapKey(serverHalf, personHalf, keyID, generation);
    auto opened = wrapping && wrapped.size() == wrapBytes ? unwrap(*wrapping, wrapped, keyID, generation, branch) : std::nullopt;
    if (wrapping)
        wipe(*wrapping);
    if (opened && opened->size() != keyBytes)
        return std::nullopt;
    return opened;
}

std::optional<Bytes> transferKey(const Records& records, ByteSpan tokenHash, ByteSpan branch)
{
    if (records.transferHalf.size() != keyBytes || records.transferWrap.size() != wrapBytes || records.transferSecret.size() != keyBytes
        || tokenHash.size() != tokenHashBytes)
        return std::nullopt;
    auto wrapping = transferWrapKey(records.transferHalf, records.transferSecret, tokenHash);
    auto opened = wrapping ? unwrapTransfer(*wrapping, records.transferWrap, tokenHash, branch) : std::nullopt;
    if (wrapping)
        wipe(*wrapping);
    if (opened && opened->size() != keyBytes)
        return std::nullopt;
    return opened;
}

enum class Plan { Database, Blob, OPFS, Single, Plain };

struct Item {
    std::string path;
    Plan plan;
    FileKind kind { FileKind::Database };
};

bool endsWith(std::string_view text, std::string_view suffix)
{
    return text.size() >= suffix.size() && text.substr(text.size() - suffix.size()) == suffix;
}

// What of the source a fork does not carry: the store's own state, what bpvfs keeps beside a database (its WAL goes
// through SQLite's backup, its tag table and journal are the new database's own), temporary files and what a process
// staged and never named.
bool leftOut(const std::string& path)
{
    static constexpr std::string_view ownTop[] = { "store.lock", "store.bpstate", "store.bppass" };
    auto slash = path.find('/');
    auto top = path.substr(0, slash);
    if (slash == std::string::npos && std::find(std::begin(ownTop), std::end(ownTop), top) != std::end(ownTop))
        return true;
    if (top == stagingFolderName || top == ".bp-writable")
        return true;
    if (slash == std::string::npos && top.starts_with("bpvfs-") && endsWith(top, ".json"))
        return true;
    auto name = path.substr(path.rfind('/') == std::string::npos ? 0 : path.rfind('/') + 1);
    if (name.find(".tmp-") != std::string::npos)
        return true;
    for (std::string_view suffix : { "-wal", "-shm", "-journal", ".bpt", ".bpt-new", ".bpt-new.tmp" }) {
        if (endsWith(name, suffix))
            return true;
    }
    return false;
}

std::optional<Item> classify(const std::string& full, const std::string& path)
{
    uint8_t magic[8] = { };
    int fd = ::open(full.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        if (pread(fd, magic, sizeof(magic), 0) != static_cast<ssize_t>(sizeof(magic)))
            std::memset(magic, 0, sizeof(magic));
        close(fd);
    }
    auto is = [&](const char* name) {
        return !std::memcmp(magic, name, 5) && !magic[5] && !magic[6] && !magic[7];
    };
    if (is("BPDB1"))
        return Item { path, Plan::Database };
    if (is("BPBL1"))
        return Item { path, Plan::Blob };
    if (is("BPOF1"))
        return Item { path, Plan::OPFS };
    if (is("BPCJ1"))
        return Item { path, Plan::Single, FileKind::Jar };
    if (is("BPWK1"))
        return Item { path, Plan::Single, FileKind::WebCrypto };
    if (is("BPPX1"))
        return Item { path, Plan::Single, FileKind::Proxy };
    if (is("BPHS1"))
        return Item { path, Plan::Single, FileKind::HSTS };
    // A tag table outside its database's name, a passport elsewhere, the app's own files keyed by the person's root.
    if (is("BPTT1") || is("BPPS1") || !std::memcmp(magic, "BPAF1", 5))
        return std::nullopt;
    return Item { path, Plan::Plain };
}

bool copyDatabase(const std::string& from, const std::string& to)
{
    sqlite3* source = nullptr;
    sqlite3* target = nullptr;
    bool done = false;
    if (sqlite3_open_v2(from.c_str(), &source, SQLITE_OPEN_READONLY, SealedVFS::name) == SQLITE_OK
        && sqlite3_open_v2(to.c_str(), &target, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, SealedVFS::name) == SQLITE_OK
        && SealedVFS::prepare(target)) {
        // SQLite drops the errors of its automatic checkpoints and of the one at close (a short write or a full disk
        // there would leave a database the exact check refuses, and the fork would go on). So the copy checkpoints itself,
        // and the checkpoint's sync of the main file is what makes its tag table's journal and table durable.
        sqlite3_wal_autocheckpoint(target, 0);
        if (auto* backup = sqlite3_backup_init(target, "main", source, "main")) {
            int stepped = sqlite3_backup_step(backup, -1);
            done = sqlite3_backup_finish(backup) == SQLITE_OK && stepped == SQLITE_DONE;
        }
        int frames = -1, checkpointed = -1;
        done = done && sqlite3_wal_checkpoint_v2(target, "main", SQLITE_CHECKPOINT_FULL, &frames, &checkpointed) == SQLITE_OK && frames == checkpointed;
    }
    // The WAL is checkpointed whole already; the system SQLite keeps it, empty, at the close.
    if (target && sqlite3_close(target) != SQLITE_OK)
        done = false;
    if (source)
        sqlite3_close(source);
    return done;
}

bool copyBlob(const std::string& from, const std::string& to)
{
    auto reader = SealedFile::Reader::open(from);
    auto writer = reader ? SealedFile::Writer::create(to) : nullptr;
    if (!writer)
        return false;
    Bytes part;
    for (uint64_t at = 0; at < reader->length(); at += part.size()) {
        part.resize(static_cast<size_t>(std::min<uint64_t>(copyPart, reader->length() - at)));
        if (!reader->read(at, part) || !writer->append(part)) {
            wipe(part);
            return false;
        }
    }
    wipe(part);
    return writer->finish();
}

bool copyOPFS(const std::string& from, const std::string& to)
{
    auto sourceKey = SealedOPFS::keyOf(from);
    if (!sourceKey)
        return false;
    int made = ::open(to.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (made < 0)
        return false;
    close(made);
    auto targetKey = SealedOPFS::prepare(to);
    int in = ::open(from.c_str(), O_RDONLY | O_CLOEXEC);
    int out = targetKey ? ::open(to.c_str(), O_RDWR | O_CLOEXEC) : -1;
    bool copied = in >= 0 && out >= 0;
    if (copied) {
        SealedOPFS::File reading(in, *sourceKey);
        SealedOPFS::File writing(out, *targetKey);
        auto size = reading.size();
        copied = !!size;
        Bytes part;
        for (uint64_t at = 0; copied && at < *size; at += part.size()) {
            part.resize(static_cast<size_t>(std::min<uint64_t>(copyPart, *size - at)));
            auto got = reading.read(part, at);
            auto written = got && *got == part.size() ? writing.write(part, at) : std::nullopt;
            copied = written && *written == part.size();
        }
        wipe(part);
        copied = copied && writing.flush() && !fsync(out);
    }
    if (in >= 0)
        close(in);
    if (out >= 0)
        close(out);
    wipe(*sourceKey);
    if (targetKey)
        wipe(*targetKey);
    return copied;
}

bool copySingle(const StoreSession& reader, const StoreSession& writer, const std::string& from, const std::string& to, FileKind kind)
{
    auto plain = reader.readSingleFile(from, kind);
    if (!plain)
        return false;
    bool written = writer.writeSingleFile(to, kind, *plain);
    wipe(*plain);
    return written;
}

// A regular file only: the walk refused every other kind before.
bool copyPlain(const std::string& from, const std::string& to)
{
    struct stat info;
    if (lstat(from.c_str(), &info) || !S_ISREG(info.st_mode) || copyfile(from.c_str(), to.c_str(), nullptr, COPYFILE_DATA | COPYFILE_STAT | COPYFILE_NOFOLLOW | COPYFILE_EXCL))
        return false;
    int fd = ::open(to.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;
    bool synced = !fstat(fd, &info) && S_ISREG(info.st_mode) && !fsync(fd);
    close(fd);
    return synced;
}

// The source's passport, as its sender's last close wrote it; nothing when it is not a file of a passport's size.
std::optional<Bytes> readPassport(const std::string& root)
{
    auto path = root + "/" + passportFileName;
    struct stat info;
    if (lstat(path.c_str(), &info) || !S_ISREG(info.st_mode) || static_cast<uintmax_t>(info.st_size) > passportLimit)
        return std::nullopt;
    Bytes bytes(static_cast<size_t>(info.st_size));
    std::ifstream file(path, std::ios::binary);
    if (!file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())))
        return std::nullopt;
    return bytes;
}

} // namespace

bool ticketAdmits(std::string_view purpose, std::string_view ticketPurpose, double expires, double now)
{
    return (purpose == "rewrap" || purpose == "fork") && purpose == ticketPurpose && now < expires;
}

KeyResult rewrap(ByteSpan skShared, ByteSpan phShared, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField, ByteSpan personHalfTransfer,
    ByteSpan keyID, uint32_t generation, ByteSpan branch, ByteSpan tokenHash, Bytes& wrapped, bool& nextGeneration)
{
    wrapped.clear();
    nextGeneration = false;
    Records records;
    if (auto refused = openRecords(skShared, phShared, ticket, profileID, serverKeyField, personHalfTransfer, records))
        return *refused;
    if (records.wrap.empty())
        return KeyResult::NoWrap;
    auto dataKey = openWrap(records.serverHalf, records.personHalf, keyID, generation, branch, records.wrap);
    if (!dataKey)
        return KeyResult::PersonHalfWrong;
    auto result = KeyResult::Done;
    auto nonce = StoreSession::random(nonceBytes);
    // The server sends the target of its own choice (sealproto.RewrapTarget): a started generation change first.
    if (!records.nextServerHalf.empty()) {
        auto wrapping = records.nextPersonHalf.size() == keyBytes ? wrapKey(records.nextServerHalf, records.nextPersonHalf, keyID, generation + 1) : std::nullopt;
        auto made = wrapping ? wrap(*wrapping, *dataKey, keyID, generation + 1, branch, nonce) : std::nullopt;
        if (wrapping)
            wipe(*wrapping);
        if (made) {
            wrapped = std::move(*made);
            nextGeneration = true;
        } else
            result = KeyResult::PersonHalfInvalid;
    } else if (!records.transferHalf.empty()) {
        auto wrapping = records.transferHalf.size() == keyBytes && records.transferSecret.size() == keyBytes && tokenHash.size() == tokenHashBytes
            ? transferWrapKey(records.transferHalf, records.transferSecret, tokenHash)
            : std::nullopt;
        auto made = wrapping ? wrapTransfer(*wrapping, *dataKey, tokenHash, branch, nonce) : std::nullopt;
        if (wrapping)
            wipe(*wrapping);
        if (made)
            wrapped = std::move(*made);
        else
            result = KeyResult::TransferWrong;
    } else
        result = KeyResult::NoTarget;
    wipe(*dataKey);
    return result;
}

namespace {

// A fork's target from the records once its source key `source` is open: D' from sk's W when the record has one
// (prepared, under `targetBranch`), else from `keptWrap` under `targetBranch`, else new (a new branch, `born`). The
// source key is wiped on every way out that does not keep it.
KeyResult targetKeys(const Records& records, Bytes source, ByteSpan keyID, uint32_t generation, ByteSpan keptWrap, Bytes& targetBranch, Bytes& sourceKey,
    Bytes& targetKey, Bytes& targetWrap, bool& born)
{
    if (!records.wrap.empty()) {
        auto opened = targetBranch.size() == branchBytes ? openWrap(records.serverHalf, records.personHalf, keyID, generation, targetBranch, records.wrap) : std::nullopt;
        if (!opened) {
            wipe(source);
            return KeyResult::PersonHalfWrong;
        }
        sourceKey = std::move(source);
        targetKey = std::move(*opened);
        targetWrap = records.wrap;
        return KeyResult::Done;
    }
    if (!keptWrap.empty() && targetBranch.size() == branchBytes) {
        if (auto opened = openWrap(records.serverHalf, records.personHalf, keyID, generation, targetBranch, keptWrap)) {
            sourceKey = std::move(source);
            targetKey = std::move(*opened);
            targetWrap.assign(keptWrap.begin(), keptWrap.end());
            return KeyResult::Done;
        }
    }
    auto dataKey = StoreSession::random(keyBytes);
    targetBranch = StoreSession::random(branchBytes);
    auto wrapping = wrapKey(records.serverHalf, records.personHalf, keyID, generation);
    auto made = wrapping ? wrap(*wrapping, dataKey, keyID, generation, targetBranch, StoreSession::random(nonceBytes)) : std::nullopt;
    if (wrapping)
        wipe(*wrapping);
    if (!made) {
        wipe(dataKey);
        wipe(source);
        return KeyResult::PersonHalfInvalid;
    }
    sourceKey = std::move(source);
    targetKey = std::move(dataKey);
    targetWrap = std::move(*made);
    born = true;
    return KeyResult::Done;
}

} // namespace

KeyResult forkKeys(ByteSpan skShared, ByteSpan phShared, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField, ByteSpan personHalfTransfer,
    ByteSpan keyID, uint32_t generation, ByteSpan tokenHash, ByteSpan sourceBranch, ByteSpan keptWrap, Bytes& targetBranch, Bytes& sourceKey,
    Bytes& targetKey, Bytes& targetWrap, bool& born)
{
    sourceKey.clear();
    targetKey.clear();
    targetWrap.clear();
    born = false;
    Records records;
    if (auto refused = openRecords(skShared, phShared, ticket, profileID, serverKeyField, personHalfTransfer, records))
        return *refused;
    if (records.transferHalf.empty() || records.transferWrap.empty())
        return KeyResult::NoTarget;
    if (sourceBranch.size() != branchBytes)
        return KeyResult::TransferWrong;
    auto source = transferKey(records, tokenHash, sourceBranch);
    if (!source)
        return KeyResult::TransferWrong;
    return targetKeys(records, std::move(*source), keyID, generation, keptWrap, targetBranch, sourceKey, targetKey, targetWrap, born);
}

KeyResult copyKeys(ByteSpan skShared, ByteSpan phShared, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField, ByteSpan personHalfTransfer,
    ByteSpan sourceKeyID, uint32_t sourceGeneration, ByteSpan sourceBranch, ByteSpan keyID, uint32_t generation, ByteSpan keptWrap, Bytes& targetBranch,
    Bytes& sourceKey, Bytes& targetKey, Bytes& targetWrap, bool& born)
{
    sourceKey.clear();
    targetKey.clear();
    targetWrap.clear();
    born = false;
    Records records;
    if (auto refused = openRecords(skShared, phShared, ticket, profileID, serverKeyField, personHalfTransfer, records))
        return *refused;
    if (records.sourceServerHalf.size() != keyBytes || records.sourceWrap.size() != wrapBytes || records.sourcePersonHalf.size() != keyBytes)
        return KeyResult::NoTarget;
    if (sourceBranch.size() != branchBytes || sourceKeyID.size() != idBytes)
        return KeyResult::SourceWrong;
    auto source = openWrap(records.sourceServerHalf, records.sourcePersonHalf, sourceKeyID, sourceGeneration, sourceBranch, records.sourceWrap);
    if (!source)
        return KeyResult::SourceWrong;
    return targetKeys(records, std::move(*source), keyID, generation, keptWrap, targetBranch, sourceKey, targetKey, targetWrap, born);
}

namespace {

Beside forkFolders(const std::string& directory)
{
    return beside(directory, ".fork");
}

} // namespace

std::string workFolder(const std::string& directory)
{
    return forkFolders(directory).work;
}

std::string readFolder(const std::string& directory)
{
    return forkFolders(directory).read;
}

std::string oldFolder(const std::string& directory)
{
    return forkFolders(directory).old;
}

std::optional<Stage> stage(const std::string& directory)
{
    auto at = Folders::stage(directory, forkFolders(directory));
    return at ? std::optional<Stage>(static_cast<Stage>(*at)) : std::nullopt;
}

bool insideRoot(std::string_view path)
{
    if (path.empty() || path.front() == '/')
        return false;
    for (size_t start = 0; start <= path.size();) {
        size_t end = path.find('/', start);
        auto part = path.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start);
        if (part.empty() || part == "." || part == "..")
            return false;
        if (end == std::string_view::npos)
            break;
        start = end + 1;
    }
    return true;
}

bool writeStore(const std::string& sourceRoot, const std::string& directory, ByteSpan sourceKey, ByteSpan sourceBranch, ByteSpan targetKey,
    ByteSpan targetBranch, uint32_t ssn, const std::function<void(uint64_t done, uint64_t total)>& progress, std::string& failure, const ServerState* sourceState)
{
    auto work = workFolder(directory), read = readFolder(directory);
    struct stat root;
    if (lstat(sourceRoot.c_str(), &root) || !S_ISDIR(root.st_mode))
        return failure = "The source store is not a folder", false;
    // A read folder left by an earlier attempt may have been read by a reader of this process's past: a new clone.
    if (!removeTree(read) || !cloneFolder(sourceRoot, read))
        return failure = "The source store could not be cloned", false;
    if (!emptyWorkFolder(work))
        return failure = "The fork's folder could not be emptied", false;
    auto reader = StoreSession::startReader(read, sourceKey, sourceBranch);
    auto writer = StoreSession::startFork(work, targetKey, targetBranch, ssn);
    if (!reader || !writer)
        return failure = "The fork's stores did not start", false;
    if (!SealedVFS::install())
        return failure = "bpvfs is not installed", false;
    std::vector<Item> items;
    std::error_code error;
    for (auto entry = fs::recursive_directory_iterator(read, error); !error && entry != fs::recursive_directory_iterator(); entry.increment(error)) {
        auto full = entry->path().string();
        auto path = full.size() > read.size() + 1 ? full.substr(read.size() + 1) : std::string();
        if (!insideRoot(path))
            return failure = "The source store names a path outside its folder", false;
        // The iterator follows no link; lstat says what each entry is, and only folders and files pass.
        struct stat info;
        if (lstat(full.c_str(), &info))
            return failure = "The source store's " + path + " does not stat", false;
        if (S_ISDIR(info.st_mode))
            continue;
        if (!S_ISREG(info.st_mode))
            return failure = "The source store's " + path + (S_ISLNK(info.st_mode) ? " is a symbolic link" : " is not a file or a folder"), false;
        // The person's downloads and the app's own files go as they are, whatever their names or bytes.
        if (openInStore(path)) {
            items.push_back({ path, Plan::Plain });
            continue;
        }
        if (leftOut(path))
            continue;
        if (auto item = classify(full, path))
            items.push_back(std::move(*item));
    }
    if (error)
        return failure = "The source store did not list", false;
    // What the fork writes is what it finds, so the source must first be whole as its sender closed it: every file its
    // last passport names, as named, and no protected file beside them (the exact check of a clean close).
    // A file lost or added on the way, or a source whose last close was not clean, would otherwise become a smaller
    // or other store under the recipient's key, and the acceptance would end the sender's whole one.
    auto passport = readPassport(read);
    if (!passport)
        return failure = "The source store has no passport", false;
    if (sourceState) {
        ByteSpan bytes(*passport);
        switch (loadBoundPassport(*reader, &bytes, *sourceState)) {
        case PassportBinding::Bound:
            break;
        case PassportBinding::DoesNotOpen:
            return failure = "The source store's passport does not open under its key", false;
        case PassportBinding::TooNew:
            return failure = "The source store needs a newer reader than this engine", false;
        case PassportBinding::NotTheServers:
            return failure = "The source store's passport is not the state the server committed for it", false;
        }
    } else if (!loadPassport(*reader, *passport))
        return failure = "The source store's passport does not open under its key", false;
    auto held = heldManifest(*reader);
    auto damaged = held ? verifyStore(*reader, *held, VerifyMode::Exact) : std::vector<std::string> { passportFileName };
    if (!damaged.empty()) {
        failure = "The source store is not as its passport names it:";
        for (auto& path : damaged)
            failure += " " + path;
        return false;
    }
    // Each protected file keeps the side its birth gave it in the source: lane 0's stays the profile process's, a
    // network lane's goes on the fork's network lane, so the network process continues it in the next session.
    // The two databases WebKit's UI process keeps go on lane 0 whatever their source's birth: a store born with them
    // on a network lane has them taken home by a fork.
    std::map<std::string, bool> networkOwned;
    for (auto& file : held->files)
        networkOwned[file.path] = file.birth.lane && !profileProcessDatabase(file.path);
    std::sort(items.begin(), items.end(), [](const Item& a, const Item& b) { return a.path < b.path; });
    uint64_t done = 0;
    progress(done, items.size());
    for (auto& item : items) {
        if (StoreSession::writeRightEnded())
            return failure = "The fork's write right ended", false;
        auto from = read + "/" + item.path, to = work + "/" + item.path;
        bool named = item.plan == Plan::Database || item.plan == Plan::Single;
        auto owner = networkOwned.find(item.path);
        if (named && owner == networkOwned.end())
            return failure = "The source store's passport does not name " + item.path, false;
        ForkNetworkWrites lane(named && owner->second);
        bool copied = makeParent(to);
        switch (item.plan) {
        case Plan::Database:
            copied = copied && copyDatabase(from, to);
            break;
        case Plan::Blob:
            copied = copied && copyBlob(from, to);
            break;
        case Plan::OPFS:
            copied = copied && copyOPFS(from, to);
            break;
        case Plan::Single:
            copied = copied && copySingle(*reader, *writer, from, to, item.kind);
            break;
        case Plan::Plain:
            copied = copied && copyPlain(from, to);
            break;
        }
        if (!copied)
            return failure = "The fork did not write " + item.path, false;
        progress(++done, items.size());
    }
    // The fork's files encrypted once went through this process's staging folder; the new store carries no folder of a
    // process, as it carries none of the source's.
    if (!removeTree(work + "/" + stagingFolderName))
        return failure = "The fork's staging folder did not go", false;
    if (!syncFolder(work))
        return failure = "The fork's folder was not synced", false;
    return true;
}

bool swap(const std::string& directory)
{
    return Folders::swap(directory, forkFolders(directory));
}

bool finish(const std::string& directory)
{
    return Folders::finish(directory, forkFolders(directory));
}

} // namespace BP::Seal::Fork

#pragma clang diagnostic pop
