// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "StoreAdopt.h"

#include "CookieJarSnapshot.h"
#include "IDBKeyCollation.h"
#include "SealSession.h"
#include "SealedFile.h"
#include "SealedOPFS.h"
#include "SealedVFS.h"
#include "StoreFolders.h"

#include <CommonCrypto/CommonDigest.h>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <copyfile.h>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

// Byte layouts are walked with spans and pointers checked against the format's fixed sizes.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-container"

namespace BP::Seal::Adopt {

namespace fs = std::filesystem;
using namespace Folders;

namespace {

constexpr size_t copyPart = 1 << 20;
constexpr const char* plainCookieFile = "cookie.db";
constexpr const char* plainWebCryptoKey = "WebCryptoMasterKey";
constexpr const char* sealedWebCryptoKey = "WebCryptoMasterKey.bpk";

Beside adoptFolders(const std::string& directory)
{
    return beside(directory, ".adopt");
}

enum class Plan { LeftOut, Database, Blob, OPFS, Jar, WebCrypto, Plain, SealedOwn };

std::vector<std::string> componentsOf(const std::string& path)
{
    std::vector<std::string> parts;
    for (size_t start = 0; start <= path.size();) {
        size_t end = path.find('/', start);
        parts.push_back(path.substr(start, end == std::string::npos ? std::string::npos : end - start));
        if (end == std::string::npos)
            break;
        start = end + 1;
    }
    return parts;
}

bool endsWith(std::string_view text, std::string_view suffix)
{
    return text.size() >= suffix.size() && text.substr(text.size() - suffix.size()) == suffix;
}

bool digitsBlob(std::string_view name)
{
    if (!endsWith(name, ".blob") || name.size() == 5)
        return false;
    return std::all_of(name.begin(), name.end() - 5, [](char c) { return c >= '0' && c <= '9'; });
}

// The file's first 16 bytes, for SQLite's own header.
struct Magic {
    uint8_t bytes[16] { };
    bool sqlite() const { return !std::memcmp(bytes, "SQLite format 3", 16); }
};

Magic magicOf(const std::string& full)
{
    Magic magic;
    int fd = ::open(full.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        if (pread(fd, magic.bytes, sizeof(magic.bytes), 0) != static_cast<ssize_t>(sizeof(magic.bytes)))
            std::memset(magic.bytes, 0, sizeof(magic.bytes));
        close(fd);
    }
    return magic;
}

// The databases WebKit keeps under a profile's folder, by their names: what the live engine opens through bpvfs
// (WebCore's SQLiteDatabase under a sealed root, SealedVFS::vfsFor). Only a file of these names with SQLite's header is
// one; any other SQLite header is a site's bytes or the person's.
bool databaseName(std::string_view name)
{
    static constexpr std::string_view names[] = { "IndexedDB.sqlite3", "localstorage.sqlite3", "observations.db", "pcm.db", "IsolatedSites.db",
        "EnhancedSecuritySites.db", "AlternativeService.sqlite" };
    if (std::find(std::begin(names), std::end(names), name) != std::end(names))
        return true;
    // LocalStorage of the layout before per-site folders, and the service-worker registrations (SWRegistrationDatabase).
    if (endsWith(name, ".localstorage"))
        return true;
    constexpr std::string_view registrations = "ServiceWorkerRegistrations-";
    return name.starts_with(registrations) && endsWith(name, ".sqlite3") && name.size() > registrations.size() + 8
        && std::all_of(name.begin() + registrations.size(), name.end() - 8, [](char c) { return c >= '0' && c <= '9'; });
}

// A database's own companion files: SQLite reads its WAL through the database; its shared memory and journals are its own.
bool companionOfDatabase(std::string_view name)
{
    for (std::string_view suffix : { "-wal", "-shm", "-journal" }) {
        if (endsWith(name, suffix) && databaseName(name.substr(0, name.size() - suffix.size())))
            return true;
    }
    return false;
}

// The files and folders the app keeps in a profile's folder and reads itself, in the clear in a sealed profile too:
// the only content outside a page's places that stays open.
bool appOwned(const std::vector<std::string>& parts)
{
    static constexpr std::string_view folders[] = { "Downloads", "Extensions", "Favicons", "ContentRuleLists", "DownloadThumbnails" };
    static constexpr std::string_view files[] = { "Bookmarks.plist", "PageZoom.plist", "TabSearchUsage.plist", "environment.json", "visits.jsonl", "sites.json",
        "ban-review.json", "ban-review.json.damaged", "manifest.json", "secrets.json", "local-network.json", "webrtc-journal.json", "Preview.json", "Sleep.json",
        ".DS_Store" };
    const auto& top = parts.front();
    if (parts.size() > 1)
        return std::find(std::begin(folders), std::end(folders), top) != std::end(folders);
    return std::find(std::begin(files), std::end(files), top) != std::end(files);
}

// Whether `name`, outside a page's places, is one of the sealed layer's own files: a sealed store's state, its files
// encrypted once, its tag tables and staging. A folder holding one is not an open profile's.
bool sealedLayerName(const std::vector<std::string>& parts)
{
    const auto& top = parts.front();
    const auto& name = parts.back();
    static constexpr std::string_view ownTop[] = { "store.lock", "store.bpstate", "store.bppass", "Cookies.bpjar", "WebCryptoMasterKey.bpk", "HSTS.bphs" };
    if (parts.size() == 1 && std::find(std::begin(ownTop), std::end(ownTop), name) != std::end(ownTop))
        return true;
    if (parts.size() > 1 && (top == stagingFolderName || top == ".bp-writable"))
        return true;
    return endsWith(name, ".bpt") || endsWith(name, ".bpt-new") || endsWith(name, ".bpt-held");
}

// What the open file at `path` (relative to the folder `root`) becomes; see StoreAdopt.h. A page's places decide first,
// by WebKit's place alone: what a page writes (OPFS, Cache API, service-worker scripts, IndexedDB blobs) takes its
// sealed file's plan whatever its name or bytes, and no name a page chose refuses the job. Outside them nothing is
// copied in the clear but the app's own files and the person's downloads: every SQLite database is sealed through bpvfs,
// whatever its name, and any other file is sealed as an immutable file.
Plan planOf(const std::string& root, const std::string& path, const Magic& magic)
{
    auto parts = componentsOf(path);
    const auto& top = parts.front();
    const auto& name = parts.back();
    auto has = [&](std::string_view part) { return std::find(parts.begin(), parts.end() - 1, part) != parts.end() - 1; };
    // The person's own files are theirs as they are, whatever their names or bytes.
    if (top == "Downloads")
        return Plan::Plain;
    if (top == "Origins" && has("FileSystem"))
        return Plan::OPFS;
    if (has("CacheStorage"))
        return Plan::Blob;
    if (has("ServiceWorkers") && !databaseName(name) && !companionOfDatabase(name))
        return Plan::Blob;
    if (has("IndexedDB") && digitsBlob(name))
        return Plan::Blob;
    if (sealedLayerName(parts))
        return Plan::SealedOwn;
    // Caches WebKit fills again, and HSTS, which CFNetwork kept in its own open plist (sites send the header again).
    if (parts.size() > 1 && (top == "NetworkCache" || top == "MediaCache" || top == "HSTS"))
        return Plan::LeftOut;
    // A database's own files: SQLite reads its WAL through the database; its shared memory and journals are its own.
    for (std::string_view suffix : { "-wal", "-shm", "-journal" }) {
        if (endsWith(name, suffix) && magicOf(root + "/" + path.substr(0, path.size() - suffix.size())).sqlite())
            return Plan::LeftOut;
    }
    if (parts.size() == 1 && name == plainCookieFile)
        return Plan::Jar;
    // WebKit's temporary copy while it rewrites the cookie file.
    if (parts.size() == 1 && name.starts_with("cookie.db_tmp_"))
        return Plan::LeftOut;
    if (parts.size() == 1 && name == plainWebCryptoKey)
        return Plan::WebCrypto;
    if (magic.sqlite())
        return Plan::Database;
    // A database's name without SQLite's header holds no database (WebKit makes an empty one again).
    if (databaseName(name))
        return Plan::LeftOut;
    if (appOwned(parts))
        return Plan::Plain;
    return Plan::Blob;
}

std::string pathTo(const std::string& path, Plan plan)
{
    if (plan == Plan::Jar)
        return BP::CookieJarSnapshot::fileName;
    if (plan == Plan::WebCrypto)
        return sealedWebCryptoKey;
    return path;
}

std::optional<Bytes> readWhole(const std::string& path, uint64_t limit)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return std::nullopt;
    struct stat info;
    std::optional<Bytes> content;
    if (!fstat(fd, &info) && S_ISREG(info.st_mode) && static_cast<uint64_t>(info.st_size) <= limit) {
        content.emplace(static_cast<size_t>(info.st_size));
        if (pread(fd, content->data(), content->size(), 0) != static_cast<ssize_t>(content->size()))
            content.reset();
    }
    close(fd);
    return content;
}

// The open file's bytes in parts, to `sink(part)`; false when it does not read or the sink refuses.
bool eachPart(const std::string& path, const std::function<bool(ByteSpan)>& sink)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;
    Bytes part(copyPart);
    bool read = true;
    for (off_t at = 0;;) {
        ssize_t got = pread(fd, part.data(), part.size(), at);
        if (got < 0) {
            read = false;
            break;
        }
        if (!got)
            break;
        if (!sink(ByteSpan(part.data(), static_cast<size_t>(got)))) {
            read = false;
            break;
        }
        at += got;
    }
    close(fd);
    wipe(part);
    return read;
}

uint64_t sizeOf(const std::string& path)
{
    struct stat info;
    return lstat(path.c_str(), &info) ? 0 : static_cast<uint64_t>(info.st_size);
}

bool copyBlob(const std::string& from, const std::string& to)
{
    auto writer = SealedFile::Writer::create(to);
    if (!writer || !eachPart(from, [&](ByteSpan part) { return writer->append(part); }) || !writer->finish())
        return false;
    auto reader = SealedFile::Reader::open(to);
    if (!reader || reader->length() != sizeOf(from))
        return false;
    uint64_t at = 0;
    Bytes back;
    bool same = eachPart(from, [&](ByteSpan part) {
        back.resize(part.size());
        bool equal = reader->read(at, back) && std::equal(back.begin(), back.end(), part.begin());
        at += part.size();
        return equal;
    });
    wipe(back);
    return same;
}

bool copyOPFS(const std::string& from, const std::string& to)
{
    int made = ::open(to.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (made < 0)
        return false;
    close(made);
    auto key = SealedOPFS::prepare(to);
    int out = key ? ::open(to.c_str(), O_RDWR | O_CLOEXEC) : -1;
    bool copied = out >= 0;
    if (copied) {
        SealedOPFS::File writing(out, *key);
        uint64_t at = 0;
        copied = eachPart(from, [&](ByteSpan part) {
            auto written = writing.write(part, at);
            at += part.size();
            return written && *written == part.size();
        }) && writing.flush() && !fsync(out);
        if (copied) {
            auto size = writing.size();
            copied = size && *size == sizeOf(from);
            Bytes back;
            at = 0;
            copied = copied && eachPart(from, [&](ByteSpan part) {
                back.resize(part.size());
                auto got = writing.read(back, at);
                at += part.size();
                return got && *got == part.size() && std::equal(back.begin(), back.end(), part.begin());
            });
            wipe(back);
        }
    }
    if (out >= 0)
        close(out);
    if (key)
        wipe(*key);
    return copied;
}

bool copySingle(const StoreSession& writer, const std::string& to, FileKind kind, Bytes& plain)
{
    bool written = writer.writeSingleFile(to, kind, plain);
    auto back = written ? writer.readSingleFile(to, kind) : std::nullopt;
    bool same = back && *back == plain;
    if (back)
        wipe(*back);
    wipe(plain);
    return same;
}

bool copyPlain(const std::string& from, const std::string& to)
{
    if (copyfile(from.c_str(), to.c_str(), nullptr, COPYFILE_DATA | COPYFILE_STAT | COPYFILE_NOFOLLOW | COPYFILE_EXCL))
        return false;
    int fd = ::open(to.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;
    struct stat info;
    bool synced = !fstat(fd, &info) && S_ISREG(info.st_mode) && static_cast<uint64_t>(info.st_size) == sizeOf(from) && !fsync(fd);
    close(fd);
    return synced;
}

struct Database {
    sqlite3* handle { nullptr };
    ~Database()
    {
        if (handle)
            sqlite3_close(handle);
    }
};

std::optional<std::string> text(sqlite3* db, const std::string& sql)
{
    sqlite3_stmt* statement = nullptr;
    std::optional<std::string> value;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &statement, nullptr) == SQLITE_OK && sqlite3_step(statement) == SQLITE_ROW) {
        auto* got = sqlite3_column_text(statement, 0);
        value = got ? reinterpret_cast<const char*>(got) : "";
    }
    sqlite3_finalize(statement);
    return value;
}

std::string sqlName(const std::string& name)
{
    std::string out = "\"";
    for (char c : name)
        out += c == '"' ? std::string("\"\"") : std::string(1, c);
    return out + "\"";
}

// What a database holds, as SQL reads it: its user_version, and per table its rows' count and, for a rowid table, the
// SHA-256 of every row in rowid order (each value as its type and bytes). Nothing when it does not read.
std::optional<std::string> contentOf(sqlite3* db)
{
    auto version = text(db, "PRAGMA user_version");
    if (!version)
        return std::nullopt;
    std::string content = "v" + *version;
    std::vector<std::string> tables;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name", -1, &statement, nullptr) != SQLITE_OK)
        return std::nullopt;
    while (sqlite3_step(statement) == SQLITE_ROW)
        tables.emplace_back(reinterpret_cast<const char*>(sqlite3_column_text(statement, 0)));
    sqlite3_finalize(statement);
    for (auto& table : tables) {
        auto count = text(db, "SELECT count(*) FROM " + sqlName(table));
        if (!count)
            return std::nullopt;
        content += "|" + table + ":" + *count;
        // A WITHOUT ROWID table has no rowid to order by: its count stands for it.
        if (sqlite3_prepare_v2(db, ("SELECT * FROM " + sqlName(table) + " ORDER BY rowid").c_str(), -1, &statement, nullptr) != SQLITE_OK) {
            sqlite3_finalize(statement);
            continue;
        }
        CC_SHA256_CTX hash;
        CC_SHA256_Init(&hash);
        int step;
        while ((step = sqlite3_step(statement)) == SQLITE_ROW) {
            for (int column = 0; column < sqlite3_column_count(statement); ++column) {
                uint8_t type = static_cast<uint8_t>(sqlite3_column_type(statement, column));
                auto* bytes = sqlite3_column_blob(statement, column);
                uint32_t length = static_cast<uint32_t>(sqlite3_column_bytes(statement, column));
                CC_SHA256_Update(&hash, &type, 1);
                CC_SHA256_Update(&hash, &length, sizeof(length));
                if (bytes && length)
                    CC_SHA256_Update(&hash, bytes, length);
            }
        }
        sqlite3_finalize(statement);
        if (step != SQLITE_DONE)
            return std::nullopt;
        uint8_t digest[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256_Final(digest, &hash);
        content += "#" + std::string(reinterpret_cast<const char*>(digest), sizeof(digest));
    }
    return content;
}

// An open database into a bpvfs one: VACUUM INTO a copy whose pages have the cipher's layout (4096 bytes, 32 reserved;
// the open file has none reserved, and SQLite's backup keeps the source's layout), then SQLite's backup of that copy
// into the new database, which is WAL from its first page. Read back through bpvfs and compared by content. Every
// connection has WebKit's IDBKEY collation, without which SQLite builds and checks no index of an IndexedDB database.
// `why` says which step failed and SQLite's own message.
bool copyDatabase(const std::string& from, const std::string& vacuumed, const std::string& to, std::string& why)
{
    std::atomic<uint64_t> undecoded { 0 };
    auto failed = [&](const char* step, sqlite3* db) {
        why = std::string(step) + (db ? std::string(": ") + sqlite3_errmsg(db) : std::string());
        return false;
    };
    std::optional<std::string> expected;
    {
        Database source;
        int reserve = SealedVFS::reservedBytes;
        unlink(vacuumed.c_str());
        if (sqlite3_open_v2(from.c_str(), &source.handle, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK)
            return failed("the open database did not open", source.handle);
        if (!IDBKeyCollation::install(source.handle, undecoded))
            return failed("IDBKEY was not registered", source.handle);
        sqlite3_stmt* statement = nullptr;
        bool made = sqlite3_exec(source.handle, "PRAGMA page_size = 4096", nullptr, nullptr, nullptr) == SQLITE_OK
            && sqlite3_file_control(source.handle, "main", SQLITE_FCNTL_RESERVE_BYTES, &reserve) == SQLITE_OK
            && sqlite3_prepare_v2(source.handle, "VACUUM INTO ?", -1, &statement, nullptr) == SQLITE_OK
            && sqlite3_bind_text(statement, 1, vacuumed.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK && sqlite3_step(statement) == SQLITE_DONE;
        sqlite3_finalize(statement);
        if (!made)
            return failed("VACUUM INTO the cipher's page layout failed", source.handle);
        // A key was ordered without being decoded (IDBKeyCollation.h): the database is not sealed so.
        if (undecoded.load())
            return why = "it holds IndexedDB keys this layer does not decode (WebKit's format before 2016, malformed, or nested too deep)", false;
        expected = contentOf(source.handle);
        if (!expected)
            return failed("the open database's content did not read", source.handle);
    }
    {
        Database copy, target;
        if (sqlite3_open_v2(vacuumed.c_str(), &copy.handle, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK || !IDBKeyCollation::install(copy.handle, undecoded))
            return unlink(vacuumed.c_str()), failed("the page layout's copy did not open", copy.handle);
        if (sqlite3_open_v2(to.c_str(), &target.handle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, SealedVFS::name) != SQLITE_OK
            || !IDBKeyCollation::install(target.handle, undecoded) || !SealedVFS::prepare(target.handle))
            return unlink(vacuumed.c_str()), failed("the bpvfs database did not open", target.handle);
        auto* backup = sqlite3_backup_init(target.handle, "main", copy.handle, "main");
        if (!backup)
            return unlink(vacuumed.c_str()), failed("SQLite's backup did not start", target.handle);
        int stepped = sqlite3_backup_step(backup, -1);
        if (sqlite3_backup_finish(backup) != SQLITE_OK || stepped != SQLITE_DONE)
            return unlink(vacuumed.c_str()), failed("SQLite's backup into bpvfs failed", target.handle);
        // Closing the new database checkpoints its WAL into the main file.
        if (sqlite3_close(target.handle) != SQLITE_OK)
            return unlink(vacuumed.c_str()), failed("the bpvfs database did not checkpoint", target.handle);
        target.handle = nullptr;
    }
    unlink(vacuumed.c_str());
    Database back;
    if (sqlite3_open_v2(to.c_str(), &back.handle, SQLITE_OPEN_READONLY, SealedVFS::name) != SQLITE_OK || !IDBKeyCollation::install(back.handle, undecoded))
        return failed("the bpvfs database did not open again", back.handle);
    auto integrity = text(back.handle, "PRAGMA integrity_check");
    if (integrity != std::optional<std::string>("ok"))
        return why = "the bpvfs database's integrity check says " + integrity.value_or(sqlite3_errmsg(back.handle)), false;
    if (contentOf(back.handle) != expected)
        return why = "the bpvfs database's content differs from the open one's", false;
    if (undecoded.load())
        return why = "it holds IndexedDB keys this layer does not decode (WebKit's format before 2016, malformed, or nested too deep)", false;
    return true;
}

struct Item {
    std::string path;
    Plan plan;
};

} // namespace

bool ticketAdmits(std::string_view ticketPurpose, bool adopt, bool begun, double expires, double now)
{
    return ticketPurpose == "open" && (adopt || begun) && now < expires;
}

std::string workFolder(const std::string& directory)
{
    return adoptFolders(directory).work;
}

std::string readFolder(const std::string& directory)
{
    return adoptFolders(directory).read;
}

std::string oldFolder(const std::string& directory)
{
    return adoptFolders(directory).old;
}

std::optional<Stage> stage(const std::string& directory)
{
    auto at = Folders::stage(directory, adoptFolders(directory));
    return at ? std::optional<Stage>(static_cast<Stage>(*at)) : std::nullopt;
}

bool writeStore(const std::string& directory, ByteSpan targetKey, ByteSpan targetBranch, uint32_t ssn,
    const std::function<void(uint64_t done, uint64_t total)>& progress, std::string& failure)
{
    auto folders = adoptFolders(directory);
    struct stat root;
    // A profile never opened has no folder yet: its sealed store is an empty one.
    if (lstat(directory.c_str(), &root) && errno == ENOENT && !mkdir(directory.c_str(), 0700))
        lstat(directory.c_str(), &root);
    if (lstat(directory.c_str(), &root) || !S_ISDIR(root.st_mode))
        return failure = "The profile's folder is not a folder", false;
    // A read folder left by an earlier attempt may be older than the folder: a new clone.
    if (!removeTree(folders.read) || !cloneFolder(directory, folders.read))
        return failure = "The profile's folder could not be cloned", false;
    if (!emptyWorkFolder(folders.work))
        return failure = "The adopt's folder could not be emptied", false;
    auto writer = StoreSession::startFork(folders.work, targetKey, targetBranch, ssn);
    if (!writer)
        return failure = "The sealed store did not start", false;
    if (!SealedVFS::install())
        return failure = "bpvfs is not installed", false;
    std::vector<Item> items;
    std::error_code error;
    for (auto entry = fs::recursive_directory_iterator(folders.read, error); !error && entry != fs::recursive_directory_iterator(); entry.increment(error)) {
        auto full = entry->path().string();
        if (full.size() <= folders.read.size() + 1)
            continue;
        auto path = full.substr(folders.read.size() + 1);
        struct stat info;
        if (lstat(full.c_str(), &info))
            return failure = "The profile's " + path + " does not stat", false;
        // The iterator follows no link; a link or a special file has no place in a sealed store.
        if (!S_ISREG(info.st_mode))
            continue;
        auto plan = planOf(folders.read, path, magicOf(full));
        if (plan == Plan::SealedOwn)
            return failure = "The profile's " + path + " is a sealed store's own file: the folder is not an open profile's", false;
        if (plan != Plan::LeftOut)
            items.push_back({ path, plan });
    }
    if (error)
        return failure = "The profile's folder did not list", false;
    std::sort(items.begin(), items.end(), [](const Item& a, const Item& b) { return a.path < b.path; });
    uint64_t done = 0;
    progress(done, items.size());
    for (auto& item : items) {
        if (StoreSession::writeRightEnded())
            return failure = "The adopt's write right ended", false;
        auto from = folders.read + "/" + item.path, to = folders.work + "/" + pathTo(item.path, item.plan);
        std::string why;
        // Each file goes on the side that continues it in later sessions, as a fork keeps its source's: the
        // cookie snapshot and every database the network process opens on the network lane; the rest, with the two
        // databases WebKit's UI process keeps, on lane 0. A network cut never replaces a record born on lane 0, so a
        // database or snapshot born there would leave every passport of the first session refused and its close unclean.
        bool network = item.plan == Plan::Jar || (item.plan == Plan::Database && !profileProcessDatabase(item.path));
        ForkNetworkWrites lane(network);
        bool copied = makeParent(to);
        if (!copied)
            why = "its folder in the sealed store was not made";
        else {
            switch (item.plan) {
            case Plan::Database:
                copied = copyDatabase(from, folders.read + "/.adopt-vacuum", to, why);
                break;
            case Plan::Blob:
                copied = copyBlob(from, to);
                why = "the immutable file was not written or did not read back the same";
                break;
            case Plan::OPFS:
                copied = copyOPFS(from, to);
                why = "the OPFS file was not written or did not read back the same";
                break;
            case Plan::Jar: {
                auto plain = BP::CookieJarSnapshot::snapshotOfCookieFile(from);
                copied = plain && copySingle(*writer, to, FileKind::Jar, *plain);
                why = plain ? "Cookies.bpjar was not written or did not read back the same" : "CFNetwork did not read the cookie file";
                break;
            }
            case Plan::WebCrypto: {
                // WebKit's own key is 256 bits; a file of another length wraps nothing that opens, and the app makes a new one.
                auto plain = readWhole(from, keyBytes);
                if (plain && plain->size() != keyBytes) {
                    wipe(*plain);
                    break;
                }
                copied = plain && copySingle(*writer, to, FileKind::WebCrypto, *plain);
                why = plain ? "WebCryptoMasterKey.bpk was not written or did not read back the same" : "the key did not read";
                break;
            }
            case Plan::Plain:
                copied = copyPlain(from, to);
                why = std::string("the copy failed: ") + std::strerror(errno);
                break;
            case Plan::LeftOut:
            case Plan::SealedOwn:
                break;
            }
        }
        if (!copied)
            return failure = "The adopt did not write " + item.path + ": " + why, false;
        progress(++done, items.size());
    }
    // The cookie jar and the key went through this process's staging folder; the sealed store carries no folder of a
    // process.
    if (!removeTree(folders.work + "/" + stagingFolderName))
        return failure = "The adopt's staging folder did not go", false;
    if (!syncFolder(folders.work))
        return failure = "The adopt's folder was not synced", false;
    return true;
}

bool swap(const std::string& directory)
{
    return Folders::swap(directory, adoptFolders(directory));
}

bool finish(const std::string& directory)
{
    return Folders::finish(directory, adoptFolders(directory));
}

} // namespace BP::Seal::Adopt

#pragma clang diagnostic pop
