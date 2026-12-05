// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// bpvfs against the system SQLite, the way WebKit opens its databases (SQLiteDatabase::open): temp_store=MEMORY, WAL,
// a TRUNCATE checkpoint. It builds without the engine, on the core library:
//   make build/tests/vfs-test
//     (from the layer's root: links it with build/libBPSealedCore.a, made first when not current)
//   build/tests/vfs-test <empty directory>

#include "SealSession.h"
#include "SealedVFS.h"
#include "StoreCut.h"

#include <algorithm>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <iterator>
#include <functional>
#include <sqlite3.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

int failures = 0;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        failures++;
}

const char* marker = "BPPROBE-MARKER-7f3a";

sqlite3* openLikeWebKit(const std::string& path)
{
    sqlite3* db = nullptr;
    auto* vfs = BP::SealedVFS::vfsFor(path);
    if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_AUTOPROXY, vfs) != SQLITE_OK) {
        std::printf("open: %s\n", db ? sqlite3_errmsg(db) : "null");
        sqlite3_close(db);
        return nullptr;
    }
    if (vfs && !BP::SealedVFS::prepare(db)) {
        std::printf("prepare failed\n");
        sqlite3_close(db);
        return nullptr;
    }
    sqlite3_extended_result_codes(db, 1);
    sqlite3_exec(db, "PRAGMA temp_store = MEMORY;", nullptr, nullptr, nullptr);
    char* error = nullptr;
    if (sqlite3_exec(db, "PRAGMA journal_mode=WAL;", nullptr, nullptr, &error) != SQLITE_OK) {
        std::printf("journal_mode: %s (journal refusals %llu)\n", error ? error : "?", BP::SealedVFS::counters().rollbackJournalRefusals);
        sqlite3_free(error);
        sqlite3_close(db);
        return nullptr;
    }
    sqlite3_wal_checkpoint_v2(db, nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr);
    return db;
}

bool exec(sqlite3* db, const std::string& sql)
{
    char* error = nullptr;
    int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &error);
    if (rc != SQLITE_OK) {
        std::printf("exec %s: %d %s\n", sql.substr(0, 60).c_str(), rc, error ? error : "");
        sqlite3_free(error);
        return false;
    }
    return true;
}

std::string single(sqlite3* db, const std::string& sql)
{
    sqlite3_stmt* statement = nullptr;
    std::string out = "<error>";
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &statement, nullptr) == SQLITE_OK) {
        int rc = sqlite3_step(statement);
        if (rc == SQLITE_ROW)
            out = reinterpret_cast<const char*>(sqlite3_column_text(statement, 0) ? sqlite3_column_text(statement, 0) : (const unsigned char*)"");
        else
            out = "<rc " + std::to_string(rc) + ">";
    }
    sqlite3_finalize(statement);
    return out;
}

bool fileContains(const std::string& path, const char* needle)
{
    std::ifstream in(path, std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return data.find(needle) != std::string::npos;
}

std::vector<std::string> list(const std::string& directory)
{
    std::vector<std::string> out;
    if (DIR* d = opendir(directory.c_str())) {
        while (auto* entry = readdir(d)) {
            if (entry->d_name[0] != '.')
                out.push_back(entry->d_name);
        }
        closedir(d);
    }
    return out;
}

bool startsWith(const std::string& path, const char* magic)
{
    std::ifstream in(path, std::ios::binary);
    char head[5] = { };
    in.read(head, 5);
    return !std::memcmp(head, magic, 5);
}

// bpvfs's contract with SQLite, call by call on bpvfs itself: what SQLite never asks for in WebKit's run is checked here.
void vfsContract(const std::string& root)
{
    auto* vfs = sqlite3_vfs_find(BP::SealedVFS::vfsFor(root + "/contract.db"));
    check(!!vfs, "contract: bpvfs serves a path in the store");
    if (!vfs)
        return;
    auto open = [&](const std::string& name, int type, sqlite3_file*& file) {
        file = static_cast<sqlite3_file*>(std::calloc(1, static_cast<size_t>(vfs->szOsFile)));
        int out = 0;
        int result = vfs->xOpen(vfs, name.empty() ? nullptr : name.c_str(), file, type | SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &out);
        return result;
    };
    auto close = [](sqlite3_file* file) {
        if (file->pMethods)
            file->pMethods->xClose(file);
        std::free(file);
    };
    sqlite3_file* main = nullptr;
    std::string path = root + "/contract.db";
    check(open(path, SQLITE_OPEN_MAIN_DB, main) == SQLITE_OK, "contract: a new main database opens");
    if (!main->pMethods)
        return;
    check(main->pMethods->xSectorSize(main) == 4096, "contract: xSectorSize is 4096");
    check(!(main->pMethods->xDeviceCharacteristics(main) & (SQLITE_IOCAP_ATOMIC | SQLITE_IOCAP_ATOMIC512 | SQLITE_IOCAP_ATOMIC4K | SQLITE_IOCAP_ATOMIC64K)), "contract: no atomic-write capability");
    sqlite3_int64 mmapSize = 1 << 20;
    main->pMethods->xFileControl(main, SQLITE_FCNTL_MMAP_SIZE, &mmapSize);
    check(!mmapSize, "contract: SQLITE_FCNTL_MMAP_SIZE is always 0");
    check(main->pMethods->iVersion < 3 || !main->pMethods->xFetch, "contract: xFetch is not offered");
    sqlite3_int64 size = -1;
    main->pMethods->xFileSize(main, &size);
    check(size == 4096, "contract: a new database's logical size is its template first page");
    unsigned char head[100];
    check(main->pMethods->xRead(main, head, 100, 0) == SQLITE_OK && !std::memcmp(head, "SQLite format 3", 15) && head[16] == 0x10 && head[20] == 32, "contract: the 100-byte header reads from the first page (4096, 32 reserved)");
    check(head[18] == 2 && head[19] == 2, "contract: the template page is in WAL format");
    std::vector<unsigned char> page(4096, 0);
    std::memcpy(page.data(), head, 100);
    check(main->pMethods->xWrite(main, page.data(), 100, 0) == SQLITE_IOERR_WRITE, "contract: a write of part of a page is refused");
    check(main->pMethods->xWrite(main, page.data(), 4096, 100) == SQLITE_IOERR_WRITE, "contract: a write off a page boundary is refused");
    std::vector<unsigned char> past(4096, 0xee);
    check(main->pMethods->xRead(main, past.data(), 4096, 8192) == SQLITE_IOERR_SHORT_READ && std::all_of(past.begin(), past.end(), [](unsigned char b) { return !b; }), "contract: a read past the end is zeros and SQLITE_IOERR_SHORT_READ");
    std::vector<unsigned char> second(4096, 0);
    check(main->pMethods->xWrite(main, second.data(), 4096, 4096) == SQLITE_OK, "contract: a whole page on its boundary is written");
    check(main->pMethods->xTruncate(main, 4096) == SQLITE_OK && main->pMethods->xFileSize(main, &size) == SQLITE_OK && size == 4096, "contract: truncation to whole pages");

    sqlite3_file* journal = nullptr;
    check(open(path + "-journal", SQLITE_OPEN_MAIN_JOURNAL, journal) == SQLITE_CANTOPEN, "contract: a rollback journal is SQLITE_CANTOPEN");
    close(journal);
    check(access((path + "-journal").c_str(), F_OK), "contract: no journal file is left");

    for (auto [name, type] : std::vector<std::pair<std::string, int>> { { "", SQLITE_OPEN_TEMP_DB }, { root + "/temp-journal", SQLITE_OPEN_TEMP_JOURNAL }, { root + "/statement", SQLITE_OPEN_SUBJOURNAL }, { "", SQLITE_OPEN_TRANSIENT_DB } }) {
        sqlite3_file* temporary = nullptr;
        int result = open(name, type | SQLITE_OPEN_DELETEONCLOSE, temporary);
        bool ok = result == SQLITE_OK && temporary->pMethods;
        if (ok) {
            std::vector<unsigned char> bytes(5000, 0x41);
            ok = temporary->pMethods->xWrite(temporary, bytes.data(), 5000, 123) == SQLITE_OK && temporary->pMethods->xRead(temporary, bytes.data(), 5000, 123) == SQLITE_OK;
        }
        close(temporary);
        check(ok && (name.empty() || access(name.c_str(), F_OK)), "contract: a temporary file of type " + std::to_string(type) + " lives in memory");
    }

    sqlite3_file* wal = nullptr;
    check(open(path + "-wal", SQLITE_OPEN_WAL, wal) == SQLITE_OK && wal->pMethods, "contract: the WAL opens beside its database");
    if (wal->pMethods) {
        std::vector<unsigned char> header(32, 0x11), frame(24, 0x22), body(4096, 0), whole(4120, 0);
        check(wal->pMethods->xWrite(wal, header.data(), 32, 0) == SQLITE_OK, "contract: WAL header, 32 bytes at 0");
        check(wal->pMethods->xWrite(wal, frame.data(), 24, 32) == SQLITE_OK, "contract: WAL frame header, 24 bytes");
        check(wal->pMethods->xWrite(wal, body.data(), 4096, 56) == SQLITE_OK, "contract: WAL page, 4096 bytes");
        std::memcpy(whole.data(), frame.data(), 24);
        check(wal->pMethods->xWrite(wal, whole.data(), 4120, 32 + 4120) == SQLITE_OK, "contract: WAL frame whole, 4120 bytes");
        check(wal->pMethods->xWrite(wal, body.data(), 10, 56) == SQLITE_IOERR_WRITE, "contract: another WAL write pattern is refused");
        std::vector<unsigned char> back(32);
        check(wal->pMethods->xRead(wal, back.data(), 32, 0) == SQLITE_OK && back == header, "contract: the WAL header reads back");
        std::vector<unsigned char> raw(32);
        std::ifstream file(path + "-wal", std::ios::binary);
        file.read(reinterpret_cast<char*>(raw.data()), 32);
        check(raw != header, "contract: the WAL header is not plain on disk");
        check(wal->pMethods->xRead(wal, back.data(), 10, 0) == SQLITE_IOERR_READ, "contract: another WAL read pattern is refused");
    }
    close(wal);
    close(main);
}

std::string readFile(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void writeFile(const std::string& path, const std::string& bytes)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

// A raw main database file on bpvfs, opened and closed as SQLite does, for what SQL never asks of it in one step.
struct RawMain {
    sqlite3_vfs* vfs { sqlite3_vfs_find("bpvfs") };
    sqlite3_file* file { nullptr };

    int open(const std::string& path)
    {
        file = static_cast<sqlite3_file*>(std::calloc(1, static_cast<size_t>(vfs->szOsFile)));
        int out = 0;
        return vfs->xOpen(vfs, path.c_str(), file, SQLITE_OPEN_MAIN_DB | SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &out);
    }
    bool writePages(int first, int last)
    {
        std::vector<unsigned char> page(4096);
        for (int number = first; number <= last; ++number) {
            std::fill(page.begin(), page.end(), static_cast<unsigned char>(number));
            if (file->pMethods->xWrite(file, page.data(), 4096, static_cast<sqlite3_int64>(number - 1) * 4096) != SQLITE_OK)
                return false;
        }
        return true;
    }
    bool sync() { return file->pMethods->xSync(file, SQLITE_SYNC_NORMAL) == SQLITE_OK; }
    bool truncate(int pages) { return file->pMethods->xTruncate(file, static_cast<sqlite3_int64>(pages) * 4096) == SQLITE_OK; }
    int close()
    {
        int result = file && file->pMethods ? file->pMethods->xClose(file) : SQLITE_OK;
        std::free(file);
        file = nullptr;
        return result;
    }
};

// The journal the next flush of a database's tag table writes: the table takes it only once a passport describing it
// is durable, so it stays while the database is open.
std::string captureJournal(const std::string& database, const std::function<void()>& flush)
{
    flush();
    return readFile(database + ".bpt-new");
}

// The store this test writes in: a durable cut needs it.
const BP::Seal::StoreSession* store = nullptr;

// The passport carrying a cut of the store is durable: every tag table takes what that cut described, a
// closed database's journal among them.
bool durableCut()
{
    auto cut = BP::Seal::cutStore(*store, false);
    auto bytes = cut ? BP::Seal::encodeCut(*cut) : std::nullopt;
    if (!bytes)
        return false;
    auto digest = BP::Seal::sha256(*bytes);
    BP::Seal::noteCutBytes(*store, cut->sequence, digest);
    return BP::Seal::cutDurable(*store, digest);
}

// The table once a closed database's journal is taken: it is opened and closed, then a passport naming its last cut is
// durable.
std::string settledTable(const std::string& database)
{
    RawMain raw;
    raw.open(database);
    raw.close();
    durableCut();
    return readFile(database + ".bpt");
}

// The table body the main file's pages give: the last 32 bytes of each, in whole blocks.
std::string pageTable(const std::string& database)
{
    auto file = readFile(database);
    std::string body;
    for (size_t at = BP::Seal::headerBytes + 4096; at <= file.size(); at += 4096)
        body += file.substr(at - 32, 32);
    body.resize((body.size() / 32 + 127) / 128 * 128 * 32, '\0');
    return body;
}

// A database's first flush writes the tag table's journal, then makes the table with its header and no entries; the
// table takes entries only once a passport describing them is durable. A process killed between the two (the network
// process is ended with its profile) leaves the journal and no table, or a table cut short in its header. No durable passport covers that journal: the next open never
// reads it, drops it and takes its entries from the database's own pages.
void crashedFirstFlush(const std::string& root)
{
    std::string path = root + "/ServiceWorkerRegistrations-8.sqlite3";
    RawMain raw;
    bool opened = raw.open(path) == SQLITE_OK;
    auto journal = captureJournal(path, [&] { opened = opened && raw.sync(); });
    bool bareTable = startsWith(path + ".bpt", "BPTT1") && readFile(path + ".bpt").size() == BP::Seal::headerBytes;
    raw.close();
    check(opened && !journal.empty() && bareTable, "a new database's first flush wrote its journal and a table of no entries");
    std::string table;
    auto reopens = [&](const std::string& state) {
        sqlite3* reader = openLikeWebKit(path);
        bool ok = reader && single(reader, "PRAGMA integrity_check") == "ok";
        bool dropped = access((path + ".bpt-new").c_str(), F_OK);
        sqlite3_close(reader);
        check(ok && dropped, state + ": the journal is never read, it is dropped and the database opens");
        table = settledTable(path);
        check(startsWith(path + ".bpt", "BPTT1") && table.size() > BP::Seal::headerBytes && table.substr(BP::Seal::headerBytes) == pageTable(path),
            state + ": a durable cut makes the table its pages give");
    };
    unlink((path + ".bpt").c_str());
    writeFile(path + ".bpt-new", journal);
    reopens("a journal and no table");
    writeFile(path + ".bpt", table.substr(0, 100));
    writeFile(path + ".bpt-new", journal);
    reopens("a journal and a table cut short in its header");
    auto left = readFile(path + ".bpt");
    writeFile(path + ".bpt-new", journal.substr(0, journal.size() - 1));
    sqlite3* reader = openLikeWebKit(path);
    bool reads = reader && single(reader, "PRAGMA integrity_check") == "ok";
    bool dropped = access((path + ".bpt-new").c_str(), F_OK);
    bool untouched = readFile(path + ".bpt") == left;
    sqlite3_close(reader);
    check(reads && dropped && untouched, "a journal cut short is never read: dropped, the table stays as written, the database opens");
}

// The tag table follows the durable passport: a flush only journals; the table takes the blocks a cut described once the passport
// carrying that cut is durable, and blocks journaled after the cut stay in the journal until a later one is.
void journalFollowsDurableCut(const std::string& root, const BP::Seal::StoreSession& session)
{
    std::string path = root + "/Durable.sqlite3";
    auto entry = [&](int page) {
        auto table = readFile(path + ".bpt");
        size_t at = BP::Seal::headerBytes + 32 * static_cast<size_t>(page - 1);
        return table.size() >= at + 32 && table.substr(at, 32) != std::string(32, '\0');
    };
    auto given = [&](bool& ok) {
        auto cut = BP::Seal::cutStore(session, false);
        auto bytes = cut ? BP::Seal::encodeCut(*cut) : std::nullopt;
        ok = ok && bytes;
        auto digest = bytes ? BP::Seal::sha256(*bytes) : BP::Seal::Bytes(32, 0);
        if (bytes)
            BP::Seal::noteCutBytes(session, cut->sequence, digest);
        return digest;
    };
    RawMain raw;
    bool ok = raw.open(path) == SQLITE_OK && raw.writePages(2, 3) && raw.sync();
    check(ok && readFile(path + ".bpt").size() == BP::Seal::headerBytes && !access((path + ".bpt-new").c_str(), F_OK),
        "a flush journals and leaves the table with no entries");
    auto first = given(ok);
    ok = ok && raw.writePages(5, 5) && raw.sync();
    check(ok && BP::Seal::cutDurable(session, first) && entry(2) && entry(3) && !entry(5) && !access((path + ".bpt-new").c_str(), F_OK),
        "a durable cut: the table takes the blocks it described, the journal keeps a later page's");
    check(!BP::Seal::cutDurable(session, first), "a cut already durable is not taken again");
    auto second = given(ok);
    check(ok && BP::Seal::cutDurable(session, second) && entry(5) && access((path + ".bpt-new").c_str(), F_OK), "the next durable cut: the table has every page, the journal is gone");
    ok = ok && raw.writePages(6, 6);
    raw.close();
    check(!access((path + ".bpt-new").c_str(), F_OK) && !entry(6), "a close journals its last blocks, the table waits");
    auto third = given(ok);
    check(ok && BP::Seal::cutDurable(session, third) && entry(6) && access((path + ".bpt-new").c_str(), F_OK), "the closed database's journal goes into the table once a later cut is durable");
}

// A database that shrinks cuts its tag table, and a journal applied after a crash must cut it the same: the
// table's bytes after the replay are the bytes the flush left uninterrupted. Across a block boundary (VACUUM of most
// of the records) and to no page at all.
void shrinkReplays(const std::string& root)
{
    std::string path = root + "/Shrink.sqlite3";
    sqlite3* db = openLikeWebKit(path);
    bool made = db && exec(db, "CREATE TABLE t (v BLOB)") && exec(db, "BEGIN");
    for (int i = 0; made && i < 700; ++i)
        made = exec(db, "INSERT INTO t VALUES (randomblob(3000))");
    made = made && exec(db, "COMMIT") && sqlite3_wal_checkpoint_v2(db, nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr) == SQLITE_OK;
    sqlite3_close(db);
    auto before = settledTable(path);
    db = openLikeWebKit(path);
    made = made && db && exec(db, "PRAGMA wal_autocheckpoint=0") && exec(db, "DELETE FROM t WHERE rowid > 20") && exec(db, "VACUUM");
    auto journal = captureJournal(path, [&] { made = made && sqlite3_wal_checkpoint_v2(db, nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr) == SQLITE_OK; });
    sqlite3_close(db);
    auto after = settledTable(path);
    size_t block = 4096;
    check(made && before.size() > BP::Seal::headerBytes + 4 * block && after.size() < before.size() && after.size() > BP::Seal::headerBytes && !journal.empty(),
        "shrink: a database of several tag blocks shrank to one, and its flush wrote a journal");
    writeFile(path + ".bpt", before);
    writeFile(path + ".bpt-new", journal);
    db = openLikeWebKit(path);
    bool reads = db && single(db, "SELECT count(*) FROM t") == "20" && single(db, "PRAGMA integrity_check") == "ok";
    bool untouched = access((path + ".bpt-new").c_str(), F_OK) && readFile(path + ".bpt") == before;
    sqlite3_close(db);
    check(reads && untouched && settledTable(path) == after,
        "shrink across a block boundary, killed after its journal: the open rebuilds from the pages, and a durable cut leaves the table the flush left");

    std::string zero = root + "/Zero.sqlite3";
    RawMain raw;
    bool wrote = raw.open(zero) == SQLITE_OK && raw.writePages(2, 300) && raw.sync();
    raw.close();
    auto full = settledTable(zero);
    wrote = wrote && raw.open(zero) == SQLITE_OK;
    auto cut = captureJournal(zero, [&] { wrote = wrote && raw.truncate(0) && raw.sync(); });
    raw.close();
    auto empty = settledTable(zero);
    check(wrote && full.size() > BP::Seal::headerBytes + 2 * block && empty.size() == BP::Seal::headerBytes, "shrink to zero: the table keeps only its header");
    writeFile(zero + ".bpt", full);
    writeFile(zero + ".bpt-new", cut);
    bool reopened = raw.open(zero) == SQLITE_OK && access((zero + ".bpt-new").c_str(), F_OK);
    raw.close();
    check(reopened && settledTable(zero) == empty, "shrink to zero, killed after its journal: the open rebuilds from the pages, and a durable cut leaves the header alone");

    // A journal no durable passport covers is never read at an open; one that cannot be removed keeps the database closed.
    writeFile(path + ".bpt", before);
    mkdir((path + ".bpt-new").c_str(), 0700);
    db = openLikeWebKit(path);
    bool refused = !db || single(db, "SELECT count(*) FROM t").rfind("<rc", 0) == 0;
    sqlite3_close(db);
    struct stat info;
    check(refused && !stat((path + ".bpt-new").c_str(), &info) && S_ISDIR(info.st_mode), "a journal that cannot be removed (a folder in its place): the database does not open");
    rmdir((path + ".bpt-new").c_str());
    writeFile(path + ".bpt-new", journal);
    chmod((path + ".bpt-new").c_str(), 0);
    db = openLikeWebKit(path);
    reads = db && single(db, "SELECT count(*) FROM t") == "20";
    untouched = access((path + ".bpt-new").c_str(), F_OK) && readFile(path + ".bpt") == before;
    sqlite3_close(db);
    check(reads && untouched, "a journal that does not open is never read: dropped, the table untouched, the database opens");
    check(settledTable(path) == after, "and a durable cut leaves the table the pages give");

    // A last flush that fails is the close's failure.
    std::string closing = root + "/Close.sqlite3";
    bool dirty = raw.open(closing) == SQLITE_OK && raw.writePages(2, 3);
    chmod(root.c_str(), 0500);
    int closed = raw.close();
    chmod(root.c_str(), 0700);
    check(dirty && closed != SQLITE_OK, "a close whose last tag-table flush fails reports it");
}

// The Mac's owner can put any file beside a database. No journal a durable passport does not cover is read at an open,
// whoever wrote it: each one here, forged or the store's own, is dropped before a byte of the table changes, and the
// database opens with what its own pages say.
void forgedJournalsRefused(const std::string& root, const BP::Seal::StoreSession& session)
{
    std::string path = root + "/Forged.sqlite3";
    auto checkpoint = [](sqlite3* db) { return sqlite3_wal_checkpoint_v2(db, nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr) == SQLITE_OK; };
    sqlite3* db = openLikeWebKit(path);
    bool made = db && exec(db, "CREATE TABLE t (v BLOB)") && exec(db, "INSERT INTO t VALUES (randomblob(3000))") && checkpoint(db);
    sqlite3_close(db);
    auto before = settledTable(path);
    db = openLikeWebKit(path);
    made = made && db && exec(db, "PRAGMA wal_autocheckpoint=0") && exec(db, "BEGIN");
    for (int i = 0; made && i < 300; ++i)
        made = exec(db, "INSERT INTO t VALUES (randomblob(3000))");
    made = made && exec(db, "COMMIT");
    auto journal = captureJournal(path, [&] { made = made && checkpoint(db); });
    sqlite3_close(db);
    size_t fixed = 8 + 8 + 32, record = 8 + 4096;
    check(made && journal.size() >= fixed + record && journal.compare(0, 5, "BPTJ1") == 0, "a database's flush wrote a journal to forge from");
    auto sha = [](const std::string& bytes) {
        auto digest = BP::Seal::sha256(BP::Seal::ByteSpan(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()));
        return std::string(digest.begin(), digest.end());
    };
    auto keyed = [&](const std::string& body) {
        auto mac = BP::Seal::tagJournalMAC(session.key(BP::Seal::StoreKind::HeaderMAC), "Forged.sqlite3", BP::Seal::ByteSpan(reinterpret_cast<const uint8_t*>(body.data()), body.size()));
        return body + std::string(mac.begin(), mac.end());
    };
    auto withNumber = [](std::string body, size_t at, uint64_t value) {
        for (int i = 0; i < 8; ++i)
            body[at + i] = static_cast<char>(value >> (8 * (7 - i)));
        return body;
    };
    std::string body = journal.substr(0, journal.size() - 32);
    auto refusedWith = [&](const std::string& forged, const std::string& what) {
        writeFile(path + ".bpt", before);
        writeFile(path + ".bpt-new", forged);
        sqlite3* reader = openLikeWebKit(path);
        bool reads = reader && single(reader, "SELECT count(*) FROM t") == "301";
        bool untouched = readFile(path + ".bpt") == before && access((path + ".bpt-new").c_str(), F_OK);
        sqlite3_close(reader);
        check(reads && untouched, what + ": never read, dropped, the table untouched, the database opens with its pages");
    };
    refusedWith(journal.substr(16, journal.size() - fixed), "a journal of the first format (blocks alone, no MAC)");
    refusedWith(body + sha(body), "a journal whose MAC is a bare SHA-256");
    auto flipped = journal;
    flipped[16 + 8 + 100] ^= 1;
    refusedWith(flipped, "a journal with one bit of a block changed");
    refusedWith(withNumber(body, 16, uint64_t { 1 } << 61) + sha(withNumber(body, 16, uint64_t { 1 } << 61)), "a forged journal whose block number wraps block * 4096");
    // Under the store's own key: the bounds behind the MAC still hold.
    refusedWith(keyed(withNumber(body, 16, uint64_t { 1 } << 61)), "a keyed journal whose block number wraps block * 4096");
    refusedWith(keyed(withNumber(body, 16, 0xffffffffffffffffULL)), "a keyed journal with the largest block number");
    refusedWith(keyed(withNumber(body, 8, uint64_t { 1 } << 62)), "a keyed journal that states a table longer than SQLite allows");
    refusedWith(keyed(withNumber(body, 8, 129)), "a keyed journal whose table length is not whole blocks");
    refusedWith(keyed(withNumber(body, 8, 0)), "a keyed journal whose blocks lie past the table length it states");
    // Another database's journal, keyed for its path: not this one's.
    auto other = BP::Seal::tagJournalMAC(session.key(BP::Seal::StoreKind::HeaderMAC), "Other.sqlite3", BP::Seal::ByteSpan(reinterpret_cast<const uint8_t*>(body.data()), body.size()));
    refusedWith(body + std::string(other.begin(), other.end()), "a journal keyed for another database");
    writeFile(path + ".bpt", before);
    writeFile(path + ".bpt-new", journal);
    db = openLikeWebKit(path);
    bool reads = db && single(db, "SELECT count(*) FROM t") == "301" && single(db, "PRAGMA integrity_check") == "ok";
    bool untouched = readFile(path + ".bpt") == before && access((path + ".bpt-new").c_str(), F_OK);
    sqlite3_close(db);
    check(reads && untouched, "even the journal this store wrote is not taken without a durable passport: dropped, the table untouched");
    auto settled = settledTable(path);
    check(settled.size() > BP::Seal::headerBytes && settled.substr(BP::Seal::headerBytes) == pageTable(path), "a durable cut then makes the table the pages give");
}

// A database whose first flush comes in its process's last session (the network process's AlternativeService.sqlite,
// ended with its profile): the final cut spends the lane before its passport is durable, and the table the durable
// cut makes still needs a header with a nonce of its own. Without one it would be left with no byte beside its
// journal, and a fork would copy that state into the new store.
void finalCutMakesFirstTable(const std::string& root, const BP::Seal::StoreSession& session)
{
    std::string path = root + "/LastSession.sqlite3";
    RawMain raw;
    bool ok = raw.open(path) == SQLITE_OK && raw.writePages(2, 3) && raw.sync();
    auto cut = BP::Seal::cutStore(session, true);
    auto bytes = cut ? BP::Seal::encodeCut(*cut) : std::nullopt;
    auto digest = bytes ? BP::Seal::sha256(*bytes) : BP::Seal::Bytes(32, 0);
    if (bytes)
        BP::Seal::noteCutBytes(session, cut->sequence, digest);
    ok = ok && bytes && BP::Seal::cutDurable(session, digest);
    auto table = readFile(path + ".bpt");
    check(ok && startsWith(path + ".bpt", "BPTT1") && table.size() > BP::Seal::headerBytes && access((path + ".bpt-new").c_str(), F_OK),
        "a first flush before the final cut: the durable cut makes a whole table and the journal goes");
    raw.close();
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "usage: vfs-test <empty directory>\n");
        return 2;
    }
    std::string root = argv[1];
    BP::Seal::Bytes dataKey(32, 0x44), branch(16, 0x0b);
    auto session = BP::Seal::StoreSession::start(root, dataKey, branch, 7, 1);
    check(!!session, "a store session starts");
    std::string path = root + "/IndexedDB.sqlite3";

    sqlite3* db = openLikeWebKit(path);
    check(!!db, "a new database opens through bpvfs, WebKit's way");
    if (!db)
        return 1;
    check(single(db, "PRAGMA journal_mode") == "wal", "journal mode is WAL");
    check(exec(db, "CREATE TABLE records (key INTEGER PRIMARY KEY, value BLOB)"), "a table is created");
    exec(db, "BEGIN");
    for (int i = 0; i < 10000; ++i) {
        std::string sql = "INSERT INTO records VALUES (" + std::to_string(i) + ", '" + marker + std::string(1000, 'x') + "')";
        if (!exec(db, sql))
            break;
    }
    check(exec(db, "COMMIT"), "10 000 records of 1 KB commit");
    check(single(db, "PRAGMA page_size") == "4096", "page size 4096");
    check(single(db, "SELECT count(*) FROM records") == "10000", "all records read back");
    exec(db, "DELETE FROM records WHERE key % 2 = 0");
    check(exec(db, "VACUUM"), "VACUUM runs");
    check(single(db, "SELECT count(*) FROM records") == "5000", "records after VACUUM");
    check(single(db, "PRAGMA integrity_check") == "ok", "integrity_check after VACUUM");
    sqlite3_wal_checkpoint_v2(db, nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr);
    sqlite3_close(db);

    db = openLikeWebKit(path);
    check(db && single(db, "SELECT count(*) FROM records") == "5000", "reopened database reads its records");
    check(db && single(db, "PRAGMA integrity_check") == "ok", "integrity_check after reopen");
    // A write left in the WAL, read back after the connection closes without a checkpoint.
    sqlite3_exec(db, "PRAGMA wal_autocheckpoint=0", nullptr, nullptr, nullptr);
    exec(db, std::string("INSERT INTO records VALUES (100001, '") + marker + "')");
    for (auto& name : list(root)) {
        if (name.find(".json") == std::string::npos)
            check(!fileContains(root + "/" + name, marker), "no plain marker in " + name + " (open, WAL live)");
    }
    sqlite3_close(db);
    db = openLikeWebKit(path);
    check(db && single(db, "SELECT count(*) FROM records") == "5001", "the WAL write survives");
    sqlite3_close(db);

    for (auto& name : list(root)) {
        if (name.find(".json") == std::string::npos)
            check(!fileContains(root + "/" + name, marker), "no plain marker in " + name);
    }
    check(startsWith(path, "BPDB1"), "the database starts with BPDB1");
    store = session.get();
    check(durableCut() && startsWith(path + ".bpt", "BPTT1"), "its tag table, made once a cut describing it is durable, starts with BPTT1");

    // A crash in the middle of a mass write, 50 times: every committed transaction is there and the file is whole.
    int crashFailures = 0;
    for (int round = 0; round < 50; ++round) {
        int pipeEnds[2];
        if (pipe(pipeEnds))
            return 1;
        pid_t child = fork();
        if (!child) {
            close(pipeEnds[0]);
            sqlite3* writer = openLikeWebKit(path);
            if (!writer)
                _exit(3);
            for (;;) {
                std::string sql = "INSERT INTO records (value) VALUES (randomblob(3000))";
                if (sqlite3_exec(writer, sql.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK)
                    _exit(4);
                long long id = sqlite3_last_insert_rowid(writer);
                if (write(pipeEnds[1], &id, sizeof(id)) != sizeof(id))
                    _exit(5);
            }
        }
        close(pipeEnds[1]);
        usleep(30000 + (round % 7) * 23000);
        kill(child, SIGKILL);
        int status = 0;
        waitpid(child, &status, 0);
        long long last = 0, id = 0;
        while (read(pipeEnds[0], &id, sizeof(id)) == sizeof(id))
            last = id;
        close(pipeEnds[0]);
        sqlite3* reader = openLikeWebKit(path);
        bool ok = reader && single(reader, "PRAGMA integrity_check") == "ok";
        if (ok && last)
            ok = single(reader, "SELECT count(*) FROM records WHERE key = " + std::to_string(last)) == "1";
        if (!ok) {
            crashFailures++;
            std::printf("round %d: last %lld integrity %s\n", round, last, reader ? single(reader, "PRAGMA integrity_check").c_str() : "no open");
        }
        sqlite3_close(reader);
    }
    check(!crashFailures, "50 kills mid-write: every open is whole and keeps its last commit");

    // One flipped byte in a page, then a page moved from elsewhere in the file: both read as errors.
    db = openLikeWebKit(path);
    sqlite3_wal_checkpoint_v2(db, nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr);
    sqlite3_close(db);
    struct stat info;
    stat(path.c_str(), &info);
    std::vector<char> original(static_cast<size_t>(info.st_size));
    {
        std::ifstream in(path, std::ios::binary);
        in.read(original.data(), info.st_size);
    }
    auto rewrite = [&](const std::function<void(std::vector<char>&)>& change) {
        auto copy = original;
        change(copy);
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(copy.data(), static_cast<std::streamsize>(copy.size()));
    };
    auto readsWithError = [&] {
        sqlite3* reader = openLikeWebKit(path);
        if (!reader)
            return true;
        auto counted = single(reader, "SELECT count(*), sum(length(value)) FROM records");
        auto integrity = single(reader, "PRAGMA integrity_check");
        sqlite3_close(reader);
        return counted.rfind("<rc", 0) == 0 || integrity != "ok";
    };
    auto failuresBefore = BP::SealedVFS::counters().authenticationFailures;
    rewrite([](std::vector<char>& bytes) { bytes[4096 + 3 * 4096 + 100] ^= 1; });
    check(readsWithError(), "a flipped byte in page 4 reads as an error");
    rewrite([](std::vector<char>& bytes) { std::memcpy(bytes.data() + 4096 + 3 * 4096, bytes.data() + 4096 + 5 * 4096, 4096); });
    check(readsWithError(), "page 6 copied over page 4 reads as an error");
    check(BP::SealedVFS::counters().authenticationFailures > failuresBefore, "the VFS counted the failed tags");
    rewrite([](std::vector<char>&) { });

    // A database the system's own code opens, through the default VFS, with no prepare and its own pragmas.
    {
        check(BP::SealedVFS::install(), "bpvfs becomes the default VFS");
        std::string other = root + "/AlternativeService.sqlite";
        sqlite3* foreign = nullptr;
        bool opened = sqlite3_open_v2(other.c_str(), &foreign, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK;
        check(opened && exec(foreign, "PRAGMA journal_mode=WAL") && exec(foreign, "CREATE TABLE t (host TEXT)")
            && exec(foreign, std::string("INSERT INTO t VALUES ('") + marker + "')"), "a database opened without bpvfs by name is created sealed");
        check(single(foreign, "PRAGMA integrity_check") == "ok", "its integrity_check");
        sqlite3_close(foreign);
        check(startsWith(other, "BPDB1") && !fileContains(other, marker) && !fileContains(other + "-wal", marker), "it is BPDB1 without the plain mark");
        std::string outside = "/tmp/bpvfs-outside-" + std::to_string(getpid()) + ".sqlite";
        sqlite3* plain = nullptr;
        sqlite3_open_v2(outside.c_str(), &plain, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
        check(exec(plain, "CREATE TABLE t (x)") && startsWith(outside, "SQLit"), "a database outside the store stays the system's");
        sqlite3_close(plain);
        unlink(outside.c_str());
    }

    vfsContract(root);
    crashedFirstFlush(root);
    shrinkReplays(root);
    journalFollowsDurableCut(root, *session);
    forgedJournalsRefused(root, *session);
    // Spends the session's lane: last.
    finalCutMakesFirstTable(root, *session);

    auto c = BP::SealedVFS::counters();
    std::printf("counters: mainOpens %llu walOpens %llu journalRefusals %llu memoryFiles %llu otherOpens %llu pageWrites %llu "
        "walHeaderWrites %llu walFrameHeaderWrites %llu walPageWrites %llu otherWrites %llu subPageReads %llu otherReads %llu "
        "authFailures %llu reservedNotZero %llu pageSizeMismatches %llu concurrent %llu\n",
        c.mainOpens, c.walOpens, c.rollbackJournalRefusals, c.memoryFiles, c.otherOpens, c.pageWrites, c.walHeaderWrites,
        c.walFrameHeaderWrites, c.walPageWrites, c.otherWrites, c.subPageReads, c.otherReads, c.authenticationFailures,
        c.reservedNotZero, c.pageSizeMismatches, c.concurrentConnections);
    // The contract's own refusals are counted: one journal, the partial and off-boundary writes, the odd WAL patterns.
    check(c.rollbackJournalRefusals == 1, "no rollback journal was asked for but the contract's");
    check(c.otherWrites == 3, "no write outside the WAL patterns and whole pages but the contract's three");
    check(c.otherReads == 1, "no read outside the known patterns but the contract's");
    check(!c.otherOpens, "no other file opened");
    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
