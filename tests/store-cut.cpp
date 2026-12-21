// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// The cut of a store's protected files and the passport composed from cuts. Builds without the engine:
//   make build/tests/store-cut
//   build/tests/store-cut <empty directory>
// A process has one lane, so the network lane's part and lane 0's part run in two child processes.

#include "SealSession.h"
#include <bp/BPSealedABI.h>
#include "SealedVFS.h"
#include "StoreCut.h"
#include "StoreVerify.h"

#include <algorithm>
#include <csignal>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <functional>
#include <iterator>
#include <sqlite3.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

using namespace BP::Seal;

namespace {

int failures = 0;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        failures++;
}

Bytes readFile(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(in), { });
}

sqlite3* openDatabase(const std::string& path)
{
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, BP::SealedVFS::vfsFor(path)) != SQLITE_OK || !BP::SealedVFS::prepare(db)) {
        sqlite3_close(db);
        return nullptr;
    }
    sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;", nullptr, nullptr, nullptr);
    return db;
}

const ManifestFile* recordAt(const std::vector<ManifestFile>& files, const std::string& path)
{
    for (auto& file : files) {
        if (file.path == path)
            return &file;
    }
    return nullptr;
}

Bytes key(uint8_t fill) { return Bytes(32, fill); }
Bytes branch() { return Bytes(16, 0x42); }

void networkLane(const std::string& root)
{
    auto session = StoreSession::start(root, key(7), branch(), 9, 3);
    check(session && BP::SealedVFS::install(), "the store starts on lane 3");
    if (!session)
        return;
    auto before = cutStore(*session, false);
    check(before && before->hw && before->hw->ssn == 9 && before->hw->lane == 3 && !before->hw->counter && before->files.empty(),
        "a network lane's cut before any write has hw (ssn, lane, 0) and no record");

    auto path = root + "/IndexedDB/a.sqlite3";
    mkdir((root + "/IndexedDB").c_str(), 0700);
    auto* db = openDatabase(path);
    check(db && sqlite3_exec(db, "CREATE TABLE t(x); INSERT INTO t VALUES (randomblob(9000));", nullptr, nullptr, nullptr) == SQLITE_OK, "a database is written");
    auto cut = cutStore(*session, false);
    auto* record = cut ? recordAt(cut->files, "IndexedDB/a.sqlite3") : nullptr;

    check(record && record->kind == FileKind::Database && record->wal && record->frames > 0, "the database's record names its WAL frames");
    // The cut's own sync may give the tag table its header after hw is taken: that file is not a protected one.
    check(cut && cut->hw && cut->hw->ssn == 9 && cut->hw->lane == 3 && record && cut->hw->counter > record->birth.counter && cut->hw->counter <= session->lastCounter(),
        "hw is the last nonce the lane gave before the cut");
    if (record) {
        // The table on disk takes what the cut described once the passport carrying it is durable.
        auto bytes = encodeCut(*cut);
        auto digest = bytes ? sha256(*bytes) : Bytes(32, 0);
        noteCutBytes(*session, cut->sequence, digest);
        check(cutDurable(*session, digest), "the cut is declared durable");
        auto table = readFile(path + ".bpt");
        auto root = table.size() >= headerBytes ? tagTableRoot(ByteSpan(table).subspan(headerBytes)) : std::nullopt;
        check(root && *root == record->tableRoot, "the record's table root is the tag table's on disk once its cut is durable");
        auto wal = readFile(path + "-wal");
        Bytes chain(32, 0);
        for (uint64_t i = 0; i < record->frames; ++i) {
            uint64_t at = 32 + i * (24 + 4096);
            chain = *walFrameChain(chain, at, ByteSpan(wal).subspan(at + 24 + 4096 - 32, 32));
        }
        check(chain == record->frameChain, "the frame chain is the WAL's frames on disk");
        check(record->pages == (readFile(path).size() - headerBytes) / 4096, "the page count is the main file's");
    }
    sqlite3_close(db);

    auto jar = root + "/Cookies.bpjar";
    check(session->writeSingleFile(jar, FileKind::Jar, Bytes(40, 1)), "a cookie snapshot is written");
    auto withJar = cutStore(*session, false);
    auto* jarRecord = withJar ? recordAt(withJar->files, "Cookies.bpjar") : nullptr;
    auto body = readFile(jar);
    check(jarRecord && body.size() > headerBytes + 28 && Bytes(body.begin() + headerBytes, body.begin() + headerBytes + 12) == jarRecord->nonce
            && Bytes(body.end() - 16, body.end()) == jarRecord->tag,
        "the snapshot's record is its body's nonce and tag");
    check(withJar && recordAt(withJar->files, "IndexedDB/a.sqlite3"), "a closed database keeps its last record");

    auto bytes = withJar ? encodeCut(*withJar) : std::nullopt;
    auto decoded = bytes ? decodeCut(*bytes) : std::nullopt;
    check(decoded && decoded->files.size() == withJar->files.size() && decoded->hw && decoded->hw->counter == withJar->hw->counter, "a cut's bytes decode to it");
    if (bytes) {
        auto longer = *bytes;
        longer.push_back(0);
        check(!decodeCut(longer), "a cut with bytes after its end is refused");
    }

    // WebKit asks for the removal before its files go: a removed path still on disk keeps its record, and loses it at
    // the first cut after the file is gone.
    BP::SealedVFS::removeCompanions(path);
    auto asked = cutStore(*session, false);
    check(asked && recordAt(asked->files, "IndexedDB/a.sqlite3") && asked->removed == std::vector<std::string> { "IndexedDB/a.sqlite3" },
        "a database asked to be removed and still on disk keeps its record and is named removed");
    for (auto suffix : { "", "-wal", "-shm" })
        unlink((path + suffix).c_str());
    auto removed = cutStore(*session, false);
    check(removed && !recordAt(removed->files, "IndexedDB/a.sqlite3") && removed->removed == std::vector<std::string> { "IndexedDB/a.sqlite3" }, "a removed database leaves the records and is named gone");

    // Every write whose nonce a cut's hw covers is described by that cut.
    std::atomic<bool> stop { false };
    std::atomic<int> written { 0 };
    std::thread writer([&] {
        for (int i = 0; !stop; ++i) {
            if (session->writeSingleFile(root + "/race-" + std::to_string(i % 64) + ".bpjar", FileKind::Jar, Bytes(8, 2)))
                written++;
        }
    });
    bool covered = true, everyCut = true;
    for (int round = 0; round < 50; ++round) {
        auto racing = cutStore(*session, false);
        if (!racing || !racing->hw) {
            everyCut = false;
            break;
        }
        for (int i = 0; i < 64; ++i) {
            auto* entry = recordAt(racing->files, "race-" + std::to_string(i) + ".bpjar");
            if (!entry)
                continue;
            if (entry->birth.counter > racing->hw->counter)
                covered = false;
        }
    }
    stop = true;
    writer.join();
    check(everyCut, "every cut beside a racing writer is made, with hw");
    check(covered && written > 0, "no record a cut gives is newer than its hw");

    // A database closing while a cut runs: it no longer describes itself, and its destructor leaves its last description
    // a moment later. The cut waits for it instead of failing.
    auto closing = root + "/IndexedDB/c.sqlite3";
    registerDatabase(*session, closing, [](bool, uint64_t) { return std::optional<ManifestFile>(); }, [](uint64_t) { });
    ManifestFile lastDescription;
    lastDescription.salt = Bytes(16, 0x44);
    lastDescription.birth = { 9, 3, 1 };
    lastDescription.path = "IndexedDB/c.sqlite3";
    lastDescription.tableRoot = Bytes(32, 0);
    std::thread closer([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        databaseClosed(*session, closing, lastDescription);
    });
    auto duringClose = cutStore(*session, false);
    closer.join();
    check(duringClose && recordAt(duringClose->files, "IndexedDB/c.sqlite3"), "a cut while a database closes takes its last description");
    noteRemoved(*session, closing);

    // A database still open at the close: its tag table flushes in the final cut, before the lane is spent.
    auto* open = openDatabase(root + "/IndexedDB/b.sqlite3");
    check(open && sqlite3_exec(open, "CREATE TABLE t(x); INSERT INTO t VALUES (randomblob(9000));", nullptr, nullptr, nullptr) == SQLITE_OK, "a database stays open to the close");
    // And one whose WAL frames are all in the main file before the final cut: SQLite's close would delete that WAL.
    auto backfilled = root + "/IndexedDB/d.sqlite3";
    auto* checkpointed = openDatabase(backfilled);
    check(checkpointed && sqlite3_exec(checkpointed, "CREATE TABLE t(x); INSERT INTO t VALUES (randomblob(9000)); PRAGMA wal_checkpoint(PASSIVE);", nullptr, nullptr, nullptr) == SQLITE_OK,
        "a database's WAL frames are checkpointed into its main file before the close");
    auto last = cutStore(*session, true);
    check(last && recordAt(last->files, "IndexedDB/b.sqlite3"), "the final cut describes a database open at the close");
    check(last && !session->writeSingleFile(jar, FileKind::Jar, Bytes(4, 3)), "after the final cut the lane writes nothing");
    sqlite3_close(open);
    sqlite3_close(checkpointed);
    // The record names those frames; the close after the cut keeps the WAL as described, so the exact check finds the
    // database as its record says.
    auto* kept = last ? recordAt(last->files, "IndexedDB/d.sqlite3") : nullptr;
    struct stat wal;
    check(kept && kept->wal && kept->frames > 0 && !lstat((backfilled + "-wal").c_str(), &wal) && wal.st_size > 0,
        "a checkpointed WAL the final cut names stays after the close");
    // As the next open's exact check reads it: the table takes the final cut's held blocks first.
    auto table = kept ? BP::SealedVFS::checkTable(backfilled, *session, kept->tableRoot) : BP::SealedVFS::TableCheck::Unreadable;
    check(table == BP::SealedVFS::TableCheck::Matches || table == BP::SealedVFS::TableCheck::TookHeld, "its table is its record's root");
    auto described = BP::SealedVFS::describeAsWritten(backfilled, *session);
    check(kept && described && described->tableRoot == kept->tableRoot && described->wal && described->walSalt1 == kept->walSalt1
            && described->walSalt2 == kept->walSalt2 && described->frames == kept->frames && described->frameChain == kept->frameChain,
        "and the database on disk is its record");
}

// The removals WebKit asks for (SQLiteFileSystem::deleteDatabaseFile) beside connections that stay or come back.
void removalLane(const std::string& root)
{
    auto session = StoreSession::start(root, key(7), branch(), 9, 4);
    check(session && BP::SealedVFS::install(), "the store starts on lane 4");
    if (!session)
        return;
    mkdir((root + "/LocalStorage").c_str(), 0700);
    auto live = root + "/LocalStorage/live.sqlite3";
    auto* db = openDatabase(live);
    check(db && sqlite3_exec(db, "CREATE TABLE t(x); INSERT INTO t VALUES (randomblob(9000));", nullptr, nullptr, nullptr) == SQLITE_OK, "an open database is written");
    // A removal asked while a connection stays open and its main file stays: it is still the store's database.
    BP::SealedVFS::removeCompanions(live);
    check(db && sqlite3_exec(db, "INSERT INTO t VALUES (randomblob(9000));", nullptr, nullptr, nullptr) == SQLITE_OK, "it is written after the removal was asked");
    auto cut = cutStore(*session, false);
    auto* record = cut ? recordAt(cut->files, "LocalStorage/live.sqlite3") : nullptr;
    check(record && record->frames > 0, "an open database whose removal was asked and whose file stays is described");
    check(cut && cut->removed.empty(), "and it is not named removed");
    auto again = cutStore(*session, false);
    auto* still = again ? recordAt(again->files, "LocalStorage/live.sqlite3") : nullptr;
    check(still && record && still->frames == record->frames && still->tableRoot == record->tableRoot, "the next cut describes it the same");
    sqlite3_close(db);

    // Deleted and created again at its path: the new database is described and not named removed.
    auto reborn = root + "/LocalStorage/reborn.sqlite3";
    auto* first = openDatabase(reborn);
    check(first && sqlite3_exec(first, "CREATE TABLE t(x); INSERT INTO t VALUES (1);", nullptr, nullptr, nullptr) == SQLITE_OK, "a database is written before its deletion");
    sqlite3_close(first);
    auto beforeDelete = cutStore(*session, false);
    auto* old = beforeDelete ? recordAt(beforeDelete->files, "LocalStorage/reborn.sqlite3") : nullptr;
    BP::SealedVFS::removeCompanions(reborn);
    for (auto suffix : { "", "-wal", "-shm" })
        unlink((reborn + suffix).c_str());
    auto* second = openDatabase(reborn);
    check(second && sqlite3_exec(second, "CREATE TABLE u(y); INSERT INTO u VALUES (randomblob(9000));", nullptr, nullptr, nullptr) == SQLITE_OK, "a database is created again at the path");
    auto recreated = cutStore(*session, false);
    auto* fresh = recreated ? recordAt(recreated->files, "LocalStorage/reborn.sqlite3") : nullptr;
    check(fresh && old && fresh->salt != old->salt, "the database created again is described as the new file");
    check(recreated && std::find(recreated->removed.begin(), recreated->removed.end(), "LocalStorage/reborn.sqlite3") == recreated->removed.end(),
        "and its path is not named removed");
    sqlite3_close(second);

    // A removal asked for a closed database whose file the deletion did not take: its last record stays.
    auto kept = root + "/LocalStorage/kept.sqlite3";
    auto* third = openDatabase(kept);
    check(third && sqlite3_exec(third, "CREATE TABLE t(x); INSERT INTO t VALUES (randomblob(9000));", nullptr, nullptr, nullptr) == SQLITE_OK, "a database is written and closed");
    sqlite3_close(third);
    auto closedCut = cutStore(*session, false);
    auto* closed = closedCut ? recordAt(closedCut->files, "LocalStorage/kept.sqlite3") : nullptr;
    BP::SealedVFS::removeCompanions(kept);
    auto keptCut = cutStore(*session, false);
    auto* keptRecord = keptCut ? recordAt(keptCut->files, "LocalStorage/kept.sqlite3") : nullptr;
    check(keptRecord && closed && keptRecord->tableRoot == closed->tableRoot && keptRecord->frames == closed->frames,
        "a closed database still on disk after its removal was asked keeps its last record");
}

void profileLane(const std::string& root)
{
    auto session = StoreSession::start(root, key(7), branch(), 9, 0);
    check(!!session, "the store starts on lane 0");
    if (!session)
        return;
    auto crypto = root + "/WebCrypto.bpkey";
    check(session->writeSingleFile(crypto, FileKind::WebCrypto, Bytes(32, 5)), "the WebCrypto key is written");
    ManifestFile database;
    database.salt = Bytes(16, 0x10);
    database.kind = FileKind::Database;
    database.birth = { 9, 3, 4 };
    database.path = "Cookies.bpjar";
    database.kind = FileKind::Jar;
    database.nonce = Bytes(12, 1);
    database.tag = Bytes(16, 2);
    { std::ofstream(root + "/Cookies.bpjar") << "x"; }
    Cut network { SessionNonceFields { 9, 3, 77 }, { database }, { } };
    PassportOpen open { 1, 1, branch(), Bytes(16, 3), 1, Bytes(60, 4) };
    auto first = composePassport(*session, open, 2, Bytes(16, 6), network, 3, false, 0);
    auto opened = first ? openPassport(session->key(StoreKind::ManifestEncryption), first->passport) : std::nullopt;
    auto manifest = opened ? decodeManifest(opened->manifest) : std::nullopt;
    check(manifest && manifest->rseq == 1 && manifest->hw.counter == 77 && manifest->hw.lane == 3 && manifest->files.size() == 2 && opened->pending.empty(),
        "the first passport holds both cuts' records and the network's hw");
    check(manifest && manifest->hw0 == 1, "hw0 is lane 0's last nonce before the cut");
    if (!first)
        return;
    auto firstRoot = first->manifest.root;
    adoptComposed(*session, first->manifest);

    auto second = composePassport(*session, open, 2, Bytes(16, 6), std::nullopt, 3, false, 0);
    opened = second ? openPassport(session->key(StoreKind::ManifestEncryption), second->passport) : std::nullopt;
    manifest = opened ? decodeManifest(opened->manifest) : std::nullopt;
    check(manifest && manifest->rseq == 2 && manifest->prev == firstRoot && manifest->hw.counter == 77, "without a network cut the held hw stays");
    check(opened && opened->pending.size() == 1 && opened->pending[0].rseq == 1 && opened->pending[0].root == firstRoot, "the passport keeps the uncommitted root");
    if (!second)
        return;
    check(first->changed && !second->changed, "a passport with nothing new says it changed nothing");
    adoptComposed(*session, second->manifest);

    // The network cut is checked before it is merged: of this session, of a network lane, not older than the held hw,
    // under the root, touching only files born on a network lane.
    auto refusedOn = [&](const Cut& cut, uint16_t lane) { return !composePassport(*session, open, 2, Bytes(16, 6), cut, lane, false, 0); };
    auto refused = [&](const Cut& cut) { return refusedOn(cut, 3); };
    auto networkFile = [&](const std::string& path, uint8_t salt) {
        ManifestFile file = database;
        file.path = path;
        file.salt = Bytes(16, salt);
        return file;
    };
    check(refused(Cut { SessionNonceFields { 8, 3, 90 }, { }, { } }), "a network cut of another session is refused");
    check(refused(Cut { SessionNonceFields { 9, 0, 90 }, { }, { } }), "a network cut on lane 0 is refused");
    check(refused(Cut { SessionNonceFields { 9, 3, 50 }, { }, { } }), "a network cut older than the held hw on its lane is refused");
    for (auto path : { "/etc/x", "../x", "a/../../x", "a//b", "./a", "" }) {
        bool asFile = refused(Cut { SessionNonceFields { 9, 3, 80 }, { networkFile(path, 0x20) }, { } });
        bool asRemoved = refused(Cut { SessionNonceFields { 9, 3, 80 }, { }, { path } });
        check(asFile && asRemoved, std::string("a network cut naming \"") + path + "\" is refused");
    }
    auto* cryptoRecord = recordAt(second->manifest.files, "WebCrypto.bpkey");
    check(cryptoRecord && !cryptoRecord->birth.lane, "the WebCrypto key's record is born on lane 0");
    check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { }, { "WebCrypto.bpkey" } }), "a network cut removing a lane-0 record is refused");
    check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { networkFile("WebCrypto.bpkey", 0x21) }, { } }), "a network cut replacing a lane-0 record is refused");
    if (cryptoRecord) {
        auto sameSalt = networkFile("Other.bpjar", 0);
        sameSalt.salt = cryptoRecord->salt;
        check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { sameSalt }, { } }), "a network cut reusing a lane-0 record's salt is refused");
    }
    auto laneZeroBirth = networkFile("Other.bpjar", 0x22);
    laneZeroBirth.birth.lane = 0;
    check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { laneZeroBirth }, { } }), "a network record born on lane 0 is refused");
    check(!refused(Cut { SessionNonceFields { 9, 3, 77 }, { }, { } }), "a network cut of the held hw is taken");

    // The lane is the one this process gave; a cut without hw wrote nothing; a new file is born on the cut's lane at or
    // before its hw, a continued one keeps its birth; no salt twice.
    check(refusedOn(Cut { SessionNonceFields { 9, 3, 80 }, { }, { } }, 4), "a network cut from another lane than the one given is refused");
    check(refusedOn(Cut { SessionNonceFields { 9, 3, 80 }, { }, { } }, 0), "a network cut with no lane given is refused");
    check(!refusedOn(Cut { }, 0), "an empty network cut is taken from a process with no lane");
    check(refused(Cut { std::nullopt, { networkFile("New.bpjar", 0x30) }, { } }), "a network cut without hw naming a new file is refused");
    auto* keptJar = recordAt(second->manifest.files, "Cookies.bpjar");
    check(keptJar && !refused(Cut { std::nullopt, { *keptJar }, { } }), "a network cut without hw naming a kept record unchanged is taken");
    auto bornElsewhere = [&](uint32_t ssn, uint16_t lane, uint64_t counter) {
        auto file = networkFile("New.bpjar", 0x31);
        file.birth = { ssn, lane, counter };
        return refused(Cut { SessionNonceFields { 9, 3, 80 }, { file }, { } });
    };
    check(bornElsewhere(8, 3, 4), "a new network file born in a session before the kept hw is refused");
    check(bornElsewhere(9, 3, 50), "a new network file born before the kept hw is refused");
    check(bornElsewhere(9, 4, 78), "a new network file born on a later lane than the cut's is refused");
    check(!bornElsewhere(9, 3, 78), "a new network file born after the kept hw is taken");
    check(bornElsewhere(9, 3, 81), "a new network file born after the cut's hw is refused");
    check(!bornElsewhere(9, 3, 80), "a new network file born at the cut's hw is taken");
    if (keptJar) {
        auto reborn = *keptJar;
        reborn.birth.counter += 1;
        check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { reborn }, { } }), "a continued network file with another birth is refused");
    }
    check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { networkFile("One.bpjar", 0x32), networkFile("Two.bpjar", 0x32) }, { } }), "a network cut naming one salt twice is refused");
    auto passportFiles = [&](const std::optional<Composed>& made) {
        auto opened = made ? openPassport(session->key(StoreKind::ManifestEncryption), made->passport) : std::nullopt;
        auto decoded = opened ? decodeManifest(opened->manifest) : std::nullopt;
        return decoded ? decoded->files : std::vector<ManifestFile> { };
    };
    auto removing = composePassport(*session, open, 2, Bytes(16, 6), Cut { SessionNonceFields { 9, 3, 80 }, { }, { "Cookies.bpjar" } }, 3, false, 0);
    check(recordAt(passportFiles(removing), "Cookies.bpjar"), "a removed path still on disk keeps its record");
    rename((root + "/Cookies.bpjar").c_str(), (root + "/Cookies.away").c_str());
    removing = composePassport(*session, open, 2, Bytes(16, 6), Cut { SessionNonceFields { 9, 3, 80 }, { }, { "Cookies.bpjar" } }, 3, false, 0);
    check(removing && !recordAt(passportFiles(removing), "Cookies.bpjar"), "a removed path gone from disk drops its record");
    rename((root + "/Cookies.away").c_str(), (root + "/Cookies.bpjar").c_str());

    auto proxy = root + "/Proxy.bpproxy";
    check(session->writeSingleFile(proxy, FileKind::Proxy, Bytes(16, 7)), "a lane-0 file is written this session");
    check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { networkFile("Proxy.bpproxy", 0x33) }, { } }), "a network cut replacing a lane-0 record of this session's own cut is refused");
    check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { }, { "Proxy.bpproxy" } }), "a network cut removing a lane-0 record of this session's own cut is refused");

    // APFS compares names without case and with Unicode normalised: a path that differs only so is the same file. Each
    // record here is otherwise one a cut may give: born on its lane after the kept hw.
    auto bornNew = [&](const std::string& path, uint8_t salt) {
        auto file = networkFile(path, salt);
        file.birth = { 9, 3, 78 };
        return file;
    };
    check(!refused(Cut { SessionNonceFields { 9, 3, 80 }, { bornNew("Fresh.bpjar", 0x38) }, { } }), "a new network record otherwise like the ones below is taken");
    check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { bornNew("webcrypto.BPKEY", 0x34) }, { } }), "a network record naming a lane-0 file in another case is refused");
    check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { }, { "WEBCRYPTO.bpkey" } }), "a network removal naming a lane-0 file in another case is refused");
    auto composed = root + "/Proxy\xC3\xA9.bpproxy";
    check(session->writeSingleFile(composed, FileKind::Proxy, Bytes(16, 8)), "a lane-0 file with a composed name is written");
    check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { bornNew("Proxye\xCC\x81.bpproxy", 0x35) }, { } }), "a network record naming a lane-0 file in another Unicode form is refused");
    check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { }, { "proxye\xCC\x81.BPPROXY" } }), "a network removal naming a lane-0 file in another Unicode form and case is refused");
    check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { bornNew("Twice.bpjar", 0x36), bornNew("TWICE.bpjar", 0x37) }, { } }), "a network cut naming one file by two spellings is refused");
    if (keptJar) {
        auto respelled = *keptJar;
        respelled.path = "COOKIES.bpjar";
        check(refused(Cut { SessionNonceFields { 9, 3, 80 }, { respelled }, { } }), "a network record respelling a kept network file is refused");
    }

    // A lane-0 file gone from disk is damage, never a record that silently goes: no passport is composed.
    rename(crypto.c_str(), (root + "/WebCrypto.away").c_str());
    check(!composePassport(*session, open, 2, Bytes(16, 6), std::nullopt, 3, false, 2), "a lane-0 record whose file is gone fails the passport");
    rename((root + "/WebCrypto.away").c_str(), crypto.c_str());

    rename((root + "/Cookies.bpjar").c_str(), (root + "/Cookies.away").c_str());
    auto third = composePassport(*session, open, 2, Bytes(16, 6), std::nullopt, 3, false, 2);
    rename((root + "/Cookies.away").c_str(), (root + "/Cookies.bpjar").c_str());
    opened = third ? openPassport(session->key(StoreKind::ManifestEncryption), third->passport) : std::nullopt;
    manifest = opened ? decodeManifest(opened->manifest) : std::nullopt;
    check(opened && opened->pending.size() == 1 && opened->pending[0].rseq == 2, "roots older than the committed one go");
    check(manifest && !recordAt(manifest->files, "Cookies.bpjar") && recordAt(manifest->files, "WebCrypto.bpkey"), "a network record whose file went is dropped, a lane-0 one stays");
    if (!third)
        return;
    check(loadPassport(*session, third->passport) && heldManifest(*session) && heldManifest(*session)->rseq == 3, "a passport loads back as the held manifest");
}

// A final passport and a lane-0 writer racing it: every write that took a place on disk is one the passport's hw0
// covers, so none took a nonce between the passport's own cut and the spent lane.
void finalRace(const std::string& root)
{
    auto session = StoreSession::start(root, key(7), branch(), 9, 0);
    if (!session)
        return check(false, "the store starts on lane 0");
    PassportOpen open { 1, 1, branch(), Bytes(16, 3), 1, Bytes(60, 4) };
    std::atomic<bool> stop { false };
    std::atomic<int> written { 0 };
    std::thread writer([&] {
        for (int i = 0; !stop; ++i) {
            if (session->writeSingleFile(root + "/race-" + std::to_string(i % 16) + ".bpkey", FileKind::WebCrypto, Bytes(8, 2)))
                written++;
        }
    });
    while (written < 3)
        std::this_thread::yield();
    auto last = composePassport(*session, open, 2, Bytes(16, 6), std::nullopt, 3, true, 0);
    stop = true;
    writer.join();
    auto opened = last ? openPassport(session->key(StoreKind::ManifestEncryption), last->passport) : std::nullopt;
    auto manifest = opened ? decodeManifest(opened->manifest) : std::nullopt;
    if (!manifest)
        return check(false, "the final passport opens");
    bool covered = true;
    for (int i = 0; i < 16; ++i) {
        auto body = readFile(root + "/race-" + std::to_string(i) + ".bpkey");
        if (body.size() < headerBytes + nonceBytes)
            continue;
        auto fields = parseSessionNonce(ByteSpan(body).subspan(headerBytes, nonceBytes));
        if (!fields || fields->counter > manifest->hw0)
            covered = false;
    }
    check(covered, "no lane-0 write lands between the final passport's cut and the spent lane");
}

// What changes a database's files without taking a nonce: each, asked for while the final cut holds the database already
// described, leaves them as described. The second describer, after the database's in path order, is that moment.
enum class LateChange { TruncateWAL, DeleteWAL, RestartWAL, TruncateMain };

void lateChange(const std::string& root, LateChange change, const std::string& what)
{
    auto session = StoreSession::start(root, key(7), branch(), 9, 3);
    if (!session || !BP::SealedVFS::install())
        return check(false, what + ": the store starts");
    auto path = root + "/a.sqlite3";
    auto* db = openDatabase(path);
    bool written = db && sqlite3_exec(db, "CREATE TABLE t(x); INSERT INTO t VALUES (randomblob(30000)); PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO t VALUES (randomblob(9000));", nullptr, nullptr, nullptr) == SQLITE_OK;
    sqlite3_file* main = nullptr;
    sqlite3_file* wal = nullptr;
    if (!written || sqlite3_file_control(db, "main", SQLITE_FCNTL_FILE_POINTER, &main) != SQLITE_OK || sqlite3_file_control(db, "main", SQLITE_FCNTL_JOURNAL_POINTER, &wal) != SQLITE_OK)
        return check(false, what + ": a database with WAL frames");

    Bytes mainBefore, walBefore;
    std::atomic<bool> done { false };
    int result = SQLITE_OK;
    std::thread changer;
    registerDatabase(*session, root + "/b.sqlite3", [&](bool, uint64_t) -> std::optional<ManifestFile> {
        mainBefore = readFile(path);
        walBefore = readFile(path + "-wal");
        changer = std::thread([&] {
            switch (change) {
            case LateChange::TruncateWAL:
                result = wal->pMethods->xTruncate(wal, 0);
                break;
            case LateChange::DeleteWAL: {
                auto* vfs = sqlite3_vfs_find(BP::SealedVFS::vfsFor(path));
                result = vfs->xDelete(vfs, (path + "-wal").c_str(), 0);
                break;
            }
            case LateChange::RestartWAL: {
                uint8_t header[32] = { };
                result = wal->pMethods->xWrite(wal, header, sizeof header, 0);
                break;
            }
            case LateChange::TruncateMain:
                result = main->pMethods->xTruncate(main, 4096);
                break;
            }
            done = true;
        });
        for (int wait = 0; !done && wait < 40; ++wait)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        ManifestFile other;
        other.salt = Bytes(saltBytes, 1);
        other.path = "b.sqlite3";
        return other;
    }, [](uint64_t) { });
    auto cut = cutStore(*session, true);
    if (changer.joinable())
        changer.join();
    auto* record = cut ? recordAt(cut->files, "a.sqlite3") : nullptr;
    check(record && record->frames > 0 && result != SQLITE_OK && readFile(path) == mainBefore && readFile(path + "-wal") == walBefore,
        what + " during the final cut is refused, and the files stay as the cut described them");
}

void lateWALTruncate(const std::string& root) { lateChange(root, LateChange::TruncateWAL, "a WAL truncation"); }
void lateWALDelete(const std::string& root) { lateChange(root, LateChange::DeleteWAL, "a WAL's removal"); }
void lateWALRestart(const std::string& root) { lateChange(root, LateChange::RestartWAL, "a new WAL header"); }
void lateMainTruncate(const std::string& root) { lateChange(root, LateChange::TruncateMain, "a main file truncation"); }

// A network process whose store never started gives an empty cut at the close, and nothing it starts later writes.
void noStore(const std::string& root)
{
    uint8_t out[256];
    size_t length = 0;
    bool made = bp_sealed_store_cut(nullptr, true, out, sizeof out, &length);
    auto cut = made ? decodeCut(ByteSpan(out, length)) : std::nullopt;
    check(cut && !cut->hw && cut->files.empty() && cut->removed.empty(), "a process with no store gives an empty final cut");
    auto session = StoreSession::start(root, key(7), branch(), 9, 4);
    check(!session || !session->writeSingleFile(root + "/late.bpjar", FileKind::Jar, Bytes(4, 1)), "a store started after it writes nothing");
}

// The passport an open loads is the state the server's signed ticket names. A genuine older passport (a copy of the
// folder, or store.bppass alone put back) would otherwise open and be checked against, so the core binds it to the
// ticket's branch, root and rseq: exactly on a clean or restore open, that root or a successor naming it after a crash.
void boundPassport(const std::string& root)
{
    auto session = StoreSession::start(root, key(7), branch(), 9, 0);
    check(!!session, "the store starts on lane 0 for the passport's binding");
    if (!session)
        return;
    PassportOpen open { 1, 1, branch(), Bytes(16, 3), 1, Bytes(60, 4) };
    std::vector<Composed> made;
    for (uint64_t committed : { 0, 1, 1 }) {
        auto next = composePassport(*session, open, 2, Bytes(16, 6), std::nullopt, 0, false, committed);
        check(!!next, "passport " + std::to_string(made.size() + 1) + " is composed");
        if (!next)
            return;
        adoptComposed(*session, next->manifest);
        made.push_back(*next);
    }
    auto bind = [&](const Composed* file, const Bytes& line, const Bytes* serverRoot, uint64_t rseq, bool exact) {
        return bp_sealed_passport_load_bound(root.c_str(), file ? file->passport.data() : nullptr, file ? file->passport.size() : 0, line.data(),
            serverRoot ? serverRoot->data() : nullptr, rseq, exact);
    };
    auto& r1 = made[0].manifest.root;
    auto& r2 = made[1].manifest.root;
    auto& r3 = made[2].manifest.root;
    check(bind(&made[2], branch(), &r3, 3, true) == BP_SEALED_PASSPORT_BOUND && heldManifest(*session)->root == r3, "a clean open takes the passport of the committed root and rseq");
    check(bp_sealed_passport_load(root.c_str(), made[0].passport.data(), made[0].passport.size()), "the old load still takes an older genuine passport, whatever the server committed");
    check(bind(&made[0], branch(), &r3, 3, true) == BP_SEALED_PASSPORT_NOT_THE_SERVERS, "a clean open refuses an older genuine passport put back");
    check(bind(&made[1], branch(), &r3, 3, false) == BP_SEALED_PASSPORT_NOT_THE_SERVERS, "after a crash an older passport than the committed root is refused");
    check(bind(&made[2], branch(), &r2, 2, true) == BP_SEALED_PASSPORT_NOT_THE_SERVERS, "a clean open refuses a passport later than the clean close");
    check(bind(&made[2], branch(), &r2, 2, false) == BP_SEALED_PASSPORT_BOUND && heldManifest(*session)->root == r3, "after a crash a successor naming the committed root is taken");
    check(bind(&made[2], branch(), &r1, 1, false) == BP_SEALED_PASSPORT_BOUND, "and one two passports on");
    check(bind(&made[2], branch(), &r2, 3, false) == BP_SEALED_PASSPORT_NOT_THE_SERVERS, "a committed root under another rseq is not the passport's");
    Bytes stranger(32, 0x77);
    check(bind(&made[2], branch(), &stranger, 2, false) == BP_SEALED_PASSPORT_NOT_THE_SERVERS, "a root the chain never had is refused");
    check(bind(&made[2], Bytes(16, 0x43), &r3, 3, true) == BP_SEALED_PASSPORT_NOT_THE_SERVERS, "another branch than the ticket's is refused");
    check(bind(nullptr, branch(), &r3, 3, false) == BP_SEALED_PASSPORT_NOT_THE_SERVERS, "no passport on disk while the server committed one is refused");
    check(bind(nullptr, branch(), nullptr, 0, false) == BP_SEALED_PASSPORT_BOUND, "no passport where the server committed none opens empty");
    check(bind(&made[1], branch(), nullptr, 0, false) == BP_SEALED_PASSPORT_BOUND, "a passport where the server committed none yet (a birth's crash) is taken");
    Composed broken = made[2];
    broken.passport.back() ^= 1;
    check(bind(&broken, branch(), &r3, 3, true) == BP_SEALED_PASSPORT_DOES_NOT_OPEN, "a passport that does not open says so");
    // A passport a newer reader wrote is not read at all.
    PassportOpen newer { 2, 2, branch(), Bytes(16, 3), 1, Bytes(60, 4) };
    auto future = composePassport(*session, newer, 2, Bytes(16, 6), std::nullopt, 0, false, 3);
    check(future && bind(&*future, branch(), nullptr, 0, false) == BP_SEALED_PASSPORT_TOO_NEW, "a passport whose min_reader is above this core's format is too new");
    check(future && bind(&*future, branch(), &r3, 3, true) == BP_SEALED_PASSPORT_TOO_NEW, "whatever the server committed");
}

// The head revision and unpublished-changes flag a passport carries. Without a head set a
// passport carries the held one's (0 and false by default); a head set goes into every later passport, sealed or composed.
std::optional<Manifest> manifestOf(const StoreSession& session, const Bytes& passport)
{
    auto opened = openPassport(session.key(StoreKind::ManifestEncryption), passport);
    return opened ? decodeManifest(opened->manifest) : std::nullopt;
}

void passportHeadRows(const std::string& root)
{
    auto session = StoreSession::start(root, key(7), branch(), 9, 0);
    check(!!session, "the store starts for the head rows");
    if (!session)
        return;
    PassportOpen open { 1, 1, branch(), Bytes(16, 3), 1, Bytes(60, 4) };
    auto first = composePassport(*session, open, 2, Bytes(16, 6), std::nullopt, 0, false, 0);
    auto firstManifest = first ? manifestOf(*session, first->passport) : std::nullopt;
    check(firstManifest && firstManifest->hrev == 0 && !firstManifest->dirty, "a passport carries no head until one is set");
    if (!first)
        return;
    adoptComposed(*session, first->manifest);
    check(!bp_sealed_passport_set_head((root + "/elsewhere").c_str(), 5, true), "a head is set only for a started store");
    check(bp_sealed_passport_set_head(root.c_str(), 5, true), "a head is set");
    auto second = composePassport(*session, open, 2, Bytes(16, 6), std::nullopt, 0, false, 0);
    auto secondManifest = second ? manifestOf(*session, second->passport) : std::nullopt;
    check(secondManifest && secondManifest->hrev == 5 && secondManifest->dirty && second->changed, "the next passport carries it, and must be written");
    if (!second)
        return;
    adoptComposed(*session, second->manifest);
    auto third = composePassport(*session, open, 2, Bytes(16, 6), std::nullopt, 0, false, 0);
    auto thirdManifest = third ? manifestOf(*session, third->passport) : std::nullopt;
    check(thirdManifest && thirdManifest->hrev == 5 && thirdManifest->dirty && !third->changed, "a later one too, and with nothing else new need not be written");
    uint8_t out[1 << 14], manifestRoot[32];
    size_t length = 0;
    Bytes zeros(32, 0), cur(16, 6), keyID(16, 3), wrap(60, 4);
    check(bp_sealed_passport_seal(root.c_str(), keyID.data(), 1, wrap.data(), nullptr, 0, 1, zeros.data(), 2, cur.data(), out, sizeof out, &length, manifestRoot), "a passport is sealed");
    auto sealedManifest = manifestOf(*session, Bytes(out, out + length));
    check(sealedManifest && sealedManifest->hrev == 5 && sealedManifest->dirty, "a sealed passport carries the head too");
    std::ofstream(root + "/head.bppass", std::ios::binary).write(reinterpret_cast<const char*>(second->passport.data()), static_cast<std::streamsize>(second->passport.size()));
}

// Another process loads that passport: with no head set, its next passport carries the loaded one's.
void passportHeadCarried(const std::string& root)
{
    auto session = StoreSession::start(root, key(7), branch(), 9, 0);
    auto loaded = session && loadPassport(*session, readFile(root + "/head.bppass"));
    check(loaded, "the passport with a head loads");
    if (!loaded)
        return;
    PassportOpen open { 1, 1, branch(), Bytes(16, 3), 1, Bytes(60, 4) };
    auto next = composePassport(*session, open, 2, Bytes(16, 6), std::nullopt, 0, false, 0);
    auto manifest = next ? manifestOf(*session, next->passport) : std::nullopt;
    check(manifest && manifest->hrev == 5 && manifest->dirty, "the next passport carries the loaded head");
}

// The lane handover: a network process that dies without a cut leaves files no passport names,
// or changed after the last one. The next launch's store check takes them over, its cut names them, lane 0's passport
// carries them, and the next open after the clean close finds the disk exactly as that passport says.
namespace g2 {

void writeWhole(const std::string& path, ByteSpan bytes)
{
    auto temporary = path + ".tmp";
    std::ofstream(temporary, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    rename(temporary.c_str(), path.c_str());
}

bool startNetwork(const std::string& root, uint16_t lane)
{
    auto data = key(7);
    auto line = branch();
    return bp_sealed_store_start(root.c_str(), data.data(), data.size(), line.data(), line.size(), 9, true, lane);
}

// Lane 0 of session 9: the passport on disk loaded, the network cut in `cutFile` (none when empty) from `lane`, the
// next passport written over store.bppass.
bool compose(const std::string& root, const std::string& cutFile, uint16_t lane, bool final)
{
    auto session = StoreSession::start(root, key(7), branch(), 9, 0);
    if (!session)
        return false;
    auto passport = readFile(root + "/" + passportFileName);
    if (!passport.empty() && !loadPassport(*session, passport))
        return false;
    std::optional<Cut> network;
    if (!cutFile.empty()) {
        network = decodeCut(readFile(cutFile));
        if (!network)
            return false;
    }
    PassportOpen open { 1, 1, branch(), Bytes(16, 3), 1, Bytes(60, 4) };
    auto made = composePassport(*session, open, 2, Bytes(16, 6), network, lane, final, 0);
    if (!made)
        return false;
    writeWhole(root + "/" + passportFileName, made->passport);
    adoptComposed(*session, made->manifest);
    return true;
}

std::optional<Manifest> passportManifest(const std::string& root)
{
    auto session = StoreSession::start(root, key(7), branch(), 9, 0);
    auto opened = session ? openPassport(session->key(StoreKind::ManifestEncryption), readFile(root + "/" + passportFileName)) : std::nullopt;
    return opened ? decodeManifest(opened->manifest) : std::nullopt;
}

int child(const std::function<void()>& part)
{
    std::fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        part();
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

// A network lane's part up to its cut, the passport that carries the cut, and the lane told it is durable. The process
// then ends without closing its database, whose WAL stays.
bool laneThroughPassport(const std::string& folder, const std::string& root, uint16_t lane, bool final, const std::function<bool()>& part)
{
    int up[2], go[2];
    if (pipe(up) || pipe(go))
        return false;
    auto cutFile = folder + "/cut-" + std::to_string(lane);
    std::fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        auto session = startNetwork(root, lane) && part() ? StoreSession::forRoot(root) : nullptr;
        auto cut = session ? cutStore(*session, final) : std::nullopt;
        auto bytes = cut ? encodeCut(*cut) : std::nullopt;
        if (bytes) {
            noteCutBytes(*session, cut->sequence, sha256(*bytes));
            writeWhole(cutFile, *bytes);
        }
        char byte = bytes ? 1 : 0;
        write(up[1], &byte, 1);
        read(go[0], &byte, 1);
        _exit(byte == 1 && bytes && cutDurable(*session, sha256(*bytes)) ? 0 : 1);
    }
    close(up[1]);
    close(go[0]);
    char byte = 0;
    bool given = read(up[0], &byte, 1) == 1 && byte == 1;
    byte = given && child([&] { check(compose(root, cutFile, lane, final), "a passport carries lane " + std::to_string(lane) + "'s cut"); }) == 0;
    write(go[1], &byte, 1);
    close(up[0]);
    close(go[1]);
    int status = 0;
    waitpid(pid, &status, 0);
    return byte == 1 && WIFEXITED(status) && !WEXITSTATUS(status);
}

// SQLite opens a database's main file at once and its WAL only at the first read. A profile closed between the two
// closes cleanly with nothing written, so its next open finds the store its passport names.
void closedBeforeWALOpen(const std::string& folder, bool readsFirst)
{
    std::string when = readsFirst ? "closed after the WAL's open" : "closed between the main file's open and the WAL's";
    auto root = folder + "/store";
    auto path = root + "/a.sqlite3";
    mkdir(folder.c_str(), 0700);
    mkdir(root.c_str(), 0700);
    check(child([&] { check(compose(root, "", 0, false), "lane 0 writes the open's passport"); }) == 0, when + ": the open's passport");
    check(laneThroughPassport(folder, root, 3, false, [&] {
        auto* db = openDatabase(path);
        return db && sqlite3_exec(db, "CREATE TABLE t(x); INSERT INTO t VALUES (randomblob(9000));", nullptr, nullptr, nullptr) == SQLITE_OK;
    }), when + ": lane 3 leaves a database whose WAL holds frames");
    auto mainBefore = readFile(path);
    auto walBefore = readFile(path + "-wal");
    check(laneThroughPassport(folder, root, 4, true, [&] {
        sqlite3* db = nullptr;
        return sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE, BP::SealedVFS::vfsFor(path)) == SQLITE_OK
            && (!readsFirst || sqlite3_exec(db, "SELECT count(*) FROM t;", nullptr, nullptr, nullptr) == SQLITE_OK);
    }), when + ": lane 4 opens the database and the profile closes");
    check(walBefore.size() > 32 && readFile(path) == mainBefore && readFile(path + "-wal") == walBefore, when + ": lane 4 changed nothing on disk");
    check(child([&] {
        auto manifest = passportManifest(root);
        auto* record = manifest ? recordAt(manifest->files, "a.sqlite3") : nullptr;
        check(record && record->frames == (walBefore.size() - 32) / (24 + 4096),
            when + ": the passport names the WAL's frames (" + (record ? std::to_string(record->frames) : "no record") + " of " + std::to_string((walBefore.size() - 32) / (24 + 4096)) + ")");
    }) == 0, when + ": the last passport");
    check(child([&] {
        auto session = StoreSession::start(root, key(7), branch(), 10, 0);
        char out[4096] = { };
        long damaged = session && loadPassport(*session, readFile(root + "/" + passportFileName)) ? bp_sealed_store_verify(root.c_str(), true, out, sizeof out) : -2;
        check(damaged == 0, when + ": the next open's exact check passes (" + std::to_string(damaged) + (damaged > 0 ? std::string(": ") + out : "") + ")");
    }) == 0, when + ": the next open");
}

// Lane 3 writes a database and a cookie snapshot and is killed without a cut. With `afterPassport`, a cut of it is
// first carried by a durable passport (its tables never told so), and it then writes WAL frames into the named
// database, a new snapshot, and keeps a copy of the old one in `folder`.
bool killedLane(const std::string& folder, const std::string& root, bool afterPassport)
{
    int up[2], go[2];
    if (pipe(up) || pipe(go))
        return false;
    std::fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        bool ok = startNetwork(root, 3) && BP::SealedVFS::install();
        auto session = StoreSession::forRoot(root);
        mkdir((root + "/IndexedDB").c_str(), 0700);
        auto* db = ok ? openDatabase(root + "/IndexedDB/a.sqlite3") : nullptr;
        ok = db && sqlite3_exec(db, "CREATE TABLE t(x); INSERT INTO t VALUES (randomblob(30000)); PRAGMA wal_checkpoint(TRUNCATE);", nullptr, nullptr, nullptr) == SQLITE_OK;
        // An older copy of the main file, authentic and of the same salt and page count, for the rollback row.
        if (ok)
            std::ofstream(folder + "/old.sqlite3", std::ios::binary) << std::ifstream(root + "/IndexedDB/a.sqlite3", std::ios::binary).rdbuf();
        ok = ok && sqlite3_exec(db, "UPDATE t SET x = randomblob(30000); PRAGMA wal_checkpoint(TRUNCATE);", nullptr, nullptr, nullptr) == SQLITE_OK;
        ok = ok && session->writeSingleFile(root + "/Cookies.bpjar", FileKind::Jar, Bytes(40, 1));
        if (ok && afterPassport) {
            auto cut = cutStore(*session, false);
            auto bytes = cut ? encodeCut(*cut) : std::nullopt;
            if (bytes)
                writeWhole(folder + "/cut-3", *bytes);
            char byte = bytes ? 1 : 0;
            ok = write(up[1], &byte, 1) == 1 && read(go[0], &byte, 1) == 1 && byte == 1;
            std::ofstream(folder + "/old.bpjar", std::ios::binary) << std::ifstream(root + "/Cookies.bpjar", std::ios::binary).rdbuf();
            ok = ok && sqlite3_exec(db, "INSERT INTO t VALUES (randomblob(9000));", nullptr, nullptr, nullptr) == SQLITE_OK;
            ok = ok && session->writeSingleFile(root + "/Cookies.bpjar", FileKind::Jar, Bytes(40, 2));
        }
        // Written and synced as the network process does: then killed, with no cut and no close.
        if (ok)
            kill(getpid(), SIGKILL);
        _exit(1);
    }
    close(up[1]);
    close(go[0]);
    if (afterPassport) {
        char byte = 0;
        bool cutGiven = read(up[0], &byte, 1) == 1 && byte == 1;
        byte = cutGiven && child([&] { check(compose(root, folder + "/cut-3", 3, false), "lane 0's passport carries lane 3's cut"); }) == 0;
        write(go[1], &byte, 1);
    }
    close(up[0]);
    close(go[1]);
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
}

void scenario(const std::string& folder, bool afterPassport)
{
    std::string when = afterPassport ? "after a passport" : "before any passport";
    auto root = folder + "/store";
    mkdir(folder.c_str(), 0700);
    mkdir(root.c_str(), 0700);
    check(child([&] { check(compose(root, "", 0, false), "lane 0 writes the open's passport"); }) == 0, when + ": the open's passport");
    check(killedLane(folder, root, afterPassport), when + ": lane 3 wrote and was killed without a cut");
    // A process has one lane: what lane 0 reads, it reads in a child of its own.
    if (afterPassport)
        child([&] {
            auto manifest = passportManifest(root);
            check(manifest && recordAt(manifest->files, "IndexedDB/a.sqlite3") && access((root + "/IndexedDB/a.sqlite3.bpt-held").c_str(), F_OK) == 0,
                when + ": the passport names the database, whose table never took its held cut");
        });
    // Copies for the hostile rows, before any launch touches the store.
    for (auto name : { "bad-birth", "bad-header", "bad-page", "linked" })
        std::system(("rm -rf '" + folder + "/" + name + "' && cp -R '" + root + "' '" + folder + "/" + name + "'").c_str());

    int up[2], go[2];
    pipe(up);
    pipe(go);
    std::fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        bool started = startNetwork(root, 4);
        check(started, when + ": lane 4's store starts with its check");
        auto session = StoreSession::forRoot(root);
        auto cut = started ? cutStore(*session, false) : std::nullopt;
        // Before any write of its own lane 4's hw is (9, 4, 0). Taking a held cut into a table not yet made makes the
        // table, whose header takes a nonce (a tag table is no protected file): then hw is that nonce.
        check(cut && cut->hw && cut->hw->ssn == 9 && cut->hw->lane == 4 && cut->hw->counter == session->lastCounter() && (afterPassport || !cut->hw->counter),
            when + ": lane 4's cut has hw on lane 4, (9, 4, 0) before any write");
        auto* db = cut ? recordAt(cut->files, "IndexedDB/a.sqlite3") : nullptr;
        auto* jar = cut ? recordAt(cut->files, "Cookies.bpjar") : nullptr;
        check(db && db->birth.lane == 3 && jar && jar->birth.lane == 3, when + ": and it names the database and the snapshot lane 3 left");
        check(!afterPassport || (db && db->wal && db->frames > 0), when + ": with the WAL frames written after the passport");
        auto bytes = cut ? encodeCut(*cut) : std::nullopt;
        if (bytes) {
            noteCutBytes(*session, cut->sequence, sha256(*bytes));
            writeWhole(folder + "/cut-4", *bytes);
        }
        char byte = bytes ? 1 : 0;
        write(up[1], &byte, 1);
        read(go[0], &byte, 1);
        check(byte == 1 && bytes && cutDurable(*session, sha256(*bytes)), when + ": lane 4 is told its cut is durable");
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    }
    char byte = 0;
    read(up[0], &byte, 1);
    byte = byte == 1 && child([&] {
        check(compose(root, folder + "/cut-4", 4, true), "lane 0's final passport takes lane 4's cut");
        auto manifest = passportManifest(root);
        check(manifest && manifest->hw.ssn == 9 && manifest->hw.lane == 4 && recordAt(manifest->files, "IndexedDB/a.sqlite3") && recordAt(manifest->files, "Cookies.bpjar"),
            "the final passport names both files, its hw on lane 4");
    }) == 0;
    write(go[1], &byte, 1);
    int status = 0;
    waitpid(pid, &status, 0);
    check(byte == 1 && WIFEXITED(status) && !WEXITSTATUS(status), when + ": lane 4 verified, cut and adopted");

    // The next open after that clean close: the disk is the passport, exactly.
    check(child([&] {
        auto session = StoreSession::start(root, key(7), branch(), 10, 0);
        char out[4096];
        long damaged = session && loadPassport(*session, readFile(root + "/" + passportFileName)) ? bp_sealed_store_verify(root.c_str(), true, out, sizeof out) : -2;
        check(damaged == 0, "the exact check finds nothing beside or against the passport (" + std::to_string(damaged) + ")");
    }) == 0, when + ": the next open's exact check passes");

    // Rollback after a clean close: the database's main file put back as an older copy (authentic, of the same salt
    // and page count), its table, WAL and passport left as they are. The table still is the record's root; the pages
    // are not, and the exact check reads them.
    auto rolled = folder + "/rolled-back";
    std::system(("rm -rf '" + rolled + "' && cp -R '" + root + "' '" + rolled + "'").c_str());
    {
        auto old = readFile(folder + "/old.sqlite3");
        auto now = readFile(rolled + "/IndexedDB/a.sqlite3");
        check(!old.empty() && old.size() == now.size() && old != now, when + ": the older copy has the same size and other pages");
        std::ofstream(rolled + "/IndexedDB/a.sqlite3", std::ios::binary | std::ios::trunc).write(reinterpret_cast<const char*>(old.data()), static_cast<std::streamsize>(old.size()));
    }
    check(child([&] {
        auto session = StoreSession::start(rolled, key(7), branch(), 10, 0);
        char out[4096] = { };
        long damaged = session && loadPassport(*session, readFile(rolled + "/" + passportFileName)) ? bp_sealed_store_verify(rolled.c_str(), true, out, sizeof out) : -2;
        check(damaged == 1 && std::string(out) == "IndexedDB/a.sqlite3", "the rolled-back pages are damage (" + std::to_string(damaged) + ")");
    }) == 0, when + ": a rolled-back database fails the exact check");

    // A WAL deleted after a clean close: where the record names frames, the main file lacks what they held (lane 3's
    // last insert after the passport), and the database is damage; where it names none, nothing is lost.
    auto walless = folder + "/wal-deleted";
    std::system(("rm -rf '" + walless + "' && cp -R '" + root + "' '" + walless + "'").c_str());
    unlink((walless + "/IndexedDB/a.sqlite3-wal").c_str());
    check(child([&] {
        auto session = StoreSession::start(walless, key(7), branch(), 10, 0);
        auto opened = session ? openPassport(session->key(StoreKind::ManifestEncryption), readFile(walless + "/" + passportFileName)) : std::nullopt;
        auto manifest = opened ? decodeManifest(opened->manifest) : std::nullopt;
        auto* record = manifest ? recordAt(manifest->files, "IndexedDB/a.sqlite3") : nullptr;
        char out[4096] = { };
        long damaged = session && loadPassport(*session, readFile(walless + "/" + passportFileName)) ? bp_sealed_store_verify(walless.c_str(), true, out, sizeof out) : -2;
        bool frames = record && record->frames > 0;
        check(!!record && frames == afterPassport, "the record names WAL frames only after a passport");
        check(frames ? damaged == 1 && std::string(out) == "IndexedDB/a.sqlite3" : damaged == 0,
            "a deleted WAL is damage exactly where its record names frames (" + std::to_string(damaged) + ")");
    }) == 0, when + ": a deleted WAL against its record");

    // Entries that are neither a regular file nor a folder are damage wherever they are, whatever they point at: a
    // link to an authentic older database, a link to a file of the store, a link to a folder outside it, a FIFO.
    auto entries = folder + "/odd-entries";
    std::system(("rm -rf '" + entries + "' && cp -R '" + root + "' '" + entries + "' && mkdir -p '" + folder + "/elsewhere'").c_str());
    symlink((folder + "/old.sqlite3").c_str(), (entries + "/IndexedDB/b.sqlite3").c_str());
    symlink((entries + "/Cookies.bpjar").c_str(), (entries + "/Second.bpjar").c_str());
    symlink((folder + "/elsewhere").c_str(), (entries + "/LocalStorage").c_str());
    mkfifo((entries + "/pipe").c_str(), 0600);
    check(child([&] {
        auto session = StoreSession::start(entries, key(7), branch(), 10, 0);
        char out[4096] = { };
        long damaged = session && loadPassport(*session, readFile(entries + "/" + passportFileName)) ? bp_sealed_store_verify(entries.c_str(), true, out, sizeof out) : -2;
        std::vector<std::string> names;
        for (const char* at = out; damaged > 0 && names.size() < static_cast<size_t>(damaged); at += strlen(at) + 1)
            names.emplace_back(at);
        check(names == std::vector<std::string> { "IndexedDB/b.sqlite3", "LocalStorage", "Second.bpjar", "pipe" },
            "links and a FIFO are named, not skipped (" + std::to_string(damaged) + ")");
        long setAside = session ? bp_sealed_store_set_aside(entries.c_str(), true) : -2;
        struct stat info;
        check(setAside == -1 && !lstat((entries + "/IndexedDB/b.sqlite3").c_str(), &info) && S_ISLNK(info.st_mode),
            "nothing is set aside, the link where it was (" + std::to_string(setAside) + ")");
    }) == 0, when + ": odd entries fail the exact check");

    // The person opens without the damaged data: a named snapshot whose tag does not hold and a
    // forged file beside it are set aside as `.bpstale`, the next passport drops the snapshot's record, and the open
    // after it passes exactly with what is left.
    auto spared = folder + "/set-aside";
    std::system(("rm -rf '" + spared + "' && cp -R '" + root + "' '" + spared + "'").c_str());
    {
        auto jar = readFile(spared + "/Cookies.bpjar");
        if (!jar.empty())
            jar.back() ^= 1;
        std::ofstream(spared + "/Cookies.bpjar", std::ios::binary | std::ios::trunc).write(reinterpret_cast<const char*>(jar.data()), static_cast<std::streamsize>(jar.size()));
        std::string forged(4200, '\x5a');
        std::memcpy(forged.data(), "BPCJ1\0\0\0", 8);
        std::ofstream(spared + "/Forged.bpjar", std::ios::binary) << forged;
    }
    check(child([&] {
        auto session = StoreSession::start(spared, key(7), branch(), 10, 0);
        bool loaded = session && loadPassport(*session, readFile(spared + "/" + passportFileName));
        char out[4096];
        long damaged = loaded ? bp_sealed_store_verify(spared.c_str(), true, out, sizeof out) : -2;
        check(damaged == 2 && std::string(out) == "Cookies.bpjar" && std::string(out + strlen(out) + 1) == "Forged.bpjar",
            "the exact check names the spoiled snapshot and the forged file (" + std::to_string(damaged) + ")");
        long setAside = loaded ? bp_sealed_store_set_aside(spared.c_str(), true) : -2;
        check(setAside == 2, "both are set aside (" + std::to_string(setAside) + ")");
        check(access((spared + "/Cookies.bpjar").c_str(), F_OK) && !access((spared + "/Cookies.bpjar.bpstale").c_str(), F_OK)
                && access((spared + "/Forged.bpjar").c_str(), F_OK) && !access((spared + "/Forged.bpjar.bpstale").c_str(), F_OK),
            "under their names with .bpstale, the originals gone");
        PassportOpen open { 1, 1, branch(), Bytes(16, 3), 1, Bytes(60, 4) };
        auto made = session ? composePassport(*session, open, 2, Bytes(16, 6), std::nullopt, 0, true, 0) : std::nullopt;
        check(!!made, "the next passport is made without them");
        if (made) {
            writeWhole(spared + "/" + passportFileName, made->passport);
            adoptComposed(*session, made->manifest);
        }
    }) == 0, when + ": the damaged data is set aside");
    check(child([&] {
        auto manifest = passportManifest(spared);
        check(manifest && !recordAt(manifest->files, "Cookies.bpjar") && recordAt(manifest->files, "IndexedDB/a.sqlite3"),
            "the passport keeps the database and drops the snapshot");
    }) == 0, when + ": the set-aside passport");
    check(child([&] {
        auto session = StoreSession::start(spared, key(7), branch(), 11, 0);
        char out[4096];
        long damaged = session && loadPassport(*session, readFile(spared + "/" + passportFileName)) ? bp_sealed_store_verify(spared.c_str(), true, out, sizeof out) : -2;
        check(damaged == 0, "the next exact check passes, the .bpstale files unread (" + std::to_string(damaged) + ")");
    }) == 0, when + ": the open after the set-aside passes");

    // Hostile names: only a regular file is taken as set aside. A folder named like one is walked as any folder (the
    // forged file in it is found), and a link named like one is damage.
    auto planted = folder + "/set-aside-hostile";
    std::system(("rm -rf '" + planted + "' && cp -R '" + spared + "' '" + planted + "'").c_str());
    mkdir((planted + "/x.bpstale").c_str(), 0700);
    {
        std::string forged(4200, '\x5a');
        std::memcpy(forged.data(), "BPCJ1\0\0\0", 8);
        std::ofstream(planted + "/x.bpstale/Forged.bpjar", std::ios::binary) << forged;
    }
    symlink((planted + "/Cookies.bpjar.bpstale").c_str(), (planted + "/y.bpstale").c_str());
    check(child([&] {
        auto session = StoreSession::start(planted, key(7), branch(), 11, 0);
        char out[4096] = { };
        long damaged = session && loadPassport(*session, readFile(planted + "/" + passportFileName)) ? bp_sealed_store_verify(planted.c_str(), true, out, sizeof out) : -2;
        check(damaged == 2 && std::string(out) == "x.bpstale/Forged.bpjar" && std::string(out + strlen(out) + 1) == "y.bpstale",
            "a folder and a link named .bpstale are judged, not skipped (" + std::to_string(damaged) + ")");
    }) == 0, when + ": hostile .bpstale names are refused");

    // A damaged database whose WAL is a link: nothing is set aside, the link is not followed or moved, and the store
    // still does not pass.
    auto linked = folder + "/set-aside-link";
    std::system(("rm -rf '" + linked + "' && cp -R '" + root + "' '" + linked + "'").c_str());
    {
        // A table cut short does not read: the database is damaged.
        truncate((linked + "/IndexedDB/a.sqlite3.bpt").c_str(), 10);
        unlink((linked + "/IndexedDB/a.sqlite3-wal").c_str());
        symlink((linked + "/IndexedDB/a.sqlite3-shm").c_str(), (linked + "/IndexedDB/a.sqlite3-wal").c_str());
    }
    check(child([&] {
        auto session = StoreSession::start(linked, key(7), branch(), 10, 0);
        bool loaded = session && loadPassport(*session, readFile(linked + "/" + passportFileName));
        char out[4096] = { };
        long before = loaded ? bp_sealed_store_verify(linked.c_str(), true, out, sizeof out) : -2;
        check(before >= 1 && std::string(out) == "IndexedDB/a.sqlite3", "the spoiled table names the database (" + std::to_string(before) + ")");
        long setAside = loaded ? bp_sealed_store_set_aside(linked.c_str(), true) : -2;
        check(setAside == -1, "a WAL that is a link refuses the set-aside (" + std::to_string(setAside) + ")");
        struct stat info;
        check(!lstat((linked + "/IndexedDB/a.sqlite3-wal").c_str(), &info) && S_ISLNK(info.st_mode) && !access((linked + "/IndexedDB/a.sqlite3").c_str(), F_OK)
                && access((linked + "/IndexedDB/a.sqlite3.bpstale").c_str(), F_OK) && access((linked + "/IndexedDB/a.sqlite3-wal.bpstale").c_str(), F_OK),
            "nothing moved, the link where it was");
        long after = loaded ? bp_sealed_store_verify(linked.c_str(), true, out, sizeof out) : -2;
        check(after >= 1, "the store still does not pass (" + std::to_string(after) + ")");
    }) == 0, when + ": a damaged database with a linked WAL is not set aside");

    // Hostile rows: the network launch's check refuses the store, which then gives no cut.
    auto refused = [&](const std::string& name, const std::function<void(const std::string&)>& spoil, const std::string& what) {
        auto copy = folder + "/" + name;
        spoil(copy);
        check(child([&] {
            bool started = startNetwork(copy, 4);
            auto session = StoreSession::forRoot(copy);
            check(!started && session && !cutStore(*session, false), what + ": refused, and the lane gives no cut");
        }) == 0, when + ": " + what);
    };
    if (afterPassport)
        refused("bad-birth", [&](const std::string& copy) {
            std::ofstream(copy + "/Replayed.bpjar", std::ios::binary) << std::ifstream(folder + "/old.bpjar", std::ios::binary).rdbuf();
        }, "an unnamed snapshot born at or before the passport's hw");
    refused("bad-header", [](const std::string& copy) {
        std::string bytes(4200, '\x5a');
        std::memcpy(bytes.data(), "BPCJ1\0\0\0", 8);
        std::ofstream(copy + "/Forged.bpjar", std::ios::binary) << bytes;
    }, "a file with a protected file's magic and a header that does not authenticate");
    refused("linked", [&](const std::string& copy) {
        symlink((folder + "/old.sqlite3").c_str(), (copy + "/IndexedDB/b.sqlite3").c_str());
    }, "a link to an authentic database beside the named one");
    refused("bad-page", [](const std::string& copy) {
        auto path = copy + "/IndexedDB/a.sqlite3";
        auto bytes = readFile(path);
        // A byte of page 2's tag: the page then differs from its table entry, so it must authenticate, and it does not.
        if (bytes.size() > headerBytes + 2 * 4096)
            bytes[headerBytes + 4096 + 4064 + 14] ^= 1;
        std::ofstream(path, std::ios::binary | std::ios::trunc).write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }, "a database page whose tag does not hold");
    // A folder the check cannot open (as the root was to a network process before it took the root's sandbox
    // extension) hides what is in it: the store does not pass, at a network launch nor in the profile process.
    auto closed = folder + "/closed";
    std::system(("rm -rf '" + closed + "' && cp -R '" + root + "' '" + closed + "'").c_str());
    chmod((closed + "/IndexedDB").c_str(), 0);
    refused("closed", [](const std::string&) { }, "a folder of the store that does not open");
    check(child([&] {
        auto session = StoreSession::start(closed, key(7), branch(), 10, 0);
        char out[4096] = { };
        long damaged = session && loadPassport(*session, readFile(closed + "/" + passportFileName)) ? bp_sealed_store_verify(closed.c_str(), false, out, sizeof out) : -2;
        check(damaged >= 1 && std::string(out) == "IndexedDB", "the profile process's check names the folder (" + std::to_string(damaged) + ")");
    }) == 0, when + ": a closed folder fails the profile process's check");
    chmod((closed + "/IndexedDB").c_str(), 0700);
}

// A database past 1 GiB: SQLite never writes the page holding its lock bytes (PENDING_BYTE), so that page is a hole of
// zeros with no tag. A launch killed after writing such a database leaves it for the next launch's check, which must
// take the hole as SQLite left it and not refuse the store (an IndexedDB database past 1 GiB has one).
void lockBytePage(const std::string& folder)
{
    auto root = folder + "/store";
    mkdir(folder.c_str(), 0700);
    mkdir(root.c_str(), 0700);
    mkdir((root + "/IndexedDB").c_str(), 0700);
    auto path = root + "/IndexedDB/big.sqlite3";
    check(child([&] {
        bool ok = startNetwork(root, 3) && BP::SealedVFS::install();
        auto* db = ok ? openDatabase(path) : nullptr;
        ok = db && sqlite3_exec(db, "CREATE TABLE t(x); INSERT INTO t VALUES (1); PRAGMA wal_checkpoint(TRUNCATE);", nullptr, nullptr, nullptr) == SQLITE_OK;
        sqlite3_file* file = nullptr;
        ok = ok && sqlite3_file_control(db, "main", SQLITE_FCNTL_FILE_POINTER, &file) == SQLITE_OK && file;
        struct stat info;
        ok = ok && !stat(path.c_str(), &info);
        // Pages written as SQLite writes them, through bpvfs, up to the first page after the lock page; the lock page
        // itself is skipped, as SQLite skips it.
        constexpr uint64_t lockPage = (uint64_t { 0x40000000 } / 4096) + 1;
        uint8_t plain[4096] = { };
        uint64_t first = ok ? static_cast<uint64_t>((info.st_size - static_cast<off_t>(headerBytes)) / 4096) + 1 : 0;
        for (uint64_t number = first; ok && number <= lockPage + 1; ++number) {
            if (number != lockPage)
                ok = file->pMethods->xWrite(file, plain, 4096, static_cast<sqlite3_int64>((number - 1) * 4096)) == SQLITE_OK;
        }
        check(ok && !stat(path.c_str(), &info) && static_cast<uint64_t>(info.st_size) == headerBytes + (lockPage + 1) * 4096,
            "a launch writes a database past 1 GiB, the lock page a hole");
        // Killed as the network process is: no cut, no close.
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    }) == 0, "the database past 1 GiB is written");
    check(child([&] {
        auto began = std::chrono::steady_clock::now();
        bool started = startNetwork(root, 4);
        auto seconds = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - began).count();
        check(started, "the next launch's check takes the lock page's hole (" + std::to_string(seconds) + " s)");
        auto session = StoreSession::forRoot(root);
        check(session && session->writeSingleFile(root + "/after.bpjar", FileKind::Jar, Bytes(4, 1)), "and the launch writes");
    }) == 0, "a database past 1 GiB does not refuse the store");
    std::system(("rm -rf '" + root + "'").c_str());
}


// A file encrypted once is written in its process's own staging folder, so a write killed before its rename
// leaves nothing beside the store: the dead process's folder goes with the next start's sweep, and a live process's
// temporary file, torn while it writes, is never judged by a launch's check. A folder a rename went into and
// that did not sync fails every cut until it syncs.
void stagedSingleFiles(const std::string& folder)
{
    auto root = folder + "/store";
    mkdir(folder.c_str(), 0700);
    mkdir(root.c_str(), 0700);
    auto staged = [&] {
        std::vector<std::string> names;
        if (DIR* parent = opendir((root + "/" + stagingFolderName).c_str())) {
            while (auto* process = readdir(parent)) {
                std::string name = process->d_name;
                if (name.rfind(stagingPrefix, 0) != 0)
                    continue;
                if (DIR* own = opendir((root + "/" + stagingFolderName + "/" + name).c_str())) {
                    while (auto* entry = readdir(own)) {
                        std::string file = entry->d_name;
                        if (file != "." && file != ".." && file != ".bplock")
                            names.push_back(name + "/" + file);
                    }
                    closedir(own);
                }
            }
            closedir(parent);
        }
        return names;
    };
    std::fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        auto session = startNetwork(root, 3) ? StoreSession::forRoot(root) : nullptr;
        bool ok = session && session->writeSingleFile(root + "/Cookies.bpjar", FileKind::Jar, Bytes(40, 1));
        check(ok && staged().empty() && access((root + "/Cookies.bpjar").c_str(), F_OK) == 0, "a written snapshot leaves nothing in its process's staging folder");
        auto own = session ? session->stagingFolder() : std::nullopt;
        // What a write killed between its temporary file and the rename leaves.
        if (own)
            std::ofstream(*own + "/7.single", std::ios::binary) << std::ifstream(root + "/Cookies.bpjar", std::ios::binary).rdbuf();
        std::fflush(stdout);
        if (ok && own && !failures)
            kill(getpid(), SIGKILL);
        _exit(1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    check(WIFSIGNALED(status) && staged().size() == 1, "lane 3 killed with a whole temporary file in its staging folder");

    // Lane 0 lives on with a torn temporary file of its own, as one it is writing while a network process starts.
    int ready[2], done[2];
    pipe(ready);
    pipe(done);
    std::fflush(stdout);
    pid_t holder = fork();
    if (!holder) {
        auto session = StoreSession::start(root, key(7), branch(), 9, 0);
        auto own = session ? session->stagingFolder() : std::nullopt;
        if (own) {
            auto whole = readFile(root + "/Cookies.bpjar");
            std::ofstream(*own + "/1.single", std::ios::binary).write(reinterpret_cast<const char*>(whole.data()), 100);
        }
        char byte = own ? 1 : 0;
        write(ready[1], &byte, 1);
        read(done[0], &byte, 1);
        _exit(0);
    }
    char byte = 0;
    read(ready[0], &byte, 1);
    check(byte == 1, "lane 0 holds a torn temporary file in its live staging folder");
    check(child([&] {
        bool started = startNetwork(root, 4);
        check(started, "lane 4's check passes beside both temporary files");
        auto left = staged();
        check(left.size() == 1 && left.front().ends_with("/1.single"), "lane 3's staging folder went with the next start's sweep, lane 0's live one stays");
        auto session = StoreSession::forRoot(root);
        auto cut = started ? cutStore(*session, false) : std::nullopt;
        check(cut && recordAt(cut->files, "Cookies.bpjar") && std::none_of(cut->files.begin(), cut->files.end(), [](const ManifestFile& file) {
            return file.path.rfind(stagingFolderName, 0) == 0;
        }), "lane 4's cut takes over lane 3's snapshot and names nothing staged");
        if (!session)
            return;
        noteUnsyncedFolder(*session, root + "/gone");
        check(!cutStore(*session, false), "a cut fails while a folder a rename went into does not sync");
        mkdir((root + "/gone").c_str(), 0700);
        check(cutStore(*session, false).has_value(), "and goes once that folder syncs");
    }) == 0, "lane 4 after a killed write and beside a live one");
    write(done[1], &byte, 1);
    waitpid(holder, nullptr, 0);
}


// A store at rest keeps no process's staging folder: each writing process removes its own at its last cut (the network
// lane's final cut, lane 0's final passport), with a dead process's folder beside it, and makes none after, so no
// empty `.bplock` of the last session's network process stays after a clean close.
void stagingGoesAtClose(const std::string& folder)
{
    auto root = folder + "/store";
    auto parent = root + "/" + stagingFolderName;
    mkdir(folder.c_str(), 0700);
    mkdir(root.c_str(), 0700);
    auto processFolders = [&] {
        std::vector<std::string> names;
        if (DIR* listing = opendir(parent.c_str())) {
            while (auto* entry = readdir(listing)) {
                std::string name = entry->d_name;
                if (name.rfind(stagingPrefix, 0) == 0)
                    names.push_back(name);
            }
            closedir(listing);
        }
        return names;
    };
    // What a process killed mid-session leaves: its folder and a lock nobody holds.
    auto plantDead = [&] {
        auto dead = parent + "/" + stagingPrefix + "00000000000000aa";
        mkdir(dead.c_str(), 0700);
        std::ofstream(dead + "/.bplock");
        std::ofstream(dead + "/3.single") << "left";
    };
    check(child([&] {
        auto session = startNetwork(root, 3) ? StoreSession::forRoot(root) : nullptr;
        bool written = session && session->writeSingleFile(root + "/Cookies.bpjar", FileKind::Jar, Bytes(40, 1));
        plantDead();
        check(written && processFolders().size() == 2, "the network lane's folder and a dead one before the last cut");
        auto cut = session ? cutStore(*session, true) : std::nullopt;
        check(cut && processFolders().empty(), "the final cut removes the network lane's folder and the dead one");
        check(session && !session->stagingFolder() && !session->writeSingleFile(root + "/Cookies.bpjar", FileKind::Jar, Bytes(40, 2)) && processFolders().empty(),
            "after it the lane makes no folder again");
    }) == 0, "the network lane at its close");
    check(child([&] {
        auto session = StoreSession::start(root, key(7), branch(), 9, 0);
        bool written = session && session->writeSingleFile(root + "/key.bpk", FileKind::WebCrypto, Bytes(32, 5));
        plantDead();
        check(written && processFolders().size() == 2, "lane 0's folder and a dead one before the final passport");
        Bytes keyID(16, 3), wrap(60, 4), cur(16, 6);
        uint8_t digest[32];
        uint64_t rseq = 0;
        bool changed = false;
        size_t length = 0;
        Bytes file(1 << 20);
        bool made = session && bp_sealed_passport_compose(root.c_str(), keyID.data(), 1, wrap.data(), 2, cur.data(), nullptr, 0, 0, true, 0, file.data(), file.size(), &length, digest, &rseq, &changed);
        check(made && processFolders().empty(), "the final passport removes lane 0's folder and the dead one");
        check(session && !session->stagingFolder() && processFolders().empty(), "after it lane 0 makes no folder again");
    }) == 0, "lane 0 at its close");
}

// A cut or a passport whose bytes did not fit the caller's room is kept: the next call with room gives those bytes
// and takes nothing again (a final one spends its lane, so composing again would fail), as a host that sizes its
// buffer from the core's answer calls them (a passport past 1 MiB).
void keptAnswers(const std::string& folder)
{
    auto root = folder + "/store";
    mkdir(folder.c_str(), 0700);
    mkdir(root.c_str(), 0700);
    check(child([&] {
        bool started = startNetwork(root, 3);
        size_t length = 0, again = 0;
        uint8_t none[1];
        check(started && !bp_sealed_store_cut(root.c_str(), true, none, 0, &length) && length > 0, "a final cut with no room names its length");
        Bytes bytes(length);
        check(bp_sealed_store_cut(root.c_str(), true, bytes.data(), bytes.size(), &again) && again == length && decodeCut(bytes),
            "the next final cut with room gives the kept cut");
    }) == 0, "the network lane's kept cut");
    check(child([&] {
        auto session = StoreSession::start(root, key(7), branch(), 9, 0);
        Bytes keyID(16, 3), wrap(60, 4), cur(16, 6);
        uint8_t none[1], first[32], second[32];
        uint64_t rseq = 0;
        bool changed = false;
        size_t length = 0, again = 0;
        bool fit = session && bp_sealed_passport_compose(root.c_str(), keyID.data(), 1, wrap.data(), 2, cur.data(), nullptr, 0, 0, true, 0, none, 0, &length, first, &rseq, &changed);
        check(session && !fit && length > 0, "a final passport with no room names its length");
        Bytes file(length);
        bool made = bp_sealed_passport_compose(root.c_str(), keyID.data(), 1, wrap.data(), 2, cur.data(), nullptr, 0, 0, true, 0, file.data(), file.size(), &again, second, &rseq, &changed);
        check(made && again == length && rseq == 1, "the next call with the same inputs and room gives the kept passport, though the first spent lane 0");
        check(made && bp_sealed_passport_adopt(root.c_str(), second), "and that passport is the one adopted");
    }) == 0, "lane 0's kept passport");
}

// A server that hands out an ssn again (a lie, or its database restored from a backup) with a folder whose passport was
// written under it would have a new process give lane 0's and the network lanes' nonces again: the profile process
// refuses such a passport, and every legitimate open still binds.
void reusedSsn(const std::string& folder)
{
    auto root = folder + "/store";
    mkdir(folder.c_str(), 0700);
    mkdir(root.c_str(), 0700);
    check(child([&] { check(compose(root, "", 0, true), "session 9 closes with a passport"); }) == 0, "session 9's passport");
    auto bindAs = [&](uint32_t ssn, bool committedExact) {
        auto session = StoreSession::start(root, key(7), branch(), ssn, 0);
        if (!session)
            return -1;
        auto file = readFile(root + "/" + passportFileName);
        auto opened = openPassport(session->key(StoreKind::ManifestEncryption), file);
        auto committed = opened ? manifestRoot(session->key(StoreKind::ManifestMAC), opened->manifest) : std::nullopt;
        auto manifest = opened ? decodeManifest(opened->manifest) : std::nullopt;
        if (!committed || !manifest)
            return -1;
        auto line = branch();
        return bp_sealed_passport_load_bound(root.c_str(), file.data(), file.size(), line.data(), committedExact ? committed->data() : nullptr,
            committedExact ? manifest->rseq : 0, committedExact);
    };
    for (bool exact : { false, true }) {
        auto how = std::string(exact ? " on a clean open" : " with no committed root");
        check(child([&] { check(bindAs(9, exact) == BP_SEALED_PASSPORT_NOT_THE_SERVERS, "a new process of the passport's own ssn is refused" + how); }) == 0, "ssn 9 again" + how);
        check(child([&] { check(bindAs(8, exact) == BP_SEALED_PASSPORT_NOT_THE_SERVERS, "an ssn below the passport's is refused" + how); }) == 0, "ssn 8" + how);
        check(child([&] { check(bindAs(10, exact) == BP_SEALED_PASSPORT_BOUND, "the next ssn binds" + how); }) == 0, "ssn 10" + how);
    }
    check(child([&] {
        check(bindAs(10, true) == BP_SEALED_PASSPORT_BOUND, "session 10 binds session 9's passport");
        auto session = StoreSession::forRoot(root);
        PassportOpen open { 1, 1, branch(), Bytes(16, 3), 1, Bytes(60, 4) };
        auto made = session ? composePassport(*session, open, 2, Bytes(16, 6), std::nullopt, 0, false, 0) : std::nullopt;
        check(!!made, "session 10 composes its passport");
        if (!made)
            return;
        writeWhole(root + "/" + passportFileName, made->passport);
        adoptComposed(*session, made->manifest);
        check(bindAs(10, true) == BP_SEALED_PASSPORT_BOUND, "the process that wrote a passport binds it again under its own ssn");
    }) == 0, "session 10's passport");
    check(child([&] {
        auto data = key(7);
        auto line = branch();
        bool started = bp_sealed_store_start(root.c_str(), data.data(), data.size(), line.data(), line.size(), 10, true, 1);
        check(started, "a network process of session 10 starts the store its passport names");
        auto session = StoreSession::forRoot(root);
        check(session && session->writeSingleFile(root + "/net.bpjar", FileKind::Jar, Bytes(4, 1)), "and writes in it");
    }) == 0, "session 10's network lane");
    check(child([&] {
        auto reader = StoreSession::startReader(root, key(7), branch());
        auto file = readFile(root + "/" + passportFileName);
        ByteSpan bytes(file);
        check(reader && loadBoundPassport(*reader, &bytes, ServerState { branch(), { }, 0, false }) == PassportBinding::Bound, "a reader (a fork's source) binds a passport of any ssn");
    }) == 0, "the reader");
    check(child([&] { check(bindAs(10, true) == BP_SEALED_PASSPORT_NOT_THE_SERVERS, "a new process of session 10 is refused once session 10 wrote a passport"); }) == 0, "ssn 10 again");
    check(child([&] { check(bindAs(11, true) == BP_SEALED_PASSPORT_BOUND, "session 11 binds session 10's passport"); }) == 0, "ssn 11");
}

} // namespace g2

int runChild(void (*part)(const std::string&), const std::string& root)
{
    mkdir(root.c_str(), 0700);
    pid_t child = fork();
    if (!child) {
        part(root);
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    }
    int status = 0;
    waitpid(child, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
        return 2;
    std::string folder = argv[1];
    int network = runChild(networkLane, folder + "/network");
    network |= runChild(removalLane, folder + "/removal");
    network |= runChild(lateWALTruncate, folder + "/late-wal-truncate");
    network |= runChild(lateWALDelete, folder + "/late-wal-delete");
    network |= runChild(lateWALRestart, folder + "/late-wal-restart");
    network |= runChild(lateMainTruncate, folder + "/late-main-truncate");
    int profile = runChild(profileLane, folder + "/profile");
    profile |= runChild(noStore, folder + "/no-store");
    profile |= runChild(boundPassport, folder + "/bound-passport");
    profile |= runChild(passportHeadRows, folder + "/head");
    profile |= runChild(passportHeadCarried, folder + "/head");
    for (int round = 0; round < 12; ++round)
        profile |= runChild(finalRace, folder + "/final-" + std::to_string(round));
    for (bool afterPassport : { false, true })
        profile |= g2::child([&] { g2::scenario(folder + (afterPassport ? "/g2-after" : "/g2-before"), afterPassport); });
    for (bool readsFirst : { true, false })
        profile |= g2::child([&] { g2::closedBeforeWALOpen(folder + (readsFirst ? "/closed-after-wal" : "/closed-before-wal"), readsFirst); });
    profile |= g2::child([&] { g2::lockBytePage(folder + "/lock-page"); });
    profile |= g2::child([&] { g2::stagedSingleFiles(folder + "/staged"); });
    profile |= g2::child([&] { g2::keptAnswers(folder + "/kept"); });
    profile |= g2::child([&] { g2::stagingGoesAtClose(folder + "/staging-close"); });
    profile |= g2::child([&] { g2::reusedSsn(folder + "/reused-ssn"); });
    std::printf("%s\n", network || profile ? "FAILED" : "all ok");
    return network || profile ? 1 : 0;
}
