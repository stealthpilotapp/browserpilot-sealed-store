// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// The write right (WriteRight.h). A process holds the right of its ticket's write
// generation until the ticket's end by its own clock; a final refusal ends it at once. From then on nothing of its
// store changes: no nonce, no new file, no page of an open database, no WAL header, no chunk of a blob opened before,
// no truncation; a renewed ticket does not bring it back, and neither does one of another generation. The right and the
// lane are the process's, so every case runs in a child process of its own.
//   make build/tests/write-right
//   build/tests/write-right <empty directory>

#include "SealSession.h"
#include "SealedFile.h"
#include "SealedVFS.h"
#include "StoreFork.h"
#include <bp/BPSealedABI.h>

#include <cstdio>
#include <fstream>
#include <functional>
#include <iterator>
#include <mach/mach_time.h>
#include <sqlite3.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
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

uint64_t ticksIn(double seconds)
{
    mach_timebase_info_data_t base;
    mach_timebase_info(&base);
    return static_cast<uint64_t>(seconds * 1e9 * base.denom / base.numer);
}

Bytes readFile(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(in), { });
}

// `body` in a child: its checks print there, and the child's exit says how many failed.
void inChild(const std::string& name, const std::function<void()>& body)
{
    std::fflush(stdout);
    pid_t child = fork();
    if (!child) {
        body();
        std::fflush(stdout);
        _exit(failures);
    }
    int status = -1;
    waitpid(child, &status, 0);
    check(WIFEXITED(status) && !WEXITSTATUS(status), name);
}

std::shared_ptr<const StoreSession> startStore(const std::string& root, uint16_t lane)
{
    mkdir(root.c_str(), 0700);
    return StoreSession::start(root, Bytes(32, 7), Bytes(16, 0x42), 9, lane);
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

bool exec(sqlite3* db, const char* sql)
{
    return sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2)
        return 2;
    std::string root = argv[1];

    inChild("states: none, held, ended by its end, and an ended right is not held again", [&] {
        check(bp_sealed_write_right_state() == BP_SEALED_WRITE_RIGHT_NONE, "no right held at first");
        uint64_t now = mach_continuous_time();
        check(!bp_sealed_write_right_hold(3, now), "an end that is not in the future is no right");
        check(bp_sealed_write_right_state() == BP_SEALED_WRITE_RIGHT_ENDED, "and the right ended with it");
        check(!bp_sealed_write_right_hold(3, mach_continuous_time() + ticksIn(60)), "an ended right is not held again");
    });

    inChild("a renewed ticket moves the end; another generation ends the right", [&] {
        check(bp_sealed_write_right_hold(4, mach_continuous_time() + ticksIn(60)), "generation 4 is held");
        check(bp_sealed_write_right_hold(4, mach_continuous_time() + ticksIn(120)), "its renewal moves the end");
        check(bp_sealed_write_right_state() == BP_SEALED_WRITE_RIGHT_HELD, "held");
        check(!bp_sealed_write_right_hold(5, mach_continuous_time() + ticksIn(120)), "a ticket of generation 5 is not this right");
        check(bp_sealed_write_right_state() == BP_SEALED_WRITE_RIGHT_ENDED, "the right ended");
        check(StoreSession::laneSpent(), "and the lane is spent");
    });

    inChild("the end passing on the process's own clock stops every write of the network lane", [&] {
        auto store = startStore(root + "/lapse", 2);
        check(!!store, "the store starts on lane 2");
        check(bp_sealed_write_right_hold(6, mach_continuous_time() + ticksIn(0.3)), "the right is held for 0.3 s");
        check(!!store->nextNonce(StoreKind::Database, store->key(StoreKind::Database)), "a nonce before the end");
        auto blob = root + "/lapse/early.blob";
        auto writer = BP::SealedFile::Writer::create(blob);
        Bytes content(100000, 0x5a);
        check(writer && writer->append(content), "a blob is opened and written before the end");
        check(store->writeSingleFile(root + "/lapse/jar", FileKind::Jar, Bytes(10, 1)), "a cookie snapshot is written before the end");
        auto jar = readFile(root + "/lapse/jar");
        usleep(400000);
        check(!store->nextNonce(StoreKind::Database, store->key(StoreKind::Database)), "no nonce after the end");
        check(!store->newHeader(FileKind::Blob, StoreSession::random(16)), "no new file after the end");
        check(!store->writeSingleFile(root + "/lapse/jar", FileKind::Jar, Bytes(10, 2)), "no cookie snapshot after the end");
        check(readFile(root + "/lapse/jar") == jar, "the snapshot on disk is the one written before");
        check(!writer->append(Bytes(100000, 0x5b)) || !writer->finish(), "the blob opened before is not finished after the end");
        struct stat info;
        check(stat(blob.c_str(), &info) != 0, "and never takes its name");
        check(bp_sealed_write_right_state() == BP_SEALED_WRITE_RIGHT_ENDED && StoreSession::laneSpent(), "the right ended and the lane is spent");
        check(!bp_sealed_write_right_hold(6, mach_continuous_time() + ticksIn(900)), "a renewed ticket after the end does not bring the right back");
        check(!store->nextNonce(StoreKind::Database, store->key(StoreKind::Database)), "still no nonce");
    });

    inChild("WebKit's own removals in a store are refused once its lane is spent, each path reported once", [&] {
        auto store = startStore(root + "/removal", 4);
        check(!!store, "the store starts on lane 4");
        auto database = root + "/removal/IndexedDB/a/IndexedDB.sqlite3";
        check(bp_sealed_store_removal(database.c_str()) == BP_SEALED_REMOVAL_ALLOWED, "a removal is allowed while the lane lives");
        check(bp_sealed_store_removal("/private/tmp/not-a-store/file") == BP_SEALED_REMOVAL_ALLOWED, "a path no store holds is allowed");
        bp_sealed_write_right_end();
        check(StoreSession::laneSpent(), "the lane is spent");
        check(bp_sealed_store_removal(database.c_str()) == BP_SEALED_REMOVAL_REFUSED_FIRST, "the first removal after is refused and reported");
        check(bp_sealed_store_removal(database.c_str()) == BP_SEALED_REMOVAL_REFUSED, "the same path again is refused quietly");
        check(bp_sealed_store_removal((root + "/removal/IndexedDB").c_str()) == BP_SEALED_REMOVAL_REFUSED_FIRST, "a folder of the store is refused too");
        check(bp_sealed_store_removal("/private/tmp/not-a-store/file") == BP_SEALED_REMOVAL_ALLOWED, "a path no store holds is still allowed");
    });

    inChild("a final refusal stops an open database: no page, no WAL header, no truncation", [&] {
        auto store = startStore(root + "/refusal", 3);
        check(store && BP::SealedVFS::install(), "the store starts and bpvfs is installed");
        check(bp_sealed_write_right_hold(8, mach_continuous_time() + ticksIn(900)), "the right is held for 15 minutes");
        auto path = root + "/refusal/db.sqlite";
        auto db = openDatabase(path);
        check(db && exec(db, "CREATE TABLE t(v BLOB); INSERT INTO t VALUES (randomblob(9000));"), "the database is written while the right is held");
        auto main = readFile(path), wal = readFile(path + "-wal");
        bp_sealed_write_right_end();
        check(bp_sealed_write_right_state() == BP_SEALED_WRITE_RIGHT_ENDED, "the refusal ends the right at once");
        check(!exec(db, "INSERT INTO t VALUES (randomblob(9000));"), "a page after the refusal is refused");
        check(!exec(db, "PRAGMA wal_checkpoint(TRUNCATE);"), "a checkpoint after the refusal changes nothing");
        check(!exec(db, "DELETE FROM t; VACUUM;"), "nor does a vacuum");
        check(readFile(path) == main, "the main file is as it was");
        check(readFile(path + "-wal") == wal, "the WAL is as it was");
        sqlite3_close(db);
        struct stat info;
        check(!stat((path + "-wal").c_str(), &info) && readFile(path + "-wal") == wal, "the close keeps the WAL as it was");
        check(!bp_sealed_write_right_hold(8, mach_continuous_time() + ticksIn(900)), "a renewal does not undo the refusal");
    });

    inChild("a profile process's lane 0 and a fork's target stop too", [&] {
        auto store = startStore(root + "/lane0", 0);
        check(bp_sealed_write_right_hold(2, mach_continuous_time() + ticksIn(900)), "the right is held");
        check(store->writeSingleFile(root + "/lane0/key.bpk", FileKind::WebCrypto, Bytes(32, 1)), "the WebCrypto key is written while held");
        bp_sealed_write_right_end();
        check(!store->writeSingleFile(root + "/lane0/key.bpk", FileKind::WebCrypto, Bytes(32, 2)), "and not after the refusal");
        check(!store->nextNonce(StoreKind::ManifestEncryption, store->key(StoreKind::ManifestEncryption)), "no passport can be sealed");
        check(!bp_sealed_store_cut_durable(nullptr, Bytes(32, 0).data()), "no tag table takes a durable cut");
    });

    inChild("a fork whose right ended writes no more of the new store and does not take the profile's folder", [&] {
        auto source = root + "/fork-source", directory = root + "/fork-target";
        mkdir(source.c_str(), 0700);
        mkdir(directory.c_str(), 0700);
        {
            std::ofstream(source + "/plain.txt") << "kept";
        }
        auto work = BP::Seal::Fork::workFolder(directory);
        mkdir(work.c_str(), 0700);
        check(bp_sealed_write_right_hold(1, mach_continuous_time() + ticksIn(900)), "the fork's right is held");
        bp_sealed_write_right_end();
        char failure[256] = "";
        Bytes key(32, 3), sourceBranch(16, 1), targetBranch(16, 2);
        check(!bp_sealed_fork_store(source.c_str(), directory.c_str(), key.data(), sourceBranch.data(), key.data(), targetBranch.data(), 4, nullptr, nullptr, failure, sizeof failure),
            "the fork's writing stops: " + std::string(failure));
        check(!BP::Seal::Fork::swap(directory), "the swap is refused");
        struct stat info;
        check(!stat(directory.c_str(), &info) && !stat(work.c_str(), &info), "the profile's folder stays where it was");
    });

    inChild("no right held: a process writes as before (the stub's tests, a store probe)", [&] {
        auto store = startStore(root + "/none", 1);
        check(bp_sealed_write_right_state() == BP_SEALED_WRITE_RIGHT_NONE && store && store->nextNonce(StoreKind::Database, store->key(StoreKind::Database)),
            "a nonce without a right");
    });

    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
