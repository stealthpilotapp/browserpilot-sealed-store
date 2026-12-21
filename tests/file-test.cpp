// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// SealedFile and the store's lanes: an immutable file written as a stream and read back by ranges at the
// chunk boundaries, then cut, extended and altered (file-contract); the reader's own memory over a 200 MiB file;
// the page and chunk ciphers' throughput; a store without a lane and a lane's last counter value; the place of
// an immutable file; IndexedDB blobs staged in the store and published under their stored names.
//   make build/tests/file-test
//     (from the layer's root: links it with build/libBPSealedCore.a, made first when not current)
//   build/tests/file-test <empty directory>

#include "SealedFile.h"

#include <bp/BPSealedABI.h>

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <dirent.h>
#include <cstdio>
#include <dispatch/dispatch.h>
#include <fstream>
#include <libproc.h>
#include <mach/mach.h>
#include <string>
#include <sys/resource.h>
#include <sys/stat.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char** environ;

using namespace BP::Seal;

namespace {

int failures = 0;
std::string selfPath;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        failures++;
}

uint8_t contentByte(uint64_t at)
{
    return static_cast<uint8_t>(at * 7 + 3);
}

Bytes content(size_t size)
{
    Bytes out(size);
    for (size_t i = 0; i < size; ++i)
        out[i] = contentByte(i);
    return out;
}

uint64_t fileSize(const std::string& path)
{
    struct stat info;
    return stat(path.c_str(), &info) ? 0 : static_cast<uint64_t>(info.st_size);
}

void flipByte(const std::string& path, uint64_t at)
{
    std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
    file.seekg(static_cast<std::streamoff>(at));
    char byte = 0;
    file.get(byte);
    file.seekp(static_cast<std::streamoff>(at));
    file.put(static_cast<char>(byte ^ 1));
}

double footprintMiB()
{
    task_vm_info_data_t info;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, reinterpret_cast<task_info_t>(&info), &count) != KERN_SUCCESS)
        return -1;
    return static_cast<double>(info.phys_footprint) / (1024 * 1024);
}

// The kernel's exact peak of this process's footprint, as the memory limits of the tests take it.
double lifetimePeakMiB()
{
    rusage_info_v4 info;
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V4, reinterpret_cast<rusage_info_t*>(&info)))
        return -1;
    return static_cast<double>(info.ri_lifetime_max_phys_footprint) / (1024 * 1024);
}

template<typename Work> double seconds(Work&& work)
{
    auto start = std::chrono::steady_clock::now();
    work();
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
}

// Nine runs; the median is what the threshold holds, the least and the most go to the report.
template<typename Work> void throughput(const char* name, double bytes, double thresholdGiB, Work&& work)
{
    // A throughput row is a threshold on the machine it runs on. `make test` asks for correctness only; `make bench`
    // measures, on a calm Mac, which is what these numbers mean.
    if (std::getenv("BP_SKIP_BENCH")) {
        work();
        std::printf("skip %s (threshold)\n", name);
        return;
    }
    std::vector<double> rates;
    work();
    for (int run = 0; run < 9; ++run)
        rates.push_back(bytes / seconds(work) / (1024.0 * 1024 * 1024));
    std::sort(rates.begin(), rates.end());
    char line[200];
    std::snprintf(line, sizeof line, "%s: %.2f / %.2f / %.2f GiB/s (least / median / most), threshold %.1f", name, rates.front(), rates[4], rates.back(), thresholdGiB);
    check(rates[4] >= thresholdGiB, line);
}

void roundTrips(const std::string& root)
{
    for (size_t size : { size_t(0), size_t(1), size_t(65535), size_t(65536), size_t(65537), size_t(3 * 65536), size_t(1000003) }) {
        auto bytes = content(size);
        auto path = root + "/blob-" + std::to_string(size);
        check(BP::SealedFile::write(path, bytes), "write " + std::to_string(size));
        auto back = BP::SealedFile::read(path, size);
        check(back && *back == bytes, "read back " + std::to_string(size));
        check(!size || !BP::SealedFile::read(path, size - 1), "a whole read over its limit is refused " + std::to_string(size));
        check(logicalFileSize(path, fileSize(path)) == size, "logical size " + std::to_string(size));
        if (size > 65536) {
            truncate(path.c_str(), static_cast<off_t>(4096 + 65552));
            check(!BP::SealedFile::Reader::open(path), "cut at a chunk boundary does not open " + std::to_string(size));
        }
    }
}

void fileContract(const std::string& root)
{
    // A stream in parts that do not meet the chunk boundaries gives the same file content as one write.
    auto path = root + "/stream";
    size_t size = 5 * 65536 + 1234;
    auto bytes = content(size);
    {
        auto writer = BP::SealedFile::Writer::create(path);
        bool ok = !!writer;
        for (size_t at = 0; ok && at < size; at += 10007)
            ok = writer->append(std::span<const uint8_t>(bytes).subspan(at, std::min<size_t>(10007, size - at)));
        check(ok && writer->finish(), "a stream written in parts of 10007 bytes");
    }
    auto reader = BP::SealedFile::Reader::open(path);
    check(reader && reader->length() == size, "the stream opens with its length");
    if (!reader)
        return;
    for (auto [offset, length] : std::vector<std::pair<uint64_t, uint64_t>> { { 65530, 20 }, { 0, 65536 }, { 65536, 65536 }, { 100, 3 * 65536 }, { size - 5, 5 }, { 0, size }, { 131071, 2 } }) {
        Bytes out(length);
        bool ok = reader->read(offset, out) && std::equal(out.begin(), out.end(), bytes.begin() + static_cast<std::ptrdiff_t>(offset));
        check(ok, "range " + std::to_string(offset) + "+" + std::to_string(length) + " equals the same bytes of the whole");
    }
    Bytes beyond(10);
    check(!reader->read(size - 5, beyond), "a range beyond the content is refused");
    reader.reset();

    // An altered chunk fails only the ranges it covers.
    flipByte(path, 4096 + 2 * 65552 + 100);
    reader = BP::SealedFile::Reader::open(path);
    check(!!reader, "a file with an altered middle chunk still opens");
    if (reader) {
        Bytes out(1000);
        check(reader->read(0, out), "a range before the altered chunk reads");
        check(!reader->read(2 * 65536 + 10, out), "a range in the altered chunk fails");
        check(reader->read(3 * 65536 + 10, out), "a range after the altered chunk reads");
    }
    // A last chunk altered, a byte added and the flag moved are all refused at opening.
    auto extended = root + "/extended";
    check(BP::SealedFile::write(extended, bytes), "write for extension");
    {
        std::ofstream file(extended, std::ios::app | std::ios::binary);
        file.put('\0');
    }
    check(!BP::SealedFile::Reader::open(extended), "a byte added at the end does not open");
    auto altered = root + "/altered-last";
    check(BP::SealedFile::write(altered, bytes), "write for the last chunk");
    flipByte(altered, fileSize(altered) - 3);
    check(!BP::SealedFile::Reader::open(altered), "an altered last chunk does not open");
    check(!BP::SealedFile::isSealed("/tmp/elsewhere"), "a path outside the store is not sealed");
    // A person's download and the app's own open files lie in the profile's folder in the clear, and stay theirs:
    // a page given one gets its bytes, not an empty file.
    check(!BP::SealedFile::isSealed(root + "/Downloads/photo.png"), "a download in the profile's folder is not sealed");
    check(!BP::SealedFile::isSealed(root + "/Extensions/one/manifest.json"), "an extension's file is not sealed");
    check(!BP::SealedFile::isSealed(root + "/environment.json"), "the app's own open file is not sealed");
    check(BP::SealedFile::isSealed(root + "/Downloads.json"), "a file named like an open folder is sealed");
    check(BP::SealedFile::isSealed(root + "/IndexedDB/v1/x/1.blob"), "a page's file is sealed");
    // The extensions' storage is WebKit's SQLite databases, which bpvfs seals: the store's, not the app's.
    check(BP::SealedFile::isSealed(root + "/Extensions/Storage/one/LocalStorage.db"), "an extension's storage is sealed");
    check(!BP::SealedFile::isSealed(root + "/Extensions/Storage.plist"), "an extension's file named like the storage is not sealed");
}

// The reader's memory: it goes through a 200 MiB file in 1 MiB parts holding no more than its 16 chunks.
void readerMemory(const std::string& root)
{
    auto path = root + "/m1a";
    constexpr size_t mib = 1024 * 1024, total = 200 * mib;
    Bytes part(mib);
    {
        auto writer = BP::SealedFile::Writer::create(path);
        bool ok = !!writer;
        for (size_t at = 0; ok && at < total; at += mib) {
            for (size_t i = 0; i < mib; ++i)
                part[i] = contentByte(at + i);
            ok = writer->append(part);
        }
        check(ok && writer->finish(), "M1a: 200 MiB written as a stream");
    }
    double before = footprintMiB();
    double peakBefore = lifetimePeakMiB();
    auto reader = BP::SealedFile::Reader::open(path);
    bool ok = !!reader && reader->length() == total;
    for (size_t at = 0; ok && at < total; at += mib) {
        ok = reader->read(at, part);
        for (size_t i = 0; ok && i < mib; i += 4093)
            ok = part[i] == contentByte(at + i);
    }
    double peak = lifetimePeakMiB();
    char line[200];
    std::snprintf(line, sizeof line, "M1a: peak %.1f MiB over %.1f MiB before reading (+%.2f MiB; peak before %.1f), threshold +4", peak, before, peak - before, peakBefore);
    check(ok, "M1a: the content read in 1 MiB parts is the content written");
    check(peak - before <= 4, line);
}

void ciphers()
{
    Bytes key(32, 0x42), salt(16, 0x24), nonce(12, 0x11);
    constexpr size_t pages = 100000;
    Bytes plain(pagePlainBytes, 0x5a), page(pageBytes), back(pagePlainBytes);
    double pageBytesTotal = static_cast<double>(pages) * pageBytes;
    throughput("P1 page encryption, one core", pageBytesTotal, 2.0, [&] {
        for (size_t i = 0; i < pages; ++i)
            encryptPageInto(key, salt, 0, i + 1, nonce, plain, page);
    });
    encryptPageInto(key, salt, 0, 1, nonce, plain, page);
    bool good = true;
    throughput("P1 page decryption, one core", pageBytesTotal, 2.5, [&] {
        for (size_t i = 0; i < pages; ++i)
            good &= decryptPageInto(key, salt, 0, 1, page, back);
    });
    check(good && back == plain, "P1: every page decrypted to its plaintext");

    constexpr size_t chunks = 256 * 1024 * 1024 / chunkPlainBytes;
    Bytes chunkPlain(static_cast<size_t>(chunks) * chunkPlainBytes, 0x6b), sealed(static_cast<size_t>(chunks) * chunkBytes), opened(chunkPlain.size());
    double chunkTotal = static_cast<double>(chunkPlain.size());
    throughput("P2 chunk encryption, one core", chunkTotal, 1.5, [&] {
        for (size_t i = 0; i < chunks; ++i) {
            auto one = sealChunk(key, salt, i, i + 1 == chunks, std::span<const uint8_t>(chunkPlain).subspan(i * chunkPlainBytes, chunkPlainBytes));
            std::copy(one->begin(), one->end(), sealed.begin() + static_cast<std::ptrdiff_t>(i * chunkBytes));
        }
    });
    std::atomic<bool> allOpen { true };
    auto* flag = &allOpen;
    auto* keyBytes = &key;
    auto* saltBytes = &salt;
    auto* sealedBytes = &sealed;
    auto* openedBytes = &opened;
    throughput("P2 chunk decryption, every core", chunkTotal, 2.0, [&] {
        dispatch_apply(chunks, DISPATCH_APPLY_AUTO, ^(size_t i) {
            if (!openChunkInto(*keyBytes, *saltBytes, i, i + 1 == chunks, std::span<const uint8_t>(*sealedBytes).subspan(i * chunkBytes, chunkBytes), std::span<uint8_t>(*openedBytes).subspan(i * chunkPlainBytes, chunkPlainBytes)))
                flag->store(false);
        });
    });
    check(allOpen && opened == chunkPlain, "P2: every chunk decrypted to its plaintext");
}

void lanes(const std::string& root)
{
    Bytes key(32, 0x77), branch(16, 0);
    check(!StoreSession::start(root + "/no-lane", key, branch, 9, std::nullopt), "a store without a lane does not start");
    check(!StoreSession::start(root + "/no-ssn", key, branch, 0, 1), "a store without a session number does not start");
    auto session = StoreSession::start(root, key, branch, 9, 1);
    check(!!session, "the store starts on lane 1");
    check(!StoreSession::start(root + "/other-lane", key, branch, 9, 2), "this process takes no second lane");
    check(!StoreSession::start(root + "/other-ssn", key, branch, 10, 1), "this lane takes no second session number");
    if (!session)
        return;
    auto pageKey = session->key(StoreKind::Database);
    auto nonce = session->nextNonce(StoreKind::Database, pageKey);
    auto fields = nonce ? parseSessionNonce(*nonce) : std::nullopt;
    check(fields && fields->ssn == 9 && fields->lane == 1 && fields->counter >= 1, "a nonce carries the store's ssn and lane");
    check(!session->nextNonce(StoreKind::WebCrypto, session->key(StoreKind::WebCrypto)), "a network lane does not encrypt the WebCrypto key");
    check(!session->nextNonce(StoreKind::ManifestEncryption, session->key(StoreKind::ManifestEncryption)), "a network lane does not encrypt the passport");
    check(!session->nextNonce(StoreKind::Blob, session->key(StoreKind::Blob)), "no lane takes a session nonce for an immutable file");
    check(!!session->nextNonce(StoreKind::Jar, session->key(StoreKind::Jar)) && !!session->nextNonce(StoreKind::HSTS, session->key(StoreKind::HSTS)), "a network lane encrypts the cookie and HSTS snapshots");

    LaneCounter counter(maxLaneCounter - 1);
    auto a = counter.take(), b = counter.take(), c = counter.take(), d = counter.take();
    check(a == maxLaneCounter - 1 && b == maxLaneCounter, "a lane's counter gives its last values");
    check(!c && !d, "past 2^48 - 1 the counter refuses, and it does not start again");
    check(!sessionNonce(9, 1, maxLaneCounter + 1), "no nonce has a counter past 6 bytes");
}

bool placedRead(const std::string& path)
{
    Bytes out;
    return bp_sealed_file_read_placed_into(path.c_str(), 1 << 20, [](void* context, size_t length) -> uint8_t* {
        auto& bytes = *static_cast<Bytes*>(context);
        bytes.resize(length);
        return length ? bytes.data() : nullptr;
    }, &out);
}

void copyFile(const std::string& from, const std::string& to)
{
    std::ifstream in(from, std::ios::binary);
    std::ofstream out(to, std::ios::binary | std::ios::trunc);
    out << in.rdbuf();
}

// A service-worker script opens only at the place its header names.
void places(const std::string& root)
{
    auto folder = root + "/ServiceWorkers/Scripts/V1/aa/bb";
    mkdir((root + "/ServiceWorkers").c_str(), 0700);
    mkdir((root + "/ServiceWorkers/Scripts").c_str(), 0700);
    mkdir((root + "/ServiceWorkers/Scripts/V1").c_str(), 0700);
    mkdir((root + "/ServiceWorkers/Scripts/V1/aa").c_str(), 0700);
    mkdir(folder.c_str(), 0700);
    auto first = folder + "/cc", second = folder + "/cd";
    auto one = content(1000), two = content(2000);
    check(BP::SealedFile::write(first, one) && BP::SealedFile::write(second, two), "two scripts of one branch are written");
    check(placedRead(first) && placedRead(second), "each opens at its own place");
    auto header = [](const std::string& path) {
        std::ifstream in(path, std::ios::binary);
        Bytes raw(headerBytes);
        in.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
        return raw;
    };
    auto expected = placeOf("ServiceWorkers/Scripts/V1/aa/bb/cc");
    check(expected && std::equal(expected->begin(), expected->end(), header(first).begin() + 654), "the header carries the place of its path from the root");
    auto swappedA = folder + "/swap-a", swappedB = folder + "/swap-b";
    copyFile(first, swappedA);
    copyFile(second, swappedB);
    rename(swappedA.c_str(), second.c_str());
    rename(swappedB.c_str(), first.c_str());
    check(!placedRead(first) && !placedRead(second), "two real scripts of one branch, swapped: neither opens");
    check(BP::SealedFile::Reader::open(first) && BP::SealedFile::Reader::open(second), "a consumer that does not require the place still opens them");

    std::string staged;
    auto writer = BP::SealedFile::createStaged(staged);
    check(writer && writer->append(two) && writer->finish(), "an IndexedDB blob is staged");
    copyFile(staged, first);
    check(!placedRead(first), "an IndexedDB blob (no place) put where a script lies does not open as the script");
    check(!!BP::SealedFile::Reader::open(first), "but opens where no place is required");
    unlink(staged.c_str());
}

// Calls `run` with the size of every file the process writes limited to `limit` bytes: a write past it is cut short,
// then refused (EFBIG), as a full disk cuts it.
template<typename Run> bool withFileSizeLimit(rlim_t limit, Run run)
{
    std::fflush(stdout);
    struct rlimit before;
    getrlimit(RLIMIT_FSIZE, &before);
    auto previous = std::signal(SIGXFSZ, SIG_IGN);
    struct rlimit limited { limit, before.rlim_max };
    setrlimit(RLIMIT_FSIZE, &limited);
    bool result = run();
    setrlimit(RLIMIT_FSIZE, &before);
    std::signal(SIGXFSZ, previous);
    return result;
}

size_t entries(const std::string& folder)
{
    size_t count = 0;
    if (DIR* dir = opendir(folder.c_str())) {
        while (auto* entry = readdir(dir))
            count += entry->d_name[0] != '.';
        closedir(dir);
    }
    return count;
}

// An IndexedDB blob goes straight into a staged immutable file of the store, never a plain one, and takes
// its stored name durably before the record naming it commits; a failure is the transaction's.
void staging(const std::string& root)
{
    check(bp_sealed_process_has_store(), "the process has its one store");
    char path[1024];
    auto* writer = bp_sealed_staged_writer_create(path, sizeof path);
    auto blob = content(3 * 65536 + 5);
    check(writer && bp_sealed_file_writer_append(writer, blob.data(), blob.size()) && bp_sealed_file_writer_finish(writer), "a blob is staged as it is written");
    bp_sealed_file_writer_close(writer);
    std::string staged = path;
    check(staged.rfind(root + "/bp-staging/p-", 0) == 0, "in this process's staging folder in the store: " + staged);
    {
        std::ifstream in(staged, std::ios::binary);
        char magic[5] = { };
        in.read(magic, 5);
        check(std::string(magic, 5) == "BPBL1", "the staged file is sealed from its first byte");
    }
    auto stored = root + "/7.blob";
    check(bp_sealed_staged_publish(staged.c_str(), stored.c_str()), "it takes its stored name");
    check(fileSize(staged) == 0 && access(staged.c_str(), F_OK), "nothing is left at the staged name");
    auto back = BP::SealedFile::read(stored, blob.size());
    check(back && *back == blob, "the stored blob reads its body");
    check(!bp_sealed_staged_publish(stored.c_str(), (root + "/8.blob").c_str()), "a file that is not staged is never published");
    std::string other = "/tmp/elsewhere-" + std::to_string(getpid());
    writer = bp_sealed_staged_writer_create(path, sizeof path);
    check(writer && bp_sealed_file_writer_finish(writer), "an empty blob is staged");
    bp_sealed_file_writer_close(writer);
    check(!bp_sealed_staged_publish(path, other.c_str()) && access(other.c_str(), F_OK), "nor published outside its store");
    unlink(path);
    check(!bp_sealed_staged_writer_create(path, 8), "a path that does not fit is no writer");

    // A short write and then a refused one, as a full disk gives them: the writer fails, nothing is staged, nothing can
    // be published, and the stored name stays empty.
    auto folder = std::string(path).substr(0, std::string(path).rfind('/'));
    size_t before = entries(folder);
    bool written = withFileSizeLimit(4096 + 1000, [&] {
        auto* cut = bp_sealed_staged_writer_create(path, sizeof path);
        bool ok = cut && bp_sealed_file_writer_append(cut, blob.data(), 2000) && bp_sealed_file_writer_finish(cut);
        bp_sealed_file_writer_close(cut);
        return ok;
    });
    check(!written, "a blob cut short by the disk is not staged");
    check(entries(folder) == before, "and leaves no file in the staging folder");
    auto refused = root + "/9.blob";
    check(!bp_sealed_staged_publish(path, refused.c_str()) && access(refused.c_str(), F_OK), "so its stored name never holds it");
    written = withFileSizeLimit(4096 + 65552 + 100, [&] {
        auto* cut = bp_sealed_staged_writer_create(path, sizeof path);
        bool ok = cut && bp_sealed_file_writer_append(cut, blob.data(), blob.size()) && bp_sealed_file_writer_finish(cut);
        bp_sealed_file_writer_close(cut);
        return ok;
    });
    check(!written && entries(folder) == before, "nor one the disk refuses past its first chunk");

    // A staged file a crashed process left: its folder's lock is held by nobody, and the store's next start removes it.
    pid_t child = 0;
    std::string self = selfPath, childRoot = root + "/crashed";
    mkdir(childRoot.c_str(), 0700);
    char* arguments[] = { self.data(), const_cast<char*>("--stage-and-end"), childRoot.data(), nullptr };
    if (posix_spawn(&child, self.c_str(), nullptr, nullptr, arguments, environ))
        child = -1;
    int status = 0;
    waitpid(child, &status, 0);
    auto crashed = root + "/crashed/bp-staging";
    check(WIFEXITED(status) && !WEXITSTATUS(status) && entries(crashed) == 1, "a process that ended left its staging folder");
    // Another process starts the store: this one, as it has no store at that root yet.
    Bytes key(32, 0x77), branch(16, 0);
    check(!!StoreSession::start(root + "/crashed", key, branch, 9, 1), "the store starts again");
    check(entries(crashed) == 0, "and the blobs the gone process staged are removed");
}

} // namespace

// The process a crash ends: it starts the store at `root`, stages a blob and ends without a word.
int stageAndEnd(const std::string& root)
{
    Bytes key(32, 0x77), branch(16, 0);
    if (!StoreSession::start(root, key, branch, 9, 1))
        return 3;
    char path[1024];
    auto* left = bp_sealed_staged_writer_create(path, sizeof path);
    _exit(left && bp_sealed_file_writer_finish(left) ? 0 : 4);
}

// An IndexedDB blob takes its stored name in the database's folder before the records that name it commit, so
// a crash or a failed commit leaves a body no record names. When the database opens, before any transaction, every
// stored blob BlobFiles does not name goes; every one it names, and every other file of the folder, stays.
void unnamedBlobs(const std::string& root)
{
    auto folder = root + "/Origins/a/a/IndexedDB/d1";
    for (auto part : { "/Origins", "/Origins/a", "/Origins/a/a", "/Origins/a/a/IndexedDB", "/Origins/a/a/IndexedDB/d1" })
        mkdir((root + part).c_str(), 0700);
    std::vector<uint8_t> body(5000, 0x5a);
    bool wrote = true;
    for (auto name : { "1.blob", "2.blob", "3.blob", "17.blob" })
        wrote = wrote && bp_sealed_file_write((folder + "/" + name).c_str(), body.data(), body.size());
    for (auto other : { "IndexedDB.sqlite3", "IndexedDB.sqlite3-wal", "IndexedDB.sqlite3.bpt", "salt", "x.blob", "4.blob.tmp" })
        std::ofstream(folder + "/" + other) << "kept";
    const char* named[] = { "1.blob", "17.blob" };
    check(wrote && bp_sealed_blob_files_keep(folder.c_str(), named, 2), "a database's stored blobs are held to the names BlobFiles gives");
    auto there = [&](const char* name) { return !access((folder + "/" + name).c_str(), F_OK); };
    check(!there("2.blob") && !there("3.blob"), "a stored blob no record names goes");
    check(there("1.blob") && there("17.blob") && BP::SealedFile::read(folder + "/17.blob", 1 << 20) == body, "a named blob stays, its body whole");
    check(there("IndexedDB.sqlite3") && there("IndexedDB.sqlite3-wal") && there("IndexedDB.sqlite3.bpt") && there("salt") && there("x.blob") && there("4.blob.tmp"),
        "every file that is no stored blob's name stays");
    auto outside = root.substr(0, root.rfind('/')) + "/outside-blobs";
    mkdir(outside.c_str(), 0700);
    std::ofstream(outside + "/5.blob") << "plain";
    check(!bp_sealed_blob_files_keep(outside.c_str(), named, 2) && !access((outside + "/5.blob").c_str(), F_OK), "a folder outside every store is not touched");
}

int main(int argc, char** argv)
{
    if (argc == 3 && std::string(argv[1]) == "--stage-and-end")
        return stageAndEnd(argv[2]);
    if (argc < 2)
        return 2;
    selfPath = argv[0];
    std::string root = argv[1];
    lanes(root);
    places(root);
    staging(root);
    unnamedBlobs(root);
    roundTrips(root);
    fileContract(root);
    readerMemory(root);
    ciphers();
    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
