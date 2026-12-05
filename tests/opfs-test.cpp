// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// SealedOPFS against a plain in-memory model: random writes, reads and truncations, then a reopen; a writable stream
// (createWritable) and SealedStream, what the blob registry reads a file-backed Blob with; then the sector cipher's
// throughput on every core.
//   make build/tests/opfs-test
//     (from the layer's root: links it with build/libBPSealedCore.a, made first when not current)
//   build/tests/opfs-test <empty directory> [scale]
// A scale of 400 makes offsets and sizes reach megabytes, past the runs SealedOPFS reads and writes at once.

#include "SealCrypto.h"
#include "SealedFile.h"
#include "SealedOPFS.h"
#include "SealedStream.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <dispatch/dispatch.h>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <random>
#include <sys/stat.h>
#include <string>
#include <unistd.h>
#include <vector>

// The sector cipher's throughput: 256 MiB of sectors encrypted and decrypted on every core, nine runs after one to warm; the median holds the
// threshold. Each worker has its own run of sectors under one key schedule, as an OPFS file does.
static int sectorThroughput()
{
    constexpr size_t total = 256 * 1024 * 1024, sectors = total / BP::Seal::sectorBytes, perWorker = 256;
    BP::Seal::Bytes key(64, 0x5c);
    auto cipher = BP::Seal::SectorCipher::create(key);
    std::vector<uint8_t> plain(total, 0x3d), sealed(total), back(total);
    auto* c = cipher.get();
    auto* p = plain.data();
    auto* s = sealed.data();
    auto* b = back.data();
    auto run = [&](bool encrypting) {
        auto start = std::chrono::steady_clock::now();
        dispatch_apply(sectors / perWorker, DISPATCH_APPLY_AUTO, ^(size_t worker) {
            size_t at = worker * perWorker * BP::Seal::sectorBytes, length = perWorker * BP::Seal::sectorBytes;
            if (encrypting)
                c->encrypt(worker * perWorker, std::span<const uint8_t>(p + at, length), std::span<uint8_t>(s + at, length));
            else
                c->decrypt(worker * perWorker, std::span<const uint8_t>(s + at, length), std::span<uint8_t>(b + at, length));
        });
        return total / std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count() / (1024.0 * 1024 * 1024);
    };
    int failures = 0;
    // A throughput row is a threshold on the machine it runs on; `make test` asks for correctness only.
    const bool bench = !std::getenv("BP_SKIP_BENCH");
    if (!bench)
        std::printf("skip P3 sector throughput (threshold)\n");
    for (bool encrypting : { true, false }) {
        if (!bench) {
            run(encrypting);
            continue;
        }
        std::vector<double> rates;
        run(encrypting);
        for (int i = 0; i < 9; ++i)
            rates.push_back(run(encrypting));
        std::sort(rates.begin(), rates.end());
        bool ok = rates[4] >= 2.5;
        failures += !ok;
        std::printf("%s P3 sector %s, every core: %.2f / %.2f / %.2f GiB/s (least / median / most), threshold 2.5\n", ok ? "ok  " : "FAIL", encrypting ? "encryption" : "decryption", rates.front(), rates[4], rates.back());
    }
    bool same = back == plain;
    std::printf("%s P3: every sector decrypted to its plaintext\n", same ? "ok  " : "FAIL");
    return failures + !same;
}

static bool exists(const std::string& path)
{
    struct stat info;
    return !stat(path.c_str(), &info);
}

static std::vector<uint8_t> streamed(const std::string& path, bool& good)
{
    std::vector<uint8_t> out;
    good = BP::SealedStream::forEachPart(path, [&](std::span<const uint8_t> part) {
        out.insert(out.end(), part.begin(), part.end());
        return true;
    });
    return out;
}

// A writable stream writes a file of its own outside the folder, replaces the target only at commit, and a dropped one
// leaves nothing; SealedStream gives the plain content of both kinds and refuses what is not the store's.
static int writableAndStream(const std::string& root, const std::string& target, const std::vector<uint8_t>& model)
{
    int failures = 0;
    auto check = [&](bool ok, const char* what) {
        failures += !ok;
        std::printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    };
    bool good = false;
    check(streamed(target, good) == model && good, "SealedStream reads an OPFS file's content, not its sectors");
    check(BP::SealedStream::length(target) == model.size(), "SealedStream gives an OPFS file's content length");

    auto folder = BP::SealedOPFS::Writable::folder(root);
    {
        auto writable = BP::SealedOPFS::Writable::create(target, true);
        check(!!writable, "a writable stream opens on an OPFS file");
        if (!writable)
            return failures;
        std::vector<uint8_t> extra(5000, 0x7a);
        check(writable->write(extra, std::nullopt) && writable->position() == extra.size(), "a write at the stream's position moves it");
        check(writable->truncate(3000) && writable->position() == 3000, "a truncation past the position moves it to the end");
        check(streamed(target, good) == model && good, "the target is unchanged until the stream closes");
        check(!exists(root + "/" + std::string(".bp-writable")) || exists(folder), "the stream's file is in the store's own folder");
    }
    check(streamed(target, good) == model && good, "a stream dropped before commit changes nothing");
    std::vector<std::string> left;
    if (auto* dir = opendir(folder.c_str())) {
        while (auto* entry = readdir(dir))
            if (entry->d_name[0] != '.')
                left.push_back(entry->d_name);
        closedir(dir);
    }
    check(left.empty(), "a stream dropped before commit leaves no file");

    std::vector<uint8_t> expected(model.begin(), model.begin() + static_cast<long>(std::min<size_t>(model.size(), 70000)));
    {
        auto writable = BP::SealedOPFS::Writable::create(target, true);
        std::vector<uint8_t> tail(9000, 0x11);
        bool wrote = writable && writable->truncate(expected.size()) && writable->write(tail, 100000) && writable->commit();
        expected.resize(100000, 0);
        expected.insert(expected.end(), tail.begin(), tail.end());
        check(wrote, "a stream truncates, writes past the end and commits");
    }
    check(streamed(target, good) == expected && good, "after commit the target holds what the stream wrote, gaps as zeros");
    {
        auto writable = BP::SealedOPFS::Writable::create(target, false);
        std::vector<uint8_t> fresh(10, 0x42);
        check(writable && writable->write(fresh, std::nullopt) && writable->commit() && streamed(target, good) == fresh, "a stream without the existing data starts empty");
    }

    auto blob = root + "/blob-file";
    std::vector<uint8_t> content(200000);
    for (size_t i = 0; i < content.size(); ++i)
        content[i] = static_cast<uint8_t>(i * 7);
    auto plain = root + "/../plain-source";
    {
        std::ofstream out(plain, std::ios::binary);
        out.write(reinterpret_cast<const char*>(content.data()), static_cast<long>(content.size()));
    }
    check(BP::SealedStream::sealCopy(plain, blob), "a plain file is copied into the store as an immutable file");
    check(streamed(blob, good) == content && good, "SealedStream reads an immutable file's content");
    auto reader = BP::SealedStream::Reader::open(blob);
    std::vector<uint8_t> range(70000);
    check(reader && reader->read(65000, range) && std::equal(range.begin(), range.end(), content.begin() + 65000), "a range across chunks reads the same bytes");
    check(reader && !reader->read(content.size() - 10, std::span<uint8_t>(range.data(), 11)), "a range past the end is refused");
    {
        int fd = ::open(blob.c_str(), O_RDWR);
        uint8_t byte = 0;
        pread(fd, &byte, 1, 4096 + 70000);
        byte ^= 1;
        pwrite(fd, &byte, 1, 4096 + 70000);
        close(fd);
    }
    auto altered = BP::SealedStream::Reader::open(blob);
    check(altered && !altered->read(65536, std::span<uint8_t>(range.data(), 100)) && altered->read(0, std::span<uint8_t>(range.data(), 100)), "an altered chunk fails only its own range");
    auto foreign = root + "/plain-in-store";
    {
        std::ofstream out(foreign, std::ios::binary);
        out << "plain bytes in a sealed store";
    }
    check(!BP::SealedStream::Reader::open(foreign), "a file of no sealed kind in the store is refused, not read as content");
    std::vector<uint8_t> none;
    auto empty = root + "/empty-file";
    close(::open(empty.c_str(), O_CREAT | O_WRONLY, 0600));
    check(streamed(empty, good).empty() && good && BP::SealedStream::length(empty) == 0, "an empty file a page never wrote reads as empty");
    check(!BP::SealedStream::Reader::open(plain), "a file outside every sealed store is not the stream's");
    unlink(plain.c_str());
    return failures;
}

// A shrink stores the shorter length first and then zeroes the rest of its last sector, so a process killed
// between the two leaves the old bytes past the length. The file grown again within that sector, by a truncation or by
// a write past the end, must read zeros there. The kill is made by hand: the length cell (at 68 of the header,
// SPEC.md §4.7) written as the shrink writes it, and nothing else.
static int interruptedShrink(const std::string& root)
{
    int failures = 0;
    auto check = [&](bool ok, const char* what) {
        failures += !ok;
        std::printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    };
    for (bool byWrite : { false, true }) {
        auto path = root + (byWrite ? "/shrunk-then-written" : "/shrunk-then-grown");
        close(::open(path.c_str(), O_CREAT | O_WRONLY, 0600));
        auto key = BP::SealedOPFS::prepare(path);
        int fd = ::open(path.c_str(), O_RDWR);
        std::vector<uint8_t> old(3000, 0xa5);
        {
            BP::SealedOPFS::File file(fd, *key);
            file.write(old, 0);
            file.flush();
        }
        auto cell = BP::Seal::encryptOPFSLengthCell(*key, 1000);
        bool killed = cell && pwrite(fd, cell->data(), cell->size(), 68) == static_cast<ssize_t>(cell->size());
        std::vector<uint8_t> back(3000, 0xff);
        bool grown = false;
        size_t got = 0;
        {
            BP::SealedOPFS::File file(fd, *key);
            uint8_t one = 0x3c;
            grown = file.size() == 1000 && (byWrite ? file.write(std::span<const uint8_t>(&one, 1), 2500) == 1 : file.truncate(2600));
            auto read = file.read(back, 0);
            got = read ? *read : 0;
        }
        close(fd);
        bool zeros = got >= 2500 && std::all_of(back.begin() + 1000, back.begin() + 2500, [](uint8_t b) { return !b; });
        check(killed && grown && zeros && std::all_of(back.begin(), back.begin() + 1000, [](uint8_t b) { return b == 0xa5; }),
            byWrite ? "a shrink killed before its sector's tail was zeroed, then a write past the end in that sector: the gap reads zeros"
                    : "a shrink killed before its sector's tail was zeroed, then grown in that sector: the new bytes read zeros");
    }
    return failures;
}

int main(int argc, char** argv)
{
    if (argc < 2)
        return 2;
    std::string root = argv[1];
    uint64_t scale = argc > 2 ? std::stoull(argv[2]) : 1;
    BP::Seal::Bytes dataKey(32, 0x21), branch(16, 0);
    BP::Seal::StoreSession::start(root, dataKey, branch, 3, 1);
    auto path = root + "/opfs-file";
    close(::open(path.c_str(), O_CREAT | O_WRONLY, 0600));
    auto key = BP::SealedOPFS::prepare(path);
    if (!key) {
        std::printf("FAIL prepare\n");
        return 1;
    }
    std::mt19937 random(7);
    std::vector<uint8_t> model;
    int fd = ::open(path.c_str(), O_RDWR);
    int failures = 0;
    {
        BP::SealedOPFS::File file(fd, *key);
        for (int step = 0; step < (scale > 1 ? 300 : 3000); ++step) {
            int op = random() % 10;
            if (op < 5) {
                uint64_t at = random() % (70000 * scale);
                std::vector<uint8_t> data(random() % (9000 * scale) + 1);
                for (auto& b : data)
                    b = static_cast<uint8_t>(random());
                auto wrote = file.write(data, at);
                if (model.size() < at + data.size())
                    model.resize(at + data.size(), 0);
                std::copy(data.begin(), data.end(), model.begin() + static_cast<long>(at));
                failures += !wrote || *wrote != data.size();
            } else if (op < 8) {
                uint64_t at = random() % (80000 * scale);
                std::vector<uint8_t> out(random() % (9000 * scale) + 1);
                auto got = file.read(out, at);
                size_t expected = at >= model.size() ? 0 : std::min<size_t>(out.size(), model.size() - at);
                bool same = got && *got == expected && std::equal(out.begin(), out.begin() + static_cast<long>(expected), model.begin() + static_cast<long>(std::min<size_t>(at, model.size())));
                failures += !same;
            } else {
                uint64_t size = random() % (75000 * scale);
                failures += !file.truncate(size);
                model.resize(size, 0);
            }
            failures += file.size() != model.size();
        }
        file.flush();
    }
    close(fd);
    fd = ::open(path.c_str(), O_RDWR);
    BP::SealedOPFS::File again(fd, *BP::SealedOPFS::prepare(path));
    std::vector<uint8_t> all(model.size());
    auto got = again.read(all, 0);
    failures += !got || *got != model.size() || all != model;
    std::ifstream raw(path, std::ios::binary);
    char magic[5];
    raw.read(magic, 5);
    failures += std::string(magic, 5) != "BPOF1";
    failures += writableAndStream(root, path, model);
    failures += interruptedShrink(root);
    failures += sectorThroughput();
    std::printf("%d failures (length %zu)\n", failures, model.size());
    return failures ? 1 : 0;
}
