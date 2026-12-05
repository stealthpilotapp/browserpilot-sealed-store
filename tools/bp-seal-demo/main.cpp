// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// What the store does to a file, in two commands.
//
// bp-seal-demo seal <folder> <file> <key> seal a copy of a file into a store
// bp-seal-demo open <folder> <file> <key> read it back; a wrong key is refused
//
// The key is 64 hex characters, the store's data key. In the app that key is not a command-line argument: it is born
// inside the app from the server's half and the person's half and exists only while a profile is open. This program
// takes it directly so the format can be read without any of that.

#include "SealSession.h"
#include "SealedFile.h"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;

Bytes readFile(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

bool writeFile(const std::string& path, const uint8_t* data, size_t size)
{
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
    return out.good();
}

bool parseKey(const char* hex, Bytes& key)
{
    if (std::strlen(hex) != 64) return false;
    key.resize(32);
    for (size_t i = 0; i < 32; ++i) {
        unsigned value = 0;
        if (std::sscanf(hex + i * 2, "%2x", &value) != 1) return false;
        key[i] = static_cast<uint8_t>(value);
    }
    return true;
}

void hex(const uint8_t* data, size_t size)
{
    for (size_t i = 0; i < size; ++i) std::printf("%02x", data[i]);
    std::printf("\n");
}

// A session is one open store in one process: its root, its key, its branch and its session number. The branch names
// the generation the data belongs to; the demo keeps one.
std::shared_ptr<const BP::Seal::StoreSession> open(const std::string& folder, const Bytes& key)
{
    static const Bytes branch(16, 0);
    return BP::Seal::StoreSession::start(folder, key, branch, 7, 1);
}

int seal(const std::string& folder, const std::string& file, const Bytes& key)
{
    std::error_code created;
    std::filesystem::create_directories(folder, created);
    Bytes content = readFile(file);
    if (content.empty()) {
        std::fprintf(stderr, "cannot read %s\n", file.c_str());
        return 2;
    }
    auto session = open(folder, key);
    if (!session) {
        std::fprintf(stderr, "the store did not start: %s\n", folder.c_str());
        return 2;
    }
    std::string path = folder + "/" + file.substr(file.find_last_of('/') + 1) + ".sealed";
    if (!BP::SealedFile::write(path, content)) {
        std::fprintf(stderr, "the file was not sealed\n");
        return 2;
    }
    Bytes stored = readFile(path);
    std::printf("plain     %zu bytes\n", content.size());
    std::printf("sealed    %zu bytes in %s\n", stored.size(), path.c_str());
    std::printf("header    ");
    hex(stored.data(), std::min<size_t>(stored.size(), 32));
    std::printf("open      the same bytes read back: %s\n", BP::SealedFile::read(path, 1 << 20) == content ? "yes" : "no");
    return 0;
}

int read(const std::string& folder, const std::string& file, const Bytes& key)
{
    auto session = open(folder, key);
    if (!session) {
        std::printf("refused   the store did not start on this key\n");
        return 1;
    }
    auto content = BP::SealedFile::read(file, 1 << 20);
    if (!content) {
        std::printf("refused   the file does not open on this key\n");
        return 1;
    }
    std::printf("opened    %zu bytes\n", content->size());
    std::printf("first     ");
    hex(content->data(), std::min<size_t>(content->size(), 32));
    return 0;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 5 || (std::strcmp(argv[1], "seal") && std::strcmp(argv[1], "open"))) {
        std::fprintf(stderr, "usage: bp-seal-demo seal|open <folder> <file> <64 hex characters>\n");
        return 2;
    }
    Bytes key;
    if (!parseKey(argv[4], key)) {
        std::fprintf(stderr, "the key is 64 hex characters\n");
        return 2;
    }
    return argv[1][0] == 's' ? seal(argv[2], argv[3], key) : read(argv[2], argv[3], key);
}
