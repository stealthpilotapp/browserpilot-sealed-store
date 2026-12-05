// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * Files of the origin private file system in a sealed store (BPOF1): AES-256-XTS sectors of 4096 bytes
 * after the common header, the logical length in the header's length cell. The network process prepares a file and
 * hands the page process its descriptor with the key of that file only; the page process reads and writes the
 * sectors itself, with the same code. There is no authenticity or freshness: the guarantees are OPFS's own.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include "SealSession.h"

#include <memory>
#include <optional>
#include <span>
#include <string>

namespace BP::SealedOPFS {

// Network process: the key of the file at `path`, after giving a new (empty) file its header. Nothing when no sealed
// store holds the path, or the file's header is not this store's.
std::optional<Seal::Bytes> prepare(const std::string& path);
// The key of an OPFS file of the store that already has its header; nothing for any other file. Writes nothing.
std::optional<Seal::Bytes> keyOf(const std::string& path);

// Page process: the file behind `fd`, with the key `prepare` gave. Every call names its position; the descriptor's own
// offset is moved and must not be relied on.
class File {
public:
    File(int fd, Seal::ByteSpan key);

    std::optional<uint64_t> size();
    std::optional<size_t> read(std::span<uint8_t>, uint64_t at);
    std::optional<size_t> write(std::span<const uint8_t>, uint64_t at);
    bool truncate(uint64_t);
    bool flush();

private:
    // Runs of whole sectors: `plain` holds `first` onwards. A sector the file does not reach yet reads as zeros.
    bool readSectors(uint64_t first, std::span<uint8_t> plain);
    bool writeSectors(uint64_t first, Seal::ByteSpan plain);
    bool writeZeroSectors(uint64_t first, uint64_t end);
    bool zeroTail(uint64_t length);
    bool storeLength(uint64_t);

    int m_fd;
    Seal::Bytes m_key;
    std::unique_ptr<Seal::SectorCipher> m_cipher;
    std::optional<uint64_t> m_length;
};

// Network process: a writable stream on the OPFS file `target` (createWritable). The page's writes go to a new file of
// the store with a random name in the store's own folder for them, outside every OPFS folder, so a page listing its
// folder never sees it; it replaces `target` only when the stream closes, as WebKit's temporary file does. A stream
// dropped before `commit` leaves nothing behind.
class Writable {
public:
    static std::unique_ptr<Writable> create(const std::string& target, bool keepExistingData);
    ~Writable();
    Writable(const Writable&) = delete;
    Writable& operator=(const Writable&) = delete;

    // At `at`, or where the last call left the stream; the position then follows the bytes written.
    bool write(std::span<const uint8_t>, std::optional<uint64_t> at);
    bool seek(uint64_t);
    // A position past the new end moves to it.
    bool truncate(uint64_t);
    uint64_t position() const { return m_position; }
    std::optional<uint64_t> size() { return m_file->size(); }
    bool commit();

    // Where streams of the store whose root is `root` keep their files.
    static std::string folder(const std::string& root);

private:
    Writable(std::string target, std::string temporary, int fd, Seal::Bytes key);
    bool copyFrom(const std::string& target);

    std::string m_target;
    std::string m_temporary;
    int m_fd;
    std::unique_ptr<File> m_file;
    uint64_t m_position { 0 };
    bool m_committed { false };
};

} // namespace BP::SealedOPFS
