// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * Immutable files of a sealed store (BPBL1): HTTP cache bodies and records, salts, origin files and the
 * rest of what WebKit writes as a whole file. A file is written once, as a stream from start to end, under a temporary
 * name and renamed; it is never mapped from disk. Every chunk opens on its own, so a reader decrypts only the chunks a
 * range covers, straight into its caller's memory, and holds at most 16 chunks of its own. A whole file is read only
 * into memory its consumer would hold anyway, and only under a size limit the call names.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include "SealSession.h"

#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <set>
#include <string>

namespace BP::SealedFile {

// The most chunks a reader decrypts at once, and so the most chunk buffers it holds: 1 MiB.
constexpr size_t readerChunks = 16;

// True when a sealed store holds `path`: the file must be written and read through this, never mapped.
bool isSealed(const std::string& path);

// A new immutable file at `path`, written as a stream: it takes bytes in parts and keeps at most one chunk back, the
// one it cannot flag before it knows whether more follows. Nothing is at `path` until `finish`; a writer dropped
// unfinished leaves nothing behind.
class Writer {
public:
    // Whether the file's header names its place. A file written under its final name does; only one whose
    // final name is given after it is written (an IndexedDB blob, staged) does not.
    enum class Place : bool { Final, Unknown };
    static std::unique_ptr<Writer> create(const std::string& path, Place = Place::Final);
    ~Writer();
    Writer(const Writer&) = delete;
    Writer& operator=(const Writer&) = delete;

    bool append(std::span<const uint8_t>);
    // Seals the last chunk with its flag, syncs the file, renames it over `path` and syncs the folder.
    bool finish();

private:
    Writer(std::string path, std::string temporary, int fd, Seal::Bytes key, Seal::Bytes salt);
    bool flushChunk(bool last);

    std::string m_path;
    std::string m_temporary;
    int m_fd;
    Seal::Bytes m_key;
    Seal::Bytes m_salt;
    Seal::Bytes m_pending;
    uint64_t m_chunk { 0 };
    bool m_failed { false };
};

// Writes `content` as a new immutable file at `path`, replacing what was there. False on any failure, and then
// nothing is left at `path` or at the temporary name.
bool write(const std::string& path, std::span<const uint8_t> content);

// An opened immutable file. Opening checks the header and decrypts the last chunk with its flag, so the length is
// attested before any byte is given: a file cut at a chunk boundary does not open.
class Reader {
public:
    // `placeRequired`: the file opens only where its header says it lies, as a service-worker script must;
    // a zero place cell or another place is refused as a wrong tag is.
    static std::unique_ptr<Reader> open(const std::string& path, bool placeRequired = false);
    ~Reader();
    Reader(const Reader&) = delete;
    Reader& operator=(const Reader&) = delete;

    uint64_t length() const { return m_length; }
    // Bytes [offset, offset + out.size()) of the content into `out`. False when the range is beyond the content or a
    // chunk it covers does not hold: only this range fails, and what `out` holds then is not to be used.
    bool read(uint64_t offset, std::span<uint8_t> out) const;

private:
    Reader(int fd, Seal::Bytes key, Seal::Bytes salt, uint64_t fileSize, uint64_t length);
    bool openChunkInto(uint64_t chunk, std::span<uint8_t> plain, Seal::Bytes& sealed) const;

    int m_fd;
    Seal::Bytes m_key;
    Seal::Bytes m_salt;
    uint64_t m_fileSize;
    uint64_t m_chunks;
    uint64_t m_length;
};

// IndexedDB blobs: written before WebKit names them, so with no place, into this process's staging folder
// in its one store, and given their stored names before the records that name them commit.
// A writer of a new staged file, and in `path` where it lies once finished. Nothing when the process has no store or
// more than one, or its staging folder cannot be made.
std::unique_ptr<Writer> createStaged(std::string& path);
// Gives the staged file `staged` the name `to` in the same store, durably: it must open as an immutable file of that
// store, it is renamed over `to`, and both folders are synced. False on any failure, and then `to` is not this file.
bool publishStaged(const std::string& staged, const std::string& to);
// Removes every stored IndexedDB blob (a name of digits and ".blob") in a database's `folder` of a store that `named`
// does not hold: the bodies a crash or a failed commit left after publishStaged, which no record names. Every other
// file stays. False when no store holds the folder, it does not list, or a file does not go.
bool keepOnlyNamedBlobs(const std::string& folder, const std::set<std::string>& named);

// The whole content into memory `allocate` returns for its length, for a consumer that holds the content whole anyway
// (an HTTP cache body the page gets as shared memory). A file longer than `limit` is refused unread. False as `open`
// or `read` refuse; the memory then holds no partial plaintext the caller must trust.
bool readInto(const std::string& path, uint64_t limit, const std::function<std::span<uint8_t>(size_t length)>& allocate, bool placeRequired = false);
// The same into a new buffer: for small files (records, salts, origin files) under their limit.
std::optional<Seal::Bytes> read(const std::string& path, uint64_t limit);

} // namespace BP::SealedFile
