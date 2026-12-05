// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * A file of a sealed store read as its plain content by position, whatever its kind: an immutable file (BPBL1: an
 * IndexedDB blob) through SealedFile's range reader, an OPFS file (BPOF1) through its sectors. This is what WebKit's
 * blob registry reads a file-backed Blob with (FileStream), so `Blob.slice`, `blob.stream()` and `getFile()` of an OPFS
 * file see the content and its length, never the bytes on disk.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include "SealSession.h"

#include <algorithm>
#include <memory>
#include <optional>
#include <span>
#include <string>

namespace BP::SealedStream {

class Reader {
public:
    // Null when no sealed store holds `path`, the file is absent, of another kind or store, or does not open. An empty
    // file a page has created but never written is an empty content: OPFS gives a new file its header only when it is
    // first opened for writing.
    static std::unique_ptr<Reader> open(const std::string& path);
    virtual ~Reader() = default;

    virtual uint64_t length() const = 0;
    // Bytes [offset, offset + out.size()) of the content; false when the range is beyond it or does not decrypt.
    virtual bool read(uint64_t offset, std::span<uint8_t> out) = 0;
};

// The content's length of a sealed store's file, or nothing when the path is not sealed or the file does not open.
std::optional<uint64_t> length(const std::string& path);

// A new immutable file at `to` holding the plain file `from`, streamed in parts of at most 1 MiB: how an IndexedDB blob
// written to a temporary file enters the store. Nothing is at `to` on failure.
bool sealCopy(const std::string& from, const std::string& to);

// Every byte of a sealed store's file at `from`, in parts of at most 1 MiB, to `sink`; false when a part does not
// read or `sink` refuses one.
template<typename Sink> bool forEachPart(const std::string& from, Sink&& sink);

constexpr size_t partBytes = 1024 * 1024;

} // namespace BP::SealedStream

#include <vector>

template<typename Sink> bool BP::SealedStream::forEachPart(const std::string& from, Sink&& sink)
{
    auto reader = Reader::open(from);
    if (!reader)
        return false;
    std::vector<uint8_t> part(static_cast<size_t>(std::min<uint64_t>(partBytes, reader->length())));
    for (uint64_t at = 0; at < reader->length();) {
        size_t take = static_cast<size_t>(std::min<uint64_t>(part.size(), reader->length() - at));
        auto chunk = std::span<uint8_t>(part).first(take);
        if (!reader->read(at, chunk) || !sink(std::span<const uint8_t>(chunk)))
            return false;
        at += take;
    }
    return true;
}
