// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The HTTP cache of a sealed store: bodies and records are BPBL1 files through SealedFile, never mapped
 * from disk. An opened body lives in anonymous pages the cache holds as a map, as it holds a plain body's file map, so
 * the page process gets it as shared memory without a copy. A sealed session keeps no body over 16 MiB in the cache:
 * such a response comes from the network every time, as on a Mac short of free space.
 */

#pragma once

#include "NetworkCacheData.h"
#include <optional>
#include <wtf/Vector.h>
#include <wtf/text/WTFString.h>

namespace BP::SealedCacheBody {

// The largest body a sealed session keeps: 256 chunks, read whole into the page's memory when it is used.
constexpr size_t bodyLimit = 16 * 1024 * 1024;
// A record holds the request's key, the response's headers and a small body inline.
constexpr size_t recordLimit = 1024 * 1024;

// True when a sealed store holds `path`: its body or record is stored and loaded here, not by the cache's own files.
bool holds(const String& path);
// The most bytes the cache may buffer for one response: `limit`, or less for a sealed cache.
size_t bufferLimit(const String& recordsPath, size_t limit);
// Writes the body sealed, as a stream of the data's own segments; the returned data is `data` itself. Null on failure
// and for a body over the limit.
WebKit::NetworkCache::Data store(const WebKit::NetworkCache::Data&, const String& path);
// The body, or null when the file is absent, cut, altered, of another store or over the limit.
WebKit::NetworkCache::Data load(const String& path);
// A record: written whole, read whole under its limit.
bool storeRecord(const String& path, std::span<const uint8_t>);
std::optional<Vector<uint8_t>> loadRecord(const String& path);
// A body the disk cache gave, sealed or not, counted by its file's name for the test that no plain body is read (bp_seal_count): a
// test build's seal records it, a release's records nothing.
void countRead(const String& path, size_t bytes);

} // namespace BP::SealedCacheBody
