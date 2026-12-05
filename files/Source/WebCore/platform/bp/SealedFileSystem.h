// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The sealed layer's files on WebKit's own types, for the places that read and write a file
 * of a sealed store through FileSystem: Cache API records and lists, service-worker scripts, salts, origin files, marks,
 * device-id salts, blobs.
 * A file read whole for a consumer that hands it to another process is put in new anonymous pages held as a file map,
 * so it travels as a VM share without a copy, as the map of a plain file does. WebKit's network process calls it too,
 * so it is WebCore's export; it calls the layer's core only through <bp/BPSealedABI.h>.
 */

#pragma once

#include <optional>
#include <span>
#include <wtf/FileSystem.h>
#include <wtf/Function.h>
#include <wtf/MappedFileData.h>
#include <wtf/Vector.h>
#include <wtf/text/WTFString.h>

namespace BP::SealedFileSystem {

// Whether the core takes this image's adapters, compiled against their own BP_SEALED_ABI (bp_sealed_abi_accept): asked
// before a store starts and before a page process opens a sealed file.
WEBCORE_EXPORT bool coreAccepted();
// True when a sealed store holds `path`: its file is written and read here, never by FileSystem.
WEBCORE_EXPORT bool holds(const String& path);
// A new immutable file at `path`, replacing what was there; false on any failure, and nothing is left then.
WEBCORE_EXPORT bool write(const String& path, std::span<const uint8_t>);
// FileSystem::overwriteEntireFile with no content, for a mark whose being there and time are all it says (an origin's
// `persisted`, the storage's last time-based eviction): in a sealed store an immutable file, as every file there, so the
// folder shows no mark in the clear. False on any failure.
WEBCORE_EXPORT bool writeMark(const String& path);
// The content, or nothing when the file is absent, cut, altered, of another store or longer than `limit`.
WEBCORE_EXPORT std::optional<Vector<uint8_t>> read(const String& path, uint64_t limit);
// Whether a consumer requires a file to open only where its header says it lies: a service-worker script.
enum class Place : bool { Any, Required };
// The same in new anonymous pages, read-only once filled.
WEBCORE_EXPORT std::optional<FileSystem::MappedFileData> readMapped(const String& path, uint64_t limit, Place = Place::Any);
// FileSystem::readOrMakeSalt, but a sealed store's salt is an immutable file of the store: the names WebKit hashes with
// it say nothing without it, and a plain salt would let them be checked against a list of sites.
WEBCORE_EXPORT std::optional<FileSystem::Salt> readOrMakeSalt(const String& path);
// The size WebKit counts for a file of `physicalSize` bytes on disk: a sealed store's file counts its content.
WEBCORE_EXPORT uint64_t logicalFileSize(const String& path, uint64_t physicalSize);
// The length of a sealed store's file's content (an immutable file or an OPFS file); nothing when it does not open.
WEBCORE_EXPORT std::optional<uint64_t> contentLength(const String& path);
// Every byte of a sealed store's file in parts of at most 1 MiB; a sink that returns false stops the walk.
WEBCORE_EXPORT bool forEachPart(const String& path, const Function<bool(std::span<const uint8_t>)>& sink);
// IndexedDB blobs of a sealed store. Whether this process has started a sealed store: then
// a blob is staged in it and never written to a plain file.
WEBCORE_EXPORT bool hasStore();
// A new blob staged in the process's store, its parts given by `write` through the `append` it is handed: the staged
// path, or a null String on any failure, and then nothing of it is left.
WEBCORE_EXPORT String writeStaged(const Function<bool(const Function<bool(std::span<const uint8_t>)>& append)>& write);
// The staged blob `staged` under its stored name `to` in the same store, durably; false on any failure.
WEBCORE_EXPORT bool publishStaged(const String& staged, const String& to);
// Removes every stored blob (digits and ".blob") of a database's `directory` in a sealed store that `named` does not
// hold, the names its BlobFiles table gives; every other file stays. False when the store does not hold the folder or a
// file does not go.
WEBCORE_EXPORT bool keepBlobFiles(const String& directory, const Vector<String>& named);
// Whether WebKit may remove, rename away or truncate the file or folder at `path` on its own (ITP, eviction, cleanup):
// false once a sealed store holds it and this process's lane is spent, after its last cut or its write right's end,
// since the store's last passport names what is there (bp_sealed_store_removal). Each refused path is logged once.
WEBCORE_EXPORT bool mayRemove(const String& path);

} // namespace BP::SealedFileSystem
