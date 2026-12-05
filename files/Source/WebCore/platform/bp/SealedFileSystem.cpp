// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "config.h"
#include "SealedFileSystem.h"

#include <bp/BPSealedABI.h>
#include <limits.h>
#include <os/log.h>
#include <sys/mman.h>
#include <unistd.h>
#include <wtf/CryptographicallyRandomNumber.h>
#include <wtf/StdLibExtras.h>
#include <wtf/text/CString.h>

// WTF defines this constructor but does not export it, and the layer may not touch WTF. This
// copy is the same as WTF's (posix/MappedFileDataPOSIX.cpp) and lives in WebCore's image only.
namespace WTF::FileSystemImpl {
MappedFileData::MappedFileData(MmapSpan<uint8_t>&& fileData)
    : m_fileData(WTF::move(fileData))
    , m_isValid(true)
{ }
}

namespace BP::SealedFileSystem {

// A path as C interfaces take it. CString's data() is const char* in the WTF of every recipe (27.3's UTF8CString
// types its own as char8_t, and older WTF has no legacyCStringPointer()), so the layer keeps C strings as CString.
static CString systemPath(const String& path)
{
    return FileSystem::fileSystemRepresentation(path);
}

bool coreAccepted()
{
    return BP_SEALED_ACCEPTED();
}

bool holds(const String& path)
{
    return bp_sealed_store_holds(systemPath(path).data());
}

bool write(const String& path, std::span<const uint8_t> content)
{
    return bp_sealed_file_write(systemPath(path).data(), content.data(), content.size());
}

bool writeMark(const String& path)
{
    if (!holds(path))
        return !!FileSystem::overwriteEntireFile(path, std::span<const uint8_t> { });
    return write(path, { });
}

std::optional<Vector<uint8_t>> read(const String& path, uint64_t limit)
{
    Vector<uint8_t> content;
    bool opened = bp_sealed_file_read_into(systemPath(path).data(), limit, [](void* context, size_t length) -> uint8_t* {
        auto& content = *static_cast<Vector<uint8_t>*>(context);
        content.grow(length);
        return content.mutableSpan().data();
    }, &content);
    if (!opened)
        return std::nullopt;
    return content;
}

std::optional<FileSystem::MappedFileData> readMapped(const String& path, uint64_t limit, Place place)
{
    WTF::MmapSpan<uint8_t> pages;
    auto* read = place == Place::Required ? bp_sealed_file_read_placed_into : bp_sealed_file_read_into;
    bool opened = read(systemPath(path).data(), limit, [](void* context, size_t length) -> uint8_t* {
        if (!length)
            return nullptr;
        auto& pages = *static_cast<WTF::MmapSpan<uint8_t>*>(context);
        pages = WTF::MmapSpan<uint8_t>::tryAlloc(length);
        return pages.mutableSpan().data();
    }, &pages);
    if (!opened)
        return std::nullopt;
    if (pages.span().empty())
        return FileSystem::MappedFileData::emptyFile();
    if (mprotect(pages.mutableSpan().data(), pages.span().size(), PROT_READ))
        return std::nullopt;
    return FileSystem::MappedFileData(WTF::move(pages));
}

std::optional<FileSystem::Salt> readOrMakeSalt(const String& path)
{
    if (!holds(path))
        return FileSystem::readOrMakeSalt(path);
    if (auto stored = read(path, sizeof(FileSystem::Salt)); stored && stored->size() == sizeof(FileSystem::Salt)) {
        FileSystem::Salt salt;
        std::ranges::copy(*stored, salt.begin());
        return salt;
    }
    FileSystem::deleteFile(path);
    FileSystem::Salt salt;
    cryptographicallyRandomValues(salt);
    FileSystem::makeAllDirectories(FileSystem::parentPath(path));
    if (!write(path, salt))
        return std::nullopt;
    return salt;
}

uint64_t logicalFileSize(const String& path, uint64_t physicalSize)
{
    return bp_sealed_logical_file_size(systemPath(path).data(), physicalSize);
}

std::optional<uint64_t> contentLength(const String& path)
{
    uint64_t length = 0;
    if (!bp_sealed_stream_content_length(systemPath(path).data(), &length))
        return std::nullopt;
    return length;
}

bool forEachPart(const String& path, const Function<bool(std::span<const uint8_t>)>& sink)
{
    return bp_sealed_stream_each_part(systemPath(path).data(), [](void* context, const uint8_t* part, size_t length) {
        return (*static_cast<const Function<bool(std::span<const uint8_t>)>*>(context))(unsafeMakeSpan(part, length));
    }, const_cast<Function<bool(std::span<const uint8_t>)>*>(&sink));
}

bool hasStore()
{
    return bp_sealed_process_has_store();
}

String writeStaged(const Function<bool(const Function<bool(std::span<const uint8_t>)>& append)>& write)
{
    char path[PATH_MAX];
    auto* writer = bp_sealed_staged_writer_create(path, sizeof path);
    if (!writer)
        return { };
    bool written = write([writer](std::span<const uint8_t> part) {
        return bp_sealed_file_writer_append(writer, part.data(), part.size());
    }) && bp_sealed_file_writer_finish(writer);
    bp_sealed_file_writer_close(writer);
    if (!written) {
        // A finish that renamed the file and then failed to sync its folder leaves it: it goes now.
        unlink(path);
        return { };
    }
    return String::fromUTF8(path);
}

bool keepBlobFiles(const String& directory, const Vector<String>& named)
{
    Vector<CString> names;
    names.reserveInitialCapacity(named.size());
    for (auto& name : named)
        names.append(name.utf8());
    Vector<const char*> pointers;
    pointers.reserveInitialCapacity(names.size());
    for (auto& name : names)
        pointers.append(name.data());
    return bp_sealed_blob_files_keep(systemPath(directory).data(), pointers.span().data(), pointers.size());
}

bool publishStaged(const String& staged, const String& to)
{
    return bp_sealed_staged_publish(systemPath(staged).data(), systemPath(to).data());
}

bool mayRemove(const String& path)
{
    if (path.isEmpty())
        return true;
    auto representation = systemPath(path);
    int answer = bp_sealed_store_removal(representation.data());
    if (answer == BP_SEALED_REMOVAL_REFUSED_FIRST) {
        WTFLogAlways("BrowserPilot: the sealed store refused WebKit's removal of %s after its last cut", representation.data());
        // An engine process's stderr goes nowhere, so the unified log is where a refusal can be seen (`log show`).
        WTF_ALLOW_UNSAFE_BUFFER_USAGE_BEGIN
        os_log_error(OS_LOG_DEFAULT, "BrowserPilot: the sealed store refused WebKit's removal of %{public}s after its last cut", representation.data());
        WTF_ALLOW_UNSAFE_BUFFER_USAGE_END
    }
    return answer == BP_SEALED_REMOVAL_ALLOWED;
}

} // namespace BP::SealedFileSystem
