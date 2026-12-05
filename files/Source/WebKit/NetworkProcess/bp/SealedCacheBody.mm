// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#import "config.h"
#import "SealedCacheBody.h"

#import <WebCore/SealedFileSystem.h>
#import <bp/BPSealedABI.h>
#import <bp/Seal.h>
#import <dispatch/dispatch.h>
#import <sys/mman.h>
#import <wtf/FileSystem.h>
#import <wtf/text/CString.h>

// The anonymous pages are walked as a span of the length the core asked for.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-container"

namespace BP::SealedCacheBody {

using WebKit::NetworkCache::Data;

bool holds(const String& path)
{
    return SealedFileSystem::holds(path);
}

size_t bufferLimit(const String& recordsPath, size_t limit)
{
    return holds(recordsPath) ? std::min(limit, bodyLimit) : limit;
}

Data store(const Data& data, const String& path)
{
    if (data.size() > bodyLimit)
        return { };
    CString systemPath = FileSystem::fileSystemRepresentation(path);
    auto* writer = bp_sealed_file_writer_create(systemPath.data());
    if (!writer)
        return { };
    bool written = data.apply([&](std::span<const uint8_t> span) {
        return bp_sealed_file_writer_append(writer, span.data(), span.size());
    });
    written = written && bp_sealed_file_writer_finish(writer);
    bp_sealed_file_writer_close(writer);
    if (!written)
        return { };
    return data;
}

Data load(const String& path)
{
    std::span<uint8_t> pages;
    CString systemPath = FileSystem::fileSystemRepresentation(path);
    bool opened = bp_sealed_file_read_into(systemPath.data(), bodyLimit, [](void* context, size_t length) -> uint8_t* {
        if (!length)
            return nullptr;
        void* memory = mmap(nullptr, length, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
        if (memory == MAP_FAILED)
            return nullptr;
        *static_cast<std::span<uint8_t>*>(context) = { static_cast<uint8_t*>(memory), length };
        return static_cast<uint8_t*>(memory);
    }, &pages);
    if (!opened) {
        if (pages.data())
            munmap(pages.data(), pages.size());
        return { };
    }
    if (!pages.data())
        return Data::empty();
    mprotect(pages.data(), pages.size(), PROT_READ);
    return { adoptOSObject(dispatch_data_create(pages.data(), pages.size(), nullptr, DISPATCH_DATA_DESTRUCTOR_MUNMAP)), Data::Backing::Map };
}

bool storeRecord(const String& path, std::span<const uint8_t> record)
{
    return record.size() <= recordLimit && SealedFileSystem::write(path, record);
}

std::optional<Vector<uint8_t>> loadRecord(const String& path)
{
    return SealedFileSystem::read(path, recordLimit);
}

void countRead(const String& path, size_t bytes)
{
    CString name = FileSystem::pathFileName(path).utf8();
    bp_seal_count(name.data(), name.length(), bytes);
}

} // namespace BP::SealedCacheBody

#pragma clang diagnostic pop
