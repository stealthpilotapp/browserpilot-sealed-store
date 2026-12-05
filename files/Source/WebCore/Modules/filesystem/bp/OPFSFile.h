// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The file behind a synchronous access handle: a plain FileHandle, or, with the key of a sealed store's file, that
 * file's sectors decrypted and encrypted in the page process by the layer's core. The calls are those of
 * FileHandle, so the access handle uses either the same way; it holds this by pointer, so its own header names no
 * header of the layer.
 */

#pragma once

#include <wtf/FileHandle.h>
#include <wtf/Noncopyable.h>
#include <wtf/TZoneMalloc.h>
#include <wtf/Vector.h>

struct bp_sealed_opfs_file;

namespace BP {

class OPFSFile {
    WTF_MAKE_TZONE_ALLOCATED(OPFSFile);
    WTF_MAKE_NONCOPYABLE(OPFSFile);
public:
    OPFSFile(FileSystem::FileHandle&&, Vector<uint8_t>&& sealedKey);
    ~OPFSFile();

    explicit operator bool() const { return !!m_file; }
    std::optional<uint64_t> write(std::span<const uint8_t>);
    std::optional<uint64_t> read(std::span<uint8_t>);
    bool truncate(int64_t);
    std::optional<uint64_t> size();
    std::optional<uint64_t> seek(int64_t, FileSystem::FileSeekOrigin);
    bool flush();

private:
    FileSystem::FileHandle m_file;
    bool m_sealedFile { false };
    struct bp_sealed_opfs_file* m_sealed { nullptr };
    uint64_t m_position { 0 };
};

} // namespace BP
