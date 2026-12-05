// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "config.h"
#include "OPFSFile.h"

#include "platform/bp/SealedFileSystem.h"
#include <bp/BPSealedABI.h>
#include <wtf/TZoneMallocInlines.h>

namespace BP {

WTF_MAKE_TZONE_ALLOCATED_IMPL(OPFSFile);

OPFSFile::OPFSFile(FileSystem::FileHandle&& file, Vector<uint8_t>&& sealedKey)
    : m_file(WTF::move(file))
    , m_sealedFile(!sealedKey.isEmpty())
{
    // A file of a sealed store that does not open sealed is never read or written as a plain one.
    if (m_sealedFile && m_file && SealedFileSystem::coreAccepted())
        m_sealed = bp_sealed_opfs_file_open(m_file.platformHandle(), sealedKey.span().data(), sealedKey.size());
}

OPFSFile::~OPFSFile()
{
    bp_sealed_opfs_file_close(m_sealed);
}

std::optional<uint64_t> OPFSFile::write(std::span<const uint8_t> data)
{
    if (!m_sealed)
        return m_sealedFile ? std::nullopt : m_file.write(data);
    size_t written = 0;
    if (!bp_sealed_opfs_file_write(m_sealed, data.data(), data.size(), m_position, &written))
        return std::nullopt;
    m_position += written;
    return written;
}

std::optional<uint64_t> OPFSFile::read(std::span<uint8_t> data)
{
    if (!m_sealed)
        return m_sealedFile ? std::nullopt : m_file.read(data);
    size_t got = 0;
    if (!bp_sealed_opfs_file_read(m_sealed, data.data(), data.size(), m_position, &got))
        return std::nullopt;
    m_position += got;
    return got;
}

bool OPFSFile::truncate(int64_t size)
{
    if (!m_sealed)
        return !m_sealedFile && m_file.truncate(size);
    return size >= 0 && bp_sealed_opfs_file_truncate(m_sealed, static_cast<uint64_t>(size));
}

std::optional<uint64_t> OPFSFile::size()
{
    if (!m_sealed)
        return m_sealedFile ? std::nullopt : m_file.size();
    uint64_t length = 0;
    if (!bp_sealed_opfs_file_size(m_sealed, &length))
        return std::nullopt;
    return length;
}

std::optional<uint64_t> OPFSFile::seek(int64_t offset, FileSystem::FileSeekOrigin origin)
{
    if (!m_sealed)
        return m_sealedFile ? std::nullopt : m_file.seek(offset, origin);
    int64_t base = 0;
    if (origin == FileSystem::FileSeekOrigin::Current)
        base = static_cast<int64_t>(m_position);
    else if (origin == FileSystem::FileSeekOrigin::End) {
        auto length = size();
        if (!length)
            return std::nullopt;
        base = static_cast<int64_t>(*length);
    }
    if (base + offset < 0)
        return std::nullopt;
    m_position = static_cast<uint64_t>(base + offset);
    return m_position;
}

bool OPFSFile::flush()
{
    if (!m_sealed)
        return !m_sealedFile && m_file.flush();
    return bp_sealed_opfs_file_flush(m_sealed);
}

} // namespace BP
