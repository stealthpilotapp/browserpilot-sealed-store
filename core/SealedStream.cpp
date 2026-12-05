// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "SealedStream.h"

#include "SealedFile.h"
#include "SealedOPFS.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

// Byte layouts are walked with spans and pointers checked against the format's fixed sizes.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-container"

namespace BP::SealedStream {

using namespace BP::Seal;

namespace {

class EmptyReader final : public Reader {
public:
    uint64_t length() const final { return 0; }
    bool read(uint64_t offset, std::span<uint8_t> out) final { return !offset && out.empty(); }
};

class BlobReader final : public Reader {
public:
    explicit BlobReader(std::unique_ptr<SealedFile::Reader> reader)
        : m_reader(std::move(reader))
    {
    }
    uint64_t length() const final { return m_reader->length(); }
    bool read(uint64_t offset, std::span<uint8_t> out) final { return m_reader->read(offset, out); }

private:
    std::unique_ptr<SealedFile::Reader> m_reader;
};

class OPFSReader final : public Reader {
public:
    OPFSReader(int fd, Bytes key, uint64_t length)
        : m_fd(fd)
        , m_file(fd, key)
        , m_length(length)
    {
    }
    ~OPFSReader() { close(m_fd); }
    uint64_t length() const final { return m_length; }
    bool read(uint64_t offset, std::span<uint8_t> out) final
    {
        if (offset > m_length || out.size() > m_length - offset)
            return false;
        auto got = m_file.read(out, offset);
        return got && *got == out.size();
    }

private:
    int m_fd;
    SealedOPFS::File m_file;
    uint64_t m_length;
};

std::optional<FileKind> kindOf(int fd)
{
    uint8_t magic[8] = { };
    if (pread(fd, magic, sizeof(magic), 0) != static_cast<ssize_t>(sizeof(magic)))
        return std::nullopt;
    static const uint8_t blob[8] = { 'B', 'P', 'B', 'L', '1', 0, 0, 0 };
    static const uint8_t opfs[8] = { 'B', 'P', 'O', 'F', '1', 0, 0, 0 };
    if (!std::memcmp(magic, blob, sizeof(magic)))
        return FileKind::Blob;
    if (!std::memcmp(magic, opfs, sizeof(magic)))
        return FileKind::OPFS;
    return std::nullopt;
}

} // namespace

std::unique_ptr<Reader> Reader::open(const std::string& path)
{
    if (!StoreSession::forPath(path))
        return nullptr;
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return nullptr;
    struct stat info;
    if (fstat(fd, &info)) {
        close(fd);
        return nullptr;
    }
    if (!info.st_size) {
        close(fd);
        return std::make_unique<EmptyReader>();
    }
    auto kind = kindOf(fd);
    if (kind == FileKind::Blob) {
        close(fd);
        auto reader = SealedFile::Reader::open(path);
        return reader ? std::make_unique<BlobReader>(std::move(reader)) : nullptr;
    }
    if (kind == FileKind::OPFS) {
        if (auto key = SealedOPFS::keyOf(path)) {
            SealedOPFS::File file(fd, *key);
            if (auto length = file.size())
                return std::make_unique<OPFSReader>(fd, std::move(*key), *length);
        }
    }
    close(fd);
    return nullptr;
}

std::optional<uint64_t> length(const std::string& path)
{
    auto reader = Reader::open(path);
    if (!reader)
        return std::nullopt;
    return reader->length();
}

bool sealCopy(const std::string& from, const std::string& to)
{
    int fd = ::open(from.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    auto writer = SealedFile::Writer::create(to);
    bool good = !!writer;
    Bytes part(partBytes);
    while (good) {
        ssize_t got = ::read(fd, part.data(), part.size());
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            good = !got;
            break;
        }
        good = writer->append(std::span<const uint8_t>(part.data(), static_cast<size_t>(got)));
    }
    close(fd);
    return good && writer->finish();
}

} // namespace BP::SealedStream

#pragma clang diagnostic pop
