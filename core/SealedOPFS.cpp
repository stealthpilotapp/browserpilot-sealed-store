// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "SealedOPFS.h"

#include <algorithm>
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

namespace BP::SealedOPFS {

using namespace BP::Seal;

namespace {

constexpr off_t cellAt = 68;
constexpr size_t cellBytes = 16;

// The page's sandbox allows write and lseek but not pwrite (com.apple.WebProcess.sb lists the system calls).
bool writeAt(int fd, const uint8_t* data, size_t size, off_t at)
{
    if (lseek(fd, at, SEEK_SET) != at)
        return false;
    while (size) {
        ssize_t written = ::write(fd, data, size);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            return false;
        data += written;
        size -= static_cast<size_t>(written);
        at += written;
    }
    return true;
}

// The bytes read, fewer at the end of the file.
std::optional<size_t> readAt(int fd, uint8_t* data, size_t size, off_t at)
{
    size_t done = 0;
    while (done < size) {
        ssize_t got = pread(fd, data + done, size - done, at + static_cast<off_t>(done));
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
            return std::nullopt;
        if (!got)
            break;
        done += static_cast<size_t>(got);
    }
    return done;
}

uint64_t sectorsFor(uint64_t length)
{
    return (length + sectorBytes - 1) / sectorBytes;
}

off_t sectorOffset(uint64_t sector)
{
    return static_cast<off_t>(headerBytes + sector * sectorBytes);
}

std::optional<Bytes> keyFromHeader(int fd, const StoreSession& session)
{
    Bytes raw(headerBytes);
    auto got = readAt(fd, raw.data(), raw.size(), 0);
    auto fileHeader = got && *got == headerBytes ? parseHeader(session.key(StoreKind::HeaderMAC), raw) : std::nullopt;
    if (!fileHeader || fileHeader->kind != FileKind::OPFS || !constantTimeEqual(fileHeader->branch, session.branch()))
        return std::nullopt;
    return fileKey(session.key(StoreKind::OPFS), fileHeader->salt);
}

bool syncFolderOf(const std::string& path)
{
    auto slash = path.rfind('/');
    if (slash == std::string::npos)
        return false;
    int fd = ::open(path.substr(0, slash ? slash : 1).c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    bool synced = !fsync(fd);
    close(fd);
    return synced;
}

std::string hex(ByteSpan bytes)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (auto byte : bytes) {
        out.push_back(digits[byte >> 4]);
        out.push_back(digits[byte & 15]);
    }
    return out;
}

} // namespace

std::optional<Bytes> prepare(const std::string& path)
{
    auto session = StoreSession::forPath(path);
    if (!session)
        return std::nullopt;
    int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return std::nullopt;
    std::optional<Bytes> key;
    struct stat info;
    if (!fstat(fd, &info)) {
        if (!info.st_size) {
            auto salt = StoreSession::random(saltBytes);
            key = fileKey(session->key(StoreKind::OPFS), salt);
            auto cell = key ? encryptOPFSLengthCell(*key, 0) : std::nullopt;
            auto fileHeader = cell ? session->newHeader(FileKind::OPFS, salt, *cell) : std::nullopt;
            auto header = fileHeader ? buildHeader(session->key(StoreKind::HeaderMAC), *fileHeader) : std::nullopt;
            if (!header || !writeAt(fd, header->data(), header->size(), 0) || fsync(fd))
                key = std::nullopt;
        } else
            key = keyFromHeader(fd, *session);
    }
    close(fd);
    return key;
}

std::optional<Bytes> keyOf(const std::string& path)
{
    auto session = StoreSession::forPath(path);
    if (!session)
        return std::nullopt;
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return std::nullopt;
    auto key = keyFromHeader(fd, *session);
    close(fd);
    return key;
}

// Sectors go to the disk in runs of this many: a large read or write needs no buffer of its own size.
constexpr uint64_t runSectors = 256;

File::File(int fd, ByteSpan key)
    : m_fd(fd)
    , m_key(key.begin(), key.end())
    , m_cipher(SectorCipher::create(key))
{
}

std::optional<uint64_t> File::size()
{
    if (m_length)
        return m_length;
    struct stat info;
    uint8_t cell[cellBytes];
    auto got = readAt(m_fd, cell, cellBytes, cellAt);
    if (!m_cipher || fstat(m_fd, &info) || !got || *got != cellBytes || info.st_size < static_cast<off_t>(headerBytes))
        return std::nullopt;
    uint64_t sectors = sectorsFor(static_cast<uint64_t>(info.st_size) - headerBytes);
    m_length = decryptOPFSLengthCell(m_key, ByteSpan(cell, cellBytes), sectors);
    return m_length;
}

bool File::readSectors(uint64_t first, std::span<uint8_t> plain)
{
    Bytes raw(plain.size());
    auto got = readAt(m_fd, raw.data(), raw.size(), sectorOffset(first));
    if (!got)
        return false;
    size_t whole = *got - *got % sectorBytes;
    if (whole && !m_cipher->decrypt(first, ByteSpan(raw.data(), whole), plain.first(whole)))
        return false;
    std::fill(plain.begin() + static_cast<ptrdiff_t>(whole), plain.end(), 0);
    return true;
}

bool File::writeSectors(uint64_t first, ByteSpan plain)
{
    Bytes sealed(plain.size());
    return m_cipher->encrypt(first, plain, sealed) && writeAt(m_fd, sealed.data(), sealed.size(), sectorOffset(first));
}

bool File::writeZeroSectors(uint64_t first, uint64_t end)
{
    for (uint64_t sector = first; sector < end;) {
        uint64_t count = std::min(runSectors, end - sector);
        Bytes zeros(static_cast<size_t>(count * sectorBytes), 0);
        if (!writeSectors(sector, zeros))
            return false;
        sector += count;
    }
    return true;
}

// The bytes of the sector `length` ends in past `length`, as zeros. A shrink killed between its length cell and the
// zeroing of that sector leaves old bytes there, hidden by the length until the file grows again.
bool File::zeroTail(uint64_t length)
{
    if (!(length % sectorBytes))
        return true;
    Bytes plain(sectorBytes);
    uint64_t sector = length / sectorBytes;
    if (!readSectors(sector, plain))
        return false;
    std::fill(plain.begin() + static_cast<ptrdiff_t>(length % sectorBytes), plain.end(), 0);
    return writeSectors(sector, plain);
}

bool File::storeLength(uint64_t length)
{
    auto cell = encryptOPFSLengthCell(m_key, length);
    if (!cell || !writeAt(m_fd, cell->data(), cell->size(), cellAt))
        return false;
    m_length = length;
    return true;
}

std::optional<size_t> File::read(std::span<uint8_t> out, uint64_t at)
{
    auto length = size();
    if (!length)
        return std::nullopt;
    if (at >= *length || out.empty())
        return 0;
    size_t count = static_cast<size_t>(std::min<uint64_t>(out.size(), *length - at));
    Bytes plain;
    for (size_t done = 0; done < count;) {
        uint64_t position = at + done;
        uint64_t first = position / sectorBytes;
        size_t within = static_cast<size_t>(position % sectorBytes);
        uint64_t sectors = std::min<uint64_t>(runSectors, sectorsFor(within + (count - done)));
        plain.resize(static_cast<size_t>(sectors * sectorBytes));
        if (!readSectors(first, plain))
            return std::nullopt;
        size_t take = std::min(count - done, plain.size() - within);
        std::memcpy(out.data() + done, plain.data() + within, take);
        done += take;
    }
    return count;
}

// Sectors first, then the length cell: a crash between them leaves the old length over valid sectors.
std::optional<size_t> File::write(std::span<const uint8_t> in, uint64_t at)
{
    // Sectors take no nonce: a file opened before this process's lane was spent writes nothing after. The page's own
    // process holds no right and no lane; its handles close with the network process's session.
    if (StoreSession::laneSpent())
        return std::nullopt;
    auto length = size();
    if (!length)
        return std::nullopt;
    if (in.empty())
        return 0;
    uint64_t end = at + in.size();
    uint64_t existing = sectorsFor(*length);
    // A write that starts past the sector the content ends in leaves that sector unwritten: its tail is zeroed here.
    // A sector the write keeps part of has every byte past the content's end taken as zero below.
    if (at / sectorBytes > *length / sectorBytes && !zeroTail(*length))
        return std::nullopt;
    if (existing < at / sectorBytes && !writeZeroSectors(existing, at / sectorBytes))
        return std::nullopt;
    auto pastContent = [&](uint64_t sector, uint8_t* bytes) {
        if (*length < (sector + 1) * sectorBytes && *length > sector * sectorBytes)
            std::fill(bytes + (*length - sector * sectorBytes), bytes + sectorBytes, 0);
    };
    Bytes plain;
    for (size_t done = 0; done < in.size();) {
        uint64_t position = at + done;
        uint64_t first = position / sectorBytes;
        size_t within = static_cast<size_t>(position % sectorBytes);
        uint64_t sectors = std::min<uint64_t>(runSectors, sectorsFor(within + (in.size() - done)));
        size_t take = std::min(in.size() - done, static_cast<size_t>(sectors * sectorBytes) - within);
        plain.assign(static_cast<size_t>(sectors * sectorBytes), 0);
        // Only the run's first and last sectors can be partly kept from the file; the rest is overwritten whole.
        uint64_t last = first + sectors - 1;
        bool keepFirst = within && first < existing;
        bool keepLast = (within + take) % sectorBytes && last < existing && (last != first || !keepFirst);
        if (keepFirst && !readSectors(first, std::span<uint8_t>(plain.data(), sectorBytes)))
            return std::nullopt;
        if (keepLast && !readSectors(last, std::span<uint8_t>(plain.data() + (sectors - 1) * sectorBytes, sectorBytes)))
            return std::nullopt;
        if (keepFirst)
            pastContent(first, plain.data());
        if (keepLast)
            pastContent(last, plain.data() + (sectors - 1) * sectorBytes);
        std::memcpy(plain.data() + within, in.data() + done, take);
        if (!writeSectors(first, plain))
            return std::nullopt;
        done += take;
    }
    if (end > *length && !storeLength(end))
        return std::nullopt;
    return in.size();
}

// Shrinking: the cell first, then the cut. Growing: zeros from the old end first, then the cell.
bool File::truncate(uint64_t newLength)
{
    if (StoreSession::laneSpent())
        return false;
    auto length = size();
    if (!length)
        return false;
    if (newLength == *length)
        return true;
    if (newLength < *length) {
        if (!storeLength(newLength))
            return false;
        if (!zeroTail(newLength))
            return false;
        return !ftruncate(m_fd, sectorOffset(sectorsFor(newLength)));
    }
    return zeroTail(*length) && writeZeroSectors(sectorsFor(*length), sectorsFor(newLength)) && storeLength(newLength);
}

bool File::flush()
{
    return !fsync(m_fd);
}

std::string Writable::folder(const std::string& root)
{
    return root + "/.bp-writable";
}

Writable::Writable(std::string target, std::string temporary, int fd, Bytes key)
    : m_target(std::move(target))
    , m_temporary(std::move(temporary))
    , m_fd(fd)
    , m_file(std::make_unique<File>(fd, key))
{
}

Writable::~Writable()
{
    close(m_fd);
    if (!m_committed)
        unlink(m_temporary.c_str());
}

std::unique_ptr<Writable> Writable::create(const std::string& target, bool keepExistingData)
{
    auto session = StoreSession::forPath(target);
    if (!session)
        return nullptr;
    auto folder = Writable::folder(session->root());
    if (mkdir(folder.c_str(), 0700) && errno != EEXIST)
        return nullptr;
    auto temporary = folder + "/" + hex(StoreSession::random(16));
    int fd = ::open(temporary.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        return nullptr;
    auto key = prepare(temporary);
    if (!key) {
        close(fd);
        unlink(temporary.c_str());
        return nullptr;
    }
    std::unique_ptr<Writable> writable(new Writable(target, std::move(temporary), fd, std::move(*key)));
    if (!writable->m_file->size())
        return nullptr;
    if (keepExistingData && !writable->copyFrom(target))
        return nullptr;
    return writable;
}

// The target is an OPFS file of the store, or an empty file a page created and never opened for writing.
bool Writable::copyFrom(const std::string& target)
{
    struct stat info;
    if (stat(target.c_str(), &info))
        return false;
    if (!info.st_size)
        return true;
    auto key = keyOf(target);
    int fd = key ? ::open(target.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW) : -1;
    if (fd < 0)
        return false;
    File source(fd, *key);
    auto length = source.size();
    Bytes part(runSectors * sectorBytes);
    bool good = !!length;
    for (uint64_t at = 0; good && at < *length;) {
        size_t take = static_cast<size_t>(std::min<uint64_t>(part.size(), *length - at));
        auto got = source.read(std::span<uint8_t>(part.data(), take), at);
        good = got && *got == take && write(std::span<const uint8_t>(part.data(), take), at);
        at += take;
    }
    close(fd);
    m_position = 0;
    return good;
}

bool Writable::write(std::span<const uint8_t> bytes, std::optional<uint64_t> at)
{
    uint64_t position = at.value_or(m_position);
    auto written = m_file->write(bytes, position);
    if (!written || *written != bytes.size())
        return false;
    m_position = position + bytes.size();
    return true;
}

bool Writable::seek(uint64_t position)
{
    m_position = position;
    return true;
}

bool Writable::truncate(uint64_t length)
{
    if (!m_file->truncate(length))
        return false;
    m_position = std::min(m_position, length);
    return true;
}

bool Writable::commit()
{
    if (StoreSession::laneSpent() || !m_file->flush() || ::rename(m_temporary.c_str(), m_target.c_str()))
        return false;
    m_committed = true;
    return syncFolderOf(m_target);
}

} // namespace BP::SealedOPFS

#pragma clang diagnostic pop
