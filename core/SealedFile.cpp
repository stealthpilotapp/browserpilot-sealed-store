// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "SealedFile.h"

#include "OpenNames.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <dirent.h>
#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

// Byte layouts are walked with spans and pointers checked against the format's fixed sizes.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-container"

namespace BP::SealedFile {

using namespace BP::Seal;

namespace {

bool writeAll(int fd, const uint8_t* data, size_t size)
{
    while (size) {
        ssize_t written = ::write(fd, data, size);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            return false;
        data += written;
        size -= static_cast<size_t>(written);
    }
    return true;
}

bool readAll(int fd, uint8_t* data, size_t size, off_t at)
{
    while (size) {
        ssize_t got = pread(fd, data, size, at);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            return false;
        data += got;
        size -= static_cast<size_t>(got);
        at += got;
    }
    return true;
}

bool syncDirectoryOf(const std::string& path)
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

} // namespace

bool isSealed(const std::string& path)
{
    // The person's downloads and the app's own open files lie in the profile's folder in the clear: reading one as the
    // store's would give a page an empty file where it asked for the person's.
    auto session = StoreSession::forPath(path);
    auto fromRoot = session ? session->pathFromRoot(path) : std::nullopt;
    return fromRoot && !openInStore(*fromRoot);
}

Writer::Writer(std::string path, std::string temporary, int fd, Bytes key, Bytes salt)
    : m_path(std::move(path))
    , m_temporary(std::move(temporary))
    , m_fd(fd)
    , m_key(std::move(key))
    , m_salt(std::move(salt))
{
    m_pending.reserve(chunkPlainBytes);
}

Writer::~Writer()
{
    if (m_fd >= 0) {
        close(m_fd);
        unlink(m_temporary.c_str());
    }
}

std::unique_ptr<Writer> Writer::create(const std::string& path, Place place)
{
    auto session = StoreSession::forPath(path);
    if (!session)
        return nullptr;
    auto fileHeader = session->newHeader(FileKind::Blob, StoreSession::random(saltBytes));
    if (fileHeader && place == Place::Final) {
        // A path that is no place leaves the cell zero: a consumer that requires one refuses the file.
        auto relative = session->pathFromRoot(path);
        if (auto cell = relative ? placeOf(*relative) : std::nullopt)
            fileHeader->place = std::move(*cell);
    }
    auto header = fileHeader ? buildHeader(session->key(StoreKind::HeaderMAC), *fileHeader) : std::nullopt;
    auto key = fileHeader ? fileKey(session->key(StoreKind::Blob), fileHeader->salt) : std::nullopt;
    if (!header || !key)
        return nullptr;
    auto temporary = path + ".bptmp-" + std::to_string(getpid());
    int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return nullptr;
    std::unique_ptr<Writer> writer(new Writer(path, temporary, fd, std::move(*key), std::move(fileHeader->salt)));
    if (!writeAll(fd, header->data(), header->size()))
        return nullptr;
    return writer;
}

bool Writer::flushChunk(bool last)
{
    // A chunk takes no nonce of its own: a writer opened before the lane was spent writes nothing after.
    if (StoreSession::laneSpent())
        return false;
    auto sealed = sealChunk(m_key, m_salt, m_chunk, last, m_pending);
    if (!sealed || !writeAll(m_fd, sealed->data(), sealed->size()))
        return false;
    ++m_chunk;
    m_pending.clear();
    return true;
}

bool Writer::append(std::span<const uint8_t> bytes)
{
    if (m_failed || m_fd < 0)
        return false;
    while (!bytes.empty()) {
        // A full chunk is sealed only once a byte after it arrives: until then it may be the flagged last one.
        if (m_pending.size() == chunkPlainBytes && !flushChunk(false)) {
            m_failed = true;
            return false;
        }
        size_t take = std::min(bytes.size(), chunkPlainBytes - m_pending.size());
        m_pending.insert(m_pending.end(), bytes.begin(), bytes.begin() + take);
        bytes = bytes.subspan(take);
    }
    return true;
}

bool Writer::finish()
{
    if (m_failed || m_fd < 0)
        return false;
    bool ok = flushChunk(true) && !fsync(m_fd) && !StoreSession::laneSpent();
    close(m_fd);
    m_fd = -1;
    if (!ok || ::rename(m_temporary.c_str(), m_path.c_str())) {
        unlink(m_temporary.c_str());
        return false;
    }
    return syncDirectoryOf(m_path);
}

bool write(const std::string& path, std::span<const uint8_t> content)
{
    auto writer = Writer::create(path);
    return writer && writer->append(content) && writer->finish();
}

Reader::Reader(int fd, Bytes key, Bytes salt, uint64_t fileSize, uint64_t length)
    : m_fd(fd)
    , m_key(std::move(key))
    , m_salt(std::move(salt))
    , m_fileSize(fileSize)
    , m_chunks((fileSize - headerBytes + chunkBytes - 1) / chunkBytes)
    , m_length(length)
{
}

Reader::~Reader()
{
    close(m_fd);
}

std::unique_ptr<Reader> Reader::open(const std::string& path, bool placeRequired)
{
    auto session = StoreSession::forPath(path);
    if (!session)
        return nullptr;
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return nullptr;
    struct stat info;
    Bytes header(headerBytes);
    if (fstat(fd, &info) || !readAll(fd, header.data(), header.size(), 0)) {
        close(fd);
        return nullptr;
    }
    auto fileSize = static_cast<uint64_t>(info.st_size);
    auto length = blobContentLength(fileSize);
    auto fileHeader = parseHeader(session->key(StoreKind::HeaderMAC), header);
    auto key = fileHeader ? fileKey(session->key(StoreKind::Blob), fileHeader->salt) : std::nullopt;
    auto relative = session->pathFromRoot(path);
    if (!length || !fileHeader || !key || fileHeader->kind != FileKind::Blob || !constantTimeEqual(fileHeader->branch, session->branch())
        || !placeAdmits(fileHeader->place, relative.value_or(std::string()), placeRequired)) {
        close(fd);
        return nullptr;
    }
    std::unique_ptr<Reader> reader(new Reader(fd, std::move(*key), std::move(fileHeader->salt), fileSize, *length));
    // The flagged last chunk, before any byte is given: a file cut at a chunk boundary ends on an unflagged one.
    uint64_t last = reader->m_chunks - 1;
    Bytes plain(static_cast<size_t>(*length - last * chunkPlainBytes));
    Bytes sealed;
    if (!reader->openChunkInto(last, plain, sealed))
        return nullptr;
    return reader;
}

bool Reader::openChunkInto(uint64_t chunk, std::span<uint8_t> plain, Bytes& sealed) const
{
    uint64_t at = headerBytes + chunk * chunkBytes;
    size_t size = static_cast<size_t>(std::min<uint64_t>(chunkBytes, m_fileSize - at));
    sealed.resize(size);
    // A chunk flagged last before the end, or a last chunk without the flag, fails its tag.
    return readAll(m_fd, sealed.data(), size, static_cast<off_t>(at)) && size - tagBytes == plain.size()
        && Seal::openChunkInto(m_key, m_salt, chunk, chunk + 1 == m_chunks, sealed, plain);
}

bool Reader::read(uint64_t offset, std::span<uint8_t> out) const
{
    if (offset > m_length || out.size() > m_length - offset)
        return false;
    if (out.empty())
        return true;
    uint64_t first = offset / chunkPlainBytes;
    uint64_t end = (offset + out.size() + chunkPlainBytes - 1) / chunkPlainBytes;
    // Chunks open independently, so a batch opens on every core; a batch holds at most `readerChunks` chunks, a
    // sealed buffer for each and a plain one for a chunk the range covers only in part.
    for (uint64_t batch = first; batch < end; batch += readerChunks / 2) {
        uint64_t count = std::min<uint64_t>(readerChunks / 2, end - batch);
        std::atomic<bool> good { true };
        auto* goodFlag = &good;
        const auto* reader = this;
        uint8_t* target = out.data();
        uint64_t outSize = out.size();
        dispatch_apply(static_cast<size_t>(count), DISPATCH_APPLY_AUTO, ^(size_t index) {
            if (!goodFlag->load(std::memory_order_relaxed))
                return;
            uint64_t chunk = batch + index;
            uint64_t start = chunk * chunkPlainBytes;
            uint64_t chunkLength = std::min<uint64_t>(chunkPlainBytes, reader->m_length - start);
            uint64_t from = std::max(offset, start);
            uint64_t to = std::min(offset + outSize, start + chunkLength);
            Bytes sealed;
            bool whole = from == start && to == start + chunkLength;
            bool opened;
            if (whole)
                opened = reader->openChunkInto(chunk, std::span<uint8_t>(target + (start - offset), static_cast<size_t>(chunkLength)), sealed);
            else {
                Bytes plain(static_cast<size_t>(chunkLength));
                opened = reader->openChunkInto(chunk, plain, sealed);
                if (opened)
                    std::copy(plain.begin() + (from - start), plain.begin() + (to - start), target + (from - offset));
            }
            if (!opened)
                goodFlag->store(false, std::memory_order_relaxed);
        });
        if (!good.load())
            return false;
    }
    return true;
}

namespace {

bool isStaged(const StoreSession& session, const std::string& path)
{
    auto relative = session.pathFromRoot(path);
    std::string prefix = std::string(stagingFolderName) + "/";
    return relative && relative->compare(0, prefix.size(), prefix) == 0 && relative->find('/', prefix.size()) != std::string::npos;
}

} // namespace

std::unique_ptr<Writer> createStaged(std::string& path)
{
    static std::atomic<uint64_t> counter;
    auto session = StoreSession::only();
    auto folder = session ? session->stagingFolder() : std::nullopt;
    if (!folder)
        return nullptr;
    path = *folder + "/" + std::to_string(++counter) + ".blob";
    return Writer::create(path, Writer::Place::Unknown);
}

bool publishStaged(const std::string& staged, const std::string& to)
{
    auto session = StoreSession::forPath(to);
    if (!session || StoreSession::forPath(staged) != session || !isStaged(*session, staged) || isStaged(*session, to) || !Reader::open(staged)
        || StoreSession::laneSpent())
        return false;
    if (::rename(staged.c_str(), to.c_str()))
        return false;
    if (syncDirectoryOf(to) && syncDirectoryOf(staged))
        return true;
    // Not durable under its name: the transaction fails, and no record will name it.
    unlink(to.c_str());
    return false;
}

bool keepOnlyNamedBlobs(const std::string& folder, const std::set<std::string>& named)
{
    if (!isSealed(folder))
        return false;
    DIR* listing = opendir(folder.c_str());
    if (!listing)
        return false;
    std::vector<std::string> unnamed;
    while (auto* entry = readdir(listing)) {
        std::string name = entry->d_name;
        auto digits = name.size() > 5 ? name.size() - 5 : 0;
        bool stored = digits && !name.compare(digits, 5, ".blob") && std::all_of(name.begin(), name.begin() + static_cast<ptrdiff_t>(digits), [](char c) { return c >= '0' && c <= '9'; });
        if (stored && !named.count(name))
            unnamed.push_back(std::move(name));
    }
    closedir(listing);
    bool removed = true;
    for (auto& name : unnamed)
        removed = (!unlink((folder + "/" + name).c_str()) || errno == ENOENT) && removed;
    return removed && (unnamed.empty() || syncDirectoryOf(folder + "/" + unnamed.front()));
}

bool readInto(const std::string& path, uint64_t limit, const std::function<std::span<uint8_t>(size_t length)>& allocate, bool placeRequired)
{
    auto reader = Reader::open(path, placeRequired);
    if (!reader || reader->length() > limit)
        return false;
    auto content = allocate(static_cast<size_t>(reader->length()));
    if (content.size() != reader->length())
        return false;
    if (reader->read(0, content))
        return true;
    std::fill(content.begin(), content.end(), 0);
    return false;
}

std::optional<Bytes> read(const std::string& path, uint64_t limit)
{
    Bytes content;
    if (!readInto(path, limit, [&](size_t length) {
            content.resize(length);
            return std::span<uint8_t>(content);
        }))
        return std::nullopt;
    return content;
}

} // namespace BP::SealedFile

#pragma clang diagnostic pop
