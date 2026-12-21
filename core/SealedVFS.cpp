// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "SealedVFS.h"

#include "SealSession.h"
#include "StoreCut.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

// Byte layouts are walked with spans and pointers checked against the format's fixed sizes.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-container"

namespace BP::SealedVFS {

using namespace BP::Seal;


namespace {

constexpr int64_t header = static_cast<int64_t>(headerBytes);
constexpr int64_t page = static_cast<int64_t>(pageBytes);
constexpr int64_t walHeaderSize = 32;
constexpr int64_t frameHeaderSize = 24;
constexpr int64_t frameSize = frameHeaderSize + page;
constexpr size_t entriesPerBlock = tagBlockBytes / 32;
// The page that holds SQLite's lock bytes (PENDING_BYTE, 1 GiB into the file), as an index from 0: SQLite never writes
// or reads it, so in a database past 1 GiB it stays a hole of zeros with no tag.
constexpr uint64_t lockBytePageIndex = (uint64_t { 0x40000000 } / page);
constexpr uint8_t mainPlace = 0;
constexpr uint8_t walPlace = 1;

struct AtomicCounters {
    std::atomic<uint64_t> mainOpens { 0 };
    std::atomic<uint64_t> walOpens { 0 };
    std::atomic<uint64_t> rollbackJournalRefusals { 0 };
    std::atomic<uint64_t> memoryFiles { 0 };
    std::atomic<uint64_t> otherOpens { 0 };
    std::atomic<uint64_t> pageWrites { 0 };
    std::atomic<uint64_t> walHeaderWrites { 0 };
    std::atomic<uint64_t> walFrameHeaderWrites { 0 };
    std::atomic<uint64_t> walPageWrites { 0 };
    std::atomic<uint64_t> walFrameWrites { 0 };
    std::atomic<uint64_t> otherWrites { 0 };
    std::atomic<uint64_t> subPageReads { 0 };
    std::atomic<uint64_t> otherReads { 0 };
    std::atomic<uint64_t> authenticationFailures { 0 };
    std::atomic<uint64_t> reservedNotZero { 0 };
    std::atomic<uint64_t> pageSizeMismatches { 0 };
    std::atomic<uint64_t> concurrentConnections { 0 };
};

AtomicCounters& tally()
{
    static AtomicCounters counters;
    return counters;
}

bool writeAll(int fd, const uint8_t* data, size_t size, off_t at)
{
    while (size) {
        ssize_t written = pwrite(fd, data, size, at);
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
    auto directory = slash == std::string::npos ? std::string(".") : path.substr(0, slash ? slash : 1);
    int fd = ::open(directory.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    bool synced = !fsync(fd);
    close(fd);
    return synced;
}

uint32_t readU32(const uint8_t* bytes)
{
    return static_cast<uint32_t>(bytes[0]) << 24 | static_cast<uint32_t>(bytes[1]) << 16 | static_cast<uint32_t>(bytes[2]) << 8 | bytes[3];
}

// Through a descriptor of its own: fsync reaches the file's data whoever wrote it.
bool syncPath(const std::string& path)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT;
    bool synced = !fsync(fd);
    close(fd);
    return synced;
}

int64_t sizeOf(const std::string& path)
{
    struct stat info;
    return stat(path.c_str(), &info) ? -1 : static_cast<int64_t>(info.st_size);
}

// The tag table of one database: the last 32 bytes of every page as written, so a manifest can name the
// database's content by reading 1/128 of its size. Changed blocks go to the journal, written whole under a temporary
// name and renamed; the table takes them only once a passport that describes them is durable. A journal
// no durable passport covers is never read: an open that finds one rebuilds the entries from the database's
// own pages instead.
class TagTable {
public:
    bool load(const std::string& databasePath, const StoreSession& session)
    {
        locate(databasePath, session);
        auto raw = readFile(m_path, maxTableBytes);
        if (!raw)
            return false;
        // A table cut short in its header is one whose making a crash ended (the first flush creates it): the pages
        // give its entries, and the table is made again when it takes them.
        bool unmade = !raw->empty() && raw->size() < headerBytes;
        if (!raw->empty() && !unmade) {
            if ((raw->size() - headerBytes) % tagBlockBytes)
                return false;
            auto parsed = parseHeader(session.key(StoreKind::HeaderMAC), ByteSpan(*raw).first(headerBytes));
            if (!parsed || parsed->kind != FileKind::TagTable || !constantTimeEqual(parsed->branch, session.branch()))
                return false;
            size_t entries = (raw->size() - headerBytes) / 32;
            m_entries.resize(entries);
            for (size_t i = 0; i < entries; ++i)
                std::memcpy(m_entries[i].data(), raw->data() + headerBytes + 32 * i, 32);
        }
        bool leftover = unmade || exists(m_journal) || exists(m_heldPath);
        auto pages = pageCount(databasePath);
        if (!pages)
            return false;
        // A table that does not span the pages, or that a journal or a held cut stands beside, is not the pages' table.
        if (!leftover && *pages <= m_entries.size() && m_entries.size() < *pages + entriesPerBlock)
            return true;
        if (!rebuild(databasePath))
            return false;
        // A fork's source is read and never written (StoreFork.h): its leftovers stay, and its close journals nothing.
        if (m_reader) {
            m_dirty.clear();
            m_truncated = false;
            return true;
        }
        return dropLeftovers();
    }

    // A closed database's journal into its table, once a passport naming its last description is durable.
    bool take(const std::string& databasePath, const StoreSession& session)
    {
        locate(databasePath, session);
        if (!applyJournal())
            return false;
        unlink(m_heldPath.c_str());
        return true;
    }

    void set(uint64_t pageNumber, const uint8_t* tail)
    {
        std::lock_guard lock(m_lock);
        size_t index = static_cast<size_t>(pageNumber - 1);
        if (index >= m_entries.size())
            m_entries.resize((index / entriesPerBlock + 1) * entriesPerBlock);
        std::memcpy(m_entries[index].data(), tail, 32);
        m_dirty.insert(index / entriesPerBlock);
    }

    void truncate(uint64_t pages)
    {
        std::lock_guard lock(m_lock);
        size_t blocks = static_cast<size_t>((pages + entriesPerBlock - 1) / entriesPerBlock);
        m_entries.resize(blocks * entriesPerBlock);
        for (size_t i = static_cast<size_t>(pages); i < m_entries.size(); ++i)
            m_entries[i] = { };
        if (blocks)
            m_dirty.insert(blocks - 1);
        m_dirty.erase(m_dirty.lower_bound(blocks), m_dirty.end());
        m_journaled.erase(m_journaled.lower_bound(blocks), m_journaled.end());
        m_truncated = true;
    }

    // The table's root as its entries stand: what a manifest names the database's main file by.
    std::optional<Bytes> root()
    {
        std::lock_guard lock(m_lock);
        return tagTableRoot(entryBytes());
    }

    // The changed blocks into the journal, with every block an earlier journal holds that the table has not taken yet:
    // the journal is always the whole difference between the table and the entries, so one rename replaces it.
    bool flush()
    {
        std::lock_guard lock(m_lock);
        if (m_dirty.empty() && !m_truncated)
            return true;
        ++m_generation;
        for (size_t block : m_dirty)
            m_journaled[block] = m_generation;
        if (!writeWhole(m_journal, journalMagic, m_entries.size(), journaledRecords()))
            return false;
        m_dirty.clear();
        m_truncated = false;
        m_unapplied = true;
        // The table's header takes a nonce: it is made now, while the lane is live. A durable cut applies the journal
        // after the final cut spent the lane, when a table made then would be left with no byte beside its journal.
        return makeTable();
    }

    // The table as the cut numbered `cut` describes it, after its flush: what adopt(cut) writes into the table. It is
    // written whole beside the table before the cut is given (`.bpt-held`, keyed as the journal, with its own magic), so
    // an open after a crash between the durable passport and adopt(cut) can tell the table its passport describes.
    bool hold(uint64_t cut)
    {
        std::lock_guard lock(m_lock);
        if (!m_unapplied)
            return true;
        Held held { m_generation, m_entries.size(), journaledRecords() };
        if (!writeWhole(m_heldPath, heldMagic, held.entries, held.records))
            return false;
        m_heldOnDisk = cut;
        m_held[cut] = std::move(held);
        return true;
    }

    bool unapplied()
    {
        std::lock_guard lock(m_lock);
        return m_unapplied;
    }

    // A passport that carries the cut numbered `cut` is durable: the table takes the blocks held for it, and the journal
    // goes when nothing was journaled after that cut. A failed write leaves the journal and the held cut, which the
    // next open's check takes or rebuilds from the pages.
    void adopt(uint64_t cut)
    {
        std::lock_guard lock(m_lock);
        auto found = m_held.find(cut);
        if (found == m_held.end()) {
            m_held.erase(m_held.begin(), m_held.lower_bound(cut));
            return;
        }
        auto held = std::move(found->second);
        m_held.erase(m_held.begin(), std::next(found));
        if (!apply(held.records, held.entries))
            return;
        if (m_heldOnDisk == cut && !unlink(m_heldPath.c_str()))
            syncDirectoryOf(m_heldPath);
        std::erase_if(m_journaled, [&](auto& entry) { return entry.second <= held.generation; });
        if (held.generation == m_generation && m_dirty.empty() && !m_truncated && !unlink(m_journal.c_str()) && syncDirectoryOf(m_journal))
            m_unapplied = false;
    }

    // Before a store's session: the table of the database at `databasePath` against `root`, the root of
    // its record in the last durable passport. A table that is that root matches; one the passport's cut held for and
    // did not take yet (an authentic `.bpt-held` over the table), or a closed database's journal its process did not take
    // (an authentic `.bpt-new`), takes it now and matches; anything else differs.
    enum class Check { Matches, TookHeld, Differs, Unreadable };
    static Check check(const std::string& databasePath, const StoreSession& session, ByteSpan root)
    {
        TagTable table;
        table.locate(databasePath, session);
        auto raw = readFile(table.m_path, maxTableBytes);
        // A table cut short in its header (its making ended by a crash) holds no entry: a held cut may still make it.
        if (!raw || (raw->size() >= headerBytes && (raw->size() - headerBytes) % tagBlockBytes))
            return Check::Unreadable;
        Bytes body = raw->size() < headerBytes ? Bytes() : Bytes(raw->begin() + headerBytes, raw->end());
        auto own = tagTableRoot(body);
        if (own && constantTimeEqual(*own, root)) {
            if (!unlink(table.m_heldPath.c_str()))
                syncDirectoryOf(table.m_heldPath);
            return Check::Matches;
        }
        // What a leftover beside the table makes of it, when that is the root: taken now, the leftover gone.
        auto takeLeftover = [&](const std::string& path, const uint8_t* magic) -> std::optional<Check> {
            auto leftover = readFile(path, maxJournalBytes);
            if (!leftover || !table.authentic(*leftover, magic))
                return std::nullopt;
            uint64_t entries = readBigEndian(leftover->data() + sizeof journalMagic);
            auto blocks = records(*leftover);
            Bytes over = body;
            for (size_t at = 0; at < blocks.size(); at += journalRecord) {
                size_t offset = static_cast<size_t>(readBigEndian(blocks.data() + at)) * tagBlockBytes;
                if (over.size() < offset + tagBlockBytes)
                    over.resize(offset + tagBlockBytes);
                std::memcpy(over.data() + offset, blocks.data() + at + 8, tagBlockBytes);
            }
            over.resize(static_cast<size_t>(entries) * 32);
            auto taken = tagTableRoot(over);
            if (!taken || !constantTimeEqual(*taken, root))
                return std::nullopt;
            if (!table.apply(blocks, entries))
                return Check::Differs;
            return !unlink(path.c_str()) && syncDirectoryOf(path) ? Check::TookHeld : Check::Unreadable;
        };
        if (auto held = takeLeftover(table.m_heldPath, heldMagic))
            return *held;
        // A database closed during the session leaves its journal until a passport after its close is durable, and its
        // process takes it then (Database::~Database). A process that ended before it did leaves the journal: it is the
        // closed record's table, which the passport names, so it is taken as a held cut is.
        if (auto journal = takeLeftover(table.m_journal, journalMagic))
            return *journal;
        return Check::Differs;
    }

    // The entries as the database's own pages on disk give them, the table as it is written left alone: what
    // differs from it is journaled at the next flush and taken only after a durable passport describes it.
    bool rebuild(const std::string& databasePath)
    {
        auto tails = pageTails(databasePath);
        if (!tails)
            return false;
        std::lock_guard lock(m_lock);
        size_t length = (tails->size() + entriesPerBlock - 1) / entriesPerBlock * entriesPerBlock;
        auto written = m_entries;
        m_entries.assign(length, { });
        std::copy(tails->begin(), tails->end(), m_entries.begin());
        for (size_t block = 0; block * entriesPerBlock < length; ++block) {
            for (size_t i = block * entriesPerBlock; i < (block + 1) * entriesPerBlock; ++i) {
                if (i >= written.size() || written[i] != m_entries[i]) {
                    m_dirty.insert(block);
                    break;
                }
            }
        }
        m_journaled.clear();
        m_truncated = m_truncated || written.size() != length;
        return true;
    }

    // The entries as the pages of the closed database at `databasePath` give them, over its table as written, and,
    // when they differ from it, the whole of them held beside it (`.bpt-held`) for takeHeld once a passport naming them
    // is durable: the store's check after a crash describes a database so and never writes its table.
    bool holdPages(const std::string& databasePath, const StoreSession& session, bool fresh)
    {
        locate(databasePath, session);
        if (!fresh) {
            auto written = writtenEntries();
            if (!written)
                return false;
            m_entries = std::move(*written);
        }
        if (!rebuild(databasePath))
            return false;
        if (m_dirty.empty() && !m_truncated)
            return true;
        Bytes all;
        for (size_t block = 0; block * entriesPerBlock < m_entries.size(); ++block) {
            appendBigEndian(all, block);
            auto bytes = blockBytes(block);
            all.insert(all.end(), bytes.begin(), bytes.end());
        }
        return writeWhole(m_heldPath, heldMagic, m_entries.size(), all);
    }

    // What holdPages held, into the table, once a passport naming it is durable; nothing to take is no failure.
    static bool takeHeld(const std::string& databasePath, const StoreSession& session)
    {
        TagTable table;
        table.locate(databasePath, session);
        auto held = readFile(table.m_heldPath, maxJournalBytes);
        if (!held)
            return false;
        if (held->empty())
            return true;
        if (!table.authentic(*held, heldMagic) || !table.apply(records(*held), readBigEndian(held->data() + sizeof journalMagic)))
            return false;
        return table.dropLeftovers();
    }

    // The table as written, the pages unread and nothing written: what describeAsWritten describes a database by.
    bool loadWritten(const std::string& databasePath, const StoreSession& session)
    {
        locate(databasePath, session);
        auto written = writtenEntries();
        if (!written)
            return false;
        std::lock_guard lock(m_lock);
        m_entries = std::move(*written);
        return true;
    }

    static std::optional<std::vector<std::array<uint8_t, 32>>> writtenFor(const std::string& databasePath, const StoreSession& session)
    {
        TagTable table;
        table.locate(databasePath, session);
        return table.writtenEntries();
    }

    // The table's entries as written on disk, its header genuine; none for a table not yet made.
    std::optional<std::vector<std::array<uint8_t, 32>>> writtenEntries() const
    {
        auto raw = readFile(m_path, maxTableBytes);
        if (!raw)
            return std::nullopt;
        std::vector<std::array<uint8_t, 32>> entries;
        if (raw->size() < headerBytes)
            return entries;
        if ((raw->size() - headerBytes) % tagBlockBytes)
            return std::nullopt;
        auto parsed = parseHeader(m_session->key(StoreKind::HeaderMAC), ByteSpan(*raw).first(headerBytes));
        if (!parsed || parsed->kind != FileKind::TagTable || !constantTimeEqual(parsed->branch, m_session->branch()))
            return std::nullopt;
        entries.resize((raw->size() - headerBytes) / 32);
        for (size_t i = 0; i < entries.size(); ++i)
            std::memcpy(entries[i].data(), raw->data() + headerBytes + 32 * i, 32);
        return entries;
    }

    // The last 32 bytes of every page of the main file at `databasePath`, in order: what its table holds. Nothing when
    // the file does not read or is not whole pages after its header.
    static std::optional<std::vector<std::array<uint8_t, 32>>> pageTails(const std::string& databasePath)
    {
        int fd = ::open(databasePath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0)
            return std::nullopt;
        struct stat info;
        std::optional<std::vector<std::array<uint8_t, 32>>> tails;
        if (!fstat(fd, &info) && S_ISREG(info.st_mode) && info.st_size >= header && !((info.st_size - header) % page)) {
            tails.emplace(static_cast<size_t>((info.st_size - header) / page));
            for (size_t i = 0; tails && i < tails->size(); ++i) {
                if (!readAll(fd, (*tails)[i].data(), 32, static_cast<off_t>(header + static_cast<int64_t>(i + 1) * page - 32)))
                    tails.reset();
            }
        }
        close(fd);
        return tails;
    }

private:
    // The journal (SPEC.md, the tag table): "BPTJ1" and three zeros, the table's length in entries, each changed block
    // as its number and its bytes, then the HMAC of all before it under the store's header key, bound to the database's
    // path. A held cut is the same with "BPTH1". Numbers are 8 bytes, big-endian.
    static constexpr uint8_t journalMagic[8] = { 'B', 'P', 'T', 'J', '1', 0, 0, 0 };
    static constexpr uint8_t heldMagic[8] = { 'B', 'P', 'T', 'H', '1', 0, 0, 0 };
    static constexpr size_t journalRecord = 8 + tagBlockBytes;
    static constexpr size_t journalFixed = sizeof journalMagic + 8 + 32;
    // SQLite's largest page count (SQLITE_MAX_PAGE_COUNT's ceiling), rounded up to whole blocks: no table is longer.
    static constexpr uint64_t maxJournalBytes = uint64_t { 1 } << 30;
    static constexpr uint64_t maxEntries = (uint64_t { 0xfffffffe } + entriesPerBlock - 1) / entriesPerBlock * entriesPerBlock;
    static constexpr uint64_t maxTableBytes = headerBytes + maxEntries * 32;

    static void appendBigEndian(Bytes& out, uint64_t value)
    {
        for (int i = 7; i >= 0; --i)
            out.push_back(static_cast<uint8_t>(value >> (8 * i)));
    }

    static uint64_t readBigEndian(const uint8_t* bytes)
    {
        uint64_t value = 0;
        for (size_t i = 0; i < 8; ++i)
            value = (value << 8) | bytes[i];
        return value;
    }

    static bool exists(const std::string& path)
    {
        struct stat info;
        return !lstat(path.c_str(), &info);
    }

    static std::optional<uint64_t> pageCount(const std::string& databasePath)
    {
        struct stat info;
        if (stat(databasePath.c_str(), &info))
            return errno == ENOENT ? std::optional<uint64_t>(0) : std::nullopt;
        return info.st_size > header ? static_cast<uint64_t>((info.st_size - header) / page) : 0;
    }

    // A file whole, at most `limit` bytes; empty when it is absent, nothing when it does not read or is longer.
    static std::optional<Bytes> readFile(const std::string& path, uint64_t limit)
    {
        int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0)
            return errno == ENOENT ? std::optional<Bytes>(Bytes()) : std::nullopt;
        struct stat info;
        Bytes bytes;
        bool read = !fstat(fd, &info) && S_ISREG(info.st_mode) && info.st_size >= 0 && static_cast<uint64_t>(info.st_size) <= limit;
        if (read) {
            bytes.resize(static_cast<size_t>(info.st_size));
            read = readAll(fd, bytes.data(), bytes.size(), 0);
        }
        close(fd);
        return read ? std::optional<Bytes>(std::move(bytes)) : std::nullopt;
    }

    void locate(const std::string& databasePath, const StoreSession& session)
    {
        m_path = databasePath + ".bpt";
        m_journal = m_path + "-new";
        m_heldPath = m_path + "-held";
        m_session = &session;
        m_reader = session.role() == StoreRole::Reader;
    }

    Bytes entryBytes() const
    {
        Bytes table;
        table.reserve(m_entries.size() * 32);
        for (auto& entry : m_entries)
            table.insert(table.end(), entry.begin(), entry.end());
        return table;
    }

    Bytes journaledRecords() const
    {
        Bytes records;
        for (auto& [block, generation] : m_journaled) {
            appendBigEndian(records, block);
            auto bytes = blockBytes(block);
            records.insert(records.end(), bytes.begin(), bytes.end());
        }
        return records;
    }

    // The keyed MAC of a journal's bytes before it: under the store's header MAC key, for this database's path.
    std::optional<Bytes> journalMAC(ByteSpan body) const
    {
        auto relative = m_session ? m_session->pathFromRoot(m_path.substr(0, m_path.size() - 4)) : std::nullopt;
        if (!relative)
            return std::nullopt;
        return tagJournalMAC(m_session->key(StoreKind::HeaderMAC), *relative, body);
    }

    // `magic` ‖ the table's length in entries ‖ `records` ‖ their keyed MAC, under a temporary name, synced, renamed,
    // its directory synced: one rename replaces the file whole.
    bool writeWhole(const std::string& path, const uint8_t* magic, size_t entries, ByteSpan records) const
    {
        Bytes bytes(magic, magic + sizeof journalMagic);
        appendBigEndian(bytes, entries);
        bytes.insert(bytes.end(), records.begin(), records.end());
        auto mac = journalMAC(bytes);
        if (!mac)
            return false;
        bytes.insert(bytes.end(), mac->begin(), mac->end());
        auto temporary = path + ".tmp";
        int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0)
            return false;
        bool ok = writeAll(fd, bytes.data(), bytes.size(), 0) && !fsync(fd);
        close(fd);
        if (!ok || rename(temporary.c_str(), path.c_str()) || !syncDirectoryOf(path)) {
            unlink(temporary.c_str());
            return false;
        }
        return true;
    }

    // Whether `file` is one this store wrote for this database with `magic`, and every block it names lies in the
    // table length it states. The owner of the Mac can put any file here: its MAC is checked before a byte of it is
    // read as a number, and then each number is bounded before it sizes or places anything.
    bool authentic(const Bytes& file, const uint8_t* magic) const
    {
        if (file.size() < journalFixed || (file.size() - journalFixed) % journalRecord || std::memcmp(file.data(), magic, sizeof journalMagic))
            return false;
        auto mac = journalMAC(ByteSpan(file).first(file.size() - 32));
        if (!mac || !constantTimeEqual(*mac, ByteSpan(file).last(32)))
            return false;
        uint64_t entries = readBigEndian(file.data() + sizeof journalMagic);
        if (entries > maxEntries || entries % entriesPerBlock)
            return false;
        auto blocks = records(file);
        for (size_t at = 0; at < blocks.size(); at += journalRecord) {
            if (readBigEndian(blocks.data() + at) >= entries / entriesPerBlock)
                return false;
        }
        return true;
    }

    static ByteSpan records(const Bytes& file)
    {
        return ByteSpan(file).subspan(sizeof journalMagic + 8, file.size() - journalFixed);
    }

    Bytes blockBytes(size_t block) const
    {
        Bytes out(tagBlockBytes, 0);
        for (size_t i = 0; i < entriesPerBlock && block * entriesPerBlock + i < m_entries.size(); ++i)
            std::memcpy(out.data() + 32 * i, m_entries[block * entriesPerBlock + i].data(), 32);
        return out;
    }

    bool create(int fd)
    {
        auto fileHeader = m_session->newHeader(FileKind::TagTable, StoreSession::random(saltBytes));
        auto bytes = fileHeader ? buildHeader(m_session->key(StoreKind::HeaderMAC), *fileHeader) : std::nullopt;
        return bytes && writeAll(fd, bytes->data(), bytes->size(), 0) && !fsync(fd) && syncDirectoryOf(m_path);
    }

    // A table without a whole header gets one and no entries: what a journal is applied over.
    bool makeTable()
    {
        if (m_tableMade)
            return true;
        int table = ::open(m_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (table < 0)
            return false;
        struct stat info;
        m_tableMade = !fstat(table, &info) && (info.st_size >= header || (!ftruncate(table, 0) && create(table)));
        close(table);
        return m_tableMade;
    }

    // Records onto the table: their blocks written, the table cut or grown to `entries`, synced. A table without a
    // whole header (a crash between a database's first flush's journal and the table it makes) is made first. The
    // adoption, the replay after a close and the check's held cut take this one path; a block outside `entries` writes
    // nothing.
    bool apply(ByteSpan records, uint64_t entries)
    {
        if (entries > maxEntries || entries % entriesPerBlock || records.size() % journalRecord)
            return false;
        for (size_t at = 0; at < records.size(); at += journalRecord) {
            if (readBigEndian(records.data() + at) >= entries / entriesPerBlock)
                return false;
        }
        if (!makeTable())
            return false;
        int table = ::open(m_path.c_str(), O_RDWR | O_CLOEXEC);
        if (table < 0)
            return false;
        bool ok = true;
        for (size_t at = 0; ok && at < records.size(); at += journalRecord) {
            uint64_t block = readBigEndian(records.data() + at);
            ok = writeAll(table, records.data() + at + 8, tagBlockBytes, static_cast<off_t>(headerBytes + block * tagBlockBytes));
        }
        ok = ok && !ftruncate(table, static_cast<off_t>(headerBytes + entries * 32)) && !fsync(table);
        close(table);
        return ok;
    }

    // A closed database's journal, once a passport with its last description is durable: it is this store's own for
    // this database, or it is refused and kept, and nothing of it is used.
    bool applyJournal()
    {
        auto journal = readFile(m_journal, maxJournalBytes);
        if (!journal)
            return false;
        if (journal->empty())
            return true;
        if (!authentic(*journal, journalMagic) || !apply(records(*journal), readBigEndian(journal->data() + sizeof journalMagic)))
            return false;
        return !unlink(m_journal.c_str()) && syncDirectoryOf(m_journal);
    }

    bool dropLeftovers()
    {
        for (auto* path : { &m_journal, &m_heldPath }) {
            if (unlink(path->c_str()) && errno != ENOENT)
                return false;
        }
        return syncDirectoryOf(m_path);
    }

    std::mutex m_lock;
    std::string m_path;
    std::string m_journal;
    std::string m_heldPath;
    const StoreSession* m_session { nullptr };
    std::vector<std::array<uint8_t, 32>> m_entries;
    std::set<size_t> m_dirty;
    bool m_truncated { false };
    // Blocks in the journal the table has not taken, each with the flush that last journaled it.
    std::map<size_t, uint64_t> m_journaled;
    bool m_tableMade { false };
    // A fork's source (StoreRole::Reader): its entries are taken as a writer's are, and nothing is written beside it.
    bool m_reader { false };
    uint64_t m_generation { 0 };
    // Whether a journal on disk holds what the table has not taken.
    bool m_unapplied { false };
    struct Held {
        uint64_t generation;
        size_t entries;
        Bytes records;
    };
    std::map<uint64_t, Held> m_held;
    uint64_t m_heldOnDisk { 0 };
};

// What every connection to one database file shares: its salt, its keys and its tag table, and what a manifest says
// of its WAL: the open header's salts and the last 32 bytes of each frame's page on disk since it.
struct Database {
    std::shared_ptr<const StoreSession> session;
    std::string path;
    Bytes salt;
    SessionNonceFields birth;
    Bytes pageKey;
    Bytes walKey;
    TagTable table;
    std::mutex walLock;
    bool walRead { false };
    uint32_t walSalt1 { 0 };
    uint32_t walSalt2 { 0 };
    std::vector<std::array<uint8_t, 32>> walTails;
    bool registered { false };

    std::optional<ManifestFile> describe(bool sync, uint64_t cut);
    void readWAL();
    ~Database();
};

std::mutex& databasesLock()
{
    static auto* lock = new std::mutex;
    return *lock;
}

std::map<std::string, std::weak_ptr<Database>>& databases()
{
    static auto* map = new std::map<std::string, std::weak_ptr<Database>>;
    return *map;
}

enum class Role : uint8_t { Main, WAL, Memory };

struct File {
    sqlite3_file base;
    Role role;
    std::shared_ptr<Database>* database;
    std::vector<uint8_t>* memory;
    sqlite3_file* real;
};

sqlite3_vfs* systemVFS()
{
    static sqlite3_vfs* vfs = sqlite3_vfs_find(nullptr);
    return vfs;
}

int deviceCharacteristics(sqlite3_file* real)
{
    int atomic = SQLITE_IOCAP_ATOMIC | SQLITE_IOCAP_ATOMIC512 | SQLITE_IOCAP_ATOMIC1K | SQLITE_IOCAP_ATOMIC2K | SQLITE_IOCAP_ATOMIC4K
        | SQLITE_IOCAP_ATOMIC8K | SQLITE_IOCAP_ATOMIC16K | SQLITE_IOCAP_ATOMIC32K | SQLITE_IOCAP_ATOMIC64K | SQLITE_IOCAP_BATCH_ATOMIC;
    return real->pMethods->xDeviceCharacteristics(real) & ~atomic;
}

// Main database file: the 4096-byte header, then the pages where an unsealed file has them.

int mainClose(sqlite3_file* file)
{
    auto* self = reinterpret_cast<File*>(file);
    bool flushed = (*self->database)->table.flush();
    int result = self->real->pMethods->xClose(self->real);
    if (!flushed && result == SQLITE_OK)
        result = SQLITE_IOERR_CLOSE;
    delete self->database;
    self->database = nullptr;
    writeCounters();
    return result;
}

int64_t physicalSize(sqlite3_file* real)
{
    sqlite3_int64 size = 0;
    if (real->pMethods->xFileSize(real, &size) != SQLITE_OK)
        return -1;
    return size;
}

bool allZero(const uint8_t* bytes, size_t size)
{
    for (size_t i = 0; i < size; ++i) {
        if (bytes[i])
            return false;
    }
    return true;
}

int mainRead(sqlite3_file* file, void* buffer, int amount, sqlite3_int64 offset)
{
    auto* self = reinterpret_cast<File*>(file);
    auto& database = **self->database;
    auto* out = static_cast<uint8_t*>(buffer);
    int64_t first = offset / page;
    int64_t last = (offset + amount - 1) / page;
    bool whole = !(offset % page) && !(amount % page);
    if (!whole) {
        if (first != last) {
            tally().otherReads++;
            return SQLITE_IOERR_READ;
        }
        tally().subPageReads++;
    }
    uint8_t raw[pageBytes];
    uint8_t plain[pageBytes];
    for (int64_t index = first; index <= last; ++index) {
        int64_t from = std::max<int64_t>(offset, index * page);
        int64_t to = std::min<int64_t>(offset + amount, (index + 1) * page);
        uint8_t* target = out + (from - offset);
        int result = self->real->pMethods->xRead(self->real, raw, static_cast<int>(page), header + index * page);
        // Past the end the system VFS gives zeros: a page never written. A page cut short is not zeros.
        if (result == SQLITE_IOERR_SHORT_READ) {
            if (!allZero(raw, pageBytes)) {
                tally().authenticationFailures++;
                return SQLITE_IOERR_READ;
            }
            std::memset(target, 0, static_cast<size_t>(offset + amount - from));
            return SQLITE_IOERR_SHORT_READ;
        }
        if (result != SQLITE_OK)
            return result;
        if (!decryptPageInto(database.pageKey, database.salt, mainPlace, static_cast<uint64_t>(index + 1), std::span<const uint8_t>(raw, pageBytes), std::span<uint8_t>(plain, pagePlainBytes))) {
            tally().authenticationFailures++;
            return SQLITE_IOERR_READ;
        }
        std::memset(plain + pagePlainBytes, 0, pageBytes - pagePlainBytes);
        std::memcpy(target, plain + (from - index * page), static_cast<size_t>(to - from));
    }
    return SQLITE_OK;
}

bool reservedIsZero(const uint8_t* bytes)
{
    for (size_t i = pagePlainBytes; i < pageBytes; ++i) {
        if (bytes[i])
            return false;
    }
    return true;
}

int mainWrite(sqlite3_file* file, const void* buffer, int amount, sqlite3_int64 offset)
{
    auto* self = reinterpret_cast<File*>(file);
    auto& database = **self->database;
    auto* bytes = static_cast<const uint8_t*>(buffer);
    if (amount != page || offset % page) {
        if (getenv("BPVFS_TRACE"))
            fprintf(stderr, "bpvfs: main write %d at %lld\n", amount, static_cast<long long>(offset));
        tally().otherWrites++;
        return SQLITE_IOERR_WRITE;
    }
    uint64_t number = static_cast<uint64_t>(offset / page) + 1;
    // A database of another page size or reserve would put the cipher's bytes over SQLite's.
    if (number == 1 && (bytes[16] != 0x10 || bytes[17] != 0x00 || bytes[20] != reservedBytes)) {
        tally().pageSizeMismatches++;
        return SQLITE_IOERR_WRITE;
    }
    if (!reservedIsZero(bytes))
        tally().reservedNotZero++;
    ProtectedWrite span;
    auto nonce = database.session->nextNonce(StoreKind::Database, database.pageKey);
    uint8_t sealed[pageBytes];
    if (!nonce || !encryptPageInto(database.pageKey, database.salt, mainPlace, number, *nonce, ByteSpan(bytes, pagePlainBytes), std::span<uint8_t>(sealed, pageBytes)))
        return SQLITE_IOERR_WRITE;
    int result = self->real->pMethods->xWrite(self->real, sealed, static_cast<int>(page), header + offset);
    if (result != SQLITE_OK)
        return result;
    database.table.set(number, sealed + pagePlainBytes);
    tally().pageWrites++;
    return SQLITE_OK;
}

int mainTruncate(sqlite3_file* file, sqlite3_int64 size)
{
    auto* self = reinterpret_cast<File*>(file);
    // A truncation takes no nonce, so only the cut lock keeps it out of a cut, and the lane is asked about under it.
    // After the last cut, or the write right's end, the main file stays as it is.
    ProtectedWrite span;
    if (StoreSession::laneSpent())
        return SQLITE_IOERR_TRUNCATE;
    if (size % page) {
        tally().otherWrites++;
        return SQLITE_IOERR_TRUNCATE;
    }
    int result = self->real->pMethods->xTruncate(self->real, size + header);
    if (result == SQLITE_OK)
        (*self->database)->table.truncate(static_cast<uint64_t>(size / page));
    return result;
}

int mainSync(sqlite3_file* file, int flags)
{
    auto* self = reinterpret_cast<File*>(file);
    int result = self->real->pMethods->xSync(self->real, flags);
    if (result != SQLITE_OK)
        return result;
    if (!(*self->database)->table.flush())
        return SQLITE_IOERR_FSYNC;
    writeCounters();
    return SQLITE_OK;
}

int mainFileSize(sqlite3_file* file, sqlite3_int64* size)
{
    auto* self = reinterpret_cast<File*>(file);
    int64_t physical = physicalSize(self->real);
    if (physical < 0)
        return SQLITE_IOERR_FSTAT;
    *size = std::max<int64_t>(0, physical - header);
    return SQLITE_OK;
}

int mainLock(sqlite3_file* file, int level)
{
    auto* real = reinterpret_cast<File*>(file)->real;
    return real->pMethods->xLock(real, level);
}

int mainUnlock(sqlite3_file* file, int level)
{
    auto* real = reinterpret_cast<File*>(file)->real;
    return real->pMethods->xUnlock(real, level);
}

int mainCheckReservedLock(sqlite3_file* file, int* out)
{
    auto* real = reinterpret_cast<File*>(file)->real;
    return real->pMethods->xCheckReservedLock(real, out);
}

int mainFileControl(sqlite3_file* file, int op, void* argument)
{
    auto* real = reinterpret_cast<File*>(file)->real;
    // After the last cut the WAL stays as that cut described it: SQLite's close keeps it instead of deleting it once
    // every frame is in the main file. A deleted WAL could not be told from one deleted with frames the main file
    // lacks, so the store's exact check takes no WAL as damage wherever its record names frames.
    if (op == SQLITE_FCNTL_PERSIST_WAL && StoreSession::laneSpent()) {
        auto* persist = static_cast<int*>(argument);
        if (*persist < 0)
            *persist = 1;
        return SQLITE_OK;
    }
    if (op == SQLITE_FCNTL_MMAP_SIZE) {
        sqlite3_int64 none = 0;
        int result = real->pMethods->xFileControl(real, op, &none);
        *static_cast<sqlite3_int64*>(argument) = 0;
        return result;
    }
    if (op == SQLITE_FCNTL_SIZE_HINT) {
        sqlite3_int64 physical = *static_cast<sqlite3_int64*>(argument) + header;
        return real->pMethods->xFileControl(real, op, &physical);
    }
    return real->pMethods->xFileControl(real, op, argument);
}

int sectorSize(sqlite3_file*)
{
    return static_cast<int>(page);
}

int mainDeviceCharacteristics(sqlite3_file* file)
{
    return deviceCharacteristics(reinterpret_cast<File*>(file)->real);
}

int mainShmMap(sqlite3_file* file, int region, int size, int extend, void volatile** out)
{
    auto* real = reinterpret_cast<File*>(file)->real;
    return real->pMethods->xShmMap(real, region, size, extend, out);
}

int mainShmLock(sqlite3_file* file, int offset, int count, int flags)
{
    auto* real = reinterpret_cast<File*>(file)->real;
    return real->pMethods->xShmLock(real, offset, count, flags);
}

void mainShmBarrier(sqlite3_file* file)
{
    auto* real = reinterpret_cast<File*>(file)->real;
    real->pMethods->xShmBarrier(real);
}

int mainShmUnmap(sqlite3_file* file, int deleteFlag)
{
    auto* real = reinterpret_cast<File*>(file)->real;
    return real->pMethods->xShmUnmap(real, deleteFlag);
}

const sqlite3_io_methods mainMethods = {
    2, mainClose, mainRead, mainWrite, mainTruncate, mainSync, mainFileSize, mainLock, mainUnlock, mainCheckReservedLock,
    mainFileControl, sectorSize, mainDeviceCharacteristics, mainShmMap, mainShmLock, mainShmBarrier, mainShmUnmap, nullptr, nullptr
};

// WAL: a 32-byte header, then frames of a 24-byte header and a page. Every read and write is one of these three.

enum class Piece : uint8_t { Header, FrameHeader, Page };

struct WALPiece {
    Piece kind;
    int64_t start;
    int64_t size;
    int64_t frame;
};

WALPiece walPieceAt(int64_t offset)
{
    if (offset < walHeaderSize)
        return { Piece::Header, 0, walHeaderSize, 0 };
    int64_t frame = walHeaderSize + ((offset - walHeaderSize) / frameSize) * frameSize;
    if (offset < frame + frameHeaderSize)
        return { Piece::FrameHeader, frame, frameHeaderSize, frame };
    return { Piece::Page, frame + frameHeaderSize, page, frame };
}

int walClose(sqlite3_file* file)
{
    auto* self = reinterpret_cast<File*>(file);
    int result = self->real->pMethods->xClose(self->real);
    delete self->database;
    self->database = nullptr;
    return result;
}

int walRead(sqlite3_file* file, void* buffer, int amount, sqlite3_int64 offset)
{
    auto* self = reinterpret_cast<File*>(file);
    auto& database = **self->database;
    auto* out = static_cast<uint8_t*>(buffer);
    // Recovery reads a whole frame at once; a torn frame there must read as a bad checksum, the end of the log.
    bool wholeFrame = false;
    uint8_t raw[pageBytes];
    for (int64_t at = offset; at < offset + amount;) {
        auto piece = walPieceAt(at);
        if (piece.start != at || at + piece.size > offset + amount) {
            tally().otherReads++;
            return SQLITE_IOERR_READ;
        }
        if (piece.kind == Piece::FrameHeader && at + frameSize <= offset + amount)
            wholeFrame = true;
        uint8_t* target = out + (at - offset);
        int result = self->real->pMethods->xRead(self->real, raw, static_cast<int>(piece.size), at);
        if (result == SQLITE_IOERR_SHORT_READ) {
            std::memset(target, 0, static_cast<size_t>(offset + amount - at));
            return SQLITE_IOERR_SHORT_READ;
        }
        if (result != SQLITE_OK)
            return result;
        bool opened = true;
        switch (piece.kind) {
        case Piece::Header:
        case Piece::FrameHeader: {
            auto plain = piece.kind == Piece::Header ? decryptWALHeader(database.walKey, ByteSpan(raw, static_cast<size_t>(piece.size)))
                                                     : decryptWALFrameHeader(database.walKey, static_cast<uint64_t>(at), ByteSpan(raw, static_cast<size_t>(piece.size)));
            opened = !!plain;
            if (plain)
                std::memcpy(target, plain->data(), plain->size());
            break;
        }
        case Piece::Page:
            opened = decryptPageInto(database.pageKey, database.salt, walPlace, static_cast<uint64_t>(piece.frame), ByteSpan(raw, pageBytes), std::span<uint8_t>(target, pagePlainBytes));
            if (opened)
                std::memset(target + pagePlainBytes, 0, pageBytes - pagePlainBytes);
            else if (wholeFrame) {
                std::memset(target, 0, pageBytes);
                opened = true;
            }
            break;
        }
        if (!opened) {
            tally().authenticationFailures++;
            return SQLITE_IOERR_READ;
        }
        at += piece.size;
    }
    return SQLITE_OK;
}

// SQLite writes a frame's header and page in one call when it can; that is the frame header and the page patterns
// side by side, each sealed on its own.
int walWrite(sqlite3_file* file, const void* buffer, int amount, sqlite3_int64 offset)
{
    auto* self = reinterpret_cast<File*>(file);
    auto& database = **self->database;
    auto* bytes = static_cast<const uint8_t*>(buffer);
    // A WAL header takes no nonce, yet a new one drops every frame before it: nothing of the WAL changes once the lane
    // is spent, which is asked under the cut lock, as a final cut may spend it while this write waits.
    ProtectedWrite span;
    if (StoreSession::laneSpent())
        return SQLITE_IOERR_WRITE;
    Bytes out;
    out.reserve(static_cast<size_t>(amount));
    std::optional<std::pair<uint32_t, uint32_t>> newSalts;
    std::vector<std::pair<size_t, size_t>> tails;
    for (int64_t at = offset; at < offset + amount;) {
        auto piece = walPieceAt(at);
        if (piece.start != at || at + piece.size > offset + amount || (piece.kind == Piece::Page && at == offset && amount != page)) {
            if (getenv("BPVFS_TRACE"))
                fprintf(stderr, "bpvfs: WAL write %d at %lld\n", amount, static_cast<long long>(offset));
            tally().otherWrites++;
            return SQLITE_IOERR_WRITE;
        }
        ByteSpan plain(bytes + (at - offset), static_cast<size_t>(piece.size));
        std::optional<Bytes> sealed;
        switch (piece.kind) {
        case Piece::Header:
            sealed = encryptWALHeader(database.walKey, plain);
            newSalts = std::pair { readU32(plain.data() + 16), readU32(plain.data() + 20) };
            tally().walHeaderWrites++;
            break;
        case Piece::FrameHeader:
            sealed = encryptWALFrameHeader(database.walKey, static_cast<uint64_t>(at), plain);
            tally().walFrameHeaderWrites++;
            break;
        case Piece::Page: {
            if (!reservedIsZero(plain.data()))
                tally().reservedNotZero++;
            auto nonce = database.session->nextNonce(StoreKind::Database, database.pageKey);
            sealed = Bytes(pageBytes);
            if (!nonce || !encryptPageInto(database.pageKey, database.salt, walPlace, static_cast<uint64_t>(piece.frame), *nonce, plain.first(pagePlainBytes), *sealed))
                sealed = std::nullopt;
            tails.emplace_back(static_cast<size_t>((piece.frame - walHeaderSize) / frameSize), out.size() + pagePlainBytes);
            tally().walPageWrites++;
            break;
        }
        }
        if (!sealed)
            return SQLITE_IOERR_WRITE;
        out.insert(out.end(), sealed->begin(), sealed->end());
        at += piece.size;
    }
    if (amount == frameSize)
        tally().walFrameWrites++;
    int result = self->real->pMethods->xWrite(self->real, out.data(), amount, offset);
    if (result != SQLITE_OK)
        return result;
    std::lock_guard lock(database.walLock);
    // A new header starts the WAL again: its frames before it are no longer the WAL's.
    if (newSalts) {
        database.walSalt1 = newSalts->first;
        database.walSalt2 = newSalts->second;
        database.walTails.clear();
    }
    for (auto& [index, at] : tails) {
        if (index >= database.walTails.size())
            database.walTails.resize(index + 1);
        std::memcpy(database.walTails[index].data(), out.data() + at, 32);
    }
    return SQLITE_OK;
}

int walTruncate(sqlite3_file* file, sqlite3_int64 size)
{
    auto* self = reinterpret_cast<File*>(file);
    // After the last cut the WAL is what that cut described (mainFileControl): its frames are not cut off, nor while a
    // cut describes them.
    ProtectedWrite span;
    if (StoreSession::laneSpent())
        return SQLITE_IOERR_TRUNCATE;
    int result = self->real->pMethods->xTruncate(self->real, size);
    if (result != SQLITE_OK)
        return result;
    auto& database = **self->database;
    std::lock_guard lock(database.walLock);
    size_t frames = size < walHeaderSize ? 0 : static_cast<size_t>((size - walHeaderSize) / frameSize);
    if (size < walHeaderSize)
        database.walSalt1 = database.walSalt2 = 0;
    if (database.walTails.size() > frames)
        database.walTails.resize(frames);
    return SQLITE_OK;
}

int walSync(sqlite3_file* file, int flags)
{
    auto* real = reinterpret_cast<File*>(file)->real;
    int result = real->pMethods->xSync(real, flags);
    writeCounters();
    return result;
}

int walFileSize(sqlite3_file* file, sqlite3_int64* size)
{
    auto* real = reinterpret_cast<File*>(file)->real;
    return real->pMethods->xFileSize(real, size);
}

int walFileControl(sqlite3_file* file, int op, void* argument)
{
    auto* real = reinterpret_cast<File*>(file)->real;
    if (op == SQLITE_FCNTL_MMAP_SIZE) {
        *static_cast<sqlite3_int64*>(argument) = 0;
        return SQLITE_OK;
    }
    return real->pMethods->xFileControl(real, op, argument);
}

const sqlite3_io_methods walMethods = {
    1, walClose, walRead, walWrite, walTruncate, walSync, walFileSize, mainLock, mainUnlock, mainCheckReservedLock,
    walFileControl, sectorSize, mainDeviceCharacteristics, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr
};

// Transient files (temporary databases, statement journals) never reach the disk.

int memoryClose(sqlite3_file* file)
{
    auto* self = reinterpret_cast<File*>(file);
    delete self->memory;
    self->memory = nullptr;
    return SQLITE_OK;
}

int memoryRead(sqlite3_file* file, void* buffer, int amount, sqlite3_int64 offset)
{
    auto& data = *reinterpret_cast<File*>(file)->memory;
    auto* out = static_cast<uint8_t*>(buffer);
    size_t at = static_cast<size_t>(offset);
    size_t available = at < data.size() ? std::min(data.size() - at, static_cast<size_t>(amount)) : 0;
    if (available)
        std::memcpy(out, data.data() + at, available);
    if (available < static_cast<size_t>(amount)) {
        std::memset(out + available, 0, static_cast<size_t>(amount) - available);
        return SQLITE_IOERR_SHORT_READ;
    }
    return SQLITE_OK;
}

int memoryWrite(sqlite3_file* file, const void* buffer, int amount, sqlite3_int64 offset)
{
    auto& data = *reinterpret_cast<File*>(file)->memory;
    size_t end = static_cast<size_t>(offset) + static_cast<size_t>(amount);
    if (data.size() < end)
        data.resize(end, 0);
    std::memcpy(data.data() + offset, buffer, static_cast<size_t>(amount));
    return SQLITE_OK;
}

int memoryTruncate(sqlite3_file* file, sqlite3_int64 size)
{
    auto& data = *reinterpret_cast<File*>(file)->memory;
    if (static_cast<size_t>(size) < data.size())
        data.resize(static_cast<size_t>(size));
    return SQLITE_OK;
}

int memorySync(sqlite3_file*, int)
{
    return SQLITE_OK;
}

int memoryFileSize(sqlite3_file* file, sqlite3_int64* size)
{
    *size = static_cast<sqlite3_int64>(reinterpret_cast<File*>(file)->memory->size());
    return SQLITE_OK;
}

int memoryLock(sqlite3_file*, int)
{
    return SQLITE_OK;
}

int memoryCheckReservedLock(sqlite3_file*, int* out)
{
    *out = 0;
    return SQLITE_OK;
}

int memoryFileControl(sqlite3_file*, int, void*)
{
    return SQLITE_NOTFOUND;
}

int memoryDeviceCharacteristics(sqlite3_file*)
{
    return 0;
}

const sqlite3_io_methods memoryMethods = {
    1, memoryClose, memoryRead, memoryWrite, memoryTruncate, memorySync, memoryFileSize, memoryLock, memoryLock,
    memoryCheckReservedLock, memoryFileControl, sectorSize, memoryDeviceCharacteristics, nullptr, nullptr, nullptr,
    nullptr, nullptr, nullptr
};

// The first page of an empty database as SQLite writes it, with 4096-byte pages, 32 reserved bytes and WAL as its
// journal mode (file format 2). A new store database starts with it, so whoever opens it, WebKit or the system's own
// code, finds the layout the cipher needs, and no rollback journal is ever needed to switch to WAL.
Bytes emptyFirstPage()
{
    Bytes page(pageBytes, 0);
    static const char magic[] = "SQLite format 3";
    std::memcpy(page.data(), magic, sizeof(magic));
    auto put16 = [&](size_t at, uint16_t value) {
        page[at] = static_cast<uint8_t>(value >> 8);
        page[at + 1] = static_cast<uint8_t>(value);
    };
    auto put32 = [&](size_t at, uint32_t value) {
        for (size_t i = 0; i < 4; ++i)
            page[at + i] = static_cast<uint8_t>(value >> (24 - 8 * i));
    };
    put16(16, static_cast<uint16_t>(pageBytes));
    page[18] = 2;
    page[19] = 2;
    page[20] = reservedBytes;
    page[21] = 64;
    page[22] = 32;
    page[23] = 32;
    put32(24, 1);
    put32(28, 1);
    put32(44, 4);
    put32(56, 1);
    put32(92, 1);
    put32(96, static_cast<uint32_t>(sqlite3_libversion_number()));
    // An empty table b-tree leaf: no cells, the cell content area starting at the end of the usable space.
    page[100] = 0x0d;
    put16(105, static_cast<uint16_t>(pageBytes - reservedBytes));
    return page;
}

// A WAL this session did not write, left by an earlier one: its open header's salts and the frames after it that
// carry them, as SQLite counts its frames.
void Database::readWAL()
{
    std::lock_guard lock(walLock);
    if (walRead)
        return;
    walRead = true;
    auto wal = path + "-wal";
    int fd = ::open(wal.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return;
    uint8_t raw[walHeaderSize];
    std::optional<Bytes> plain;
    if (pread(fd, raw, sizeof raw, 0) == static_cast<ssize_t>(sizeof raw))
        plain = decryptWALHeader(walKey, ByteSpan(raw, sizeof raw));
    if (plain) {
        walSalt1 = readU32(plain->data() + 16);
        walSalt2 = readU32(plain->data() + 20);
        Bytes frame(static_cast<size_t>(frameSize));
        for (int64_t at = walHeaderSize; pread(fd, frame.data(), frame.size(), at) == static_cast<ssize_t>(frame.size()); at += frameSize) {
            auto frameHeader = decryptWALFrameHeader(walKey, static_cast<uint64_t>(at), ByteSpan(frame).first(static_cast<size_t>(frameHeaderSize)));
            if (!frameHeader || readU32(frameHeader->data() + 8) != walSalt1 || readU32(frameHeader->data() + 12) != walSalt2)
                break;
            std::array<uint8_t, 32> tail;
            std::memcpy(tail.data(), frame.data() + frame.size() - 32, 32);
            walTails.push_back(tail);
        }
    }
    close(fd);
}

std::optional<ManifestFile> Database::describe(bool sync, uint64_t cut)
{
    auto relative = session->pathFromRoot(path);
    auto wal = path + "-wal";
    if (!relative || (sync && (!syncPath(path) || !syncPath(wal) || !table.flush())))
        return std::nullopt;
    if (sync && cut && !table.hold(cut))
        return std::nullopt;
    int64_t size = sizeOf(path);
    auto tableRoot = table.root();
    if (size < 0 || !tableRoot)
        return std::nullopt;
    ManifestFile file;
    file.salt = salt;
    file.kind = FileKind::Database;
    file.birth = birth;
    file.path = *relative;
    file.pages = size > header ? static_cast<uint64_t>((size - header) / page) : 0;
    file.tableRoot = std::move(*tableRoot);
    file.wal = sizeOf(wal) >= 0;
    if (file.wal) {
        std::lock_guard lock(walLock);
        file.walSalt1 = walSalt1;
        file.walSalt2 = walSalt2;
        file.frames = walTails.size();
        Bytes chain(32, 0);
        for (size_t i = 0; i < walTails.size(); ++i) {
            auto next = walFrameChain(chain, static_cast<uint64_t>(walHeaderSize + static_cast<int64_t>(i) * frameSize), ByteSpan(walTails[i].data(), 32));
            if (!next)
                return std::nullopt;
            chain = std::move(*next);
        }
        file.frameChain = std::move(chain);
    }
    return file;
}

Database::~Database()
{
    if (!registered)
        return;
    // The journal its close left stays until a passport with the closed record is durable, then the table takes it.
    std::function<void()> afterClose;
    if (table.unapplied())
        afterClose = [session = session, path = path] {
            TagTable replay;
            replay.take(path, *session);
        };
    databaseClosed(*session, path, describe(false, 0), std::move(afterClose));
}

std::shared_ptr<Database> openDatabase(const std::string& path, const std::shared_ptr<const StoreSession>& session, sqlite3_file* real, bool writable)
{
    std::lock_guard lock(databasesLock());
    if (auto existing = databases()[path].lock()) {
        tally().concurrentConnections++;
        return existing;
    }
    int64_t size = physicalSize(real);
    if (size < 0)
        return nullptr;
    auto macKey = session->key(StoreKind::HeaderMAC);
    std::optional<FileHeader> fileHeader;
    std::optional<Bytes> newFirstPage;
    std::optional<ProtectedWrite> creating;
    if (size < header) {
        // Nothing but a header can be in a file this short, and a header is synced before the first page.
        if (!writable || real->pMethods->xTruncate(real, 0) != SQLITE_OK)
            return nullptr;
        // Until the database is registered: a cut describes it or comes before its birth.
        creating.emplace();
        fileHeader = session->newHeader(FileKind::Database, StoreSession::random(saltBytes));
        auto bytes = fileHeader ? buildHeader(macKey, *fileHeader) : std::nullopt;
        auto firstPageKey = fileHeader ? fileKey(session->key(StoreKind::Database), fileHeader->salt) : std::nullopt;
        if (!bytes || !firstPageKey)
            return nullptr;
        auto firstNonce = session->nextNonce(StoreKind::Database, *firstPageKey);
        if (!firstNonce)
            return nullptr;
        auto firstPage = encryptPage(*firstPageKey, fileHeader->salt, mainPlace, 1, *firstNonce, ByteSpan(emptyFirstPage()).first(pagePlainBytes));
        if (!firstPage || real->pMethods->xWrite(real, bytes->data(), static_cast<int>(header), 0) != SQLITE_OK
            || real->pMethods->xWrite(real, firstPage->data(), static_cast<int>(page), header) != SQLITE_OK
            || real->pMethods->xSync(real, SQLITE_SYNC_FULL) != SQLITE_OK || !syncDirectoryOf(path))
            return nullptr;
        newFirstPage = Bytes(firstPage->begin() + pagePlainBytes, firstPage->end());
    } else {
        Bytes raw(headerBytes);
        if (real->pMethods->xRead(real, raw.data(), static_cast<int>(header), 0) != SQLITE_OK)
            return nullptr;
        fileHeader = parseHeader(macKey, raw);
        if (!fileHeader || fileHeader->kind != FileKind::Database || !constantTimeEqual(fileHeader->branch, session->branch()))
            return nullptr;
    }
    auto pageKey = fileKey(session->key(StoreKind::Database), fileHeader->salt);
    auto walKey = fileKey(session->key(StoreKind::WALHeader), fileHeader->salt);
    if (!pageKey || !walKey)
        return nullptr;
    auto database = std::make_shared<Database>();
    database->session = session;
    database->path = path;
    database->salt = fileHeader->salt;
    database->birth = fileHeader->birth;
    database->pageKey = std::move(*pageKey);
    database->walKey = std::move(*walKey);
    if (!database->table.load(path, *session))
        return nullptr;
    if (newFirstPage)
        database->table.set(1, newFirstPage->data());
    // Before a cut can describe it: SQLite opens the WAL only at its first read.
    database->readWAL();
    databases()[path] = database;
    registerDatabase(*session, path, [weak = std::weak_ptr<Database>(database)](bool sync, uint64_t cut) -> std::optional<ManifestFile> {
        auto open = weak.lock();
        return open ? open->describe(sync, cut) : std::nullopt;
    }, [weak = std::weak_ptr<Database>(database)](uint64_t cut) {
        if (auto open = weak.lock())
            open->table.adopt(cut);
    });
    database->registered = true;
    return database;
}

int vfsOpen(sqlite3_vfs*, sqlite3_filename name, sqlite3_file* file, int flags, int* outFlags)
{
    auto* self = reinterpret_cast<File*>(file);
    self->base.pMethods = nullptr;
    self->database = nullptr;
    self->memory = nullptr;
    self->real = reinterpret_cast<sqlite3_file*>(self + 1);
    // As the process's default VFS, bpvfs hands every file outside a sealed store to the system VFS untouched.
    if (name && !StoreSession::forPath(name))
        return systemVFS()->xOpen(systemVFS(), name, file, flags, outFlags);
    int type = flags & (SQLITE_OPEN_MAIN_DB | SQLITE_OPEN_TEMP_DB | SQLITE_OPEN_TRANSIENT_DB | SQLITE_OPEN_MAIN_JOURNAL
        | SQLITE_OPEN_TEMP_JOURNAL | SQLITE_OPEN_SUBJOURNAL | SQLITE_OPEN_SUPER_JOURNAL | SQLITE_OPEN_WAL);
    if (!name || type == SQLITE_OPEN_TEMP_DB || type == SQLITE_OPEN_TRANSIENT_DB || type == SQLITE_OPEN_TEMP_JOURNAL
        || type == SQLITE_OPEN_SUBJOURNAL || type == SQLITE_OPEN_SUPER_JOURNAL) {
        self->role = Role::Memory;
        self->memory = new std::vector<uint8_t>;
        self->base.pMethods = &memoryMethods;
        tally().memoryFiles++;
        if (outFlags)
            *outFlags = flags;
        return SQLITE_OK;
    }
    // Only WAL keeps a sealed database consistent without a second plain copy of its pages.
    if (type == SQLITE_OPEN_MAIN_JOURNAL) {
        tally().rollbackJournalRefusals++;
        return SQLITE_CANTOPEN;
    }
    std::string path(name);
    // A store's database and its WAL are regular files: a link at either path is never followed (the store's check
    // calls it damage), so the system VFS never opens what the link names.
    struct stat entry;
    if (!lstat(path.c_str(), &entry) && !S_ISREG(entry.st_mode)) {
        tally().otherOpens++;
        return SQLITE_CANTOPEN;
    }
    if (type == SQLITE_OPEN_WAL) {
        constexpr std::string_view suffix = "-wal";
        if (path.size() <= suffix.size() || path.compare(path.size() - suffix.size(), suffix.size(), suffix))
            return SQLITE_CANTOPEN;
        std::shared_ptr<Database> database;
        {
            std::lock_guard lock(databasesLock());
            database = databases()[path.substr(0, path.size() - suffix.size())].lock();
        }
        if (!database) {
            if (getenv("BPVFS_TRACE"))
                fprintf(stderr, "bpvfs: %s has no open database\n", name);
            return SQLITE_CANTOPEN;
        }
        int result = systemVFS()->xOpen(systemVFS(), name, self->real, flags, outFlags);
        if (result != SQLITE_OK)
            return result;
        self->role = Role::WAL;
        database->readWAL();
        self->database = new std::shared_ptr<Database>(std::move(database));
        self->base.pMethods = &walMethods;
        tally().walOpens++;
        return SQLITE_OK;
    }
    auto session = StoreSession::forPath(path);
    if (type != SQLITE_OPEN_MAIN_DB || !session) {
        if (getenv("BPVFS_TRACE"))
            fprintf(stderr, "bpvfs: %s (type %x) is not opened\n", name, type);
        tally().otherOpens++;
        return SQLITE_CANTOPEN;
    }
    int result = systemVFS()->xOpen(systemVFS(), name, self->real, flags, outFlags);
    if (result != SQLITE_OK)
        return result;
    auto database = openDatabase(path, session, self->real, flags & SQLITE_OPEN_READWRITE);
    if (!database) {
        if (getenv("BPVFS_TRACE"))
            fprintf(stderr, "bpvfs: %s is not a database of this store\n", name);
        self->real->pMethods->xClose(self->real);
        return SQLITE_CANTOPEN;
    }
    self->role = Role::Main;
    self->database = new std::shared_ptr<Database>(std::move(database));
    self->base.pMethods = &mainMethods;
    tally().mainOpens++;
    return SQLITE_OK;
}

int vfsDelete(sqlite3_vfs*, const char* name, int syncDirectory)
{
    std::string_view path(name ? name : "");
    if (!path.ends_with("-wal") || !StoreSession::forPath(std::string(path)))
        return systemVFS()->xDelete(systemVFS(), name, syncDirectory);
    ProtectedWrite span;
    if (StoreSession::laneSpent())
        return SQLITE_IOERR_DELETE;
    return systemVFS()->xDelete(systemVFS(), name, syncDirectory);
}

int vfsAccess(sqlite3_vfs*, const char* name, int flags, int* out)
{
    return systemVFS()->xAccess(systemVFS(), name, flags, out);
}

int vfsFullPathname(sqlite3_vfs*, const char* name, int size, char* out)
{
    return systemVFS()->xFullPathname(systemVFS(), name, size, out);
}

void* vfsDlOpen(sqlite3_vfs*, const char*)
{
    return nullptr;
}

void vfsDlError(sqlite3_vfs*, int size, char* out)
{
    if (size > 0)
        out[0] = 0;
}

void (*vfsDlSym(sqlite3_vfs*, void*, const char*))(void)
{
    return nullptr;
}

void vfsDlClose(sqlite3_vfs*, void*)
{
}

int vfsRandomness(sqlite3_vfs*, int size, char* out)
{
    return systemVFS()->xRandomness(systemVFS(), size, out);
}

int vfsSleep(sqlite3_vfs*, int microseconds)
{
    return systemVFS()->xSleep(systemVFS(), microseconds);
}

int vfsCurrentTime(sqlite3_vfs*, double* out)
{
    return systemVFS()->xCurrentTime(systemVFS(), out);
}

int vfsGetLastError(sqlite3_vfs*, int size, char* out)
{
    return systemVFS()->xGetLastError(systemVFS(), size, out);
}

int vfsCurrentTimeInt64(sqlite3_vfs*, sqlite3_int64* out)
{
    return systemVFS()->xCurrentTimeInt64(systemVFS(), out);
}

bool registerOnce()
{
    static bool registered = [] {
        static sqlite3_vfs vfs;
        auto* system = systemVFS();
        if (!system)
            return false;
        vfs.iVersion = 2;
        vfs.szOsFile = static_cast<int>(sizeof(File)) + system->szOsFile;
        vfs.mxPathname = system->mxPathname;
        vfs.zName = name;
        vfs.xOpen = vfsOpen;
        vfs.xDelete = vfsDelete;
        vfs.xAccess = vfsAccess;
        vfs.xFullPathname = vfsFullPathname;
        vfs.xDlOpen = vfsDlOpen;
        vfs.xDlError = vfsDlError;
        vfs.xDlSym = vfsDlSym;
        vfs.xDlClose = vfsDlClose;
        vfs.xRandomness = vfsRandomness;
        vfs.xSleep = vfsSleep;
        vfs.xCurrentTime = vfsCurrentTime;
        vfs.xGetLastError = vfsGetLastError;
        vfs.xCurrentTimeInt64 = vfsCurrentTimeInt64;
        // Default, so a store database opened by the system's own code (CFNetwork's alternative services) is sealed
        // too; every other file passes straight to the system VFS.
        return sqlite3_vfs_register(&vfs, 1) == SQLITE_OK;
    }();
    return registered;
}

} // namespace

bool install()
{
    return registerOnce();
}

const char* vfsFor(const std::string& path)
{
    if (!StoreSession::forPath(path))
        return nullptr;
    // A sealed store's database never falls back to the system VFS: the open fails instead.
    return registerOnce() ? name : "bpvfs-unavailable";
}

bool prepare(sqlite3* database)
{
    int reserve = reservedBytes;
    if (sqlite3_file_control(database, "main", SQLITE_FCNTL_RESERVE_BYTES, &reserve) != SQLITE_OK)
        return false;
    return sqlite3_exec(database, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr) == SQLITE_OK;
}

TableCheck checkTable(const std::string& databasePath, const StoreSession& session, ByteSpan root)
{
    switch (TagTable::check(databasePath, session, root)) {
    case TagTable::Check::Matches:
        return TableCheck::Matches;
    case TagTable::Check::TookHeld:
        return TableCheck::TookHeld;
    case TagTable::Check::Differs:
        return TableCheck::Differs;
    case TagTable::Check::Unreadable:
        break;
    }
    return TableCheck::Unreadable;
}

std::optional<ManifestFile> describeOnDisk(const std::string& databasePath, const StoreSession& session, bool named, const std::function<bool(const SessionNonceFields&)>& newer)
{
    {
        std::lock_guard lock(databasesLock());
        if (databases()[databasePath].lock())
            return std::nullopt;
    }
    int fd = ::open(databasePath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return std::nullopt;
    Bytes raw(headerBytes);
    bool read = readAll(fd, raw.data(), raw.size(), 0);
    auto fileHeader = read ? parseHeader(session.key(StoreKind::HeaderMAC), raw) : std::nullopt;
    auto pageKey = fileHeader ? fileKey(session.key(StoreKind::Database), fileHeader->salt) : std::nullopt;
    auto walKey = fileHeader ? fileKey(session.key(StoreKind::WALHeader), fileHeader->salt) : std::nullopt;
    if (!fileHeader || fileHeader->kind != FileKind::Database || !constantTimeEqual(fileHeader->branch, session.branch()) || !pageKey || !walKey
        || (!named && !newer(fileHeader->birth))) {
        close(fd);
        return std::nullopt;
    }
    // Every page that differs from the table as written is genuine and newer than the manifest's threshold: a page of
    // the database's own writer after the cut, never an older one put back.
    auto tails = TagTable::pageTails(databasePath);
    std::optional<std::vector<std::array<uint8_t, 32>>> before;
    if (named)
        before = TagTable::writtenFor(databasePath, session);
    else
        before.emplace();
    bool genuine = tails && before;
    uint8_t sealed[pageBytes];
    uint8_t plain[pagePlainBytes];
    for (size_t i = 0; genuine && i < tails->size(); ++i) {
        if (i < before->size() && (*before)[i] == (*tails)[i])
            continue;
        if (i == lockBytePageIndex) {
            genuine = readAll(fd, sealed, pageBytes, static_cast<off_t>(header + static_cast<int64_t>(i) * page)) && allZero(sealed, pageBytes);
            continue;
        }
        auto fields = parseSessionNonce(ByteSpan((*tails)[i].data(), nonceBytes));
        genuine = fields && newer(*fields) && readAll(fd, sealed, pageBytes, static_cast<off_t>(header + static_cast<int64_t>(i) * page))
            && decryptPageInto(*pageKey, fileHeader->salt, mainPlace, i + 1, ByteSpan(sealed, pageBytes), std::span<uint8_t>(plain, pagePlainBytes));
    }
    close(fd);
    if (!genuine)
        return std::nullopt;
    Database database;
    database.session = StoreSession::forRoot(session.root());
    database.path = databasePath;
    database.salt = fileHeader->salt;
    database.birth = fileHeader->birth;
    database.pageKey = std::move(*pageKey);
    database.walKey = std::move(*walKey);
    if (!database.session || !database.table.holdPages(databasePath, session, !named))
        return std::nullopt;
    database.readWAL();
    return database.describe(false, 0);
}

std::optional<ManifestFile> describeAsWritten(const std::string& databasePath, const StoreSession& session)
{
    {
        std::lock_guard lock(databasesLock());
        if (databases()[databasePath].lock())
            return std::nullopt;
    }
    int fd = ::open(databasePath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return std::nullopt;
    Bytes raw(headerBytes);
    bool read = readAll(fd, raw.data(), raw.size(), 0);
    close(fd);
    auto fileHeader = read ? parseHeader(session.key(StoreKind::HeaderMAC), raw) : std::nullopt;
    auto pageKey = fileHeader ? fileKey(session.key(StoreKind::Database), fileHeader->salt) : std::nullopt;
    auto walKey = fileHeader ? fileKey(session.key(StoreKind::WALHeader), fileHeader->salt) : std::nullopt;
    if (!fileHeader || fileHeader->kind != FileKind::Database || !constantTimeEqual(fileHeader->branch, session.branch()) || !pageKey || !walKey)
        return std::nullopt;
    auto tails = TagTable::pageTails(databasePath);
    auto written = TagTable::writtenFor(databasePath, session);
    if (!tails || !written)
        return std::nullopt;
    size_t length = (tails->size() + entriesPerBlock - 1) / entriesPerBlock * entriesPerBlock;
    if (written->size() != length)
        return std::nullopt;
    for (size_t i = 0; i < length; ++i) {
        if ((*written)[i] != (i < tails->size() ? (*tails)[i] : std::array<uint8_t, 32> { }))
            return std::nullopt;
    }
    Database database;
    database.session = StoreSession::forRoot(session.root());
    database.path = databasePath;
    database.salt = fileHeader->salt;
    database.birth = fileHeader->birth;
    database.pageKey = std::move(*pageKey);
    database.walKey = std::move(*walKey);
    if (!database.session || !database.table.loadWritten(databasePath, session))
        return std::nullopt;
    database.readWAL();
    return database.describe(false, 0);
}

bool takeHeldTable(const std::string& databasePath, const StoreSession& session)
{
    return TagTable::takeHeld(databasePath, session);
}

void removeCompanions(const std::string& databasePath)
{
    if (!StoreSession::forPath(databasePath))
        return;
    unlink((databasePath + ".bpt").c_str());
    unlink((databasePath + ".bpt-new").c_str());
    unlink((databasePath + ".bpt-new.tmp").c_str());
    unlink((databasePath + ".bpt-held").c_str());
    unlink((databasePath + ".bpt-held.tmp").c_str());
    noteRemoved(*StoreSession::forPath(databasePath), databasePath);
}

Counters counters()
{
    auto& t = tally();
    return { t.mainOpens, t.walOpens, t.rollbackJournalRefusals, t.memoryFiles, t.otherOpens, t.pageWrites, t.walHeaderWrites,
        t.walFrameHeaderWrites, t.walPageWrites, t.walFrameWrites, t.otherWrites, t.subPageReads, t.otherReads, t.authenticationFailures,
        t.reservedNotZero, t.pageSizeMismatches, t.concurrentConnections };
}

void writeCounters()
{
    // The counters lie in the store's root: once the write right ended, that file stays as it is too.
    if (StoreSession::writeRightEnded())
        return;
    std::string root;
    {
        std::lock_guard lock(databasesLock());
        for (auto& entry : databases()) {
            if (auto database = entry.second.lock()) {
                root = database->session->root();
                break;
            }
        }
    }
    static auto* lastRoot = new std::string;
    static auto* lastLock = new std::mutex;
    {
        std::lock_guard lock(*lastLock);
        if (root.empty())
            root = *lastRoot;
        else
            *lastRoot = root;
    }
    if (root.empty())
        return;
    auto c = counters();
    char text[1024];
    int length = snprintf(text, sizeof(text),
        "{\"mainOpens\":%llu,\"walOpens\":%llu,\"rollbackJournalRefusals\":%llu,\"memoryFiles\":%llu,\"otherOpens\":%llu,"
        "\"pageWrites\":%llu,\"walHeaderWrites\":%llu,\"walFrameHeaderWrites\":%llu,\"walPageWrites\":%llu,\"walFrameWrites\":%llu,\"otherWrites\":%llu,"
        "\"subPageReads\":%llu,\"otherReads\":%llu,\"authenticationFailures\":%llu,\"reservedNotZero\":%llu,"
        "\"pageSizeMismatches\":%llu,\"concurrentConnections\":%llu}\n",
        static_cast<unsigned long long>(c.mainOpens), static_cast<unsigned long long>(c.walOpens),
        static_cast<unsigned long long>(c.rollbackJournalRefusals), static_cast<unsigned long long>(c.memoryFiles),
        static_cast<unsigned long long>(c.otherOpens), static_cast<unsigned long long>(c.pageWrites),
        static_cast<unsigned long long>(c.walHeaderWrites), static_cast<unsigned long long>(c.walFrameHeaderWrites),
        static_cast<unsigned long long>(c.walPageWrites), static_cast<unsigned long long>(c.walFrameWrites), static_cast<unsigned long long>(c.otherWrites),
        static_cast<unsigned long long>(c.subPageReads), static_cast<unsigned long long>(c.otherReads),
        static_cast<unsigned long long>(c.authenticationFailures), static_cast<unsigned long long>(c.reservedNotZero),
        static_cast<unsigned long long>(c.pageSizeMismatches), static_cast<unsigned long long>(c.concurrentConnections));
    if (length <= 0)
        return;
    auto file = root + "/bpvfs-" + std::to_string(getpid()) + ".json";
    auto temporary = file + ".tmp";
    int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return;
    bool written = writeAll(fd, reinterpret_cast<const uint8_t*>(text), static_cast<size_t>(length), 0);
    close(fd);
    if (written)
        rename(temporary.c_str(), file.c_str());
}

} // namespace BP::SealedVFS

#pragma clang diagnostic pop
