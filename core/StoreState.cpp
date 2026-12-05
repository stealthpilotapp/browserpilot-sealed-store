// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "StoreState.h"

#include "SealSession.h"

#include <algorithm>
#include <cstring>

namespace BP::Seal {

namespace {

class Writer {
public:
    void magic(const char* mark)
    {
        uint8_t field[8] = { };
        std::memcpy(field, mark, std::strlen(mark));
        bytes(ByteSpan(field, sizeof field));
    }
    void u8(uint8_t value) { m_out.push_back(value); }
    void u16(uint16_t value) { number(value, 2); }
    void u32(uint32_t value) { number(value, 4); }
    void u64(uint64_t value) { number(value, 8); }
    void bytes(ByteSpan value) { m_out.insert(m_out.end(), value.begin(), value.end()); }
    // A fixed field: its size exactly, or empty for zeros.
    bool fixed(ByteSpan value, size_t size)
    {
        if (value.empty()) {
            m_out.insert(m_out.end(), size, 0);
            return true;
        }
        if (value.size() != size)
            return false;
        bytes(value);
        return true;
    }
    Bytes take() { return std::move(m_out); }

private:
    void number(uint64_t value, size_t size)
    {
        for (size_t i = size; i-- > 0;)
            m_out.push_back(static_cast<uint8_t>(value >> (8 * i)));
    }
    Bytes m_out;
};

class Reader {
public:
    explicit Reader(ByteSpan data)
        : m_data(data)
    {
    }
    bool take(size_t size, Bytes& out)
    {
        if (m_data.size() - m_at < size)
            return false;
        out.assign(m_data.begin() + m_at, m_data.begin() + m_at + size);
        m_at += size;
        return true;
    }
    bool number(size_t size, uint64_t& out)
    {
        if (m_data.size() - m_at < size)
            return false;
        out = 0;
        for (size_t i = 0; i < size; ++i)
            out = out << 8 | m_data[m_at++];
        return true;
    }
    bool u8(uint8_t& out)
    {
        uint64_t value;
        return number(1, value) && (out = static_cast<uint8_t>(value), true);
    }
    bool u16(uint16_t& out)
    {
        uint64_t value;
        return number(2, value) && (out = static_cast<uint16_t>(value), true);
    }
    bool u32(uint32_t& out)
    {
        uint64_t value;
        return number(4, value) && (out = static_cast<uint32_t>(value), true);
    }
    bool u64(uint64_t& out) { return number(8, out); }
    bool flag(bool& out)
    {
        uint8_t value;
        if (!u8(value) || value > 1)
            return false;
        out = value;
        return true;
    }
    bool magic(const char* mark)
    {
        Bytes field;
        if (!take(8, field))
            return false;
        uint8_t want[8] = { };
        std::memcpy(want, mark, std::strlen(mark));
        return std::equal(field.begin(), field.end(), want);
    }
    size_t left() const { return m_data.size() - m_at; }
    bool done() const { return m_at == m_data.size(); }

private:
    ByteSpan m_data;
    size_t m_at { 0 };
};

bool isZero(ByteSpan bytes)
{
    return std::all_of(bytes.begin(), bytes.end(), [](uint8_t byte) { return !byte; });
}

// A path of a manifest record: relative, '/'-separated, no empty, '.' or '..' part, 1 to 1024 bytes.
bool validPath(std::string_view path)
{
    if (path.empty() || path.size() > 1024 || path.find('\0') != std::string_view::npos)
        return false;
    size_t start = 0;
    while (start <= path.size()) {
        size_t end = path.find('/', start);
        if (end == std::string_view::npos)
            end = path.size();
        auto part = path.substr(start, end - start);
        if (part.empty() || part == "." || part == "..")
            return false;
        start = end + 1;
    }
    return true;
}

bool hasOnceRecord(FileKind kind)
{
    return kind == FileKind::Jar || kind == FileKind::WebCrypto || kind == FileKind::Proxy || kind == FileKind::HSTS;
}

} // namespace

std::optional<bool> newerThanCut(uint32_t ssn, ByteSpan hw, uint64_t hw0, ByteSpan nonce)
{
    auto fields = parseSessionNonce(nonce);
    if (!fields || hw.size() != nonceBytes)
        return std::nullopt;
    if (fields->lane)
        return std::lexicographical_compare(hw.begin(), hw.end(), nonce.begin(), nonce.end());
    return fields->ssn > ssn || (fields->ssn == ssn && fields->counter > hw0);
}

void wipe(Bytes& bytes)
{
    volatile uint8_t* at = bytes.data();
    for (size_t i = 0; i < bytes.size(); ++i)
        at[i] = 0;
    bytes.clear();
}

std::optional<Bytes> encodeStateFile(const StateFile& state)
{
    if (state.operation == stateNoOperation) {
        if (!state.op.empty() || !state.operationBytes.empty())
            return std::nullopt;
    } else if (state.operation == stateBirth) {
        if (state.op.size() != idBytes || state.operationBytes.size() != wrapBytes)
            return std::nullopt;
    } else
        return std::nullopt;
    Writer out;
    out.magic("BPST1");
    out.u32(1);
    if (!out.fixed(state.branch, branchBytes) || !out.fixed(state.cur, tokenBytes) || !out.fixed(state.next, tokenBytes) || !out.fixed(state.root, rootBytes))
        return std::nullopt;
    out.u64(state.rseq);
    out.u64(state.hrev);
    out.u8(state.dirty);
    out.u8(state.operation);
    out.fixed(state.op, idBytes);
    out.u16(static_cast<uint16_t>(state.operationBytes.size()));
    out.bytes(state.operationBytes);
    return out.take();
}

std::optional<StateFile> decodeStateFile(ByteSpan data)
{
    Reader in(data);
    StateFile state;
    uint32_t version;
    uint16_t length;
    if (!in.magic("BPST1") || !in.u32(version) || version != 1 || !in.take(branchBytes, state.branch) || !in.take(tokenBytes, state.cur) || !in.take(tokenBytes, state.next) || !in.take(rootBytes, state.root)
        || !in.u64(state.rseq) || !in.u64(state.hrev) || !in.flag(state.dirty) || !in.u8(state.operation) || !in.take(idBytes, state.op) || !in.u16(length) || !in.take(length, state.operationBytes) || !in.done())
        return std::nullopt;
    bool none = state.operation == stateNoOperation && isZero(state.op) && state.operationBytes.empty();
    bool birth = state.operation == stateBirth && state.operationBytes.size() == wrapBytes;
    if (!none && !birth)
        return std::nullopt;
    return state;
}

std::optional<Bytes> encodeManifest(const Manifest& manifest)
{
    auto files = manifest.files;
    std::sort(files.begin(), files.end(), [](const ManifestFile& a, const ManifestFile& b) { return a.salt < b.salt; });
    auto hw = manifest.hw.ssn ? sessionNonce(manifest.hw) : std::optional<std::array<uint8_t, nonceBytes>>(std::array<uint8_t, nonceBytes> { });
    if (!hw || manifest.hw0 > maxLaneCounter)
        return std::nullopt;
    Writer out;
    out.magic("BPMF1");
    out.u32(1);
    out.u64(manifest.rseq);
    if (!out.fixed(manifest.prev, rootBytes))
        return std::nullopt;
    out.u32(manifest.ssn);
    out.u32(manifest.wg);
    out.bytes(*hw);
    out.u64(manifest.hw0);
    if (!out.fixed(manifest.cur, tokenBytes))
        return std::nullopt;
    out.u64(manifest.hrev);
    out.u8(manifest.dirty);
    out.u32(static_cast<uint32_t>(files.size()));
    for (size_t i = 0; i < files.size(); ++i) {
        const auto& file = files[i];
        if (file.salt.size() != saltBytes || (i && files[i - 1].salt == file.salt) || !validPath(file.path))
            return std::nullopt;
        auto birth = sessionNonce(file.birth);
        if (!birth)
            return std::nullopt;
        out.bytes(file.salt);
        out.u32(static_cast<uint32_t>(file.kind));
        out.bytes(*birth);
        out.u16(static_cast<uint16_t>(file.path.size()));
        out.bytes(ByteSpan(reinterpret_cast<const uint8_t*>(file.path.data()), file.path.size()));
        if (file.kind == FileKind::Database) {
            if (file.tableRoot.size() != rootBytes)
                return std::nullopt;
            out.u64(file.pages);
            out.bytes(file.tableRoot);
            out.u8(file.wal);
            if (file.wal) {
                out.u32(file.walSalt1);
                out.u32(file.walSalt2);
                out.u64(file.frames);
                if (!out.fixed(file.frameChain, rootBytes))
                    return std::nullopt;
            }
        } else if (hasOnceRecord(file.kind)) {
            if (file.nonce.size() != nonceBytes || file.tag.size() != tagBytes)
                return std::nullopt;
            out.bytes(file.nonce);
            out.bytes(file.tag);
        } else
            return std::nullopt;
    }
    return out.take();
}

std::optional<Manifest> decodeManifest(ByteSpan data)
{
    Reader in(data);
    Manifest manifest;
    uint32_t version, count;
    Bytes hw;
    if (!in.magic("BPMF1") || !in.u32(version) || version != 1 || !in.u64(manifest.rseq) || !in.take(rootBytes, manifest.prev) || !in.u32(manifest.ssn) || !in.u32(manifest.wg) || !in.take(nonceBytes, hw)
        || !in.u64(manifest.hw0) || !in.take(tokenBytes, manifest.cur) || !in.u64(manifest.hrev) || !in.flag(manifest.dirty) || !in.u32(count))
        return std::nullopt;
    auto fields = parseSessionNonce(hw);
    if (!fields || (fields->ssn && !fields->lane) || manifest.hw0 > maxLaneCounter)
        return std::nullopt;
    manifest.hw = *fields;
    for (uint32_t i = 0; i < count; ++i) {
        ManifestFile file;
        uint32_t kind;
        uint16_t length;
        Bytes birth, path;
        if (!in.take(saltBytes, file.salt) || !in.u32(kind) || !in.take(nonceBytes, birth) || !in.u16(length) || !in.take(length, path))
            return std::nullopt;
        file.kind = static_cast<FileKind>(kind);
        file.path.assign(path.begin(), path.end());
        auto birthFields = parseSessionNonce(birth);
        if (!birthFields || !validPath(file.path) || (i && !(manifest.files.back().salt < file.salt)))
            return std::nullopt;
        file.birth = *birthFields;
        if (file.kind == FileKind::Database) {
            if (!in.u64(file.pages) || !in.take(rootBytes, file.tableRoot) || !in.flag(file.wal))
                return std::nullopt;
            if (file.wal && (!in.u32(file.walSalt1) || !in.u32(file.walSalt2) || !in.u64(file.frames) || !in.take(rootBytes, file.frameChain)))
                return std::nullopt;
        } else if (hasOnceRecord(file.kind)) {
            if (!in.take(nonceBytes, file.nonce) || !in.take(tagBytes, file.tag))
                return std::nullopt;
        } else
            return std::nullopt;
        manifest.files.push_back(std::move(file));
    }
    if (!in.done())
        return std::nullopt;
    return manifest;
}

std::optional<Bytes> sealPassport(ByteSpan encryptionKey, const PassportOpen& open, ByteSpan nonce, std::span<const PendingRoot> pending, ByteSpan manifest)
{
    if (open.branch.size() != branchBytes || open.keyID.size() != idBytes || open.wrap.size() != wrapBytes || nonce.size() != nonceBytes || pending.size() > UINT16_MAX)
        return std::nullopt;
    Writer plain;
    plain.u16(static_cast<uint16_t>(pending.size()));
    for (size_t i = 0; i < pending.size(); ++i) {
        if ((i && pending[i].rseq <= pending[i - 1].rseq) || pending[i].root.size() != rootBytes)
            return std::nullopt;
        plain.u64(pending[i].rseq);
        plain.bytes(pending[i].root);
    }
    plain.bytes(manifest);
    auto content = plain.take();
    Writer out;
    out.magic("BPPS1");
    out.u32(open.format);
    out.u32(open.minReader);
    out.bytes(open.branch);
    out.bytes(open.keyID);
    out.u32(open.generation);
    out.bytes(open.wrap);
    out.u32(static_cast<uint32_t>(nonceBytes + content.size() + tagBytes));
    auto file = out.take();
    auto sealed = seal(encryptionKey, nonce, content, sha256(file));
    wipe(content);
    if (!sealed)
        return std::nullopt;
    file.insert(file.end(), nonce.begin(), nonce.end());
    file.insert(file.end(), sealed->begin(), sealed->end());
    return file;
}

std::optional<Passport> openPassport(ByteSpan encryptionKey, ByteSpan file)
{
    Reader in(file);
    Passport passport;
    uint32_t sealedLength;
    Bytes nonce, sealed;
    if (!in.magic("BPPS1") || !in.u32(passport.open.format) || !in.u32(passport.open.minReader) || !in.take(branchBytes, passport.open.branch) || !in.take(idBytes, passport.open.keyID)
        || !in.u32(passport.open.generation) || !in.take(wrapBytes, passport.open.wrap) || !in.u32(sealedLength) || sealedLength != in.left() || sealedLength < nonceBytes + tagBytes
        || !in.take(nonceBytes, nonce) || !in.take(in.left(), sealed))
        return std::nullopt;
    auto content = open(encryptionKey, nonce, sealed, sha256(file.first(passportOpenBytes)));
    if (!content)
        return std::nullopt;
    Reader plain(*content);
    uint16_t count;
    if (!plain.u16(count))
        return std::nullopt;
    for (uint16_t i = 0; i < count; ++i) {
        PendingRoot entry;
        if (!plain.u64(entry.rseq) || !plain.take(rootBytes, entry.root) || (i && entry.rseq <= passport.pending.back().rseq))
            return std::nullopt;
        passport.pending.push_back(std::move(entry));
    }
    plain.take(plain.left(), passport.manifest);
    wipe(*content);
    return passport;
}

namespace {

// S and W from sk, P_k from ph. The caller wipes all three.
DataKeyResult openHalves(ByteSpan skShared, ByteSpan phShared, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField, ByteSpan personHalfTransfer, Bytes& serverHalf, Bytes& wrap, Bytes& personHalf)
{
    auto serverRecords = openServerKeyField(skShared, ticket, profileID, serverKeyField);
    if (!serverRecords)
        return DataKeyResult::ServerKeyFieldInvalid;
    for (auto& record : *serverRecords) {
        if (record.type == ServerKeyRecord::ServerHalf)
            serverHalf = record.value;
        else if (record.type == ServerKeyRecord::Wrap)
            wrap = record.value;
        wipe(record.value);
    }
    auto personRecords = openPersonHalfTransfer(phShared, ticket, profileID, personHalfTransfer);
    for (auto& record : personRecords ? *personRecords : std::vector<ServerKeyField> { }) {
        if (record.type == ServerKeyRecord::ServerHalf)
            personHalf = record.value;
        wipe(record.value);
    }
    if (serverHalf.size() != keyBytes)
        return DataKeyResult::ServerKeyFieldInvalid;
    if (personHalf.size() != keyBytes)
        return DataKeyResult::PersonHalfInvalid;
    return DataKeyResult::Opened;
}

std::optional<Bytes> unwrapWith(ByteSpan serverHalf, ByteSpan personHalf, ByteSpan keyID, uint32_t generation, ByteSpan branch, ByteSpan wrapped)
{
    auto wrapping = wrapKey(serverHalf, personHalf, keyID, generation);
    auto opened = wrapping && wrapped.size() == wrapBytes ? unwrap(*wrapping, wrapped, keyID, generation, branch) : std::nullopt;
    if (wrapping)
        wipe(*wrapping);
    if (opened && opened->size() != keyBytes) {
        wipe(*opened);
        return std::nullopt;
    }
    return opened;
}

} // namespace

DataKeyResult openDataKey(ByteSpan skShared, ByteSpan phShared, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField, ByteSpan personHalfTransfer, ByteSpan keyID, uint32_t generation, ByteSpan branch, Bytes& dataKey, Bytes& wrap)
{
    dataKey.clear();
    wrap.clear();
    Bytes serverHalf, personHalf;
    auto result = openHalves(skShared, phShared, ticket, profileID, serverKeyField, personHalfTransfer, serverHalf, wrap, personHalf);
    if (result == DataKeyResult::Opened && wrap.empty())
        result = DataKeyResult::NoWrap;
    if (result == DataKeyResult::Opened) {
        if (auto opened = unwrapWith(serverHalf, personHalf, keyID, generation, branch, wrap))
            dataKey = std::move(*opened);
        else
            result = DataKeyResult::PersonHalfWrong;
    }
    wipe(serverHalf);
    wipe(personHalf);
    return result;
}

DataKeyResult birthDataKey(ByteSpan skShared, ByteSpan phShared, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField, ByteSpan personHalfTransfer, ByteSpan keyID, uint32_t generation, ByteSpan keptWrap, Bytes& branch, Bytes& dataKey, Bytes& wrapped, bool& born)
{
    dataKey.clear();
    wrapped.clear();
    born = false;
    Bytes serverHalf, serverWrap, personHalf;
    auto result = openHalves(skShared, phShared, ticket, profileID, serverKeyField, personHalfTransfer, serverHalf, serverWrap, personHalf);
    // A record that holds a wrap is not unborn: its store opens with that wrap, never with a new one.
    if (result == DataKeyResult::Opened && !serverWrap.empty())
        result = DataKeyResult::ServerKeyFieldInvalid;
    if (result == DataKeyResult::Opened) {
        auto kept = !keptWrap.empty() && branch.size() == branchBytes ? unwrapWith(serverHalf, personHalf, keyID, generation, branch, keptWrap) : std::nullopt;
        if (kept) {
            dataKey = std::move(*kept);
            wrapped.assign(keptWrap.begin(), keptWrap.end());
        } else {
            // Nothing kept, or a kept birth the server's half no longer opens (a reset gave a new one): no byte was
            // written under it, since the store starts only once the server confirmed the birth, so a new key costs
            // nothing.
            auto made = StoreSession::random(keyBytes);
            auto madeBranch = StoreSession::random(branchBytes);
            auto wrapping = wrapKey(serverHalf, personHalf, keyID, generation);
            auto sealedWrap = wrapping ? wrap(*wrapping, made, keyID, generation, madeBranch, StoreSession::random(nonceBytes)) : std::nullopt;
            if (wrapping)
                wipe(*wrapping);
            if (sealedWrap) {
                dataKey = std::move(made);
                branch = std::move(madeBranch);
                wrapped = std::move(*sealedWrap);
                born = true;
            } else {
                wipe(made);
                result = DataKeyResult::PersonHalfInvalid;
            }
        }
    }
    wipe(serverHalf);
    wipe(serverWrap);
    wipe(personHalf);
    return result;
}

} // namespace BP::Seal
