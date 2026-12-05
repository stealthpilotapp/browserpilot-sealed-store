// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include <bp/BPSealedABI.h>

#include "Admission.h"
#include "Control.h"
#include "NetworkGate.h"
#include "HomeNetwork.h"
#include "LocalAttempts.h"
#include "NetworkFront.h"
#include "NetworkLock.h"
#include "NetworkRoute.h"
#include "TrustFetch.h"
#include "WriteRight.h"
#include "ProcessFolder.h"
#include "SealSession.h"
#include "SealedFile.h"
#include "SealedOPFS.h"
#include "SealedStream.h"
#include "SealedVFS.h"
#include "StoreState.h"
#include "StoreCut.h"
#include "StoreAdopt.h"
#include "StoreFork.h"
#include "StoreVerify.h"

#include <algorithm>
#include <mach/mach_time.h>
#include <atomic>
#include <map>
#include <mutex>
#include <cstdio>
#include <cstring>
#include <set>
#include <string>
#include <removefile.h>
#include <memory>
#include <optional>
#include <span>
#include <vector>

// The C entries walk the caller's pointer and length as the spans the core takes.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"

using namespace BP;

struct bp_sealed_file_writer {
    std::unique_ptr<SealedFile::Writer> writer;
};

struct bp_sealed_stream {
    std::unique_ptr<SealedStream::Reader> reader;
};

struct bp_sealed_opfs_file {
    SealedOPFS::File file;
};

struct bp_sealed_opfs_writable {
    std::unique_ptr<SealedOPFS::Writable> writable;
};

namespace {

// Set for the process's life once a consumer of another BP_SEALED_ABI said its number (bp_sealed_abi_accept).
std::atomic<bool>& refusedConsumer()
{
    static std::atomic<bool> refused { false };
    return refused;
}

} // namespace

uint32_t bp_sealed_abi(void)
{
    return BP_SEALED_ABI;
}

bool bp_sealed_store_start(const char* root, const uint8_t* dataKey, size_t dataKeyLength, const uint8_t* branch, size_t branchLength, uint32_t ssn, bool hasLane, uint16_t lane)
{
    if (!root || refusedConsumer())
        return false;
    bool first = !Seal::StoreSession::forRoot(root);
    auto session = Seal::StoreSession::start(root, Seal::ByteSpan(dataKey, dataKeyLength), Seal::ByteSpan(branch, branchLength), ssn, hasLane ? std::optional<uint16_t>(lane) : std::nullopt);
    if (!session)
        return false;
    // Every network process's store starts with the store's check (the lane handover): a launch takes
    // over what the launches before it left, or it does not start.
    if (first && session->lane() && !Seal::verifyNetworkStart(*session).empty())
        return false;
    return true;
}

void bp_sealed_set_nonce_trace(void (*trace)(const uint8_t* keyPrint, const uint8_t* nonce))
{
    Seal::setNonceTrace(trace);
}

bool bp_sealed_store_holds(const char* path)
{
    return path && SealedFile::isSealed(path);
}

uint64_t bp_sealed_logical_file_size(const char* path, uint64_t physicalSize)
{
    return path ? Seal::logicalFileSize(path, physicalSize) : physicalSize;
}

bool BPSealedStoreWriteFile(const char* path, uint32_t kind, const uint8_t* plain, size_t size)
{
    auto session = path ? Seal::StoreSession::forPath(path) : nullptr;
    return session && session->writeSingleFile(path, static_cast<Seal::FileKind>(kind), Seal::ByteSpan(plain, size));
}

bool BPSealedStoreReadFile(const char* path, uint32_t kind, uint8_t* out, size_t capacity, size_t* size)
{
    auto session = path ? Seal::StoreSession::forPath(path) : nullptr;
    if (!session)
        return false;
    auto plain = session->readSingleFile(path, static_cast<Seal::FileKind>(kind));
    if (!plain || plain->size() > capacity)
        return false;
    std::memcpy(out, plain->data(), plain->size());
    *size = plain->size();
    return true;
}

bool bp_sealed_file_write(const char* path, const uint8_t* content, size_t length)
{
    return path && SealedFile::write(path, std::span<const uint8_t>(content, length));
}

bool bp_sealed_file_read_into(const char* path, uint64_t limit, uint8_t* (*allocate)(void* context, size_t length), void* context)
{
    if (!path || !allocate)
        return false;
    return SealedFile::readInto(path, limit, [&](size_t length) -> std::span<uint8_t> {
        uint8_t* memory = allocate(context, length);
        if (!memory)
            return { };
        return { memory, length };
    });
}

bp_sealed_file_writer* bp_sealed_file_writer_create(const char* path)
{
    auto writer = path ? SealedFile::Writer::create(path) : nullptr;
    return writer ? new bp_sealed_file_writer { std::move(writer) } : nullptr;
}

bool bp_sealed_file_writer_append(bp_sealed_file_writer* writer, const uint8_t* data, size_t length)
{
    return writer && writer->writer->append(std::span<const uint8_t>(data, length));
}

bool bp_sealed_file_writer_finish(bp_sealed_file_writer* writer)
{
    return writer && writer->writer->finish();
}

void bp_sealed_file_writer_close(bp_sealed_file_writer* writer)
{
    delete writer;
}

bp_sealed_stream* bp_sealed_stream_open(const char* path)
{
    auto reader = path ? SealedStream::Reader::open(path) : nullptr;
    return reader ? new bp_sealed_stream { std::move(reader) } : nullptr;
}

uint64_t bp_sealed_stream_length(bp_sealed_stream* stream)
{
    return stream ? stream->reader->length() : 0;
}

bool bp_sealed_stream_read(bp_sealed_stream* stream, uint64_t offset, uint8_t* out, size_t length)
{
    return stream && stream->reader->read(offset, std::span<uint8_t>(out, length));
}

void bp_sealed_stream_close(bp_sealed_stream* stream)
{
    delete stream;
}

bool bp_sealed_stream_content_length(const char* path, uint64_t* length)
{
    auto content = path ? SealedStream::length(path) : std::nullopt;
    if (!content)
        return false;
    *length = *content;
    return true;
}

bool bp_sealed_stream_each_part(const char* path, bool (*sink)(void* context, const uint8_t* part, size_t length), void* context)
{
    if (!path || !sink)
        return false;
    return SealedStream::forEachPart(path, [&](std::span<const uint8_t> part) {
        return sink(context, part.data(), part.size());
    });
}

bool bp_sealed_stream_seal_copy(const char* from, const char* to)
{
    return from && to && SealedStream::sealCopy(from, to);
}

bool bp_sealed_opfs_prepare(const char* path, uint8_t* key, size_t capacity, size_t* length)
{
    auto prepared = path ? SealedOPFS::prepare(path) : std::nullopt;
    if (!prepared || prepared->size() > capacity)
        return false;
    std::memcpy(key, prepared->data(), prepared->size());
    *length = prepared->size();
    return true;
}

bp_sealed_opfs_file* bp_sealed_opfs_file_open(int fd, const uint8_t* key, size_t keyLength)
{
    return new bp_sealed_opfs_file { SealedOPFS::File(fd, Seal::ByteSpan(key, keyLength)) };
}

bool bp_sealed_opfs_file_size(bp_sealed_opfs_file* file, uint64_t* size)
{
    auto length = file ? file->file.size() : std::nullopt;
    if (!length)
        return false;
    *size = *length;
    return true;
}

bool bp_sealed_opfs_file_read(bp_sealed_opfs_file* file, uint8_t* out, size_t length, uint64_t at, size_t* got)
{
    auto read = file ? file->file.read(std::span<uint8_t>(out, length), at) : std::nullopt;
    if (!read)
        return false;
    *got = *read;
    return true;
}

bool bp_sealed_opfs_file_write(bp_sealed_opfs_file* file, const uint8_t* data, size_t length, uint64_t at, size_t* written)
{
    auto wrote = file ? file->file.write(std::span<const uint8_t>(data, length), at) : std::nullopt;
    if (!wrote)
        return false;
    *written = *wrote;
    return true;
}

bool bp_sealed_opfs_file_truncate(bp_sealed_opfs_file* file, uint64_t length)
{
    return file && file->file.truncate(length);
}

bool bp_sealed_opfs_file_flush(bp_sealed_opfs_file* file)
{
    return file && file->file.flush();
}

void bp_sealed_opfs_file_close(bp_sealed_opfs_file* file)
{
    delete file;
}

bp_sealed_opfs_writable* bp_sealed_opfs_writable_create(const char* target, bool keepExistingData)
{
    auto writable = target ? SealedOPFS::Writable::create(target, keepExistingData) : nullptr;
    return writable ? new bp_sealed_opfs_writable { std::move(writable) } : nullptr;
}

bool bp_sealed_opfs_writable_write(bp_sealed_opfs_writable* stream, const uint8_t* data, size_t length, bool hasOffset, uint64_t offset)
{
    return stream && stream->writable->write(std::span<const uint8_t>(data, length), hasOffset ? std::optional<uint64_t>(offset) : std::nullopt);
}

bool bp_sealed_opfs_writable_seek(bp_sealed_opfs_writable* stream, uint64_t position)
{
    return stream && stream->writable->seek(position);
}

bool bp_sealed_opfs_writable_truncate(bp_sealed_opfs_writable* stream, uint64_t length)
{
    return stream && stream->writable->truncate(length);
}

uint64_t bp_sealed_opfs_writable_position(bp_sealed_opfs_writable* stream)
{
    return stream ? stream->writable->position() : 0;
}

bool bp_sealed_opfs_writable_commit(bp_sealed_opfs_writable* stream)
{
    return stream && stream->writable->commit();
}

void bp_sealed_opfs_writable_close(bp_sealed_opfs_writable* stream)
{
    delete stream;
}

bool bp_sealed_vfs_install(void)
{
    return SealedVFS::install();
}

const char* bp_sealed_vfs_for(const char* path)
{
    return path ? SealedVFS::vfsFor(path) : nullptr;
}

bool bp_sealed_vfs_prepare(void* database)
{
    return database && SealedVFS::prepare(static_cast<sqlite3*>(database));
}

void bp_sealed_vfs_remove_companions(const char* databasePath)
{
    if (databasePath)
        SealedVFS::removeCompanions(databasePath);
}

namespace {

bool copyPath(const std::string& from, char* path, size_t capacity)
{
    if (!path || from.size() + 1 > capacity)
        return false;
    std::memcpy(path, from.c_str(), from.size() + 1);
    return true;
}

} // namespace

bool bp_sealed_store_gate(const char* root, bool sealIsReal, bool ephemeral)
{
    return !refusedConsumer() && (ephemeral || !sealIsReal || (root && Seal::StoreSession::forRoot(root)));
}

bool bp_sealed_file_read_placed_into(const char* path, uint64_t limit, uint8_t* (*allocate)(void* context, size_t length), void* context)
{
    if (!path || !allocate)
        return false;
    return SealedFile::readInto(path, limit, [&](size_t length) -> std::span<uint8_t> {
        auto* memory = allocate(context, length);
        return memory ? std::span<uint8_t>(memory, length) : std::span<uint8_t>();
    }, true);
}

bool bp_sealed_process_has_store(void)
{
    return !!Seal::StoreSession::only();
}

struct bp_sealed_file_writer* bp_sealed_staged_writer_create(char* path, size_t capacity)
{
    std::string staged;
    auto writer = SealedFile::createStaged(staged);
    if (!writer || !copyPath(staged, path, capacity))
        return nullptr;
    return new bp_sealed_file_writer { std::move(writer) };
}

bool bp_sealed_staged_publish(const char* staged, const char* to)
{
    return staged && to && SealedFile::publishStaged(staged, to);
}

bool bp_sealed_process_folder(const char* parent, const char* prefix, char* path, size_t capacity)
{
    if (!parent || !prefix || !*prefix)
        return false;
    auto folder = ProcessFolder::make(parent, prefix);
    if (!folder)
        return false;
    if (copyPath(*folder, path, capacity))
        return true;
    removefile(folder->c_str(), nullptr, REMOVEFILE_RECURSIVE);
    return false;
}

void bp_sealed_admission_begin(uint64_t session)
{
    Admission::begin(session);
}

void bp_sealed_admission_end(uint64_t session, bool made)
{
    Admission::end(session, made);
}

bool bp_sealed_admission_pending(uint64_t session)
{
    return Admission::pending(session);
}

bool bp_sealed_admission_wait(uint64_t session, void (*run)(void* context, bool made), void* context)
{
    if (!run)
        return false;
    return Admission::wait(session, [run, context](bool made) {
        run(context, made);
    });
}

void bp_sealed_network_gate_set(uint64_t session, uint64_t end, bool network)
{
    NetworkGate::set(session, end, network);
}

void bp_sealed_network_gate_close(uint64_t session)
{
    NetworkGate::close(session);
}

bool bp_sealed_network_gate_allows(uint64_t session, uint64_t now, bool sealIsReal)
{
    return !refusedConsumer() && NetworkGate::allows(session, now, sealIsReal);
}

uint64_t bp_sealed_network_gate_watch(uint64_t session, void (*closed)(void* context), void* context)
{
    if (!closed)
        return 0;
    return NetworkGate::watch(session, [closed, context] {
        closed(context);
    });
}

void bp_sealed_network_gate_unwatch(uint64_t watch)
{
    NetworkGate::unwatch(watch);
}

void bp_sealed_route_set(uint64_t session, size_t named, bool putOn)
{
    NetworkRoute::set(session, named, putOn);
}

void bp_sealed_route_forget(uint64_t session)
{
    NetworkRoute::forget(session);
    TrustFetch::forget(session);
}

bool bp_sealed_route_allows_session_loads(uint64_t session)
{
    return NetworkRoute::allowsSessionLoads(session);
}

bool bp_sealed_route_allows_own_dial(uint64_t session)
{
    return NetworkRoute::allowsOwnDial(session);
}

bool bp_sealed_route_allows_unsessioned(uint64_t now, bool sealIsReal)
{
    struct Moment {
        uint64_t now;
        bool sealIsReal;
    } moment { now, sealIsReal };
    return !refusedConsumer() && NetworkRoute::allowsUnsessioned(NetworkGate::sessions(), [](uint64_t session, void* context) {
        auto& at = *static_cast<Moment*>(context);
        return NetworkGate::allows(session, at.now, at.sealIsReal);
    }, &moment, sealIsReal);
}

bool bp_sealed_abi_accept(uint32_t consumerABI)
{
    if (consumerABI == BP_SEALED_ABI)
        return !refusedConsumer();
    refusedConsumer() = true;
    return false;
}

bool bp_sealed_blob_files_keep(const char* directory, const char* const* names, size_t count)
{
    if (!directory || (count && !names))
        return false;
    std::set<std::string> named;
    for (size_t i = 0; i < count; ++i) {
        if (names[i])
            named.insert(names[i]);
    }
    return SealedFile::keepOnlyNamedBlobs(directory, named);
}


int bp_sealed_data_key_open(const uint8_t* sk_shared_x, const uint8_t* ph_shared_x, const char* ticket, const uint8_t* profile_id, const uint8_t* sk, size_t sk_length, const uint8_t* ph, size_t ph_length, const uint8_t* key_id, uint32_t generation, const uint8_t* branch, uint8_t* data_key, uint8_t* wrap)
{
    if (!sk_shared_x || !ph_shared_x || !ticket || !profile_id || !sk || !ph || !key_id || !branch || !data_key || !wrap)
        return BP_SEALED_KEY_SK_INVALID;
    Seal::Bytes key, wrapped;
    auto result = Seal::openDataKey(Seal::ByteSpan(sk_shared_x, Seal::keyBytes), Seal::ByteSpan(ph_shared_x, Seal::keyBytes), ticket, Seal::ByteSpan(profile_id, Seal::idBytes), Seal::ByteSpan(sk, sk_length), Seal::ByteSpan(ph, ph_length), Seal::ByteSpan(key_id, Seal::idBytes), generation, Seal::ByteSpan(branch, Seal::branchBytes), key, wrapped);
    if (wrapped.size() == Seal::wrapBytes)
        std::memcpy(wrap, wrapped.data(), wrapped.size());
    if (result == Seal::DataKeyResult::Opened)
        std::memcpy(data_key, key.data(), key.size());
    Seal::wipe(key);
    return static_cast<int>(result);
}

int bp_sealed_data_key_birth(const uint8_t* sk_shared_x, const uint8_t* ph_shared_x, const char* ticket, const uint8_t* profile_id, const uint8_t* sk, size_t sk_length, const uint8_t* ph, size_t ph_length, const uint8_t* key_id, uint32_t generation, const uint8_t* kept_wrap, uint8_t* branch, uint8_t* data_key, uint8_t* wrap, bool* born)
{
    if (!sk_shared_x || !ph_shared_x || !ticket || !profile_id || !sk || !ph || !key_id || !branch || !data_key || !wrap || !born || refusedConsumer())
        return BP_SEALED_KEY_SK_INVALID;
    Seal::Bytes given(branch, branch + Seal::branchBytes), key, wrapped;
    auto result = Seal::birthDataKey(Seal::ByteSpan(sk_shared_x, Seal::keyBytes), Seal::ByteSpan(ph_shared_x, Seal::keyBytes), ticket, Seal::ByteSpan(profile_id, Seal::idBytes), Seal::ByteSpan(sk, sk_length), Seal::ByteSpan(ph, ph_length), Seal::ByteSpan(key_id, Seal::idBytes), generation, kept_wrap ? Seal::ByteSpan(kept_wrap, Seal::wrapBytes) : Seal::ByteSpan(), given, key, wrapped, *born);
    if (result == Seal::DataKeyResult::Opened) {
        std::memcpy(branch, given.data(), Seal::branchBytes);
        std::memcpy(data_key, key.data(), Seal::keyBytes);
        std::memcpy(wrap, wrapped.data(), Seal::wrapBytes);
    }
    Seal::wipe(key);
    return static_cast<int>(result);
}

bool bp_sealed_state_encode(const struct bp_sealed_state* state, uint8_t* out, size_t capacity, size_t* length)
{
    if (!state || !out || !length)
        return false;
    Seal::StateFile file { { state->branch, state->branch + 16 }, { state->cur, state->cur + 16 }, { state->next, state->next + 16 }, { state->root, state->root + 32 }, state->rseq, state->hrev, state->dirty, state->operation, { }, { } };
    if (state->operation) {
        file.op.assign(state->op, state->op + 16);
        file.operationBytes.assign(state->wrap, state->wrap + 60);
    }
    auto bytes = Seal::encodeStateFile(file);
    if (!bytes || bytes->size() > capacity)
        return false;
    std::memcpy(out, bytes->data(), bytes->size());
    *length = bytes->size();
    return true;
}

bool bp_sealed_state_decode(const uint8_t* data, size_t length, struct bp_sealed_state* state)
{
    auto file = data && state ? Seal::decodeStateFile(Seal::ByteSpan(data, length)) : std::nullopt;
    if (!file)
        return false;
    struct bp_sealed_state decoded { };
    std::memcpy(decoded.branch, file->branch.data(), 16);
    std::memcpy(decoded.cur, file->cur.data(), 16);
    std::memcpy(decoded.next, file->next.data(), 16);
    std::memcpy(decoded.root, file->root.data(), 32);
    decoded.rseq = file->rseq;
    decoded.hrev = file->hrev;
    decoded.dirty = file->dirty;
    decoded.operation = file->operation;
    std::memcpy(decoded.op, file->op.data(), 16);
    if (file->operationBytes.size() == 60)
        std::memcpy(decoded.wrap, file->operationBytes.data(), 60);
    *state = decoded;
    return true;
}

bool bp_sealed_passport_seal(const char* root, const uint8_t* key_id, uint32_t generation, const uint8_t* wrap, const uint8_t* pending, size_t pending_count, uint64_t rseq, const uint8_t* prev, uint32_t wg, const uint8_t* cur, uint8_t* out, size_t capacity, size_t* length, uint8_t* manifest_root)
{
    auto session = root ? Seal::StoreSession::forRoot(root) : nullptr;
    if (!session || session->lane() || !key_id || !wrap || (pending_count && !pending) || !prev || !cur || !out || !length || !manifest_root)
        return false;
    std::vector<Seal::PendingRoot> roots;
    for (size_t i = 0; i < pending_count; ++i) {
        const uint8_t* entry = pending + 40 * i;
        uint64_t value = 0;
        for (size_t b = 0; b < 8; ++b)
            value = value << 8 | entry[b];
        roots.push_back({ value, { entry + 8, entry + 40 } });
    }
    Seal::Manifest manifest;
    manifest.rseq = rseq;
    manifest.prev.assign(prev, prev + 32);
    manifest.ssn = session->ssn();
    manifest.wg = wg;
    manifest.hw0 = session->lastCounter();
    manifest.cur.assign(cur, cur + 16);
    if (auto head = Seal::passportHead(*session)) {
        manifest.hrev = head->hrev;
        manifest.dirty = head->dirty;
    }
    auto manifestBytes = Seal::encodeManifest(manifest);
    auto encryption = session->key(Seal::StoreKind::ManifestEncryption);
    auto nonce = manifestBytes ? session->nextNonce(Seal::StoreKind::ManifestEncryption, encryption) : std::nullopt;
    auto manifestMAC = manifestBytes ? Seal::manifestRoot(session->key(Seal::StoreKind::ManifestMAC), *manifestBytes) : std::nullopt;
    if (!nonce || !manifestMAC)
        return false;
    Seal::PassportOpen open { 1, 1, Seal::Bytes(session->branch().begin(), session->branch().end()), { key_id, key_id + 16 }, generation, { wrap, wrap + 60 } };
    auto file = Seal::sealPassport(encryption, open, *nonce, roots, *manifestBytes);
    if (!file || file->size() > capacity)
        return false;
    std::memcpy(out, file->data(), file->size());
    *length = file->size();
    std::memcpy(manifest_root, manifestMAC->data(), 32);
    return true;
}

namespace {

// A cut is taken once: a final one spends the lane, and every one numbers itself. One whose bytes did not fit the
// caller's room is kept, and the caller's next call for the same kind of cut with room for it is given those bytes.
struct KeptCut {
    bool final { false };
    Seal::Bytes bytes;
};
std::mutex& keptCutLock()
{
    static auto* lock = new std::mutex;
    return *lock;
}
std::map<std::string, KeptCut>& keptCuts()
{
    static auto* map = new std::map<std::string, KeptCut>;
    return *map;
}

} // namespace

bool bp_sealed_store_cut(const char* root, bool final, uint8_t* out, size_t capacity, size_t* length)
{
    if (!length || (capacity && !out))
        return false;
    auto session = root ? Seal::StoreSession::forRoot(root) : Seal::StoreSession::only();
    if (!session && root)
        return false;
    auto place = session ? session->root() : std::string();
    {
        std::lock_guard lock(keptCutLock());
        auto kept = keptCuts().find(place);
        if (kept != keptCuts().end() && kept->second.final == final) {
            *length = kept->second.bytes.size();
            if (kept->second.bytes.size() > capacity)
                return false;
            std::memcpy(out, kept->second.bytes.data(), kept->second.bytes.size());
            keptCuts().erase(kept);
            return true;
        }
        keptCuts().erase(place);
    }
    // A network process that started no store wrote nothing in it: its cut is empty, and a final one keeps it so.
    if (!session && final)
        Seal::StoreSession::spendProcessLane();
    auto cut = session ? Seal::cutStore(*session, final) : std::optional<Seal::Cut>(Seal::Cut {});
    auto bytes = cut ? Seal::encodeCut(*cut) : std::nullopt;
    if (!bytes)
        return false;
    if (session)
        Seal::noteCutBytes(*session, cut->sequence, Seal::sha256(*bytes));
    *length = bytes->size();
    if (bytes->size() > capacity) {
        std::lock_guard lock(keptCutLock());
        keptCuts()[place] = { final, std::move(*bytes) };
        return false;
    }
    std::memcpy(out, bytes->data(), bytes->size());
    return true;
}

bool bp_sealed_passport_load(const char* root, const uint8_t* file, size_t file_length)
{
    auto session = root ? Seal::StoreSession::forRoot(root) : nullptr;
    return session && !session->lane() && file && Seal::loadPassport(*session, Seal::ByteSpan(file, file_length));
}

int bp_sealed_passport_load_bound(const char* root, const uint8_t* file, size_t file_length, const uint8_t* branch, const uint8_t* server_root, uint64_t server_rseq, bool exact)
{
    auto session = root ? Seal::StoreSession::forRoot(root) : nullptr;
    if (!session || session->lane() || !branch)
        return BP_SEALED_PASSPORT_NOT_THE_SERVERS;
    Seal::ServerState server { { branch, branch + BP_SEALED_BRANCH_BYTES }, server_root ? Seal::Bytes(server_root, server_root + 32) : Seal::Bytes { }, server_rseq, exact };
    Seal::ByteSpan bytes(file, file ? file_length : 0);
    switch (Seal::loadBoundPassport(*session, file ? &bytes : nullptr, server)) {
    case Seal::PassportBinding::Bound:
        return BP_SEALED_PASSPORT_BOUND;
    case Seal::PassportBinding::DoesNotOpen:
        return BP_SEALED_PASSPORT_DOES_NOT_OPEN;
    case Seal::PassportBinding::NotTheServers:
        return BP_SEALED_PASSPORT_NOT_THE_SERVERS;
    case Seal::PassportBinding::TooNew:
        return BP_SEALED_PASSPORT_TOO_NEW;
    }
    return BP_SEALED_PASSPORT_NOT_THE_SERVERS;
}

namespace {

std::mutex& composedLock()
{
    static auto* lock = new std::mutex;
    return *lock;
}

std::map<std::string, Seal::HeldManifest>& composed()
{
    static auto* map = new std::map<std::string, Seal::HeldManifest>;
    return *map;
}

// A passport is composed once: it takes a lane-0 nonce, its own cut, and a final one spends the lane. One that did not
// fit the caller's room is kept with the digest of what it was composed from, and the next call with the same inputs
// and room for it is given that passport.
struct KeptPassport {
    Seal::Bytes inputs;
    Seal::Composed made;
};
std::map<std::string, KeptPassport>& keptPassports()
{
    static auto* map = new std::map<std::string, KeptPassport>;
    return *map;
}

Seal::Bytes composeInputs(const uint8_t* key_id, uint32_t generation, const uint8_t* wrap, uint32_t wg, const uint8_t* cur, const uint8_t* network_cut, size_t network_cut_length, uint16_t network_lane, bool final, uint64_t committed_rseq, const std::optional<Seal::PassportHead>& head)
{
    Seal::Bytes all(key_id, key_id + 16);
    all.insert(all.end(), wrap, wrap + 60);
    all.insert(all.end(), cur, cur + 16);
    // A head set after a passport was kept makes another passport: the kept one is not given.
    for (uint64_t number : { uint64_t { generation }, uint64_t { wg }, uint64_t { network_lane }, uint64_t { final }, committed_rseq, uint64_t { network_cut != nullptr }, uint64_t { head.has_value() }, head ? head->hrev : 0, uint64_t { head && head->dirty } }) {
        for (int shift = 56; shift >= 0; shift -= 8)
            all.push_back(static_cast<uint8_t>(number >> shift));
    }
    if (network_cut)
        all.insert(all.end(), network_cut, network_cut + network_cut_length);
    return Seal::sha256(all);
}

} // namespace

bool bp_sealed_passport_compose(const char* root, const uint8_t* key_id, uint32_t generation, const uint8_t* wrap, uint32_t wg, const uint8_t* cur, const uint8_t* network_cut, size_t network_cut_length, uint16_t network_lane, bool final, uint64_t committed_rseq, uint8_t* out, size_t capacity, size_t* length, uint8_t* manifest_root, uint64_t* manifest_rseq, bool* changed)
{
    auto session = root ? Seal::StoreSession::forRoot(root) : nullptr;
    if (!session || session->lane() || !key_id || !wrap || !cur || !length || !manifest_root || !manifest_rseq || !changed || (capacity && !out))
        return false;
    std::optional<Seal::Cut> network;
    if (network_cut) {
        network = Seal::decodeCut(Seal::ByteSpan(network_cut, network_cut_length));
        if (!network)
            return false;
    }
    auto inputs = composeInputs(key_id, generation, wrap, wg, cur, network_cut, network_cut_length, network_lane, final, committed_rseq, Seal::passportHead(*session));
    std::optional<Seal::Composed> made;
    {
        std::lock_guard lock(composedLock());
        auto kept = keptPassports().find(session->root());
        if (kept != keptPassports().end() && kept->second.inputs == inputs)
            made = std::move(kept->second.made);
        keptPassports().erase(session->root());
    }
    if (!made) {
        Seal::PassportOpen open { 1, 1, Seal::Bytes(session->branch().begin(), session->branch().end()), { key_id, key_id + 16 }, generation, { wrap, wrap + 60 } };
        made = Seal::composePassport(*session, open, wg, Seal::ByteSpan(cur, 16), network, network_lane, final, committed_rseq);
    }
    if (!made)
        return false;
    *length = made->passport.size();
    if (made->passport.size() > capacity) {
        std::lock_guard lock(composedLock());
        keptPassports()[session->root()] = { std::move(inputs), std::move(*made) };
        return false;
    }
    std::memcpy(out, made->passport.data(), made->passport.size());
    std::memcpy(manifest_root, made->manifest.root.data(), 32);
    *manifest_rseq = made->manifest.rseq;
    *changed = made->changed;
    std::lock_guard lock(composedLock());
    composed()[session->root()] = std::move(made->manifest);
    return true;
}

bool bp_sealed_passport_adopt(const char* root, const uint8_t* manifest_root)
{
    auto session = root ? Seal::StoreSession::forRoot(root) : nullptr;
    if (!session || !manifest_root)
        return false;
    std::lock_guard lock(composedLock());
    auto found = composed().find(session->root());
    if (found == composed().end() || !std::equal(found->second.root.begin(), found->second.root.end(), manifest_root))
        return false;
    Seal::adoptComposed(*session, std::move(found->second));
    composed().erase(found);
    return true;
}

bool bp_sealed_network_lock_request(const uint16_t* tcp, size_t tcpCount, uint16_t udp)
{
    if (!tcp || tcpCount > NetworkLock::maxTCPPorts)
        return false;
    return NetworkLock::request({ { tcp, tcp + tcpCount }, udp });
}

size_t bp_sealed_network_lock_launch_value(char* out, size_t capacity)
{
    auto value = NetworkLock::launchValue();
    if (value.empty() || !out || capacity <= value.size())
        return 0;
    std::memcpy(out, value.c_str(), value.size() + 1);
    return value.size();
}

bool bp_sealed_network_lock_decode(const char* value, uint16_t* tcp, size_t* tcpCount, uint16_t* udp)
{
    if (!tcp || !tcpCount || !udp)
        return false;
    std::fill_n(tcp, NetworkLock::maxTCPPorts, 0);
    *tcpCount = 0;
    *udp = 0;
    auto ports = value ? NetworkLock::decode(value) : std::nullopt;
    if (!ports)
        return false;
    std::ranges::copy(ports->tcp, tcp);
    *tcpCount = ports->tcp.size();
    *udp = ports->udp;
    return true;
}

bool bp_sealed_network_lock_confirm(void)
{
    return NetworkLock::confirm();
}

bool bp_sealed_front_encode(uint16_t tcp, uint16_t udp, const char* username, const char* password, uint8_t* out)
{
    if (!username || !password || !out)
        return false;
    auto block = NetworkFront::encode({ tcp, udp, username, password });
    if (!block)
        return false;
    std::ranges::copy(*block, out);
    return true;
}

bool bp_sealed_front_set(uint64_t session, const uint8_t* block, size_t length)
{
    auto front = block ? NetworkFront::decode({ block, length }) : std::nullopt;
    if (!front) {
        NetworkFront::forget(session);
        return false;
    }
    NetworkFront::set(session, std::move(*front));
    return true;
}

void bp_sealed_front_forget(uint64_t session)
{
    NetworkFront::forget(session);
}

bool bp_sealed_front_get(uint64_t session, uint16_t* tcp, uint16_t* udp, char* username, char* password)
{
    auto front = NetworkFront::of(session);
    if (!front || !tcp || !udp || !username || !password)
        return false;
    *tcp = front->tcp;
    *udp = front->udp;
    std::memcpy(username, front->username.c_str(), front->username.size() + 1);
    std::memcpy(password, front->password.c_str(), front->password.size() + 1);
    return true;
}

size_t bp_sealed_front_associate_request(uint64_t session, uint16_t clientPort, uint8_t* out, size_t capacity)
{
    auto front = NetworkFront::of(session);
    if (!front || !out)
        return 0;
    auto request = NetworkFront::associateRequest(*front, clientPort);
    if (request.size() > capacity)
        return 0;
    std::ranges::copy(request, out);
    return request.size();
}

long bp_sealed_front_associate_reply(const uint8_t* bytes, size_t length)
{
    auto taken = bytes ? NetworkFront::associateReply({ bytes, length }) : std::optional<size_t>(0);
    return taken ? static_cast<long>(*taken) : -1;
}

size_t bp_sealed_front_udp_header(const char* host, uint16_t port, uint8_t* out, size_t capacity)
{
    if (!host || !out)
        return 0;
    auto header = NetworkFront::udpHeader(host, port);
    if (header.empty() || header.size() > capacity)
        return 0;
    std::ranges::copy(header, out);
    return header.size();
}

bool bp_sealed_front_udp_read(const uint8_t* datagram, size_t length, char* host, size_t hostCapacity, uint16_t* port, size_t* payloadOffset)
{
    auto read = datagram ? NetworkFront::readDatagram({ datagram, length }) : std::nullopt;
    if (!read || !host || !port || !payloadOffset || read->host.size() >= hostCapacity)
        return false;
    std::memcpy(host, read->host.c_str(), read->host.size() + 1);
    *port = read->port;
    *payloadOffset = read->payloadOffset;
    return true;
}

size_t bp_sealed_front_dns_query(const char* name, uint16_t id, bool ipv6, uint8_t* out, size_t capacity)
{
    if (!name || !out)
        return 0;
    auto query = NetworkFront::dnsQuery(name, id, ipv6);
    if (query.empty() || query.size() > capacity)
        return 0;
    std::ranges::copy(query, out);
    return query.size();
}

long bp_sealed_front_dns_answer(const uint8_t* message, size_t length, uint16_t id, bool ipv6, uint8_t* addresses, size_t capacity)
{
    auto answer = message ? NetworkFront::dnsAnswer({ message, length }, id, ipv6) : std::nullopt;
    if (!answer || !addresses)
        return -1;
    size_t count = std::min(capacity, answer->size());
    for (size_t i = 0; i < count; ++i)
        std::memcpy(addresses + 16 * i, (*answer)[i].bytes.data(), 16);
    return static_cast<long>(count);
}

bool bp_sealed_store_cut_durable(const char* root, const uint8_t* cut_sha256)
{
    if (!cut_sha256)
        return false;
    // A passport made before the right ended is durable, but what follows it is a write too.
    if (Seal::StoreSession::writeRightEnded())
        return false;
    auto session = root ? Seal::StoreSession::forRoot(root) : Seal::StoreSession::only();
    return session && Seal::cutDurable(*session, Seal::ByteSpan(cut_sha256, 32));
}

bool bp_sealed_home_block(const uint8_t* secret, size_t secretLength, const char* profileID, const char* exitID, const char* router, uint8_t* out)
{
    if (!secret || !profileID || !exitID || !router || !out)
        return false;
    auto address = HomeNetwork::derive({ secret, secretLength }, profileID, exitID, router);
    if (!address)
        return false;
    std::ranges::copy(HomeNetwork::encode(*address), out);
    return true;
}

bool bp_sealed_home_set(uint64_t session, const uint8_t* block, size_t length)
{
    auto address = block ? HomeNetwork::decode({ block, length }) : std::nullopt;
    if (!address) {
        HomeNetwork::forget(session);
        return false;
    }
    HomeNetwork::set(session, *address);
    return true;
}

void bp_sealed_home_forget(uint64_t session)
{
    HomeNetwork::forget(session);
}

int bp_sealed_home_network(uint64_t session, uint8_t* address, uint8_t* prefixLength)
{
    HomeNetwork::Address home { };
    switch (HomeNetwork::networksOf(session, home)) {
    case HomeNetwork::Networks::Mac:
        return -1;
    case HomeNetwork::Networks::None:
        return 0;
    case HomeNetwork::Networks::Home:
        break;
    }
    if (!address || !prefixLength)
        return 0;
    std::memcpy(address, home.data(), home.size());
    *prefixLength = HomeNetwork::prefixLength;
    return 1;
}

bool bp_sealed_is_local_destination(const char* host)
{
    return host && HomeNetwork::isLocalDestination(host);
}


static_assert(BP_SEALED_CONTROL_STORE_KEY_BYTES == Control::storeKeyBytes && BP_SEALED_FRONT_BLOCK_BYTES == Control::frontBytes && BP_SEALED_HOME_BLOCK_BYTES == Control::homeBytes);

namespace {

size_t written(const std::vector<uint8_t>& payload, uint8_t* out, size_t capacity)
{
    if (!payload.empty() && out && capacity >= payload.size())
        std::memcpy(out, payload.data(), payload.size());
    return payload.size();
}

} // namespace

uint32_t bp_sealed_control_version(uint32_t kind)
{
    return Control::version(kind);
}

bool bp_sealed_control_accepts(uint32_t kind, uint32_t version, int direction)
{
    if (direction != BP_SEALED_CONTROL_TO_NETWORK && direction != BP_SEALED_CONTROL_TO_PROFILE)
        return false;
    return Control::accepts(kind, version, static_cast<Control::Direction>(direction));
}

const char* bp_sealed_control_name(uint32_t kind)
{
    return Control::name(kind);
}

size_t bp_sealed_control_update_ticket_encode(uint64_t end, const uint8_t* ticket, size_t ticketLength, uint8_t* out, size_t capacity)
{
    if (!ticket && ticketLength)
        return 0;
    return written(Control::encodeUpdateTicket(end, { ticket, ticketLength }), out, capacity);
}

bool bp_sealed_control_update_ticket_decode(uint32_t version, const uint8_t* payload, size_t length, uint64_t* end, size_t* ticketOffset)
{
    auto decoded = payload && end && ticketOffset ? Control::decodeUpdateTicket(version, { payload, length }) : std::nullopt;
    if (!decoded)
        return false;
    *end = decoded->end;
    *ticketOffset = length - decoded->ticket.size();
    return true;
}

size_t bp_sealed_control_store_cut_encode(bool final, uint8_t* out, size_t capacity)
{
    return written(Control::encodeStoreCut(final), out, capacity);
}

bool bp_sealed_control_store_cut_decode(uint32_t version, const uint8_t* payload, size_t length, bool* final)
{
    auto decoded = payload && final ? Control::decodeStoreCut(version, { payload, length }) : std::nullopt;
    if (!decoded)
        return false;
    *final = *decoded;
    return true;
}

size_t bp_sealed_control_store_cut_durable_encode(const uint8_t* digest, size_t digestLength, uint8_t* out, size_t capacity)
{
    return digest ? written(Control::encodeStoreCutDurable({ digest, digestLength }), out, capacity) : 0;
}

bool bp_sealed_control_store_cut_durable_decode(uint32_t version, const uint8_t* payload, size_t length)
{
    return payload && Control::decodeStoreCutDurable(version, { payload, length });
}

size_t bp_sealed_control_challenge_encode(const uint8_t* nonce, uint8_t* out, size_t capacity)
{
    return nonce ? written(Control::encodeChallenge(std::span<const uint8_t, Control::nonceBytes>(nonce, Control::nonceBytes)), out, capacity) : 0;
}

bool bp_sealed_control_challenge_decode(uint32_t version, const uint8_t* payload, size_t length)
{
    return payload && Control::decodeChallenge(version, { payload, length });
}

size_t bp_sealed_control_answer_encode(const bp_sealed_control_answer* answer, uint8_t* out, size_t capacity)
{
    if (!answer)
        return 0;
    Control::Answer encoded;
    encoded.lane = answer->lane;
    std::ranges::copy(answer->mac, encoded.mac.begin());
    if (answer->has_store_key)
        std::ranges::copy(answer->store_key, encoded.storeKey.emplace().begin());
    if (answer->has_front)
        std::ranges::copy(answer->front, encoded.front.emplace().begin());
    if (answer->has_home)
        std::ranges::copy(answer->home, encoded.home.emplace().begin());
    auto bytes = Control::encodeAnswer(encoded);
    auto length = written(bytes, out, capacity);
    std::ranges::fill(bytes, 0);
    std::ranges::fill(encoded.mac, 0);
    if (encoded.storeKey)
        std::ranges::fill(*encoded.storeKey, 0);
    if (encoded.front)
        std::ranges::fill(*encoded.front, 0);
    return length;
}

bool bp_sealed_control_answer_decode(uint32_t version, const uint8_t* reply, size_t length, bp_sealed_control_answer* answer)
{
    auto decoded = reply && answer ? Control::decodeAnswer(version, { reply, length }) : std::nullopt;
    if (!decoded)
        return false;
    *answer = { };
    answer->lane = decoded->lane;
    std::ranges::copy(decoded->mac, answer->mac);
    if ((answer->has_store_key = decoded->storeKey.has_value()))
        std::ranges::copy(*decoded->storeKey, answer->store_key);
    if ((answer->has_front = decoded->front.has_value()))
        std::ranges::copy(*decoded->front, answer->front);
    if ((answer->has_home = decoded->home.has_value()))
        std::ranges::copy(*decoded->home, answer->home);
    std::ranges::fill(decoded->mac, 0);
    if (decoded->storeKey)
        std::ranges::fill(*decoded->storeKey, 0);
    if (decoded->front)
        std::ranges::fill(*decoded->front, 0);
    return true;
}

bool bp_sealed_purpose_admits(const char* purpose, const char* ticket_purpose, double expires, double now)
{
    return purpose && ticket_purpose && Seal::Fork::ticketAdmits(purpose, ticket_purpose, expires, now);
}

int bp_sealed_rewrap(const uint8_t* sk_shared_x, const uint8_t* ph_shared_x, const char* ticket, const uint8_t* profile_id, const uint8_t* sk, size_t sk_length, const uint8_t* ph, size_t ph_length, const uint8_t* key_id, uint32_t generation, const uint8_t* branch, const uint8_t* token_hash, uint8_t* wrap, bool* next_generation)
{
    if (!sk_shared_x || !ph_shared_x || !ticket || !profile_id || !sk || !ph || !key_id || !branch || !wrap || !next_generation || refusedConsumer())
        return BP_SEALED_PURPOSE_SK_INVALID;
    Seal::Bytes made;
    auto result = Seal::Fork::rewrap(Seal::ByteSpan(sk_shared_x, Seal::keyBytes), Seal::ByteSpan(ph_shared_x, Seal::keyBytes), ticket, Seal::ByteSpan(profile_id, Seal::idBytes), Seal::ByteSpan(sk, sk_length), Seal::ByteSpan(ph, ph_length), Seal::ByteSpan(key_id, Seal::idBytes), generation, Seal::ByteSpan(branch, Seal::branchBytes), token_hash ? Seal::ByteSpan(token_hash, 32) : Seal::ByteSpan(), made, *next_generation);
    if (result == Seal::Fork::KeyResult::Done)
        std::memcpy(wrap, made.data(), Seal::wrapBytes);
    return static_cast<int>(result);
}

int bp_sealed_fork_keys(const uint8_t* sk_shared_x, const uint8_t* ph_shared_x, const char* ticket, const uint8_t* profile_id, const uint8_t* sk, size_t sk_length, const uint8_t* ph, size_t ph_length, const uint8_t* key_id, uint32_t generation, const uint8_t* token_hash, const uint8_t* source_branch, const uint8_t* kept_wrap, uint8_t* target_branch, uint8_t* source_key, uint8_t* target_key, uint8_t* target_wrap, bool* born)
{
    if (!sk_shared_x || !ph_shared_x || !ticket || !profile_id || !sk || !ph || !key_id || !token_hash || !source_branch || !target_branch || !source_key || !target_key || !target_wrap || !born || refusedConsumer())
        return BP_SEALED_PURPOSE_SK_INVALID;
    Seal::Bytes branch(target_branch, target_branch + Seal::branchBytes), source, target, wrapped;
    auto result = Seal::Fork::forkKeys(Seal::ByteSpan(sk_shared_x, Seal::keyBytes), Seal::ByteSpan(ph_shared_x, Seal::keyBytes), ticket, Seal::ByteSpan(profile_id, Seal::idBytes), Seal::ByteSpan(sk, sk_length), Seal::ByteSpan(ph, ph_length), Seal::ByteSpan(key_id, Seal::idBytes), generation, Seal::ByteSpan(token_hash, 32), Seal::ByteSpan(source_branch, Seal::branchBytes), kept_wrap ? Seal::ByteSpan(kept_wrap, Seal::wrapBytes) : Seal::ByteSpan(), branch, source, target, wrapped, *born);
    if (result == Seal::Fork::KeyResult::Done) {
        std::memcpy(target_branch, branch.data(), Seal::branchBytes);
        std::memcpy(source_key, source.data(), Seal::keyBytes);
        std::memcpy(target_key, target.data(), Seal::keyBytes);
        std::memcpy(target_wrap, wrapped.data(), Seal::wrapBytes);
    }
    Seal::wipe(source);
    Seal::wipe(target);
    return static_cast<int>(result);
}

int bp_sealed_fork_copy_keys(const uint8_t* sk_shared_x, const uint8_t* ph_shared_x, const char* ticket, const uint8_t* profile_id, const uint8_t* sk, size_t sk_length, const uint8_t* ph, size_t ph_length, const uint8_t* source_key_id, uint32_t source_generation, const uint8_t* source_branch, const uint8_t* key_id, uint32_t generation, const uint8_t* kept_wrap, uint8_t* target_branch, uint8_t* source_key, uint8_t* target_key, uint8_t* target_wrap, bool* born)
{
    if (!sk_shared_x || !ph_shared_x || !ticket || !profile_id || !sk || !ph || !source_key_id || !source_branch || !key_id || !target_branch || !source_key || !target_key || !target_wrap || !born || refusedConsumer())
        return BP_SEALED_PURPOSE_SK_INVALID;
    Seal::Bytes branch(target_branch, target_branch + Seal::branchBytes), source, target, wrapped;
    auto result = Seal::Fork::copyKeys(Seal::ByteSpan(sk_shared_x, Seal::keyBytes), Seal::ByteSpan(ph_shared_x, Seal::keyBytes), ticket, Seal::ByteSpan(profile_id, Seal::idBytes), Seal::ByteSpan(sk, sk_length), Seal::ByteSpan(ph, ph_length), Seal::ByteSpan(source_key_id, Seal::idBytes), source_generation, Seal::ByteSpan(source_branch, Seal::branchBytes), Seal::ByteSpan(key_id, Seal::idBytes), generation, kept_wrap ? Seal::ByteSpan(kept_wrap, Seal::wrapBytes) : Seal::ByteSpan(), branch, source, target, wrapped, *born);
    if (result == Seal::Fork::KeyResult::Done) {
        std::memcpy(target_branch, branch.data(), Seal::branchBytes);
        std::memcpy(source_key, source.data(), Seal::keyBytes);
        std::memcpy(target_key, target.data(), Seal::keyBytes);
        std::memcpy(target_wrap, wrapped.data(), Seal::wrapBytes);
    }
    Seal::wipe(source);
    Seal::wipe(target);
    return static_cast<int>(result);
}

int bp_sealed_fork_stage(const char* directory)
{
    auto stage = directory ? Seal::Fork::stage(directory) : std::nullopt;
    return stage ? static_cast<int>(*stage) : -1;
}

bool bp_sealed_fork_store(const char* source_root, const char* directory, const uint8_t* source_key, const uint8_t* source_branch, const uint8_t* target_key, const uint8_t* target_branch, uint32_t ssn, void (*progress)(void* context, uint64_t done, uint64_t total), void* context, char* failure, size_t capacity)
{
    std::string why = "An argument is missing";
    bool written = source_root && directory && source_key && source_branch && target_key && target_branch && !refusedConsumer()
        && Seal::Fork::writeStore(source_root, directory, Seal::ByteSpan(source_key, Seal::keyBytes), Seal::ByteSpan(source_branch, Seal::branchBytes), Seal::ByteSpan(target_key, Seal::keyBytes), Seal::ByteSpan(target_branch, Seal::branchBytes), ssn, [&](uint64_t done, uint64_t total) {
               if (progress)
                   progress(context, done, total);
           }, why);
    if (!written && failure && capacity)
        std::snprintf(failure, capacity, "%s", why.c_str());
    return written;
}

bool bp_sealed_fork_store_bound(const char* source_root, const char* directory, const uint8_t* source_key, const uint8_t* source_branch, const uint8_t* source_committed_root, uint64_t source_rseq, bool source_exact, const uint8_t* target_key, const uint8_t* target_branch, uint32_t ssn, void (*progress)(void* context, uint64_t done, uint64_t total), void* context, char* failure, size_t capacity)
{
    std::string why = "An argument is missing";
    bool written = false;
    if (source_root && directory && source_key && source_branch && target_key && target_branch && !refusedConsumer()) {
        Seal::ServerState source { { source_branch, source_branch + Seal::branchBytes }, source_committed_root ? Seal::Bytes(source_committed_root, source_committed_root + 32) : Seal::Bytes { }, source_rseq, source_exact };
        written = Seal::Fork::writeStore(source_root, directory, Seal::ByteSpan(source_key, Seal::keyBytes), Seal::ByteSpan(source_branch, Seal::branchBytes), Seal::ByteSpan(target_key, Seal::keyBytes), Seal::ByteSpan(target_branch, Seal::branchBytes), ssn, [&](uint64_t done, uint64_t total) {
            if (progress)
                progress(context, done, total);
        }, why, &source);
    }
    if (!written && failure && capacity)
        std::snprintf(failure, capacity, "%s", why.c_str());
    return written;
}

bool bp_sealed_passport_set_head(const char* root, uint64_t hrev, bool dirty)
{
    auto session = root ? Seal::StoreSession::forRoot(root) : nullptr;
    if (!session || session->lane())
        return false;
    Seal::setPassportHead(*session, { hrev, dirty });
    return true;
}

bool bp_sealed_fork_swap(const char* directory)
{
    return directory && Seal::Fork::swap(directory);
}

bool bp_sealed_fork_finish(const char* directory)
{
    return directory && Seal::Fork::finish(directory);
}

bool bp_sealed_adopt_admits(const char* ticket_purpose, bool adopt, bool begun, double expires, double now)
{
    return ticket_purpose && Seal::Adopt::ticketAdmits(ticket_purpose, adopt, begun, expires, now);
}

int bp_sealed_adopt_stage(const char* directory)
{
    auto stage = directory ? Seal::Adopt::stage(directory) : std::nullopt;
    return stage ? static_cast<int>(*stage) : -1;
}

bool bp_sealed_adopt_store(const char* directory, const uint8_t* target_key, const uint8_t* target_branch, uint32_t ssn, void (*progress)(void* context, uint64_t done, uint64_t total), void* context, char* failure, size_t capacity)
{
    std::string why = "An argument is missing";
    bool written = directory && target_key && target_branch && !refusedConsumer()
        && Seal::Adopt::writeStore(directory, Seal::ByteSpan(target_key, Seal::keyBytes), Seal::ByteSpan(target_branch, Seal::branchBytes), ssn, [&](uint64_t done, uint64_t total) {
               if (progress)
                   progress(context, done, total);
           }, why);
    if (!written && failure && capacity)
        std::snprintf(failure, capacity, "%s", why.c_str());
    return written;
}

bool bp_sealed_adopt_swap(const char* directory)
{
    return directory && Seal::Adopt::swap(directory);
}

bool bp_sealed_adopt_finish(const char* directory)
{
    return directory && Seal::Adopt::finish(directory);
}

long bp_sealed_store_verify(const char* root, bool clean, char* out, size_t capacity)
{
    auto session = root ? Seal::StoreSession::forRoot(root) : nullptr;
    if (!session || session->lane() || !out)
        return -1;
    auto manifest = Seal::heldManifest(*session).value_or(Seal::HeldManifest { });
    auto damaged = Seal::verifyStore(*session, manifest, clean ? Seal::VerifyMode::Exact : Seal::VerifyMode::Crash);
    size_t at = 0;
    for (auto& path : damaged) {
        if (at + path.size() + 1 > capacity)
            return -1;
        std::memcpy(out + at, path.c_str(), path.size() + 1);
        at += path.size() + 1;
    }
    return static_cast<long>(damaged.size());
}

long bp_sealed_store_set_aside(const char* root, bool clean)
{
    auto session = root ? Seal::StoreSession::forRoot(root) : nullptr;
    if (!session || session->lane())
        return -1;
    auto manifest = Seal::heldManifest(*session).value_or(Seal::HeldManifest { });
    auto count = Seal::setAsideDamaged(*session, manifest, clean ? Seal::VerifyMode::Exact : Seal::VerifyMode::Crash);
    return count ? static_cast<long>(*count) : -1;
}

static_assert(BP_SEALED_TRAFFIC_GENERATION_BYTES == TrafficCounter::generationBytes && BP_SEALED_TRAFFIC_HOURS == TrafficCounter::hourLimit && BP_SEALED_CONTROL_TRAFFIC_REPORT_MAX_BYTES == Control::trafficReportMaxBytes);

void bp_sealed_traffic_add(uint64_t session, uint64_t down, uint64_t up)
{
    TrafficCounter::add(session, down, up, TrafficCounter::currentHour());
}

size_t bp_sealed_traffic_report(uint64_t session, uint8_t* out, size_t capacity)
{
    return written(Control::encodeTrafficReport({ TrafficCounter::generation(), TrafficCounter::hours(session) }), out, capacity);
}

bool bp_sealed_control_traffic_counts_decode(uint32_t version, const uint8_t* payload, size_t length)
{
    return (payload || !length) && Control::decodeTrafficCounts(version, { payload, length });
}

bool bp_sealed_control_traffic_report_decode(uint32_t version, const uint8_t* reply, size_t length, uint8_t* generation, bp_sealed_traffic_hour* hours, size_t capacity, size_t* count)
{
    auto decoded = reply && generation && hours && count ? Control::decodeTrafficReport(version, { reply, length }) : std::nullopt;
    if (!decoded || decoded->hours.size() > capacity)
        return false;
    std::ranges::copy(decoded->generation, generation);
    for (size_t i = 0; i < decoded->hours.size(); ++i)
        hours[i] = { decoded->hours[i].hour, decoded->hours[i].down, decoded->hours[i].up };
    *count = decoded->hours.size();
    return true;
}

static_assert(BP_SEALED_LOCAL_ATTEMPTS_MAX == Control::localAttemptsMax && BP_SEALED_LOCAL_HOST_MAX == Control::localHostMax);
static_assert(BP_SEALED_CONTROL_LOCAL_ATTEMPTS == Control::LocalAttempts);

bool bp_sealed_local_attempt_note(uint64_t session, uint64_t page, const char* host, uint16_t port)
{
    return host && LocalAttempts::note(session, page, host, port);
}

size_t bp_sealed_local_attempts_take(uint64_t session, uint8_t* out, size_t capacity)
{
    // Only a buffer that holds any list takes it, so nothing taken is ever lost to a short one.
    if (!out || capacity < BP_SEALED_LOCAL_ATTEMPTS_MAX_BYTES)
        return 0;
    return written(Control::encodeLocalAttempts(LocalAttempts::take(session)), out, capacity);
}

bool bp_sealed_control_local_attempts_decode(uint32_t version, const uint8_t* payload, size_t length, bp_sealed_local_attempt_fn each, void* context)
{
    auto attempts = payload ? Control::decodeLocalAttempts(version, { payload, length }) : std::nullopt;
    if (!attempts)
        return false;
    if (each) {
        for (auto& attempt : *attempts)
            each(context, attempt.page, attempt.host.c_str(), attempt.port, attempt.count);
    }
    return true;
}

void bp_sealed_local_attempts_observe(bp_sealed_local_attempts_observer observer, void* context)
{
    LocalAttempts::observe(observer, context);
}

bool bp_sealed_local_attempt_deliver(const char* page_url, const char* host, uint16_t port, uint32_t count)
{
    return LocalAttempts::deliver(page_url, host, port, count);
}

bool bp_sealed_write_right_hold(uint32_t generation, uint64_t end)
{
    if (WriteRight::hold(generation, end, mach_continuous_time()))
        return true;
    Seal::StoreSession::spendProcessLane();
    return false;
}

void bp_sealed_write_right_end(void)
{
    WriteRight::end();
    Seal::StoreSession::spendProcessLane();
}

int bp_sealed_write_right_state(void)
{
    auto state = WriteRight::state(mach_continuous_time());
    if (state == WriteRight::State::Ended)
        Seal::StoreSession::spendProcessLane();
    return static_cast<int>(state);
}

bool bp_sealed_control_end_write_right_decode(uint32_t version, const uint8_t* payload, size_t length)
{
    return (payload || !length) && Control::decodeEndWriteRight(version, { payload, length });
}

int bp_sealed_store_removal(const char* path)
{
    if (!path || !*path || !Seal::StoreSession::forPath(path) || !Seal::StoreSession::laneSpent())
        return BP_SEALED_REMOVAL_ALLOWED;
    // Once per path: ITP and eviction ask again on every pass, and a log line each time would bury the first.
    static std::mutex lock;
    static std::set<std::string> refused;
    std::lock_guard guard(lock);
    return refused.insert(path).second ? BP_SEALED_REMOVAL_REFUSED_FIRST : BP_SEALED_REMOVAL_REFUSED;
}

#pragma clang diagnostic pop
