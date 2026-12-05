// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The sealed store's key derivations and ciphers (format v1), on CommonCrypto. Every function returns std::nullopt for
 * a wrong input size or a failed authentication: the caller refuses, it never falls back. The bytes are pinned by
 * tests/vectors/v1.json, which the server and the app pass too.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace BP::Seal {

using Bytes = std::vector<uint8_t>;
using ByteSpan = std::span<const uint8_t>;

constexpr size_t keyBytes = 32;
constexpr size_t idBytes = 16;
constexpr size_t branchBytes = 16;
constexpr size_t saltBytes = 16;
constexpr size_t nonceBytes = 12;
constexpr size_t tagBytes = 16;
constexpr size_t wrapBytes = nonceBytes + keyBytes + tagBytes;
constexpr size_t publicKeyBytes = 65;
constexpr size_t xtsKeyBytes = 64;
constexpr size_t pageBytes = 4096;
constexpr size_t pagePlainBytes = pageBytes - 32;
constexpr size_t headerMACOffset = 4096 - 32;
constexpr size_t chunkPlainBytes = 65536;
constexpr size_t sectorBytes = 4096;
constexpr size_t tagBlockBytes = 4096;
constexpr uint8_t serverKeyFieldVersion = 2;
constexpr uint8_t personHalfTransferVersion = 1;
constexpr size_t headerBytes = 4096;
constexpr size_t chunkBytes = chunkPlainBytes + tagBytes;
// A lane's counter is 6 bytes of the session nonce; it never wraps.
constexpr uint64_t maxLaneCounter = (uint64_t { 1 } << 48) - 1;
constexpr size_t appHeaderBytes = 64;
constexpr size_t appRecordMax = 1 << 20;
constexpr size_t keyCheckBytes = 8;

enum class StoreKind : uint8_t {
    Database,
    WALHeader,
    Blob,
    OPFS,
    Jar,
    ManifestEncryption,
    ManifestMAC,
    HeaderMAC,
    WebCrypto,
    Proxy,
    Digest,
    HSTS,
};
constexpr size_t storeKindCount = static_cast<size_t>(StoreKind::HSTS) + 1;

std::optional<StoreKind> storeKindNamed(std::string_view);

enum class ServerKeyRecord : uint8_t {
    ServerHalf = 0x01,
    Wrap = 0x02,
    NextServerHalf = 0x03,
    TransferHalf = 0x04,
    TransferWrap = 0x05,
    SourceServerHalf = 0x06,
    SourceWrap = 0x07,
};

enum class FileKind : uint32_t {
    Database = 1,
    TagTable = 2,
    Blob = 3,
    OPFS = 4,
    Jar = 5,
    WebCrypto = 6,
    Proxy = 7,
    App = 9,
    HSTS = 10,
};

// A session nonce's fields: ssn (4) ‖ lane (2) ‖ counter (6).
struct SessionNonceFields {
    uint32_t ssn { 0 };
    uint16_t lane { 0 };
    uint64_t counter { 0 };
};

struct FileHeader {
    FileKind kind;
    Bytes salt;
    Bytes branch;
    SessionNonceFields birth;
    Bytes lengthCell;
    // BPBL1's place cell: the place of the file's final path, or empty for 32 zero bytes, "no place".
    Bytes place;
};

// BPAF1's own header: a file the app writes in a sealed profile's folder, under a key from the person root.
struct AppHeader {
    Bytes salt;
    Bytes profileID;
    Bytes keyCheck;
};

struct ServerKeyField {
    ServerKeyRecord type;
    Bytes value;
};

// HKDF-SHA256; an empty salt is the format's default of 32 zero bytes.
std::optional<Bytes> derive(ByteSpan ikm, ByteSpan salt, ByteSpan info, size_t);
// An HKDF info: the ASCII label, one zero byte, then the fixed-length fields.
Bytes info(std::string_view label, std::initializer_list<ByteSpan> fields = { });

std::optional<Bytes> keyCheck(ByteSpan personRoot);
std::optional<Bytes> personHalf(ByteSpan personRoot, ByteSpan keyID, uint32_t generation);
std::optional<Bytes> wrapKey(ByteSpan serverHalf, ByteSpan personHalf, ByteSpan keyID, uint32_t generation);
std::optional<Bytes> transferWrapKey(ByteSpan transferHalf, ByteSpan transferSecret, ByteSpan tokenHash);
std::optional<Bytes> storeKey(ByteSpan dataKey, ByteSpan branch, StoreKind);
std::optional<Bytes> fileKey(ByteSpan kindKey, ByteSpan fileSalt);
std::optional<Bytes> cardKey(ByteSpan personHalf);
std::optional<Bytes> syncManifestKey(ByteSpan personHalf);
std::optional<Bytes> proxyFingerprintSalt(ByteSpan personRoot);

// ssn ‖ lane ‖ counter, big-endian; nothing for a counter beyond its 6 bytes.
std::optional<std::array<uint8_t, nonceBytes>> sessionNonce(uint32_t ssn, uint16_t lane, uint64_t counter);
std::optional<std::array<uint8_t, nonceBytes>> sessionNonce(const SessionNonceFields&);
std::optional<SessionNonceFields> parseSessionNonce(ByteSpan);
std::array<uint8_t, nonceBytes> chunkNonce(uint64_t chunk);

// AES-256-GCM: ciphertext ‖ tag.
std::optional<Bytes> seal(ByteSpan key, ByteSpan nonce, ByteSpan plain, ByteSpan aad);
std::optional<Bytes> open(ByteSpan key, ByteSpan nonce, ByteSpan sealed, ByteSpan aad);

std::optional<Bytes> transferWrapAAD(ByteSpan tokenHash, ByteSpan branch);
std::optional<Bytes> wrapTransfer(ByteSpan transferWrapKey, ByteSpan dataKey, ByteSpan tokenHash, ByteSpan branch, ByteSpan nonce);
std::optional<Bytes> unwrapTransfer(ByteSpan transferWrapKey, ByteSpan wrap, ByteSpan tokenHash, ByteSpan branch);

std::optional<Bytes> wrapAAD(ByteSpan keyID, uint32_t generation, ByteSpan branch);
std::optional<Bytes> wrap(ByteSpan wrapKey, ByteSpan dataKey, ByteSpan keyID, uint32_t generation, ByteSpan branch, ByteSpan nonce);
std::optional<Bytes> unwrap(ByteSpan wrapKey, ByteSpan wrap, ByteSpan keyID, uint32_t generation, ByteSpan branch);

std::optional<Bytes> encodeServerKeyFields(std::span<const ServerKeyField>);
std::optional<std::vector<ServerKeyField>> decodeServerKeyFields(ByteSpan);
std::optional<Bytes> serverKeyFieldKey(ByteSpan sharedX, std::string_view ticket, ByteSpan profileID);
// sk = version ‖ the server's one-time public key ‖ ciphertext ‖ tag. sharedX is the ECDH X coordinate the caller
// computed with its agreement key; the sender's public key for that is serverKeyFieldPeer(field), for sk and ph alike.
std::optional<Bytes> sealServerKeyField(ByteSpan sharedX, ByteSpan serverPublicKey, std::string_view ticket, ByteSpan profileID, std::span<const ServerKeyField>);
std::optional<ByteSpan> serverKeyFieldPeer(ByteSpan serverKeyField);
std::optional<std::vector<ServerKeyField>> openServerKeyField(ByteSpan sharedX, std::string_view ticket, ByteSpan profileID, ByteSpan serverKeyField);

// The person-half transfer (ph): sk's construction with version 1, label bp/ph/v1, records in increasing type order.
std::optional<Bytes> encodePersonHalfFields(std::span<const ServerKeyField>);
std::optional<std::vector<ServerKeyField>> decodePersonHalfFields(ByteSpan);
std::optional<Bytes> personHalfTransferKey(ByteSpan sharedX, std::string_view ticket, ByteSpan profileID);
std::optional<Bytes> sealPersonHalfTransfer(ByteSpan sharedX, ByteSpan senderPublicKey, std::string_view ticket, ByteSpan profileID, std::span<const ServerKeyField>);
std::optional<std::vector<ServerKeyField>> openPersonHalfTransfer(ByteSpan sharedX, std::string_view ticket, ByteSpan profileID, ByteSpan transfer);

Bytes sha256(ByteSpan);

// The release seal: HMAC-SHA256 under K_rel of the whole JWS.
Bytes att(ByteSpan releaseKey, std::string_view jws);
bool constantTimeEqual(ByteSpan, ByteSpan);

std::optional<Bytes> encryptPage(ByteSpan fileKey, ByteSpan fileSalt, uint8_t place, uint64_t index, ByteSpan nonce, ByteSpan plain);
std::optional<Bytes> decryptPage(ByteSpan fileKey, ByteSpan fileSalt, uint8_t place, uint64_t index, ByteSpan page);
// The same without allocating: `page` is 4096 bytes, `plain` 4064. The database's hot path.
bool encryptPageInto(ByteSpan fileKey, ByteSpan fileSalt, uint8_t place, uint64_t index, ByteSpan nonce, ByteSpan plain, std::span<uint8_t> page);
bool decryptPageInto(ByteSpan fileKey, ByteSpan fileSalt, uint8_t place, uint64_t index, ByteSpan page, std::span<uint8_t> plain);
// An immutable file is a stream of chunks; the flagged last chunk ends it, so no chunk carries the full length.
std::optional<Bytes> sealChunk(ByteSpan fileKey, ByteSpan fileSalt, uint64_t chunk, bool last, ByteSpan plain);
std::optional<Bytes> openChunk(ByteSpan fileKey, ByteSpan fileSalt, uint64_t chunk, bool last, ByteSpan sealed);
// The same into `plain`, which holds exactly the chunk's plaintext: a whole file opens with no copy per chunk.
bool openChunkInto(ByteSpan fileKey, ByteSpan fileSalt, uint64_t chunk, bool last, ByteSpan sealed, std::span<uint8_t> plain);
std::optional<uint64_t> blobContentLength(uint64_t fileSize);
// AES-256-XTS of one OPFS sector: data key first, the sector number as the IEEE 1619 data unit number.
std::optional<Bytes> encryptSector(ByteSpan fileKey, uint64_t sector, ByteSpan plain);
std::optional<Bytes> decryptSector(ByteSpan fileKey, uint64_t sector, ByteSpan sealed);
// The same for runs of whole sectors with one key schedule per file: sector `first + i` is bytes [4096 i, 4096 (i + 1))
// of the run. Input and output do not overlap.
class SectorCipher {
public:
    static std::unique_ptr<SectorCipher> create(ByteSpan fileKey);
    ~SectorCipher();
    SectorCipher(const SectorCipher&) = delete;
    SectorCipher& operator=(const SectorCipher&) = delete;

    bool encrypt(uint64_t first, ByteSpan plain, std::span<uint8_t> sealed) const;
    bool decrypt(uint64_t first, ByteSpan sealed, std::span<uint8_t> plain) const;

private:
    SectorCipher(ByteSpan fileKey, void* encryptor, void* decryptor);
    bool run(bool encrypting, uint64_t first, ByteSpan input, std::span<uint8_t> output) const;

    Bytes m_key;
    void* m_encryptor;
    void* m_decryptor;
};
std::optional<Bytes> encryptOPFSLengthCell(ByteSpan fileKey, uint64_t length);
std::optional<uint64_t> decryptOPFSLengthCell(ByteSpan fileKey, ByteSpan cell, uint64_t sectors);
std::optional<Bytes> encryptWALHeader(ByteSpan fileKey, ByteSpan plain);
std::optional<Bytes> decryptWALHeader(ByteSpan fileKey, ByteSpan sealed);
std::optional<Bytes> encryptWALFrameHeader(ByteSpan fileKey, uint64_t offset, ByteSpan plain);
std::optional<Bytes> decryptWALFrameHeader(ByteSpan fileKey, uint64_t offset, ByteSpan sealed);
std::optional<Bytes> walFrameChain(ByteSpan previous, uint64_t offset, ByteSpan pageTail);
// The header MAC covers bytes 0–4063 with the OPFS length cell (68–83) taken as zeros.
std::optional<Bytes> headerMAC(ByteSpan key, ByteSpan headerBody);
// A tag table's journal (SPEC.md, the tag table): HMAC-SHA256 under the store's header MAC key of a label, the
// database's path from the store's root and the journal's bytes before it, so a journal is refused before it is read
// unless this store wrote it for this database.
Bytes tagJournalMAC(ByteSpan headerMACKey, std::string_view relativePath, ByteSpan body);
std::optional<Bytes> buildHeader(ByteSpan macKey, const FileHeader&);
std::optional<FileHeader> parseHeader(ByteSpan macKey, ByteSpan header);
// The place of an immutable file: SHA-256(bp/place/v1 ‖ 0 ‖ path), `path` the file's path from the store's
// root under its final name. Nothing for a path that is not one: empty, with a leading or trailing '/', an empty
// component, '.' or '..'.
std::optional<Bytes> placeOf(std::string_view path);
// Whether an immutable file whose header carries `cell` (empty for zeros) opens at `path` from the store's root. A
// consumer that does not require the place opens it anywhere; one that does refuses a zero cell and another place.
bool placeAdmits(ByteSpan cell, std::string_view path, bool required);
// The body of a file encrypted once (cookie snapshot, WebCrypto key, proxy): nonce ‖ ciphertext ‖ tag.
std::optional<Bytes> singleFileAAD(FileKind, ByteSpan fileSalt, ByteSpan branch);
std::optional<Bytes> sealSingleFile(ByteSpan kindKey, FileKind, ByteSpan fileSalt, ByteSpan branch, ByteSpan birthNonce, ByteSpan plain);
std::optional<Bytes> openSingleFile(ByteSpan kindKey, FileKind, ByteSpan fileSalt, ByteSpan branch, ByteSpan body);
Bytes requestHash(std::string_view kind, ByteSpan body);
std::optional<Bytes> tagTableRoot(ByteSpan table);
std::optional<Bytes> manifestRoot(ByteSpan key, ByteSpan manifest);

// The app's files in a sealed profile's folder (BPAF1): K_app from the person root, K_prof for one profile, the key
// that names files whose plain name is a site's, and the file's own header and records.
std::optional<Bytes> appKey(ByteSpan personRoot);
std::optional<Bytes> profileAppKey(ByteSpan appKey, ByteSpan profileID);
std::optional<Bytes> appNameKey(ByteSpan profileAppKey);
std::optional<std::string> appFileName(ByteSpan nameKey, std::string_view site);
std::optional<Bytes> buildAppHeader(const AppHeader&);
std::optional<AppHeader> parseAppHeader(ByteSpan);
std::optional<Bytes> appRecordAAD(ByteSpan header, uint64_t record, std::string_view name);
// length (4) ‖ ciphertext ‖ tag, nonce 4 zero bytes ‖ the record's number.
std::optional<Bytes> sealAppRecord(ByteSpan fileKey, ByteSpan header, uint64_t record, std::string_view name, ByteSpan plain);
// The record at the start of `data` and the bytes it took.
std::optional<std::pair<Bytes, size_t>> openAppRecord(ByteSpan fileKey, ByteSpan header, uint64_t record, std::string_view name, ByteSpan data);

} // namespace BP::Seal
