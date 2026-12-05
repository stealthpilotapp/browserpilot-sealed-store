// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "SealCrypto.h"

#include <CommonCrypto/CommonCrypto.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <dispatch/dispatch.h>

// CommonCrypto keeps HKDF, one-shot GCM and XTS outside its public headers; WebKit declares the same functions in
// PAL's CommonCryptoSPI.h. The core is built outside WebKit, so they are declared here.
extern "C" {
typedef struct CCKDFParameters* CCKDFParametersRef;
typedef uint32_t CCDigestAlgorithm;
CCStatus CCKDFParametersCreateHkdf(CCKDFParametersRef*, const void* salt, size_t saltLen, const void* context, size_t contextLen);
void CCKDFParametersDestroy(CCKDFParametersRef);
CCStatus CCDeriveKey(const CCKDFParametersRef, CCDigestAlgorithm, const void* keyDerivationKey, size_t keyDerivationKeyLen, void* derivedKey, size_t derivedKeyLen);
CCCryptorStatus CCCryptorGCMOneshotEncrypt(CCAlgorithm, const void* key, size_t keyLength, const void* iv, size_t ivLength, const void* aData, size_t aDataLength, const void* dataIn, size_t dataInLength, void* cipherOut, void* tagOut, size_t tagLength);
CCCryptorStatus CCCryptorGCMOneshotDecrypt(CCAlgorithm, const void* key, size_t keyLength, const void* iv, size_t ivLength, const void* aData, size_t aDataLength, const void* dataIn, size_t dataInLength, void* dataOut, const void* tagIn, size_t tagLength);
CCCryptorStatus CCCryptorEncryptDataBlock(CCCryptorRef, const void* iv, const void* dataIn, size_t dataInLength, void* dataOut);
CCCryptorStatus CCCryptorDecryptDataBlock(CCCryptorRef, const void* iv, const void* dataIn, size_t dataInLength, void* dataOut);
}

// Byte layouts are walked with spans and pointers checked against the format's fixed sizes.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-container"

namespace BP::Seal {

static constexpr CCDigestAlgorithm digestSHA256 = 10;
static constexpr CCMode modeXTS = 8;
static constexpr size_t cellAt = 68;
static constexpr size_t cellEnd = 84;
static constexpr size_t placeAt = 654;
static constexpr size_t placeEnd = placeAt + 32;
static constexpr uint64_t lengthCellUnit = ~0ull;

namespace {

struct KindInfo {
    std::string_view name;
    std::string_view label;
    size_t size;
};

constexpr std::array<KindInfo, storeKindCount> storeKinds { {
    { "db", "bp/store/db/v1", 32 },
    { "walhdr", "bp/store/walhdr/v1", 64 },
    { "blob", "bp/store/blob/v1", 32 },
    { "opfs", "bp/store/opfs/v1", 64 },
    { "jar", "bp/store/jar/v1", 32 },
    { "manifest_enc", "bp/store/manifest/enc/v1", 32 },
    { "manifest_mac", "bp/store/manifest/mac/v1", 32 },
    { "header_mac", "bp/store/header/mac/v1", 32 },
    { "webcrypto", "bp/store/webcrypto/v1", 32 },
    { "proxy", "bp/store/proxy/v1", 32 },
    { "digest", "bp/store/digest/v1", 32 },
    { "hsts", "bp/store/hsts/v1", 32 },
} };

// By kind code; the passport (8) and the app's file (9) have headers of their own.
constexpr std::array<std::string_view, 11> kindMagic { "", "BPDB1", "BPTT1", "BPBL1", "BPOF1", "BPCJ1", "BPWK1", "BPPX1", "BPPS1", "BPAF1", "BPHS1" };

bool hasSharedHeader(uint32_t kind)
{
    return kind >= 1 && kind < kindMagic.size() && kind != 8 && kind != static_cast<uint32_t>(FileKind::App);
}

// Key material leaves memory before its buffer is let go.
void wipeBytes(Bytes& bytes)
{
    volatile uint8_t* at = bytes.data();
    for (size_t i = 0; i < bytes.size(); ++i)
        at[i] = 0;
}

const uint8_t* bytesOrEmpty(ByteSpan span)
{
    static const uint8_t empty = 0;
    return span.empty() ? &empty : span.data();
}

std::array<uint8_t, 4> bigEndian32(uint32_t value)
{
    return { static_cast<uint8_t>(value >> 24), static_cast<uint8_t>(value >> 16), static_cast<uint8_t>(value >> 8), static_cast<uint8_t>(value) };
}

std::array<uint8_t, 8> bigEndian64(uint64_t value)
{
    std::array<uint8_t, 8> out;
    for (size_t i = 0; i < 8; ++i)
        out[i] = static_cast<uint8_t>(value >> (56 - 8 * i));
    return out;
}

uint32_t readBigEndian32(ByteSpan bytes)
{
    return (static_cast<uint32_t>(bytes[0]) << 24) | (static_cast<uint32_t>(bytes[1]) << 16) | (static_cast<uint32_t>(bytes[2]) << 8) | bytes[3];
}

uint64_t readBigEndian64(ByteSpan bytes)
{
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i)
        value = (value << 8) | bytes[i];
    return value;
}

bool allZero(ByteSpan bytes)
{
    return std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return !b; });
}

Bytes hmacSHA256(ByteSpan key, ByteSpan data)
{
    Bytes out(CC_SHA256_DIGEST_LENGTH);
    CCHmac(kCCHmacAlgSHA256, bytesOrEmpty(key), key.size(), bytesOrEmpty(data), data.size(), out.data());
    return out;
}

ByteSpan ascii(std::string_view text)
{
    return { reinterpret_cast<const uint8_t*>(text.data()), text.size() };
}

Bytes concat(ByteSpan a, ByteSpan b)
{
    Bytes out(a.begin(), a.end());
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

// AES-256-XTS on whole 16-byte blocks; the data unit number goes little-endian into the tweak, as IEEE 1619 has it.
std::optional<Bytes> xts(CCOperation operation, ByteSpan key, uint64_t unit, ByteSpan input)
{
    if (key.size() != xtsKeyBytes || input.empty() || input.size() % 16)
        return std::nullopt;
    CCCryptorRef cryptor = nullptr;
    if (CCCryptorCreateWithMode(operation, modeXTS, kCCAlgorithmAES, ccNoPadding, nullptr, key.data(), keyBytes, key.data() + keyBytes, keyBytes, 0, 0, &cryptor) != kCCSuccess)
        return std::nullopt;
    std::array<uint8_t, 16> tweak { };
    for (size_t i = 0; i < 8; ++i)
        tweak[i] = static_cast<uint8_t>(unit >> (8 * i));
    Bytes out(input.size());
    auto status = operation == kCCEncrypt
        ? CCCryptorEncryptDataBlock(cryptor, tweak.data(), input.data(), input.size(), out.data())
        : CCCryptorDecryptDataBlock(cryptor, tweak.data(), input.data(), input.size(), out.data());
    CCCryptorRelease(cryptor);
    if (status != kCCSuccess)
        return std::nullopt;
    return out;
}

std::optional<Bytes> chunkAAD(ByteSpan fileSalt, uint64_t chunk, bool last)
{
    if (fileSalt.size() != saltBytes)
        return std::nullopt;
    auto chunkBytes = bigEndian64(chunk);
    std::array<uint8_t, 1> lastByte { static_cast<uint8_t>(last ? 1 : 0) };
    return info("bp/bl/v1", { fileSalt, chunkBytes, lastByte });
}

// Every chunk but the last holds 65536 bytes; the last 1 to 65536, and none only as chunk 0 of an empty file.
bool chunkFits(uint64_t chunk, bool last, size_t size)
{
    if (!last)
        return size == chunkPlainBytes;
    return (size >= 1 && size <= chunkPlainBytes) || (!size && !chunk);
}

// Type-length-value records of a sealed field: types 1 to maxType, each once, and for ph in increasing order.
struct RecordRules {
    uint8_t maxType;
    bool ascending;

    bool accepts(uint8_t type, uint8_t previous, uint8_t seen) const
    {
        return type >= 1 && type <= maxType && !(seen & (1 << type)) && (!ascending || type > previous);
    }

    std::optional<Bytes> encode(std::span<const ServerKeyField> fields) const
    {
        Bytes out;
        uint8_t seen = 0;
        uint8_t previous = 0;
        for (auto& field : fields) {
            auto type = static_cast<uint8_t>(field.type);
            if (!accepts(type, previous, seen) || field.value.size() > 0xffff)
                return std::nullopt;
            seen |= 1 << type;
            previous = type;
            out.push_back(type);
            out.push_back(static_cast<uint8_t>(field.value.size() >> 8));
            out.push_back(static_cast<uint8_t>(field.value.size()));
            out.insert(out.end(), field.value.begin(), field.value.end());
        }
        return out;
    }

    std::optional<std::vector<ServerKeyField>> decode(ByteSpan plain) const
    {
        std::vector<ServerKeyField> fields;
        uint8_t seen = 0;
        uint8_t previous = 0;
        while (!plain.empty()) {
            if (plain.size() < 3)
                return std::nullopt;
            uint8_t type = plain[0];
            size_t size = (static_cast<size_t>(plain[1]) << 8) | plain[2];
            if (plain.size() - 3 < size || !accepts(type, previous, seen))
                return std::nullopt;
            seen |= 1 << type;
            previous = type;
            auto value = plain.subspan(3, size);
            fields.push_back({ static_cast<ServerKeyRecord>(type), Bytes(value.begin(), value.end()) });
            plain = plain.subspan(3 + size);
        }
        return fields;
    }
};

// sk and ph share one construction: version ‖ the sender's one-time public key ‖ ciphertext ‖ tag, under
// HKDF(ECDH X, salt SHA-256 of the ticket, info label ‖ 0 ‖ pid), nonce zero, AAD SHA-256 of the ticket.
struct SealedField {
    uint8_t version;
    std::string_view label;
    RecordRules rules;

    std::optional<Bytes> key(ByteSpan sharedX, std::string_view ticket, ByteSpan profileID) const
    {
        if (sharedX.size() != keyBytes || profileID.size() != idBytes)
            return std::nullopt;
        return derive(sharedX, sha256(ascii(ticket)), info(label, { profileID }), keyBytes);
    }

    std::optional<Bytes> seal(ByteSpan sharedX, ByteSpan senderPublicKey, std::string_view ticket, ByteSpan profileID, std::span<const ServerKeyField> fields) const
    {
        auto fieldKey = key(sharedX, ticket, profileID);
        auto plain = rules.encode(fields);
        if (!fieldKey || !plain || senderPublicKey.size() != publicKeyBytes)
            return std::nullopt;
        std::array<uint8_t, nonceBytes> zeroNonce { };
        auto sealed = BP::Seal::seal(*fieldKey, zeroNonce, *plain, sha256(ascii(ticket)));
        if (!sealed)
            return std::nullopt;
        Bytes out { version };
        out.insert(out.end(), senderPublicKey.begin(), senderPublicKey.end());
        out.insert(out.end(), sealed->begin(), sealed->end());
        return out;
    }

    std::optional<std::vector<ServerKeyField>> open(ByteSpan sharedX, std::string_view ticket, ByteSpan profileID, ByteSpan field) const
    {
        auto fieldKey = key(sharedX, ticket, profileID);
        if (!fieldKey || field.size() < 1 + publicKeyBytes + tagBytes || field[0] != version)
            return std::nullopt;
        std::array<uint8_t, nonceBytes> zeroNonce { };
        auto plain = BP::Seal::open(*fieldKey, zeroNonce, field.subspan(1 + publicKeyBytes), sha256(ascii(ticket)));
        wipeBytes(*fieldKey);
        if (!plain)
            return std::nullopt;
        auto fields = rules.decode(*plain);
        wipeBytes(*plain);
        return fields;
    }
};

const SealedField serverKeyField { serverKeyFieldVersion, "bp/sk/v2", { 7, false } };
const SealedField personHalfField { personHalfTransferVersion, "bp/ph/v1", { 4, true } };

std::optional<std::string_view> singleLabel(FileKind kind)
{
    switch (kind) {
    case FileKind::Jar:
        return "bp/jar/v1";
    case FileKind::WebCrypto:
        return "bp/wk/v1";
    case FileKind::Proxy:
        return "bp/px/v1";
    case FileKind::HSTS:
        return "bp/hs/v1";
    default:
        return std::nullopt;
    }
}

} // namespace

Bytes sha256(ByteSpan data)
{
    Bytes out(CC_SHA256_DIGEST_LENGTH);
    CC_SHA256(bytesOrEmpty(data), static_cast<CC_LONG>(data.size()), out.data());
    return out;
}

std::optional<StoreKind> storeKindNamed(std::string_view name)
{
    for (size_t i = 0; i < storeKinds.size(); ++i) {
        if (storeKinds[i].name == name)
            return static_cast<StoreKind>(i);
    }
    return std::nullopt;
}

Bytes info(std::string_view label, std::initializer_list<ByteSpan> fields)
{
    Bytes out(label.begin(), label.end());
    out.push_back(0);
    for (auto field : fields)
        out.insert(out.end(), field.begin(), field.end());
    return out;
}

std::optional<Bytes> derive(ByteSpan ikm, ByteSpan salt, ByteSpan infoBytes, size_t size)
{
    static const std::array<uint8_t, 32> defaultSalt { };
    if (salt.empty())
        salt = defaultSalt;
    CCKDFParametersRef parameters = nullptr;
    if (CCKDFParametersCreateHkdf(&parameters, salt.data(), salt.size(), bytesOrEmpty(infoBytes), infoBytes.size()) != kCCSuccess)
        return std::nullopt;
    Bytes out(size);
    auto status = CCDeriveKey(parameters, digestSHA256, bytesOrEmpty(ikm), ikm.size(), out.data(), out.size());
    CCKDFParametersDestroy(parameters);
    if (status != kCCSuccess)
        return std::nullopt;
    return out;
}

std::optional<Bytes> keyCheck(ByteSpan personRoot)
{
    if (personRoot.size() != keyBytes)
        return std::nullopt;
    return derive(personRoot, { }, info("bp/person/check/v1"), 8);
}

std::optional<Bytes> personHalf(ByteSpan personRoot, ByteSpan keyID, uint32_t generation)
{
    if (personRoot.size() != keyBytes || keyID.size() != idBytes)
        return std::nullopt;
    auto gen = bigEndian32(generation);
    return derive(personRoot, { }, info("bp/person/half/v1", { keyID, gen }), keyBytes);
}

std::optional<Bytes> wrapKey(ByteSpan serverHalf, ByteSpan personHalf, ByteSpan keyID, uint32_t generation)
{
    if (serverHalf.size() != keyBytes || personHalf.size() != keyBytes || keyID.size() != idBytes)
        return std::nullopt;
    auto gen = bigEndian32(generation);
    auto halves = concat(serverHalf, personHalf);
    auto key = derive(halves, { }, info("bp/wrap/v1", { keyID, gen }), keyBytes);
    wipeBytes(halves);
    return key;
}

std::optional<Bytes> transferWrapKey(ByteSpan transferHalf, ByteSpan transferSecret, ByteSpan tokenHash)
{
    if (transferHalf.size() != keyBytes || transferSecret.size() != keyBytes || tokenHash.size() != CC_SHA256_DIGEST_LENGTH)
        return std::nullopt;
    auto halves = concat(transferHalf, transferSecret);
    auto key = derive(halves, { }, info("bp/wrap-transfer/v1", { tokenHash }), keyBytes);
    wipeBytes(halves);
    return key;
}

std::optional<Bytes> storeKey(ByteSpan dataKey, ByteSpan branch, StoreKind kind)
{
    if (dataKey.size() != keyBytes || branch.size() != branchBytes)
        return std::nullopt;
    auto& kindInfo = storeKinds[static_cast<size_t>(kind)];
    return derive(dataKey, branch, info(kindInfo.label), kindInfo.size);
}

std::optional<Bytes> fileKey(ByteSpan kindKey, ByteSpan fileSalt)
{
    if ((kindKey.size() != keyBytes && kindKey.size() != xtsKeyBytes) || fileSalt.size() != saltBytes)
        return std::nullopt;
    return derive(kindKey, fileSalt, info("bp/file/v1"), kindKey.size());
}

std::optional<Bytes> cardKey(ByteSpan personHalf)
{
    if (personHalf.size() != keyBytes)
        return std::nullopt;
    return derive(personHalf, { }, info("bp/card/v1"), keyBytes);
}

std::optional<Bytes> syncManifestKey(ByteSpan personHalf)
{
    if (personHalf.size() != keyBytes)
        return std::nullopt;
    return derive(personHalf, { }, info("bp/sync-manifest/v1"), keyBytes);
}

std::optional<Bytes> proxyFingerprintSalt(ByteSpan personRoot)
{
    if (personRoot.size() != keyBytes)
        return std::nullopt;
    return derive(personRoot, { }, info("bp/proxy-fp-salt/v1"), keyBytes);
}

std::optional<std::array<uint8_t, nonceBytes>> sessionNonce(uint32_t ssn, uint16_t lane, uint64_t counter)
{
    if (counter > maxLaneCounter)
        return std::nullopt;
    std::array<uint8_t, nonceBytes> out;
    auto high = bigEndian32(ssn);
    auto low = bigEndian64(counter);
    std::copy(high.begin(), high.end(), out.begin());
    out[4] = static_cast<uint8_t>(lane >> 8);
    out[5] = static_cast<uint8_t>(lane);
    std::copy(low.begin() + 2, low.end(), out.begin() + 6);
    return out;
}

std::optional<std::array<uint8_t, nonceBytes>> sessionNonce(const SessionNonceFields& fields)
{
    return sessionNonce(fields.ssn, fields.lane, fields.counter);
}

std::optional<SessionNonceFields> parseSessionNonce(ByteSpan nonce)
{
    if (nonce.size() != nonceBytes)
        return std::nullopt;
    uint64_t counter = 0;
    for (size_t i = 6; i < nonceBytes; ++i)
        counter = (counter << 8) | nonce[i];
    return SessionNonceFields { readBigEndian32(nonce), static_cast<uint16_t>((nonce[4] << 8) | nonce[5]), counter };
}

std::array<uint8_t, nonceBytes> chunkNonce(uint64_t chunk)
{
    std::array<uint8_t, nonceBytes> out { };
    auto low = bigEndian64(chunk);
    std::copy(low.begin(), low.end(), out.begin() + 4);
    return out;
}

std::optional<Bytes> seal(ByteSpan key, ByteSpan nonce, ByteSpan plain, ByteSpan aad)
{
    if (key.size() != keyBytes || nonce.size() != nonceBytes)
        return std::nullopt;
    Bytes out(plain.size() + tagBytes);
    if (CCCryptorGCMOneshotEncrypt(kCCAlgorithmAES, key.data(), key.size(), nonce.data(), nonce.size(), bytesOrEmpty(aad), aad.size(), bytesOrEmpty(plain), plain.size(), out.data(), out.data() + plain.size(), tagBytes) != kCCSuccess)
        return std::nullopt;
    return out;
}

std::optional<Bytes> open(ByteSpan key, ByteSpan nonce, ByteSpan sealed, ByteSpan aad)
{
    if (key.size() != keyBytes || nonce.size() != nonceBytes || sealed.size() < tagBytes)
        return std::nullopt;
    size_t plainSize = sealed.size() - tagBytes;
    Bytes out(std::max<size_t>(plainSize, 1));
    if (CCCryptorGCMOneshotDecrypt(kCCAlgorithmAES, key.data(), key.size(), nonce.data(), nonce.size(), bytesOrEmpty(aad), aad.size(), sealed.data(), plainSize, out.data(), sealed.data() + plainSize, tagBytes) != kCCSuccess)
        return std::nullopt;
    out.resize(plainSize);
    return out;
}

static std::optional<Bytes> sealBlob(ByteSpan key, ByteSpan nonce, ByteSpan plain, ByteSpan aad)
{
    auto sealed = seal(key, nonce, plain, aad);
    if (!sealed)
        return std::nullopt;
    return concat(nonce, *sealed);
}

static std::optional<Bytes> openBlob(ByteSpan key, ByteSpan blob, ByteSpan aad)
{
    if (blob.size() < nonceBytes + tagBytes)
        return std::nullopt;
    return open(key, blob.first(nonceBytes), blob.subspan(nonceBytes), aad);
}

std::optional<Bytes> wrapAAD(ByteSpan keyID, uint32_t generation, ByteSpan branch)
{
    if (keyID.size() != idBytes || branch.size() != branchBytes)
        return std::nullopt;
    auto gen = bigEndian32(generation);
    return info("bp/w/v1", { keyID, gen, branch });
}

std::optional<Bytes> wrap(ByteSpan wrapKey, ByteSpan dataKey, ByteSpan keyID, uint32_t generation, ByteSpan branch, ByteSpan nonce)
{
    auto aad = wrapAAD(keyID, generation, branch);
    if (!aad || dataKey.size() != keyBytes)
        return std::nullopt;
    return sealBlob(wrapKey, nonce, dataKey, *aad);
}

std::optional<Bytes> unwrap(ByteSpan wrapKey, ByteSpan wrap, ByteSpan keyID, uint32_t generation, ByteSpan branch)
{
    auto aad = wrapAAD(keyID, generation, branch);
    if (!aad || wrap.size() != wrapBytes)
        return std::nullopt;
    return openBlob(wrapKey, wrap, *aad);
}

std::optional<Bytes> transferWrapAAD(ByteSpan tokenHash, ByteSpan branch)
{
    if (tokenHash.size() != CC_SHA256_DIGEST_LENGTH || branch.size() != branchBytes)
        return std::nullopt;
    return info("bp/wt/v1", { tokenHash, branch });
}

std::optional<Bytes> wrapTransfer(ByteSpan transferWrapKey, ByteSpan dataKey, ByteSpan tokenHash, ByteSpan branch, ByteSpan nonce)
{
    auto aad = transferWrapAAD(tokenHash, branch);
    if (!aad || dataKey.size() != keyBytes)
        return std::nullopt;
    return sealBlob(transferWrapKey, nonce, dataKey, *aad);
}

std::optional<Bytes> unwrapTransfer(ByteSpan transferWrapKey, ByteSpan wrap, ByteSpan tokenHash, ByteSpan branch)
{
    auto aad = transferWrapAAD(tokenHash, branch);
    if (!aad || wrap.size() != wrapBytes)
        return std::nullopt;
    return openBlob(transferWrapKey, wrap, *aad);
}

std::optional<Bytes> encodeServerKeyFields(std::span<const ServerKeyField> fields)
{
    return serverKeyField.rules.encode(fields);
}

std::optional<std::vector<ServerKeyField>> decodeServerKeyFields(ByteSpan plain)
{
    return serverKeyField.rules.decode(plain);
}

std::optional<Bytes> serverKeyFieldKey(ByteSpan sharedX, std::string_view ticket, ByteSpan profileID)
{
    return serverKeyField.key(sharedX, ticket, profileID);
}

std::optional<Bytes> sealServerKeyField(ByteSpan sharedX, ByteSpan serverPublicKey, std::string_view ticket, ByteSpan profileID, std::span<const ServerKeyField> fields)
{
    return serverKeyField.seal(sharedX, serverPublicKey, ticket, profileID, fields);
}

std::optional<ByteSpan> serverKeyFieldPeer(ByteSpan field)
{
    if (field.size() < 1 + publicKeyBytes + tagBytes || (field[0] != serverKeyFieldVersion && field[0] != personHalfTransferVersion))
        return std::nullopt;
    return field.subspan(1, publicKeyBytes);
}

std::optional<std::vector<ServerKeyField>> openServerKeyField(ByteSpan sharedX, std::string_view ticket, ByteSpan profileID, ByteSpan field)
{
    return serverKeyField.open(sharedX, ticket, profileID, field);
}

std::optional<Bytes> encodePersonHalfFields(std::span<const ServerKeyField> fields)
{
    return personHalfField.rules.encode(fields);
}

std::optional<std::vector<ServerKeyField>> decodePersonHalfFields(ByteSpan plain)
{
    return personHalfField.rules.decode(plain);
}

std::optional<Bytes> personHalfTransferKey(ByteSpan sharedX, std::string_view ticket, ByteSpan profileID)
{
    return personHalfField.key(sharedX, ticket, profileID);
}

std::optional<Bytes> sealPersonHalfTransfer(ByteSpan sharedX, ByteSpan senderPublicKey, std::string_view ticket, ByteSpan profileID, std::span<const ServerKeyField> fields)
{
    return personHalfField.seal(sharedX, senderPublicKey, ticket, profileID, fields);
}

std::optional<std::vector<ServerKeyField>> openPersonHalfTransfer(ByteSpan sharedX, std::string_view ticket, ByteSpan profileID, ByteSpan transfer)
{
    return personHalfField.open(sharedX, ticket, profileID, transfer);
}

Bytes att(ByteSpan releaseKey, std::string_view jws)
{
    return hmacSHA256(releaseKey, ascii(jws));
}

bool constantTimeEqual(ByteSpan a, ByteSpan b)
{
    if (a.size() != b.size())
        return false;
    uint8_t difference = 0;
    for (size_t i = 0; i < a.size(); ++i)
        difference |= a[i] ^ b[i];
    return !difference;
}

// The page AAD on the stack: label ‖ 0 ‖ salt ‖ place ‖ index, as pageAAD builds it.
static bool pageAADInto(ByteSpan fileSalt, uint8_t place, uint64_t index, std::array<uint8_t, 34>& aad)
{
    static constexpr std::string_view label = "bp/pg/v1";
    if (fileSalt.size() != saltBytes || place > 1)
        return false;
    std::copy(label.begin(), label.end(), aad.begin());
    aad[label.size()] = 0;
    std::copy(fileSalt.begin(), fileSalt.end(), aad.begin() + label.size() + 1);
    aad[label.size() + 1 + saltBytes] = place;
    auto indexBytes = bigEndian64(index);
    std::copy(indexBytes.begin(), indexBytes.end(), aad.begin() + label.size() + 2 + saltBytes);
    return true;
}

bool encryptPageInto(ByteSpan fileKey, ByteSpan fileSalt, uint8_t place, uint64_t index, ByteSpan nonce, ByteSpan plain, std::span<uint8_t> page)
{
    std::array<uint8_t, 34> aad;
    if (fileKey.size() != keyBytes || nonce.size() != nonceBytes || plain.size() != pagePlainBytes || page.size() != pageBytes || !pageAADInto(fileSalt, place, index, aad))
        return false;
    if (CCCryptorGCMOneshotEncrypt(kCCAlgorithmAES, fileKey.data(), fileKey.size(), nonce.data(), nonce.size(), aad.data(), aad.size(), plain.data(), plain.size(), page.data(), page.data() + pagePlainBytes + nonceBytes, tagBytes) != kCCSuccess)
        return false;
    std::copy(nonce.begin(), nonce.end(), page.begin() + pagePlainBytes);
    std::fill(page.begin() + pagePlainBytes + nonceBytes + tagBytes, page.end(), 0);
    return true;
}

bool decryptPageInto(ByteSpan fileKey, ByteSpan fileSalt, uint8_t place, uint64_t index, ByteSpan page, std::span<uint8_t> plain)
{
    std::array<uint8_t, 34> aad;
    if (fileKey.size() != keyBytes || page.size() != pageBytes || plain.size() != pagePlainBytes || !pageAADInto(fileSalt, place, index, aad))
        return false;
    return CCCryptorGCMOneshotDecrypt(kCCAlgorithmAES, fileKey.data(), fileKey.size(), page.data() + pagePlainBytes, nonceBytes, aad.data(), aad.size(), page.data(), pagePlainBytes, plain.data(), page.data() + pagePlainBytes + nonceBytes, tagBytes) == kCCSuccess;
}

std::optional<Bytes> encryptPage(ByteSpan fileKey, ByteSpan fileSalt, uint8_t place, uint64_t index, ByteSpan nonce, ByteSpan plain)
{
    Bytes page(pageBytes);
    if (!encryptPageInto(fileKey, fileSalt, place, index, nonce, plain, page))
        return std::nullopt;
    return page;
}

std::optional<Bytes> decryptPage(ByteSpan fileKey, ByteSpan fileSalt, uint8_t place, uint64_t index, ByteSpan page)
{
    Bytes plain(pagePlainBytes);
    if (!decryptPageInto(fileKey, fileSalt, place, index, page, plain))
        return std::nullopt;
    return plain;
}

std::optional<Bytes> sealChunk(ByteSpan fileKey, ByteSpan fileSalt, uint64_t chunk, bool last, ByteSpan plain)
{
    auto aad = chunkAAD(fileSalt, chunk, last);
    if (!aad || !chunkFits(chunk, last, plain.size()))
        return std::nullopt;
    return seal(fileKey, chunkNonce(chunk), plain, *aad);
}

std::optional<Bytes> openChunk(ByteSpan fileKey, ByteSpan fileSalt, uint64_t chunk, bool last, ByteSpan sealed)
{
    auto aad = chunkAAD(fileSalt, chunk, last);
    if (!aad || sealed.size() < tagBytes || !chunkFits(chunk, last, sealed.size() - tagBytes))
        return std::nullopt;
    return open(fileKey, chunkNonce(chunk), sealed, *aad);
}

bool openChunkInto(ByteSpan fileKey, ByteSpan fileSalt, uint64_t chunk, bool last, ByteSpan sealed, std::span<uint8_t> plain)
{
    auto aad = chunkAAD(fileSalt, chunk, last);
    if (!aad || fileKey.size() != keyBytes || sealed.size() < tagBytes || plain.size() != sealed.size() - tagBytes || !chunkFits(chunk, last, plain.size()))
        return false;
    auto nonce = chunkNonce(chunk);
    uint8_t empty = 0;
    return CCCryptorGCMOneshotDecrypt(kCCAlgorithmAES, fileKey.data(), fileKey.size(), nonce.data(), nonce.size(), aad->data(), aad->size(), sealed.data(), plain.size(), plain.empty() ? &empty : plain.data(), sealed.data() + plain.size(), tagBytes) == kCCSuccess;
}

std::optional<uint64_t> blobContentLength(uint64_t fileSize)
{
    if (fileSize <= headerBytes)
        return std::nullopt;
    uint64_t body = fileSize - headerBytes;
    uint64_t rest = body % chunkBytes;
    if (rest && rest < tagBytes)
        return std::nullopt;
    uint64_t chunks = (body + chunkBytes - 1) / chunkBytes;
    return body - tagBytes * chunks;
}

std::optional<Bytes> encryptSector(ByteSpan fileKey, uint64_t sector, ByteSpan plain)
{
    if (plain.size() != sectorBytes)
        return std::nullopt;
    return xts(kCCEncrypt, fileKey, sector, plain);
}

std::optional<Bytes> decryptSector(ByteSpan fileKey, uint64_t sector, ByteSpan sealed)
{
    if (sealed.size() != sectorBytes)
        return std::nullopt;
    return xts(kCCDecrypt, fileKey, sector, sealed);
}

static std::array<uint8_t, 16> xtsTweak(uint64_t unit)
{
    std::array<uint8_t, 16> tweak { };
    for (size_t i = 0; i < 8; ++i)
        tweak[i] = static_cast<uint8_t>(unit >> (8 * i));
    return tweak;
}

static CCCryptorRef sectorCryptor(CCOperation operation, ByteSpan fileKey)
{
    CCCryptorRef cryptor = nullptr;
    if (CCCryptorCreateWithMode(operation, modeXTS, kCCAlgorithmAES, ccNoPadding, nullptr, fileKey.data(), keyBytes, fileKey.data() + keyBytes, keyBytes, 0, 0, &cryptor) != kCCSuccess)
        return nullptr;
    return cryptor;
}

static bool sectorBlocks(CCCryptorRef cryptor, bool encrypting, uint64_t first, const uint8_t* input, size_t size, uint8_t* output)
{
    for (size_t at = 0; at < size; at += sectorBytes) {
        auto tweak = xtsTweak(first + at / sectorBytes);
        auto status = encrypting ? CCCryptorEncryptDataBlock(cryptor, tweak.data(), input + at, sectorBytes, output + at)
                                 : CCCryptorDecryptDataBlock(cryptor, tweak.data(), input + at, sectorBytes, output + at);
        if (status != kCCSuccess)
            return false;
    }
    return true;
}

std::unique_ptr<SectorCipher> SectorCipher::create(ByteSpan fileKey)
{
    if (fileKey.size() != xtsKeyBytes)
        return nullptr;
    auto* encryptor = sectorCryptor(kCCEncrypt, fileKey);
    auto* decryptor = encryptor ? sectorCryptor(kCCDecrypt, fileKey) : nullptr;
    if (!decryptor) {
        if (encryptor)
            CCCryptorRelease(encryptor);
        return nullptr;
    }
    return std::unique_ptr<SectorCipher>(new SectorCipher(fileKey, encryptor, decryptor));
}

SectorCipher::SectorCipher(ByteSpan fileKey, void* encryptor, void* decryptor)
    : m_key(fileKey.begin(), fileKey.end())
    , m_encryptor(encryptor)
    , m_decryptor(decryptor)
{
}

SectorCipher::~SectorCipher()
{
    CCCryptorRelease(static_cast<CCCryptorRef>(m_encryptor));
    CCCryptorRelease(static_cast<CCCryptorRef>(m_decryptor));
}

// A cryptor is not shared between threads: a long run is cut into slices, each with a cryptor of its own, so reading
// the origin file system decrypts on every core, as a plain read copies at memory speed.
bool SectorCipher::run(bool encrypting, uint64_t first, ByteSpan input, std::span<uint8_t> output) const
{
    constexpr size_t sliceSectors = 32;
    if (input.size() % sectorBytes || output.size() != input.size())
        return false;
    size_t sectors = input.size() / sectorBytes;
    if (sectors < 2 * sliceSectors)
        return sectorBlocks(static_cast<CCCryptorRef>(encrypting ? m_encryptor : m_decryptor), encrypting, first, input.data(), input.size(), output.data());
    std::atomic<bool> good = true;
    auto* goodFlag = &good;
    const uint8_t* in = input.data();
    uint8_t* out = output.data();
    ByteSpan key = m_key;
    size_t slices = (sectors + sliceSectors - 1) / sliceSectors;
    dispatch_apply(slices, DISPATCH_APPLY_AUTO, ^(size_t slice) {
        size_t from = slice * sliceSectors;
        size_t count = std::min(sliceSectors, sectors - from);
        auto* cryptor = sectorCryptor(encrypting ? kCCEncrypt : kCCDecrypt, key);
        bool ok = cryptor && sectorBlocks(cryptor, encrypting, first + from, in + from * sectorBytes, count * sectorBytes, out + from * sectorBytes);
        if (cryptor)
            CCCryptorRelease(cryptor);
        if (!ok)
            goodFlag->store(false, std::memory_order_relaxed);
    });
    return good.load();
}

bool SectorCipher::encrypt(uint64_t first, ByteSpan plain, std::span<uint8_t> sealed) const
{
    return run(true, first, plain, sealed);
}

bool SectorCipher::decrypt(uint64_t first, ByteSpan sealed, std::span<uint8_t> plain) const
{
    return run(false, first, sealed, plain);
}

std::optional<Bytes> encryptOPFSLengthCell(ByteSpan fileKey, uint64_t length)
{
    Bytes plain(16, 0);
    auto lengthBytes = bigEndian64(length);
    std::copy(lengthBytes.begin(), lengthBytes.end(), plain.begin());
    return xts(kCCEncrypt, fileKey, lengthCellUnit, plain);
}

std::optional<uint64_t> decryptOPFSLengthCell(ByteSpan fileKey, ByteSpan cell, uint64_t sectors)
{
    if (cell.size() != 16)
        return std::nullopt;
    auto plain = xts(kCCDecrypt, fileKey, lengthCellUnit, cell);
    if (!plain || !allZero(ByteSpan(*plain).subspan(8)))
        return std::nullopt;
    uint64_t length = readBigEndian64(*plain);
    if (length / sectorBytes > sectors || (length / sectorBytes == sectors && length % sectorBytes))
        return std::nullopt;
    return length;
}

std::optional<Bytes> encryptWALHeader(ByteSpan fileKey, ByteSpan plain)
{
    if (plain.size() != 32)
        return std::nullopt;
    return xts(kCCEncrypt, fileKey, 0, plain);
}

std::optional<Bytes> decryptWALHeader(ByteSpan fileKey, ByteSpan sealed)
{
    if (sealed.size() != 32)
        return std::nullopt;
    return xts(kCCDecrypt, fileKey, 0, sealed);
}

std::optional<Bytes> encryptWALFrameHeader(ByteSpan fileKey, uint64_t offset, ByteSpan plain)
{
    if (plain.size() != 24)
        return std::nullopt;
    Bytes out(plain.begin(), plain.end());
    auto first = xts(kCCEncrypt, fileKey, offset, ByteSpan(out).first(16));
    if (!first)
        return std::nullopt;
    std::copy(first->begin(), first->end(), out.begin());
    auto second = xts(kCCEncrypt, fileKey, offset + 8, ByteSpan(out).subspan(8, 16));
    if (!second)
        return std::nullopt;
    std::copy(second->begin(), second->end(), out.begin() + 8);
    return out;
}

std::optional<Bytes> decryptWALFrameHeader(ByteSpan fileKey, uint64_t offset, ByteSpan sealed)
{
    if (sealed.size() != 24)
        return std::nullopt;
    Bytes out(sealed.begin(), sealed.end());
    auto second = xts(kCCDecrypt, fileKey, offset + 8, ByteSpan(out).subspan(8, 16));
    if (!second)
        return std::nullopt;
    std::copy(second->begin(), second->end(), out.begin() + 8);
    auto first = xts(kCCDecrypt, fileKey, offset, ByteSpan(out).first(16));
    if (!first)
        return std::nullopt;
    std::copy(first->begin(), first->end(), out.begin());
    return out;
}

std::optional<Bytes> walFrameChain(ByteSpan previous, uint64_t offset, ByteSpan pageTail)
{
    if (previous.size() != 32 || pageTail.size() != 32)
        return std::nullopt;
    auto offsetBytes = bigEndian64(offset);
    Bytes input(previous.begin(), previous.end());
    input.insert(input.end(), offsetBytes.begin(), offsetBytes.end());
    input.insert(input.end(), pageTail.begin(), pageTail.end());
    return sha256(input);
}

std::optional<Bytes> headerMAC(ByteSpan key, ByteSpan headerBody)
{
    if (key.size() != keyBytes || headerBody.size() != headerMACOffset)
        return std::nullopt;
    Bytes covered(headerBody.begin(), headerBody.end());
    std::fill(covered.begin() + cellAt, covered.begin() + cellEnd, 0);
    return hmacSHA256(key, covered);
}

std::optional<Bytes> buildHeader(ByteSpan macKey, const FileHeader& header)
{
    auto kind = static_cast<uint32_t>(header.kind);
    if (!hasSharedHeader(kind) || header.salt.size() != saltBytes || header.branch.size() != branchBytes)
        return std::nullopt;
    bool opfs = header.kind == FileKind::OPFS;
    if ((opfs && header.lengthCell.size() != cellEnd - cellAt) || (!opfs && !header.lengthCell.empty()))
        return std::nullopt;
    bool blob = header.kind == FileKind::Blob;
    if ((blob && !header.place.empty() && header.place.size() != placeEnd - placeAt) || (!blob && !header.place.empty()))
        return std::nullopt;
    Bytes out(headerBytes, 0);
    std::copy(kindMagic[kind].begin(), kindMagic[kind].end(), out.begin());
    auto version = bigEndian32(1);
    auto kindBytes = bigEndian32(kind);
    auto birth = sessionNonce(header.birth);
    if (!birth)
        return std::nullopt;
    std::copy(version.begin(), version.end(), out.begin() + 8);
    std::copy(kindBytes.begin(), kindBytes.end(), out.begin() + 12);
    std::copy(header.salt.begin(), header.salt.end(), out.begin() + 16);
    std::copy(header.branch.begin(), header.branch.end(), out.begin() + 32);
    std::copy(birth->begin(), birth->end(), out.begin() + 48);
    std::copy(header.lengthCell.begin(), header.lengthCell.end(), out.begin() + cellAt);
    std::copy(header.place.begin(), header.place.end(), out.begin() + placeAt);
    auto tag = headerMAC(macKey, ByteSpan(out).first(headerMACOffset));
    if (!tag)
        return std::nullopt;
    std::copy(tag->begin(), tag->end(), out.begin() + headerMACOffset);
    return out;
}

std::optional<FileHeader> parseHeader(ByteSpan macKey, ByteSpan raw)
{
    if (raw.size() != headerBytes)
        return std::nullopt;
    uint32_t kind = readBigEndian32(raw.subspan(12));
    if (!hasSharedHeader(kind))
        return std::nullopt;
    Bytes expectedMagic(8, 0);
    std::copy(kindMagic[kind].begin(), kindMagic[kind].end(), expectedMagic.begin());
    if (!std::equal(expectedMagic.begin(), expectedMagic.end(), raw.begin()) || readBigEndian32(raw.subspan(8)) != 1)
        return std::nullopt;
    bool opfs = static_cast<FileKind>(kind) == FileKind::OPFS;
    bool blob = static_cast<FileKind>(kind) == FileKind::Blob;
    if (!allZero(raw.subspan(60, cellAt - 60)) || !allZero(raw.subspan(cellEnd, placeAt - cellEnd)) || !allZero(raw.subspan(placeEnd, headerMACOffset - placeEnd))
        || (!opfs && !allZero(raw.subspan(cellAt, cellEnd - cellAt))) || (!blob && !allZero(raw.subspan(placeAt, placeEnd - placeAt))))
        return std::nullopt;
    auto tag = headerMAC(macKey, raw.first(headerMACOffset));
    if (!tag || !constantTimeEqual(*tag, raw.subspan(headerMACOffset)))
        return std::nullopt;
    auto birth = parseSessionNonce(raw.subspan(48, nonceBytes));
    if (!birth)
        return std::nullopt;
    FileHeader header { static_cast<FileKind>(kind), Bytes(raw.begin() + 16, raw.begin() + 32), Bytes(raw.begin() + 32, raw.begin() + 48), *birth, { } };
    if (opfs)
        header.lengthCell.assign(raw.begin() + cellAt, raw.begin() + cellEnd);
    if (blob && !allZero(raw.subspan(placeAt, placeEnd - placeAt)))
        header.place.assign(raw.begin() + placeAt, raw.begin() + placeEnd);
    return header;
}

std::optional<Bytes> placeOf(std::string_view path)
{
    if (path.empty() || path.front() == '/' || path.back() == '/')
        return std::nullopt;
    for (size_t start = 0; start <= path.size();) {
        auto slash = path.find('/', start);
        auto component = path.substr(start, slash == std::string_view::npos ? std::string_view::npos : slash - start);
        if (component.empty() || component == "." || component == "..")
            return std::nullopt;
        if (slash == std::string_view::npos)
            break;
        start = slash + 1;
    }
    Bytes input(path.begin(), path.end());
    auto prefix = info("bp/place/v1");
    input.insert(input.begin(), prefix.begin(), prefix.end());
    return sha256(input);
}

bool placeAdmits(ByteSpan cell, std::string_view path, bool required)
{
    if (!required)
        return true;
    auto place = placeOf(path);
    return place && cell.size() == place->size() && constantTimeEqual(cell, *place);
}

std::optional<Bytes> singleFileAAD(FileKind kind, ByteSpan fileSalt, ByteSpan branch)
{
    auto label = singleLabel(kind);
    if (!label || fileSalt.size() != saltBytes || branch.size() != branchBytes)
        return std::nullopt;
    return info(*label, { fileSalt, branch });
}

std::optional<Bytes> sealSingleFile(ByteSpan kindKey, FileKind kind, ByteSpan fileSalt, ByteSpan branch, ByteSpan birthNonce, ByteSpan plain)
{
    auto aad = singleFileAAD(kind, fileSalt, branch);
    if (!aad)
        return std::nullopt;
    return sealBlob(kindKey, birthNonce, plain, *aad);
}

std::optional<Bytes> openSingleFile(ByteSpan kindKey, FileKind kind, ByteSpan fileSalt, ByteSpan branch, ByteSpan body)
{
    auto aad = singleFileAAD(kind, fileSalt, branch);
    if (!aad)
        return std::nullopt;
    return openBlob(kindKey, body, *aad);
}

Bytes requestHash(std::string_view kind, ByteSpan body)
{
    Bytes input(kind.begin(), kind.end());
    input.push_back(0);
    input.insert(input.end(), body.begin(), body.end());
    return sha256(input);
}

std::optional<Bytes> tagTableRoot(ByteSpan table)
{
    if (table.size() % tagBlockBytes)
        return std::nullopt;
    if (table.empty())
        return Bytes(32, 0);
    Bytes blockHashes;
    for (size_t at = 0; at < table.size(); at += tagBlockBytes) {
        auto blockHash = sha256(table.subspan(at, tagBlockBytes));
        blockHashes.insert(blockHashes.end(), blockHash.begin(), blockHash.end());
    }
    return sha256(blockHashes);
}

std::optional<Bytes> manifestRoot(ByteSpan key, ByteSpan manifest)
{
    if (key.size() != keyBytes)
        return std::nullopt;
    return hmacSHA256(key, manifest);
}

std::optional<Bytes> appKey(ByteSpan personRoot)
{
    if (personRoot.size() != keyBytes)
        return std::nullopt;
    return derive(personRoot, { }, info("bp/app/files/v1"), keyBytes);
}

std::optional<Bytes> profileAppKey(ByteSpan appKey, ByteSpan profileID)
{
    if (appKey.size() != keyBytes || profileID.size() != idBytes)
        return std::nullopt;
    return derive(appKey, { }, info("bp/app/profile/v1", { profileID }), keyBytes);
}

std::optional<Bytes> appNameKey(ByteSpan profileAppKey)
{
    if (profileAppKey.size() != keyBytes)
        return std::nullopt;
    return derive(profileAppKey, { }, info("bp/app/name/v1"), keyBytes);
}

std::optional<std::string> appFileName(ByteSpan nameKey, std::string_view site)
{
    if (nameKey.size() != keyBytes || site.empty())
        return std::nullopt;
    auto mac = hmacSHA256(nameKey, ByteSpan(reinterpret_cast<const uint8_t*>(site.data()), site.size()));
    static const char digits[] = "0123456789abcdef";
    std::string name;
    for (size_t i = 0; i < 16; ++i) {
        name.push_back(digits[mac[i] >> 4]);
        name.push_back(digits[mac[i] & 15]);
    }
    return name + ".bpaf";
}

std::optional<Bytes> buildAppHeader(const AppHeader& header)
{
    if (header.salt.size() != saltBytes || header.profileID.size() != idBytes || header.keyCheck.size() != keyCheckBytes)
        return std::nullopt;
    Bytes out(appHeaderBytes, 0);
    auto magic = kindMagic[static_cast<size_t>(FileKind::App)];
    std::copy(magic.begin(), magic.end(), out.begin());
    auto version = bigEndian32(1);
    auto kind = bigEndian32(static_cast<uint32_t>(FileKind::App));
    std::copy(version.begin(), version.end(), out.begin() + 8);
    std::copy(kind.begin(), kind.end(), out.begin() + 12);
    std::copy(header.salt.begin(), header.salt.end(), out.begin() + 16);
    std::copy(header.profileID.begin(), header.profileID.end(), out.begin() + 32);
    std::copy(header.keyCheck.begin(), header.keyCheck.end(), out.begin() + 48);
    return out;
}

std::optional<AppHeader> parseAppHeader(ByteSpan raw)
{
    if (raw.size() != appHeaderBytes)
        return std::nullopt;
    auto magic = kindMagic[static_cast<size_t>(FileKind::App)];
    Bytes expected(8, 0);
    std::copy(magic.begin(), magic.end(), expected.begin());
    if (!std::equal(expected.begin(), expected.end(), raw.begin()) || readBigEndian32(raw.subspan(8)) != 1 || readBigEndian32(raw.subspan(12)) != static_cast<uint32_t>(FileKind::App) || !allZero(raw.subspan(56)))
        return std::nullopt;
    return AppHeader { Bytes(raw.begin() + 16, raw.begin() + 32), Bytes(raw.begin() + 32, raw.begin() + 48), Bytes(raw.begin() + 48, raw.begin() + 56) };
}

std::optional<Bytes> appRecordAAD(ByteSpan header, uint64_t record, std::string_view name)
{
    if (header.size() != appHeaderBytes || name.empty() || name.size() > 0xffff)
        return std::nullopt;
    for (char c : name) {
        if (c < 0x20 || c > 0x7e)
            return std::nullopt;
    }
    auto number = bigEndian64(record);
    uint8_t length[2] = { static_cast<uint8_t>(name.size() >> 8), static_cast<uint8_t>(name.size()) };
    return info("bp/af/v1", { header, number, ByteSpan(length, 2), ByteSpan(reinterpret_cast<const uint8_t*>(name.data()), name.size()) });
}

std::optional<Bytes> sealAppRecord(ByteSpan fileKey, ByteSpan header, uint64_t record, std::string_view name, ByteSpan plain)
{
    auto aad = appRecordAAD(header, record, name);
    if (!aad || plain.size() > appRecordMax)
        return std::nullopt;
    auto sealed = seal(fileKey, chunkNonce(record), plain, *aad);
    if (!sealed)
        return std::nullopt;
    auto length = bigEndian32(static_cast<uint32_t>(sealed->size()));
    Bytes out(length.begin(), length.end());
    out.insert(out.end(), sealed->begin(), sealed->end());
    return out;
}

std::optional<std::pair<Bytes, size_t>> openAppRecord(ByteSpan fileKey, ByteSpan header, uint64_t record, std::string_view name, ByteSpan data)
{
    auto aad = appRecordAAD(header, record, name);
    if (!aad || data.size() < 4)
        return std::nullopt;
    size_t size = readBigEndian32(data);
    if (size < tagBytes || size > appRecordMax + tagBytes || data.size() - 4 < size)
        return std::nullopt;
    auto plain = open(fileKey, chunkNonce(record), data.subspan(4, size), *aad);
    if (!plain)
        return std::nullopt;
    return std::pair<Bytes, size_t> { std::move(*plain), 4 + size };
}

Bytes tagJournalMAC(ByteSpan headerMACKey, std::string_view relativePath, ByteSpan body)
{
    static constexpr std::string_view label = "bp/tag-journal/v1";
    Bytes covered(label.begin(), label.end());
    covered.push_back(0);
    covered.insert(covered.end(), relativePath.begin(), relativePath.end());
    covered.push_back(0);
    covered.insert(covered.end(), body.begin(), body.end());
    return hmacSHA256(headerMACKey, covered);
}

} // namespace BP::Seal

#pragma clang diagnostic pop
