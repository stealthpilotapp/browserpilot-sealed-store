// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// Checks SealCrypto against every crypto vector of tests/vectors/v1.json, the file the server and the app pass too.
// It builds without the engine, on the core library:
//   make build/tests/vectors-test
//     (from the layer's root: links it with build/libBPSealedCore.a, made first when not current)
//   build/tests/vectors-test tests/vectors/v1.json

#include "SealCrypto.h"
#include "StoreState.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <variant>

using namespace BP::Seal;

namespace {

// The vectors file is plain JSON; this reads all of it, though only the crypto vectors' strings are used here.
struct Json {
    std::variant<std::nullptr_t, bool, double, std::string, std::vector<Json>, std::map<std::string, Json>> value;
    const Json& operator[](const std::string& key) const { return std::get<std::map<std::string, Json>>(value).at(key); }
    const std::string& string() const { return std::get<std::string>(value); }
    const std::vector<Json>& array() const { return std::get<std::vector<Json>>(value); }
    const std::map<std::string, Json>& object() const { return std::get<std::map<std::string, Json>>(value); }
};

class Parser {
public:
    explicit Parser(const std::string& text)
        : m_text(text)
    {
    }

    Json parse()
    {
        Json result = value();
        space();
        if (m_at != m_text.size())
            fail("text after the value");
        return result;
    }

private:
    [[noreturn]] void fail(const char* what)
    {
        std::fprintf(stderr, "vectors file: %s at %zu\n", what, m_at);
        std::exit(2);
    }

    void space()
    {
        while (m_at < m_text.size() && std::isspace(static_cast<unsigned char>(m_text[m_at])))
            ++m_at;
    }

    bool take(char c)
    {
        space();
        if (m_at < m_text.size() && m_text[m_at] == c) {
            ++m_at;
            return true;
        }
        return false;
    }

    void expect(char c)
    {
        if (!take(c))
            fail("unexpected character");
    }

    bool word(const char* literal)
    {
        size_t size = std::strlen(literal);
        if (m_text.compare(m_at, size, literal))
            return false;
        m_at += size;
        return true;
    }

    std::string string()
    {
        expect('"');
        std::string out;
        while (m_at < m_text.size() && m_text[m_at] != '"') {
            char c = m_text[m_at++];
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (m_at >= m_text.size())
                fail("cut escape");
            char e = m_text[m_at++];
            switch (e) {
            case '"': case '\\': case '/': out.push_back(e); break;
            case 'n': out.push_back('\n'); break;
            case 't': out.push_back('\t'); break;
            case 'r': out.push_back('\r'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'u': {
                unsigned code = std::stoul(m_text.substr(m_at, 4), nullptr, 16);
                m_at += 4;
                // The file is ASCII; Go escapes <, > and & this way.
                if (code > 0x7f)
                    fail("non-ASCII escape");
                out.push_back(static_cast<char>(code));
                break;
            }
            default:
                fail("bad escape");
            }
        }
        expect('"');
        return out;
    }

    Json value()
    {
        space();
        if (m_at >= m_text.size())
            fail("cut value");
        char c = m_text[m_at];
        if (c == '{') {
            ++m_at;
            std::map<std::string, Json> object;
            if (!take('}')) {
                do {
                    space();
                    auto key = string();
                    expect(':');
                    object.emplace(std::move(key), value());
                } while (take(','));
                expect('}');
            }
            return { std::move(object) };
        }
        if (c == '[') {
            ++m_at;
            std::vector<Json> array;
            if (!take(']')) {
                do
                    array.push_back(value());
                while (take(','));
                expect(']');
            }
            return { std::move(array) };
        }
        if (c == '"')
            return { string() };
        if (word("true"))
            return { true };
        if (word("false"))
            return { false };
        if (word("null"))
            return { nullptr };
        size_t used = 0;
        double number = std::stod(m_text.substr(m_at, 32), &used);
        m_at += used;
        return { number };
    }

    const std::string& m_text;
    size_t m_at { 0 };
};

Bytes unhex(const std::string& text)
{
    Bytes out;
    for (size_t i = 0; i + 1 < text.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoul(text.substr(i, 2), nullptr, 16)));
    return out;
}

std::string hex(ByteSpan bytes)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (auto b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 15]);
    }
    return out;
}

Bytes pattern(size_t size)
{
    Bytes out(size);
    for (size_t i = 0; i < size; ++i)
        out[i] = static_cast<uint8_t>(i);
    return out;
}

struct CFReleaser {
    void operator()(CFTypeRef object) const { CFRelease(object); }
};
template<typename T> using CFPtr = std::unique_ptr<std::remove_pointer_t<T>, CFReleaser>;

// A P-256 private key in Security's X9.63 form: the public point, then the scalar.
CFPtr<SecKeyRef> privateKey(ByteSpan publicPoint, ByteSpan scalar)
{
    Bytes x963(publicPoint.begin(), publicPoint.end());
    x963.insert(x963.end(), scalar.begin(), scalar.end());
    CFPtr<CFDataRef> data(CFDataCreate(nullptr, x963.data(), x963.size()));
    const void* keys[] = { kSecAttrKeyType, kSecAttrKeyClass };
    const void* values[] = { kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPrivate };
    CFPtr<CFDictionaryRef> attributes(CFDictionaryCreate(nullptr, keys, values, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    return CFPtr<SecKeyRef>(SecKeyCreateWithData(data.get(), attributes.get(), nullptr));
}

std::optional<Bytes> sharedX(SecKeyRef privateKey, ByteSpan peerPoint)
{
    CFPtr<CFDataRef> data(CFDataCreate(nullptr, peerPoint.data(), peerPoint.size()));
    const void* keys[] = { kSecAttrKeyType, kSecAttrKeyClass };
    const void* values[] = { kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPublic };
    CFPtr<CFDictionaryRef> attributes(CFDictionaryCreate(nullptr, keys, values, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    CFPtr<SecKeyRef> peer(SecKeyCreateWithData(data.get(), attributes.get(), nullptr));
    if (!privateKey || !peer)
        return std::nullopt;
    CFPtr<CFDictionaryRef> parameters(CFDictionaryCreate(nullptr, nullptr, nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    CFPtr<CFDataRef> shared(SecKeyCopyKeyExchangeResult(privateKey, kSecKeyAlgorithmECDHKeyExchangeStandard, peer.get(), parameters.get(), nullptr));
    if (!shared)
        return std::nullopt;
    auto bytes = CFDataGetBytePtr(shared.get());
    return Bytes(bytes, bytes + CFDataGetLength(shared.get()));
}

// An output as the vectors file writes it: bytes in hex, or a word such as "no" or "invalid".
struct Out {
    std::optional<std::string> text;
    Out(std::nullopt_t) { }
    Out(const Bytes& bytes)
        : text(hex(bytes))
    {
    }
    Out(const std::optional<Bytes>& bytes)
    {
        if (bytes)
            text = hex(*bytes);
    }
    static Out word(std::string value)
    {
        Out out(std::nullopt);
        out.text = std::move(value);
        return out;
    }
};

using Outputs = std::map<std::string, Out>;

std::optional<Bytes> span(const std::array<uint8_t, nonceBytes>& nonce)
{
    return Bytes(nonce.begin(), nonce.end());
}

std::optional<Bytes> span(const std::optional<std::array<uint8_t, nonceBytes>>& nonce)
{
    if (!nonce)
        return std::nullopt;
    return Bytes(nonce->begin(), nonce->end());
}

// An immutable file as its writer streams it: the header, then each chunk, the last one flagged.
std::optional<Bytes> blobFile(ByteSpan fileKey, ByteSpan macKey, const FileHeader& header, ByteSpan plain)
{
    auto out = buildHeader(macKey, header);
    if (!out)
        return std::nullopt;
    for (uint64_t chunk = 0;; ++chunk) {
        size_t start = chunk * chunkPlainBytes;
        size_t end = std::min(start + chunkPlainBytes, plain.size());
        bool last = end == plain.size();
        auto sealed = sealChunk(fileKey, header.salt, chunk, last, plain.subspan(start, end - start));
        if (!sealed)
            return std::nullopt;
        out->insert(out->end(), sealed->begin(), sealed->end());
        if (last)
            return out;
    }
}

// A range of an immutable file's content: the flagged last chunk first, then only the chunks the range covers.
std::optional<Bytes> blobRange(ByteSpan fileKey, ByteSpan macKey, ByteSpan file, uint64_t offset, uint64_t length)
{
    if (file.size() < headerBytes)
        return std::nullopt;
    auto header = parseHeader(macKey, file.first(headerBytes));
    auto total = blobContentLength(file.size());
    if (!header || header->kind != FileKind::Blob || !total)
        return std::nullopt;
    uint64_t chunks = (file.size() - headerBytes + chunkBytes - 1) / chunkBytes;
    auto openAt = [&](uint64_t chunk) {
        size_t at = headerBytes + chunk * chunkBytes;
        return openChunk(fileKey, header->salt, chunk, chunk == chunks - 1, file.subspan(at, std::min(at + chunkBytes, file.size()) - at));
    };
    if (!openAt(chunks - 1) || offset > *total || length > *total - offset)
        return std::nullopt;
    Bytes out;
    for (uint64_t chunk = offset / chunkPlainBytes; chunk * chunkPlainBytes < offset + length; ++chunk) {
        auto plain = openAt(chunk);
        if (!plain)
            return std::nullopt;
        uint64_t start = chunk * chunkPlainBytes;
        out.insert(out.end(), plain->begin() + (std::max(offset, start) - start), plain->begin() + (std::min(offset + length, start + plain->size()) - start));
    }
    return out;
}

Outputs run(const std::string& kind, const Json& in)
{
    auto b = [&](const char* name) { return unhex(in[name].string()); };
    auto n = [&](const char* name) { return std::stoull(in[name].string()); };
    if (kind == "key_check")
        return { { "check", keyCheck(b("p")) } };
    if (kind == "person_half")
        return { { "pk", personHalf(b("p"), b("key_id"), n("gen")) } };
    if (kind == "wrap_key")
        return { { "k", wrapKey(b("s"), b("pk"), b("key_id"), n("gen")) } };
    if (kind == "transfer_wrap_key")
        return { { "kt", transferWrapKey(b("st"), b("t"), b("token_hash")) } };
    if (kind == "store_key") {
        auto storeKind = storeKindNamed(in["kind"].string());
        if (!storeKind)
            return { { "key", std::nullopt } };
        return { { "key", storeKey(b("d"), b("br"), *storeKind) } };
    }
    if (kind == "file_key")
        return { { "key", fileKey(b("kind_key"), b("salt")) } };
    if (kind == "card_key")
        return { { "key", cardKey(b("pk")) } };
    if (kind == "sync_manifest_key")
        return { { "key", syncManifestKey(b("pk")) } };
    if (kind == "proxy_fp_salt")
        return { { "salt", proxyFingerprintSalt(b("p")) } };
    if (kind == "session_nonce") {
        auto nonce = sessionNonce(n("ssn"), n("lane"), n("counter"));
        if (!nonce)
            return { { "nonce", Out::word("invalid") } };
        auto fields = parseSessionNonce(*nonce);
        if (!fields || fields->ssn != n("ssn") || fields->lane != n("lane") || fields->counter != n("counter"))
            return { { "nonce", std::nullopt } };
        return { { "nonce", span(nonce) } };
    }
    if (kind == "app_key")
        return { { "key", appKey(b("p")) } };
    if (kind == "profile_app_key")
        return { { "key", profileAppKey(b("k_app"), b("pid")) } };
    if (kind == "app_name_key")
        return { { "key", appNameKey(b("k_prof")) } };
    if (kind == "app_file_name") {
        auto name = appFileName(b("name_key"), in["site"].string());
        return { { "name", name ? Out::word(*name) : Out(std::nullopt) } };
    }
    if (kind == "app_file") {
        auto header = buildAppHeader({ b("salt"), b("pid"), b("key_check") });
        auto key = fileKey(b("k_prof"), b("salt"));
        if (!header || !parseAppHeader(*header) || !key)
            return { { "file", std::nullopt } };
        const auto& name = in["name"].string();
        Bytes file = *header;
        Outputs out { { "header", header }, { "file_key", key } };
        const char* fields[] = { "plain0", "plain1" };
        for (uint64_t i = 0; i < 2; ++i) {
            auto record = sealAppRecord(*key, *header, i, name, b(fields[i]));
            if (!record)
                return { { "file", std::nullopt } };
            file.insert(file.end(), record->begin(), record->end());
            out.emplace(i ? "aad1" : "aad0", appRecordAAD(*header, i, name));
        }
        size_t at = appHeaderBytes;
        for (uint64_t i = 0; i < 2; ++i) {
            auto opened = openAppRecord(*key, *header, i, name, ByteSpan(file).subspan(at));
            if (!opened || opened->first != b(fields[i]))
                return { { "file", std::nullopt } };
            at += opened->second;
        }
        bool otherOpens = !!openAppRecord(*key, *header, 0, name + "x", ByteSpan(file).subspan(appHeaderBytes));
        out.emplace("file", file);
        out.emplace("other_name_opens", Out::word(otherOpens ? "yes" : "no"));
        return out;
    }
    if (kind == "blob_file") {
        FileHeader header { FileKind::Blob, b("salt"), b("br"), { static_cast<uint32_t>(n("birth_ssn")), static_cast<uint16_t>(n("birth_lane")), n("birth_counter") }, { } };
        auto file = blobFile(b("file_key"), b("mac_key"), header, pattern(n("plain_len")));
        auto length = file ? blobContentLength(file->size()) : std::nullopt;
        if (!file || !length)
            return { { "file", std::nullopt } };
        auto range = blobRange(b("file_key"), b("mac_key"), *file, n("range_offset"), n("range_length"));
        auto cut = ByteSpan(*file).first(file->size() - (*length % chunkPlainBytes) - tagBytes);
        bool cutOpens = !!blobRange(b("file_key"), b("mac_key"), cut, 0, 1);
        return { { "file", file }, { "length", Out::word(std::to_string(*length)) }, { "range", range }, { "cut_opens", Out::word(cutOpens ? "yes" : "no") } };
    }
    if (kind == "chunk_nonce")
        return { { "nonce", span(chunkNonce(n("chunk"))) } };
    if (kind == "wrap") {
        auto w = wrap(b("k"), b("d"), b("key_id"), n("gen"), b("br"), b("nonce"));
        if (!w || unwrap(b("k"), *w, b("key_id"), n("gen"), b("br")) != b("d"))
            return { { "w", std::nullopt } };
        return { { "aad", wrapAAD(b("key_id"), n("gen"), b("br")) }, { "w", w } };
    }
    if (kind == "att")
        return { { "att", att(b("k_rel"), in["jws"].string()) } };
    if (kind == "db_page") {
        auto nonce = sessionNonce(n("ssn"), n("lane"), n("counter"));
        auto plain = pattern(n("plain_len"));
        if (!nonce)
            return { { "page", std::nullopt } };
        auto page = encryptPage(b("file_key"), b("salt"), n("place"), n("index"), *nonce, plain);
        if (!page || decryptPage(b("file_key"), b("salt"), n("place"), n("index"), *page) != plain)
            return { { "page", std::nullopt } };
        return { { "page", page } };
    }
    if (kind == "blob_chunk") {
        bool last = in["last"].string() == "1";
        auto plain = pattern(n("plain_len"));
        auto chunk = sealChunk(b("file_key"), b("salt"), n("chunk"), last, plain);
        if (!chunk || openChunk(b("file_key"), b("salt"), n("chunk"), last, *chunk) != plain)
            return { { "chunk", std::nullopt } };
        bool flippedOpens = !!openChunk(b("file_key"), b("salt"), n("chunk"), !last, *chunk);
        return { { "chunk", chunk }, { "flipped_opens", Out::word(flippedOpens ? "yes" : "no") } };
    }
    if (kind == "blob_length") {
        auto length = blobContentLength(n("file_size"));
        return { { "length", Out::word(length ? std::to_string(*length) : "invalid") } };
    }
    if (kind == "opfs_length_cell") {
        auto cell = encryptOPFSLengthCell(b("file_key"), n("length"));
        if (!cell || decryptOPFSLengthCell(b("file_key"), *cell, 1 << 20) != n("length"))
            return { { "cell", std::nullopt } };
        return { { "cell", cell } };
    }
    if (kind == "wal_header")
        return { { "header", encryptWALHeader(b("file_key"), pattern(n("plain_len"))) } };
    if (kind == "wal_frame_header") {
        auto plain = pattern(n("plain_len"));
        auto header = encryptWALFrameHeader(b("file_key"), n("offset"), plain);
        if (!header || decryptWALFrameHeader(b("file_key"), n("offset"), *header) != plain)
            return { { "header", std::nullopt } };
        return { { "header", header } };
    }
    if (kind == "wal_frame_chain")
        return { { "chain", walFrameChain(b("previous"), n("offset"), b("page_tail")) } };
    if (kind == "place")
        return { { "place", placeOf(in["path"].string()) } };
    if (kind == "place_check") {
        auto header = parseHeader(b("mac_key"), b("header"));
        if (!header)
            return { { "opens", std::nullopt } };
        return { { "opens", Out::word(placeAdmits(header->place, in["path"].string(), in["required"].string() == "1") ? "yes" : "no") } };
    }
    if (kind == "header") {
        FileHeader fields { static_cast<FileKind>(n("kind")), b("salt"), b("br"), { static_cast<uint32_t>(n("birth_ssn")), static_cast<uint16_t>(n("birth_lane")), n("birth_counter") }, in.object().count("length_cell") ? b("length_cell") : Bytes { }, in.object().count("place") ? b("place") : Bytes { } };
        auto header = buildHeader(b("mac_key"), fields);
        if (!header || !parseHeader(b("mac_key"), *header))
            return { { "header", std::nullopt } };
        return { { "header", header }, { "mac", Bytes(header->end() - 32, header->end()) } };
    }
    if (kind == "single") {
        auto fileKind = static_cast<FileKind>(n("kind"));
        auto birth = sessionNonce(n("birth_ssn"), n("birth_lane"), n("birth_counter"));
        if (!birth)
            return { { "body", std::nullopt } };
        auto body = sealSingleFile(b("kind_key"), fileKind, b("salt"), b("br"), *birth, b("plain"));
        if (!body || openSingleFile(b("kind_key"), fileKind, b("salt"), b("br"), *body) != b("plain"))
            return { { "body", std::nullopt } };
        return { { "aad", singleFileAAD(fileKind, b("salt"), b("br")) }, { "body", body } };
    }
    if (kind == "wrap_transfer") {
        auto wt = wrapTransfer(b("kt"), b("d"), b("token_hash"), b("br"), b("nonce"));
        if (!wt || unwrapTransfer(b("kt"), *wt, b("token_hash"), b("br")) != b("d"))
            return { { "wt", std::nullopt } };
        return { { "aad", transferWrapAAD(b("token_hash"), b("br")) }, { "wt", wt } };
    }
    if (kind == "passport_sealed") {
        auto nonce = sessionNonce(n("ssn"), n("lane"), n("counter"));
        auto sealed = nonce ? seal(b("key"), *nonce, b("plain"), sha256(b("open"))) : std::nullopt;
        if (!sealed)
            return { { "sealed", std::nullopt } };
        Bytes out(nonce->begin(), nonce->end());
        out.insert(out.end(), sealed->begin(), sealed->end());
        return { { "sealed", out } };
    }
    if (kind == "request_hash")
        return { { "hash", requestHash(in["kind"].string(), b("body")) } };
    if (kind == "opfs_sector") {
        auto plain = pattern(n("plain_len"));
        auto sector = encryptSector(b("file_key"), n("sector"), plain);
        if (!sector || decryptSector(b("file_key"), n("sector"), *sector) != plain)
            return { { "sector", std::nullopt } };
        return { { "sector", sector } };
    }
    if (kind == "tag_table_root")
        return { { "root", tagTableRoot(pattern(n("table_len"))) } };
    if (kind == "manifest_root")
        return { { "root", manifestRoot(b("key"), b("manifest")) } };
    std::fprintf(stderr, "no crypto vector kind %s\n", kind.c_str());
    std::exit(2);
}

// sk and ph: the sender seals with its one-time key, the process opens with its agreement key.
Outputs runSealedField(const std::string& kind, const Json& in, const Json& out)
{
    bool isSK = kind == "sk";
    std::string sender = isSK ? "eph" : "sender";
    auto b = [&](const std::string& name) { return unhex(in[name].string()); };
    // Security takes a private key only with its public point, so the points come from the vector; the two exchanges
    // agree only if each point belongs to its scalar.
    auto kxPublic = unhex(out["kx_public"].string());
    auto senderPublic = unhex(out[sender + "_public"].string());
    auto kx = privateKey(kxPublic, b("kx_private"));
    auto senderKey = privateKey(senderPublic, b(sender + "_private"));
    auto senderShared = sharedX(senderKey.get(), kxPublic);
    auto processShared = sharedX(kx.get(), senderPublic);
    if (!senderShared || !processShared || *senderShared != *processShared)
        return { { kind, std::nullopt } };
    const auto& ticket = in["ticket"].string();
    std::vector<ServerKeyField> fields;
    if (isSK)
        fields = { { ServerKeyRecord::ServerHalf, b("s") }, { ServerKeyRecord::Wrap, b("w") } };
    else {
        for (uint8_t type = 1; type <= 4; ++type) {
            auto name = "r" + std::to_string(type);
            if (in.object().count(name))
                fields.push_back({ static_cast<ServerKeyRecord>(type), b(name) });
        }
    }
    auto sealed = isSK ? sealServerKeyField(*senderShared, senderPublic, ticket, b("pid"), fields) : sealPersonHalfTransfer(*senderShared, senderPublic, ticket, b("pid"), fields);
    if (!sealed)
        return { { kind, std::nullopt } };
    auto peer = serverKeyFieldPeer(*sealed);
    auto opened = isSK ? openServerKeyField(*processShared, ticket, b("pid"), *sealed) : openPersonHalfTransfer(*processShared, ticket, b("pid"), *sealed);
    if (!peer || Bytes(peer->begin(), peer->end()) != senderPublic || !opened || opened->size() != fields.size())
        return { { kind, std::nullopt } };
    for (size_t i = 0; i < fields.size(); ++i) {
        if ((*opened)[i].type != fields[i].type || (*opened)[i].value != fields[i].value)
            return { { kind, std::nullopt } };
    }
    return {
        { "kx_public", kxPublic },
        { sender + "_public", senderPublic },
        { "plain", isSK ? encodeServerKeyFields(fields) : encodePersonHalfFields(fields) },
        { "key", isSK ? serverKeyFieldKey(*senderShared, ticket, b("pid")) : personHalfTransferKey(*senderShared, ticket, b("pid")) },
        { kind, sealed },
    };
}

// The state-file rules of the vectors: store.bpstate, the manifest and the passport, as bytes or as
// a refusal. `nullopt` when the vector's rule is not one of them.
std::optional<bool> runStateRule(const std::string& rule, const Json& in, const Json& out)
{
    auto num = [](const Json& value) { return static_cast<uint64_t>(std::get<double>(value.value)); };
    auto flag = [](const Json& value) { return std::get<bool>(value.value); };
    auto refused = [&] { return out.object().count("error") || (out.object().count("ok") && !flag(out["ok"])); };
    if (rule == "state_file") {
        const auto& st = in["state"];
        StateFile state { unhex(st["br"].string()), unhex(st["cur"].string()), unhex(st["next"].string()), unhex(st["root"].string()), num(st["rseq"]), num(st["hrev"]), flag(st["dirty"]), static_cast<uint8_t>(num(st["op_kind"])), unhex(st["op"].string()), unhex(st["op_bytes"].string()) };
        auto bytes = encodeStateFile(state);
        return refused() ? !bytes : bytes && hex(*bytes) == out["bytes"].string();
    }
    if (rule == "state_file_decode") {
        auto bytes = unhex(in["bytes"].string());
        auto state = decodeStateFile(bytes);
        return refused() ? !state : state && encodeStateFile(*state) == bytes;
    }
    auto manifestOf = [&](const Json& m) {
        Manifest manifest { num(m["rseq"]), unhex(m["prev"].string()), static_cast<uint32_t>(num(m["ssn"])), static_cast<uint32_t>(num(m["wg"])), { static_cast<uint32_t>(num(m["hw_ssn"])), static_cast<uint16_t>(num(m["hw_lane"])), num(m["hw_counter"]) }, num(m["hw0"]), unhex(m["cur"].string()), num(m["hrev"]), flag(m["dirty"]), { } };
        for (const auto& f : m["files"].array()) {
            ManifestFile file;
            file.salt = unhex(f["salt"].string());
            file.kind = static_cast<FileKind>(num(f["kind"]));
            file.birth = { static_cast<uint32_t>(num(f["birth_ssn"])), static_cast<uint16_t>(num(f["birth_lane"])), num(f["birth_counter"]) };
            file.path = f["path"].string();
            file.pages = num(f["pages"]);
            file.tableRoot = unhex(f["table_root"].string());
            file.wal = flag(f["wal"]);
            file.walSalt1 = static_cast<uint32_t>(num(f["wal_salt1"]));
            file.walSalt2 = static_cast<uint32_t>(num(f["wal_salt2"]));
            file.frames = num(f["frames"]);
            file.frameChain = unhex(f["frame_chain"].string());
            file.nonce = unhex(f["nonce"].string());
            file.tag = unhex(f["tag"].string());
            manifest.files.push_back(std::move(file));
        }
        return manifest;
    };
    if (rule == "manifest") {
        auto bytes = encodeManifest(manifestOf(in["manifest"]));
        return refused() ? !bytes : bytes && hex(*bytes) == out["bytes"].string() && decodeManifest(*bytes) && encodeManifest(*decodeManifest(*bytes)) == bytes;
    }
    if (rule == "manifest_decode") {
        auto bytes = unhex(in["bytes"].string());
        auto manifest = decodeManifest(bytes);
        return refused() ? !manifest : manifest && encodeManifest(*manifest) == bytes;
    }
    if (rule == "newer") {
        auto newer = newerThanCut(static_cast<uint32_t>(num(in["ssn"])), unhex(in["hw"].string()), num(in["hw0"]), unhex(in["nonce"].string()));
        return newer && *newer == flag(out["newer"]);
    }
    if (rule == "passport") {
        const auto& p = in["passport"];
        PassportOpen open { static_cast<uint32_t>(num(p["format"])), static_cast<uint32_t>(num(p["min_reader"])), unhex(p["br"].string()), unhex(p["key_id"].string()), static_cast<uint32_t>(num(p["gen"])), unhex(p["w"].string()) };
        std::vector<PendingRoot> pending;
        for (const auto& entry : in["pending"].array())
            pending.push_back({ num(entry["rseq"]), unhex(entry["root"].string()) });
        auto nonce = sessionNonce(static_cast<uint32_t>(num(in["ssn"])), static_cast<uint16_t>(num(in["lane"])), num(in["counter"]));
        auto key = unhex(in["key"].string());
        auto manifest = unhex(in["manifest"].string());
        auto file = nonce ? sealPassport(key, open, *nonce, pending, manifest) : std::nullopt;
        auto opened = file ? openPassport(key, *file) : std::nullopt;
        return file && hex(*file) == out["bytes"].string() && opened && opened->manifest == manifest && opened->pending.size() == pending.size() && opened->open.wrap == open.wrap;
    }
    return std::nullopt;
}

// openDataKey on halves made here: the right ones give D, any other half or a missing W is refused.
size_t checkDataKey()
{
    size_t failures = 0;
    auto expect = [&](bool ok, const char* what) {
        if (!ok) {
            std::fprintf(stderr, "FAIL data key: %s\n", what);
            ++failures;
        }
    };
    Bytes skShared(32, 0x31), phShared(32, 0x32), sender(65, 0x04), keyID(16, 0x41), profileID(16, 0x51), branch(16, 0x61);
    Bytes serverHalf(32, 0x71), dataKey(32, 0x81), personRoot(32, 0x91), otherRoot(32, 0x92), nonce(12, 0x07);
    uint32_t generation = 3;
    std::string ticket = "header.claims.signature";
    auto personHalfOf = [&](const Bytes& root) { return *personHalf(root, keyID, generation); };
    auto wrapping = wrapKey(serverHalf, personHalfOf(personRoot), keyID, generation);
    auto wrapped = wrap(*wrapping, dataKey, keyID, generation, branch, nonce);
    auto sk = [&](bool withWrap) {
        std::vector<ServerKeyField> fields { { ServerKeyRecord::ServerHalf, serverHalf } };
        if (withWrap)
            fields.push_back({ ServerKeyRecord::Wrap, *wrapped });
        return *sealServerKeyField(skShared, sender, ticket, profileID, fields);
    };
    auto ph = [&](const Bytes& root) {
        std::vector<ServerKeyField> fields { { ServerKeyRecord::ServerHalf, personHalfOf(root) } };
        return *sealPersonHalfTransfer(phShared, sender, ticket, profileID, fields);
    };
    Bytes key, gotWrap;
    expect(openDataKey(skShared, phShared, ticket, profileID, sk(true), ph(personRoot), keyID, generation, branch, key, gotWrap) == DataKeyResult::Opened && key == dataKey && gotWrap == *wrapped, "the right halves open D");
    expect(openDataKey(skShared, phShared, ticket, profileID, sk(true), ph(otherRoot), keyID, generation, branch, key, gotWrap) == DataKeyResult::PersonHalfWrong && key.empty(), "another person's half is wrong");
    expect(openDataKey(skShared, phShared, ticket, profileID, sk(true), ph(personRoot), keyID, generation + 1, branch, key, gotWrap) == DataKeyResult::PersonHalfWrong && key.empty(), "another generation is wrong");
    expect(openDataKey(skShared, phShared, ticket, profileID, sk(false), ph(personRoot), keyID, generation, branch, key, gotWrap) == DataKeyResult::NoWrap && key.empty(), "an unborn store has no W");
    expect(openDataKey(skShared, phShared, ticket + "x", profileID, sk(true), ph(personRoot), keyID, generation, branch, key, gotWrap) == DataKeyResult::ServerKeyFieldInvalid && key.empty(), "sk of another ticket");
    expect(openDataKey(skShared, skShared, ticket, profileID, sk(true), ph(personRoot), keyID, generation, branch, key, gotWrap) == DataKeyResult::PersonHalfInvalid && key.empty(), "ph not for this agreement");

    // The birth: a new D under a new branch, whose W the store's open takes once the server holds it; a
    // kept birth gives the same D again; one the server's half no longer opens is replaced.
    Bytes bornBranch, bornKey, bornWrap;
    bool born = false;
    expect(birthDataKey(skShared, phShared, ticket, profileID, sk(false), ph(personRoot), keyID, generation, { }, bornBranch, bornKey, bornWrap, born) == DataKeyResult::Opened && born
            && bornKey.size() == 32 && bornBranch.size() == 16 && bornWrap.size() == 60,
        "an unborn store is born");
    auto withWrap = [&](const Bytes& w) {
        std::vector<ServerKeyField> fields { { ServerKeyRecord::ServerHalf, serverHalf }, { ServerKeyRecord::Wrap, w } };
        return *sealServerKeyField(skShared, sender, ticket, profileID, fields);
    };
    expect(openDataKey(skShared, phShared, ticket, profileID, withWrap(bornWrap), ph(personRoot), keyID, generation, bornBranch, key, gotWrap) == DataKeyResult::Opened && key == bornKey,
        "the born W opens the born D under its branch");
    Bytes keptBranch = bornBranch, keptKey, keptWrap;
    expect(birthDataKey(skShared, phShared, ticket, profileID, sk(false), ph(personRoot), keyID, generation, bornWrap, keptBranch, keptKey, keptWrap, born) == DataKeyResult::Opened && !born
            && keptKey == bornKey && keptBranch == bornBranch && keptWrap == bornWrap,
        "a kept birth gives the same key, branch and wrap");
    Bytes otherBranch(16, 0x62), againKey, againWrap;
    expect(birthDataKey(skShared, phShared, ticket, profileID, sk(false), ph(personRoot), keyID, generation, bornWrap, otherBranch, againKey, againWrap, born) == DataKeyResult::Opened && born
            && againKey != bornKey && otherBranch != Bytes(16, 0x62),
        "a kept wrap that does not open under its branch is replaced");
    Bytes resetBranch = bornBranch, resetKey, resetWrap;
    std::vector<ServerKeyField> resetFields { { ServerKeyRecord::ServerHalf, Bytes(32, 0x72) } };
    auto resetSK = *sealServerKeyField(skShared, sender, ticket, profileID, resetFields);
    expect(birthDataKey(skShared, phShared, ticket, profileID, resetSK, ph(personRoot), keyID, generation, bornWrap, resetBranch, resetKey, resetWrap, born) == DataKeyResult::Opened && born
            && resetKey != bornKey && resetBranch != bornBranch,
        "a kept birth under another server half is replaced");
    Bytes refusedBranch, refusedKey, refusedWrap;
    expect(birthDataKey(skShared, phShared, ticket, profileID, sk(true), ph(personRoot), keyID, generation, { }, refusedBranch, refusedKey, refusedWrap, born) == DataKeyResult::ServerKeyFieldInvalid
            && refusedKey.empty() && !born,
        "a record with a wrap is not born again");
    expect(birthDataKey(skShared, skShared, ticket, profileID, sk(false), ph(personRoot), keyID, generation, { }, refusedBranch, refusedKey, refusedWrap, born) == DataKeyResult::PersonHalfInvalid
            && refusedKey.empty(),
        "a birth needs the person's half");
    expect(birthDataKey(skShared, phShared, ticket + "x", profileID, sk(false), ph(personRoot), keyID, generation, { }, refusedBranch, refusedKey, refusedWrap, born) == DataKeyResult::ServerKeyFieldInvalid
            && refusedKey.empty(),
        "a birth's sk of another ticket");
    return failures;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2) {
        std::fprintf(stderr, "usage: vectors-test <v1.json>\n");
        return 2;
    }
    std::ifstream file(argv[1]);
    std::stringstream buffer;
    buffer << file.rdbuf();
    std::string text = buffer.str();
    Json root = Parser(text).parse();
    if (root["format"].string() != "bp-seal-vectors/v1") {
        std::fprintf(stderr, "not a bp-seal-vectors/v1 file\n");
        return 2;
    }
    size_t checked = 0, failed = 0;
    for (const auto& vector : root["crypto"].array()) {
        const auto& kind = vector["kind"].string();
        // The new Mac's pairing is the window host's, not the layer's: tests/native/person-key checks it.
        if (kind == "pair_commit" || kind == "pair_code")
            continue;
        auto outputs = kind == "sk" || kind == "ph" ? runSealedField(kind, vector["in"], vector["out"]) : run(kind, vector["in"]);
        for (const auto& [name, want] : vector["out"].object()) {
            auto found = outputs.find(name);
            std::string got = found != outputs.end() && found->second.text ? *found->second.text : "(none)";
            if (got != want.string()) {
                std::fprintf(stderr, "FAIL %s: %s = %s, want %s\n", vector["name"].string().c_str(), name.c_str(), got.substr(0, 80).c_str(), want.string().substr(0, 80).c_str());
                ++failed;
            }
        }
        ++checked;
    }
    std::printf("%zu crypto vectors, %zu mismatches\n", checked, failed);
    size_t ruled = 0, ruleFailures = 0;
    for (const auto& vector : root["rules"].array()) {
        auto passed = runStateRule(vector["rule"].string(), vector["in"], vector["out"]);
        if (!passed)
            continue;
        ++ruled;
        if (!*passed) {
            std::fprintf(stderr, "FAIL %s\n", vector["name"].string().c_str());
            ++ruleFailures;
        }
    }
    std::printf("%zu state-file rule vectors, %zu mismatches\n", ruled, ruleFailures);
    failed += ruleFailures;
    auto keyFailures = checkDataKey();
    std::printf("data key checks, %zu failures\n", keyFailures);
    failed += keyFailures;
    return failed ? 1 : 0;
}
