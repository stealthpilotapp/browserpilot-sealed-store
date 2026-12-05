// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "config.h"
#include "SealedStoreProbe.h"

#include <array>
#include <bp/BPSealedABI.h>
#include <bp/Seal.h>
#include <wtf/ASCIICType.h>
#include <wtf/text/CString.h>
#include <wtf/text/MakeString.h>
#include <wtf/text/StringBuilder.h>
#include <wtf/text/StringToIntegerConversion.h>

namespace BP {

String hexFromBytes(std::span<const uint8_t> bytes)
{
    StringBuilder hex;
    for (auto byte : bytes)
        hex.append(upperNibbleToASCIIHexDigit(byte), lowerNibbleToASCIIHexDigit(byte));
    return hex.toString();
}

std::optional<Vector<uint8_t>> bytesFromHex(StringView hex)
{
    if (hex.length() % 2)
        return std::nullopt;
    Vector<uint8_t> bytes;
    for (unsigned i = 0; i < hex.length(); i += 2) {
        auto byte = parseInteger<uint8_t>(hex.substring(i, 2), 16, WTF::ParseIntegerWhitespacePolicy::Disallow);
        if (!byte)
            return std::nullopt;
        bytes.append(*byte);
    }
    return bytes;
}

// A release's engine takes no test key: its seal answers bp_seal_check(), and a store's key comes only from the
// ticket. The engine of a release is the same build relinked with the real seal, so the selectors stay and
// do nothing there.
String sealedStoreProbe(const String& dataKeyHex, uint32_t ssn, const String& root)
{
    if (bp_seal_check())
        return { };
    if (dataKeyHex.length() != 2 * BP_SEALED_KEY_BYTES || !ssn || root.isEmpty())
        return { };
    return makeString(dataKeyHex, ':', ssn, ':', root);
}

bool startSealedStore(const String& root, std::span<const uint8_t> dataKey, std::span<const uint8_t> branch, uint32_t ssn, std::optional<uint16_t> lane)
{
    if (root.isEmpty() || dataKey.size() != BP_SEALED_KEY_BYTES || branch.size() != BP_SEALED_BRANCH_BYTES || !ssn || !lane)
        return false;
    CString rootUTF8 = root.utf8();
    // The seal records the store's encryptions in a test build and nothing in a release.
    bp_sealed_set_nonce_trace(&bp_seal_trace);
    return bp_sealed_store_start(rootUTF8.data(), dataKey.data(), dataKey.size(), branch.data(), branch.size(), ssn, true, *lane) && bp_sealed_vfs_install();
}

String startedStoreRoot(const String& root)
{
    if (root.isEmpty())
        return { };
    CString path = root.utf8();
    return bp_sealed_store_gate(path.data(), true, false) ? root : String { };
}

String startSealedStoreProbe(const String& probe, std::optional<uint16_t> lane)
{
    if (bp_seal_check())
        return { };
    auto first = probe.find(':');
    auto second = first == notFound ? notFound : probe.find(':', first + 1);
    if (second == notFound)
        return { };
    auto key = bytesFromHex(StringView(probe).left(first));
    auto ssn = parseInteger<uint32_t>(StringView(probe).substring(first + 1, second - first - 1));
    // The root is the rest: a path may hold the separator.
    auto root = probe.substring(second + 1);
    if (!key || key->size() != BP_SEALED_KEY_BYTES || !ssn || !*ssn || root.isEmpty())
        return { };
    // The branch comes from the store's passport; the probe has no passport.
    static constexpr std::array<uint8_t, BP_SEALED_BRANCH_BYTES> probeBranch { };
    if (!startSealedStore(root, key->span(), probeBranch, *ssn, lane))
        return { };
    return root;
}

} // namespace BP
