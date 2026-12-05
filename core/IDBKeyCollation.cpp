// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "IDBKeyCollation.h"

#include <algorithm>
#include <cstring>
#include <optional>
#include <sqlite3.h>

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"

namespace BP::Seal::IDBKeyCollation {

namespace {

constexpr uint8_t version = 0x00;
enum Type : uint8_t { Min = 0x00, Number = 0x20, Date = 0x40, String = 0x60, Binary = 0x80, Array = 0xA0, Max = 0xFF };

template<typename T> std::optional<T> take(ByteSpan& data)
{
    if (data.size() < sizeof(T))
        return std::nullopt;
    T value;
    std::memcpy(&value, data.data(), sizeof(T));
    data = data.subspan(sizeof(T));
    return value;
}

// How deep arrays may nest: WebKit makes a key from a page's value only up to 2000 levels (IDBBindingUtilities.cpp,
// maximumDepth), so no key it wrote is deeper. A deeper one is a file someone else shaped; it does not decode, and the
// recursion over it stays within the adopt process's stack.
constexpr unsigned maximumDepth = 2000;

// The key at the start of `data`, passed over: false when it does not decode (decodeKey's checks), every size checked
// against what is left before anything is read.
bool skip(ByteSpan& data, unsigned depth)
{
    auto type = take<uint8_t>(data);
    if (!type)
        return false;
    switch (*type) {
    case Min:
    case Max:
        return true;
    case Number:
    case Date:
        return take<double>(data).has_value();
    case String: {
        auto length = take<uint32_t>(data);
        if (!length || data.size() / 2 < *length)
            return false;
        data = data.subspan(size_t(*length) * 2);
        return true;
    }
    case Binary: {
        auto size = take<uint64_t>(data);
        if (!size || data.size() < *size)
            return false;
        data = data.subspan(size_t(*size));
        return true;
    }
    case Array: {
        auto count = take<uint64_t>(data);
        if (!count || depth >= maximumDepth)
            return false;
        for (uint64_t i = 0; i < *count; ++i) {
            if (!skip(data, depth + 1))
                return false;
        }
        return true;
    }
    default:
        return false;
    }
}

template<typename T> int order(T a, T b)
{
    return a < b ? -1 : b < a ? 1 : 0;
}

// Two keys that decode (skip passed both), from their type bytes on (IDBKeyData's `<=>`). Each key's span is left just
// after it when they are equal, so an array's next elements are read from their own places. Every read is still
// checked: a read that does not fit orders as an undecodable key does.
int compareKeys(ByteSpan& a, ByteSpan& b, unsigned depth)
{
    auto typeA = take<uint8_t>(a), typeB = take<uint8_t>(b);
    if (!typeA || !typeB)
        return 1;
    if (*typeA != *typeB)
        return order(*typeA, *typeB);
    switch (*typeA) {
    case Min:
    case Max:
        return 0;
    case Number:
    case Date: {
        auto x = take<double>(a), y = take<double>(b);
        return x && y ? order(*x, *y) : 1;
    }
    case String: {
        auto lengthA = take<uint32_t>(a), lengthB = take<uint32_t>(b);
        if (!lengthA || !lengthB || a.size() / 2 < *lengthA || b.size() / 2 < *lengthB)
            return 1;
        for (uint32_t i = 0; i < std::min(*lengthA, *lengthB); ++i) {
            if (int unit = order(*take<uint16_t>(a), *take<uint16_t>(b)))
                return unit;
        }
        return order(*lengthA, *lengthB);
    }
    case Binary: {
        auto sizeA = take<uint64_t>(a), sizeB = take<uint64_t>(b);
        if (!sizeA || !sizeB || a.size() < *sizeA || b.size() < *sizeB)
            return 1;
        auto bytesA = a.first(size_t(*sizeA)), bytesB = b.first(size_t(*sizeB));
        a = a.subspan(size_t(*sizeA));
        b = b.subspan(size_t(*sizeB));
        for (size_t i = 0; i < std::min(bytesA.size(), bytesB.size()); ++i) {
            if (int byte = order(bytesA[i], bytesB[i]))
                return byte;
        }
        return order(*sizeA, *sizeB);
    }
    case Array: {
        auto countA = take<uint64_t>(a), countB = take<uint64_t>(b);
        if (!countA || !countB || depth >= maximumDepth)
            return 1;
        for (uint64_t i = 0; i < std::min(*countA, *countB); ++i) {
            if (int element = compareKeys(a, b, depth + 1))
                return element;
        }
        return order(*countA, *countB);
    }
    default:
        return 1;
    }
}

// Whether `data` is one whole key of the current format (deserializeIDBKeyData).
bool decodes(ByteSpan data)
{
    if (data.empty() || data[0] != version)
        return false;
    data = data.subspan(1);
    return skip(data, 0) && data.empty();
}

int collate(void* context, int lengthA, const void* bytesA, int lengthB, const void* bytesB)
{
    ByteSpan a(static_cast<const uint8_t*>(bytesA), size_t(lengthA)), b(static_cast<const uint8_t*>(bytesB), size_t(lengthB));
    if (!decodes(a) || !decodes(b))
        static_cast<std::atomic<uint64_t>*>(context)->fetch_add(1);
    return compare(a, b);
}

} // namespace

int compare(ByteSpan a, ByteSpan b)
{
    if (!decodes(a) || !decodes(b))
        return 1;
    a = a.subspan(1);
    b = b.subspan(1);
    return compareKeys(a, b, 0);
}

bool install(sqlite3* db, std::atomic<uint64_t>& undecoded)
{
    return sqlite3_create_collation_v2(db, "IDBKEY", SQLITE_UTF8, &undecoded, collate, nullptr) == SQLITE_OK;
}

} // namespace BP::Seal::IDBKeyCollation

#pragma clang diagnostic pop
