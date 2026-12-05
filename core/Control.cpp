// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "Control.h"

#include <algorithm>

namespace BP::Control {

namespace {

struct KindInfo {
    uint32_t kind;
    uint32_t version;
    Direction direction;
    const char* name;
};

// Kinds are only added: a number is never used again, and a changed payload is the next version of its kind.
constexpr KindInfo kinds[] = {
    { UpdateTicket, 1, Direction::ToNetwork, "UpdateTicket" },
    { StoreCut, 1, Direction::ToNetwork, "StoreCut" },
    { StoreCutDurable, 1, Direction::ToNetwork, "StoreCutDurable" },
    { Challenge, 1, Direction::ToProfile, "Challenge" },
    { TrafficCounts, 1, Direction::ToNetwork, "TrafficCounts" },
    { LocalAttempts, 1, Direction::ToProfile, "LocalAttempts" },
    { EndWriteRight, 1, Direction::ToNetwork, "EndWriteRight" },
};

const KindInfo* infoOf(uint32_t kind)
{
    auto found = std::ranges::find(kinds, kind, &KindInfo::kind);
    return found == std::end(kinds) ? nullptr : found;
}

bool isCurrent(uint32_t kind, uint32_t payloadVersion)
{
    auto info = infoOf(kind);
    return info && info->version == payloadVersion;
}

enum AnswerBlock : uint8_t { HasStoreKey = 1, HasFront = 2, HasHome = 4 };

void appendBigEndian(std::vector<uint8_t>& bytes, uint64_t value, size_t width)
{
    for (size_t i = width; i--;)
        bytes.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

uint64_t readBigEndian(std::span<const uint8_t> bytes)
{
    uint64_t value = 0;
    for (auto byte : bytes)
        value = (value << 8) | byte;
    return value;
}

template<size_t size>
void take(std::span<const uint8_t>& bytes, std::array<uint8_t, size>& into)
{
    std::ranges::copy(bytes.first(size), into.begin());
    bytes = bytes.subspan(size);
}

bool isEntry(const LocalAttempt& attempt)
{
    return attempt.count && !attempt.host.empty() && attempt.host.size() <= localHostMax && attempt.host.find('\0') == std::string::npos;
}

constexpr size_t localAttemptHead = 8 + 2 + 4 + 1;

} // namespace

uint32_t version(uint32_t kind)
{
    auto info = infoOf(kind);
    return info ? info->version : 0;
}

bool accepts(uint32_t kind, uint32_t payloadVersion, Direction direction)
{
    auto info = infoOf(kind);
    return info && info->version == payloadVersion && info->direction == direction;
}

const char* name(uint32_t kind)
{
    auto info = infoOf(kind);
    return info ? info->name : "unknown";
}

std::vector<uint8_t> encodeUpdateTicket(uint64_t end, std::span<const uint8_t> ticket)
{
    std::vector<uint8_t> bytes;
    bytes.reserve(8 + ticket.size());
    appendBigEndian(bytes, end, 8);
    bytes.insert(bytes.end(), ticket.begin(), ticket.end());
    return bytes;
}

std::optional<UpdateTicketPayload> decodeUpdateTicket(uint32_t payloadVersion, std::span<const uint8_t> bytes)
{
    if (!isCurrent(UpdateTicket, payloadVersion) || bytes.size() < 8)
        return std::nullopt;
    return UpdateTicketPayload { readBigEndian(bytes.first(8)), bytes.subspan(8) };
}

std::vector<uint8_t> encodeStoreCut(bool final)
{
    return { static_cast<uint8_t>(final ? 1 : 0) };
}

std::optional<bool> decodeStoreCut(uint32_t payloadVersion, std::span<const uint8_t> bytes)
{
    if (!isCurrent(StoreCut, payloadVersion) || bytes.size() != 1 || bytes[0] > 1)
        return std::nullopt;
    return bytes[0] == 1;
}

std::vector<uint8_t> encodeStoreCutDurable(std::span<const uint8_t> digest)
{
    if (digest.size() != digestBytes)
        return { };
    return { digest.begin(), digest.end() };
}

std::optional<std::span<const uint8_t, digestBytes>> decodeStoreCutDurable(uint32_t payloadVersion, std::span<const uint8_t> bytes)
{
    if (!isCurrent(StoreCutDurable, payloadVersion) || bytes.size() != digestBytes)
        return std::nullopt;
    return bytes.first<digestBytes>();
}

std::vector<uint8_t> encodeChallenge(std::span<const uint8_t, nonceBytes> nonce)
{
    return { nonce.begin(), nonce.end() };
}

std::optional<std::span<const uint8_t, nonceBytes>> decodeChallenge(uint32_t payloadVersion, std::span<const uint8_t> bytes)
{
    if (!isCurrent(Challenge, payloadVersion) || bytes.size() != nonceBytes)
        return std::nullopt;
    return bytes.first<nonceBytes>();
}

std::vector<uint8_t> encodeAnswer(const Answer& answer)
{
    if (!answer.lane || (answer.home && !answer.front))
        return { };
    std::vector<uint8_t> bytes;
    appendBigEndian(bytes, answer.lane, 2);
    bytes.insert(bytes.end(), answer.mac.begin(), answer.mac.end());
    bytes.push_back(static_cast<uint8_t>((answer.storeKey ? HasStoreKey : 0) | (answer.front ? HasFront : 0) | (answer.home ? HasHome : 0)));
    if (answer.storeKey)
        bytes.insert(bytes.end(), answer.storeKey->begin(), answer.storeKey->end());
    if (answer.front)
        bytes.insert(bytes.end(), answer.front->begin(), answer.front->end());
    if (answer.home)
        bytes.insert(bytes.end(), answer.home->begin(), answer.home->end());
    return bytes;
}

std::optional<Answer> decodeAnswer(uint32_t payloadVersion, std::span<const uint8_t> bytes)
{
    constexpr size_t head = 2 + macBytes + 1;
    if (!isCurrent(Challenge, payloadVersion) || bytes.size() < head)
        return std::nullopt;
    Answer answer;
    answer.lane = static_cast<uint16_t>(readBigEndian(bytes.first(2)));
    bytes = bytes.subspan(2);
    take(bytes, answer.mac);
    uint8_t blocks = bytes[0];
    bytes = bytes.subspan(1);
    if (!answer.lane || (blocks & ~(HasStoreKey | HasFront | HasHome)) || ((blocks & HasHome) && !(blocks & HasFront)))
        return std::nullopt;
    size_t expected = ((blocks & HasStoreKey) ? storeKeyBytes : 0) + ((blocks & HasFront) ? frontBytes : 0) + ((blocks & HasHome) ? homeBytes : 0);
    if (bytes.size() != expected)
        return std::nullopt;
    if (blocks & HasStoreKey)
        take(bytes, answer.storeKey.emplace());
    if (blocks & HasFront)
        take(bytes, answer.front.emplace());
    if (blocks & HasHome)
        take(bytes, answer.home.emplace());
    return answer;
}

bool decodeTrafficCounts(uint32_t payloadVersion, std::span<const uint8_t> bytes)
{
    return isCurrent(TrafficCounts, payloadVersion) && bytes.empty();
}

bool decodeEndWriteRight(uint32_t payloadVersion, std::span<const uint8_t> bytes)
{
    return isCurrent(EndWriteRight, payloadVersion) && bytes.empty();
}

namespace {

bool ascending(const std::vector<TrafficCounter::Hour>& hours)
{
    return std::ranges::adjacent_find(hours, [](auto& a, auto& b) { return a.hour >= b.hour; }) == hours.end();
}

} // namespace

std::vector<uint8_t> encodeTrafficReport(const TrafficReport& report)
{
    if (report.hours.size() > TrafficCounter::hourLimit || !ascending(report.hours))
        return { };
    std::vector<uint8_t> bytes(report.generation.begin(), report.generation.end());
    bytes.reserve(TrafficCounter::generationBytes + 2 + report.hours.size() * trafficHourBytes);
    appendBigEndian(bytes, report.hours.size(), 2);
    for (auto& hour : report.hours) {
        appendBigEndian(bytes, hour.hour, 4);
        appendBigEndian(bytes, hour.down, 8);
        appendBigEndian(bytes, hour.up, 8);
    }
    return bytes;
}

std::vector<uint8_t> encodeLocalAttempts(std::span<const LocalAttempt> attempts)
{
    if (attempts.empty() || attempts.size() > localAttemptsMax || !std::ranges::all_of(attempts, isEntry))
        return { };
    std::vector<uint8_t> bytes;
    appendBigEndian(bytes, attempts.size(), 2);
    for (auto& attempt : attempts) {
        appendBigEndian(bytes, attempt.page, 8);
        appendBigEndian(bytes, attempt.port, 2);
        appendBigEndian(bytes, attempt.count, 4);
        bytes.push_back(static_cast<uint8_t>(attempt.host.size()));
        bytes.insert(bytes.end(), attempt.host.begin(), attempt.host.end());
    }
    return bytes;
}

std::optional<TrafficReport> decodeTrafficReport(uint32_t payloadVersion, std::span<const uint8_t> bytes)
{
    constexpr size_t head = TrafficCounter::generationBytes + 2;
    if (!isCurrent(TrafficCounts, payloadVersion) || bytes.size() < head)
        return std::nullopt;
    TrafficReport report;
    take(bytes, report.generation);
    size_t count = readBigEndian(bytes.first(2));
    bytes = bytes.subspan(2);
    if (count > TrafficCounter::hourLimit || bytes.size() != count * trafficHourBytes)
        return std::nullopt;
    report.hours.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        auto entry = bytes.subspan(i * trafficHourBytes, trafficHourBytes);
        report.hours.push_back({ static_cast<uint32_t>(readBigEndian(entry.first(4))), readBigEndian(entry.subspan(4, 8)), readBigEndian(entry.subspan(12, 8)) });
    }
    if (!ascending(report.hours))
        return std::nullopt;
    return report;
}

std::optional<std::vector<LocalAttempt>> decodeLocalAttempts(uint32_t payloadVersion, std::span<const uint8_t> bytes)
{
    if (!isCurrent(LocalAttempts, payloadVersion) || bytes.size() < 2)
        return std::nullopt;
    size_t entries = readBigEndian(bytes.first(2));
    bytes = bytes.subspan(2);
    if (!entries || entries > localAttemptsMax)
        return std::nullopt;
    std::vector<LocalAttempt> attempts;
    attempts.reserve(entries);
    for (size_t i = 0; i < entries; ++i) {
        if (bytes.size() < localAttemptHead)
            return std::nullopt;
        LocalAttempt attempt;
        attempt.page = readBigEndian(bytes.first(8));
        attempt.port = static_cast<uint16_t>(readBigEndian(bytes.subspan(8, 2)));
        attempt.count = static_cast<uint32_t>(readBigEndian(bytes.subspan(10, 4)));
        size_t hostLength = bytes[14];
        bytes = bytes.subspan(localAttemptHead);
        if (bytes.size() < hostLength)
            return std::nullopt;
        attempt.host.assign(bytes.begin(), bytes.begin() + hostLength);
        bytes = bytes.subspan(hostLength);
        if (!isEntry(attempt))
            return std::nullopt;
        attempts.push_back(std::move(attempt));
    }
    if (!bytes.empty())
        return std::nullopt;
    return attempts;
}

} // namespace BP::Control
