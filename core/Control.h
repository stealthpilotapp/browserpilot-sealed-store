// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The payloads of the layer's two IPC messages: BPControl from the profile process to its network
 * process and BPNetworkControl back. Each message carries a kind, the version its payload is written in and the payload;
 * the hooks pass them through as bytes and only this codec reads them. A new need is a new kind, a changed payload the
 * next version of its kind: never a new message, a new field of WebKit's parameters or an edit of WebKit's headers.
 *
 * Both ends are one build of the engine, so a payload of another version is never a writer's older habit: it is refused,
 * never read as the version it is not. Integers are big-endian.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include "TrafficCounter.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace BP::Control {

enum class Direction : int { ToNetwork = 1, ToProfile = 2 };

enum Kind : uint32_t {
    // A renewed ticket and its end for the store's sessions (TicketGate::update): u64 end, then the ticket's UTF-8.
    // No reply.
    UpdateTicket = 1,
    // The network process's cut of its store: u8 final. The reply is the cut as bp_sealed_store_cut gave
    // it, empty without a store.
    StoreCut = 2,
    // The passport carrying the cut whose bytes hash to the digest is durable: the 32-byte SHA-256. No reply.
    StoreCutDurable = 3,
    // The network process's challenge: the 32-byte nonce. The reply is the answer (Answer), empty for none.
    Challenge = 4,
    // The bytes the session carried per hour (TrafficCounter.h): an empty payload. The reply is a
    // TrafficReport.
    TrafficCounts = 5,
    // WebRTC attempts the network process refused behind an exit because they named this Mac or a local network
    // (LocalAttempts.h): u16 the entries, then each as u64 the page (WebPageProxyIdentifier), u16 port, u32
    // count, u8 the host's length and the host. No reply.
    LocalAttempts = 6,
    // The profile process's write right ended (WriteRight.h): a final refusal from the server. The
    // network process's right ends and its sealed sessions with it. An empty payload; the reply, empty, comes once the
    // right ended there.
    EndWriteRight = 7,
};

constexpr size_t nonceBytes = 32;
constexpr size_t macBytes = 32;
constexpr size_t digestBytes = 32;
// The store's data key, branch and session number, as StoreKey carries them.
constexpr size_t storeKeyBytes = 32 + 16 + 4;
constexpr size_t frontBytes = 72;
constexpr size_t homeBytes = 8;
// The most entries one LocalAttempts payload carries, and the longest host.
constexpr size_t localAttemptsMax = 512;
constexpr size_t localHostMax = 255;

// The version this build writes `kind` in; 0 for a kind it does not know.
uint32_t version(uint32_t kind);
// Whether a message of `kind` at `version` travelling `direction` is one this build reads: a known kind, its own
// version (neither newer nor older) and its own direction.
bool accepts(uint32_t kind, uint32_t version, Direction);
// The kind's name for a log line; "unknown" for any other.
const char* name(uint32_t kind);

std::vector<uint8_t> encodeUpdateTicket(uint64_t end, std::span<const uint8_t> ticket);
struct UpdateTicketPayload {
    uint64_t end { 0 };
    std::span<const uint8_t> ticket;
};
std::optional<UpdateTicketPayload> decodeUpdateTicket(uint32_t version, std::span<const uint8_t>);

std::vector<uint8_t> encodeStoreCut(bool final);
std::optional<bool> decodeStoreCut(uint32_t version, std::span<const uint8_t>);

// Empty for a digest of another length.
std::vector<uint8_t> encodeStoreCutDurable(std::span<const uint8_t> digest);
std::optional<std::span<const uint8_t, digestBytes>> decodeStoreCutDurable(uint32_t version, std::span<const uint8_t>);

std::vector<uint8_t> encodeChallenge(std::span<const uint8_t, nonceBytes> nonce);
std::optional<std::span<const uint8_t, nonceBytes>> decodeChallenge(uint32_t version, std::span<const uint8_t>);

// The answer to a challenge: u16 lane, the MAC, a byte of which blocks follow (1 the store's key, 2 the relay front, 4
// the home address, only with the front), then those blocks in that order. A lane of 0 is no answer.
struct Answer {
    uint16_t lane { 0 };
    std::array<uint8_t, macBytes> mac { };
    std::optional<std::array<uint8_t, storeKeyBytes>> storeKey;
    std::optional<std::array<uint8_t, frontBytes>> front;
    std::optional<std::array<uint8_t, homeBytes>> home;
};
// Empty for an answer that is none: lane 0, or a home address without a front.
std::vector<uint8_t> encodeAnswer(const Answer&);
// Nothing for bytes that are not one whole answer of `version`: a flag this version does not know, a block missing or
// one byte more.
std::optional<Answer> decodeAnswer(uint32_t version, std::span<const uint8_t>);

// An empty payload: TrafficCounts asks for nothing in particular.
bool decodeTrafficCounts(uint32_t version, std::span<const uint8_t>);
// An empty payload: EndWriteRight carries nothing.
bool decodeEndWriteRight(uint32_t version, std::span<const uint8_t>);

// The reply to TrafficCounts: the process's generation, u16 count, then count × (u32 hour, u64 down, u64 up), hours
// strictly ascending and at most TrafficCounter::hourLimit of them.
struct TrafficReport {
    std::array<uint8_t, TrafficCounter::generationBytes> generation { };
    std::vector<TrafficCounter::Hour> hours;
};
constexpr size_t trafficHourBytes = 4 + 8 + 8;
constexpr size_t trafficReportMaxBytes = TrafficCounter::generationBytes + 2 + TrafficCounter::hourLimit * trafficHourBytes;
// Empty for a report this version cannot carry: too many hours, or hours not strictly ascending.
std::vector<uint8_t> encodeTrafficReport(const TrafficReport&);
// Nothing for bytes that are not one whole report of `version`.
std::optional<TrafficReport> decodeTrafficReport(uint32_t version, std::span<const uint8_t>);

struct LocalAttempt {
    uint64_t page { 0 };
    std::string host;
    uint16_t port { 0 };
    uint32_t count { 0 };
};
// Empty for a list that is none: no entries, more than localAttemptsMax, a host empty, longer than localHostMax or with
// a NUL, a count of 0.
std::vector<uint8_t> encodeLocalAttempts(std::span<const LocalAttempt>);
// Nothing for bytes that are not one whole list of `version`, by the same rules.
std::optional<std::vector<LocalAttempt>> decodeLocalAttempts(uint32_t version, std::span<const uint8_t>);

} // namespace BP::Control
