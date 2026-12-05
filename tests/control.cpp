// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// The frozen hook surface: the payloads of BPControl and BPNetworkControl (Control.h), and
// the WebRTC attempts behind an exit that LocalAttempts carries (LocalAttempts.h): noted, taken once, decoded,
// delivered; TrafficCounts in traffic-counter.cpp. Every kind reads back what was written; an
// unknown kind, a version other than the core's own (newer or older), the other direction, a payload cut short or one
// byte longer are refused, never read as something else.
//   make build/tests/control
//   build/tests/control <empty directory>

#include <bp/BPSealedABI.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int failures = 0;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        ++failures;
}

using Bytes = std::vector<uint8_t>;

template<typename Encode>
Bytes encoded(Encode encode)
{
    size_t length = encode(nullptr, 0);
    Bytes bytes(length);
    if (length)
        encode(bytes.data(), bytes.size());
    return bytes;
}

Bytes longer(Bytes bytes)
{
    bytes.push_back(0);
    return bytes;
}

Bytes shorter(Bytes bytes)
{
    if (!bytes.empty())
        bytes.pop_back();
    return bytes;
}

bp_sealed_control_answer answer(bool key, bool front, bool home)
{
    bp_sealed_control_answer value { };
    value.lane = 0x1234;
    for (size_t i = 0; i < sizeof value.mac; ++i)
        value.mac[i] = static_cast<uint8_t>(i + 1);
    value.has_store_key = key;
    std::memset(value.store_key, 0x5a, sizeof value.store_key);
    value.has_front = front;
    std::memcpy(value.front, "BPF1", 4);
    std::memset(value.front + 4, 0x6b, sizeof value.front - 4);
    value.has_home = home;
    std::memcpy(value.home, "BPH1\xc0\xa8\x01\x64", sizeof value.home);
    return value;
}

bool sameAnswer(const bp_sealed_control_answer& a, const bp_sealed_control_answer& b)
{
    return a.lane == b.lane && !std::memcmp(a.mac, b.mac, sizeof a.mac) && a.has_store_key == b.has_store_key && (!a.has_store_key || !std::memcmp(a.store_key, b.store_key, sizeof a.store_key))
        && a.has_front == b.has_front && (!a.has_front || !std::memcmp(a.front, b.front, sizeof a.front)) && a.has_home == b.has_home && (!a.has_home || !std::memcmp(a.home, b.home, sizeof a.home));
}

struct Seen {
    uint64_t page;
    std::string host;
    uint16_t port;
    uint32_t count;
};

void collect(void* context, uint64_t page, const char* host, uint16_t port, uint32_t count)
{
    static_cast<std::vector<Seen>*>(context)->push_back({ page, host, port, count });
}

struct Delivered {
    std::string page;
    std::string host;
    uint16_t port;
    uint32_t count;
};

void observed(void* context, const char* page, const char* host, uint16_t port, uint32_t count)
{
    static_cast<std::vector<Delivered>*>(context)->push_back({ page, host, port, count });
}

Bytes take(uint64_t session)
{
    Bytes out(BP_SEALED_LOCAL_ATTEMPTS_MAX_BYTES);
    out.resize(bp_sealed_local_attempts_take(session, out.data(), out.size()));
    return out;
}

std::vector<Seen> decoded(const Bytes& payload, bool* read = nullptr)
{
    std::vector<Seen> seen;
    bool ok = bp_sealed_control_local_attempts_decode(bp_sealed_control_version(BP_SEALED_CONTROL_LOCAL_ATTEMPTS), payload.data(), payload.size(), collect, &seen);
    if (read)
        *read = ok;
    return seen;
}

void localAttempts()
{
    auto v = bp_sealed_control_version(BP_SEALED_CONTROL_LOCAL_ATTEMPTS);
    const uint64_t session = 0x10001, other = 0x10002;

    check(take(session).empty(), "a session with no attempts gives no payload");
    check(bp_sealed_local_attempt_note(session, 7, "192.168.1.20", 3478), "the first attempt of a session asks for a send");
    check(!bp_sealed_local_attempt_note(session, 7, "192.168.1.20", 3478), "the same attempt again does not ask again");
    check(!bp_sealed_local_attempt_note(session, 7, "fe80::1", 9), "another attempt before the send does not ask again");
    check(!bp_sealed_local_attempt_note(session, 8, "printer.local", 631), "another page's attempt before the send does not ask again");
    check(bp_sealed_local_attempt_note(other, 7, "10.0.0.1", 80), "another session's first attempt asks for its own send");
    check(!bp_sealed_local_attempt_note(session, 7, "", 1) && !bp_sealed_local_attempt_note(session, 7, nullptr, 1), "an empty host is not kept");
    check(!bp_sealed_local_attempt_note(session, 7, std::string(256, 'a').c_str(), 1), "a host longer than 255 bytes is not kept");

    Bytes small(BP_SEALED_LOCAL_ATTEMPTS_MAX_BYTES - 1);
    check(!bp_sealed_local_attempts_take(session, small.data(), small.size()), "a buffer shorter than the longest payload takes nothing");

    auto payload = take(session);
    bool read = false;
    auto seen = decoded(payload, &read);
    bool entries = seen.size() == 3;
    auto has = [&](uint64_t page, const char* host, uint16_t port, uint32_t count) {
        for (auto& s : seen)
            if (s.page == page && s.host == host && s.port == port && s.count == count)
                return true;
        return false;
    };
    check(read && entries && has(7, "192.168.1.20", 3478, 2) && has(7, "fe80::1", 9, 1) && has(8, "printer.local", 631, 1), "the session's attempts read back by page, host and port, each with its count");
    check(take(session).empty(), "taken attempts are gone");
    check(decoded(take(other)).size() == 1, "another session's attempts are its own");
    check(bp_sealed_local_attempt_note(session, 7, "192.168.1.20", 3478), "after a take the next attempt asks for a send again");
    take(session);

    // The payload's shape: u16 entries, then u64 page, u16 port, u32 count, u8 host length and the host.
    bp_sealed_local_attempt_note(session, 0x0102030405060708ULL, "10.1.2.3", 0x0d96);
    auto one = take(session);
    check(one.size() == 2 + 15 + 8 && one[0] == 0 && one[1] == 1 && one[2] == 1 && one[9] == 8 && one[10] == 0x0d && one[11] == 0x96 && one[15] == 1 && one[16] == 8, "one entry is big-endian: count, page, port, count, host");
    check(!bp_sealed_control_local_attempts_decode(v, shorter(one).data(), one.size() - 1, collect, nullptr), "a list cut short is refused");
    check(!bp_sealed_control_local_attempts_decode(v, longer(one).data(), one.size() + 1, collect, nullptr), "a list one byte longer is refused");
    check(!bp_sealed_control_local_attempts_decode(v + 1, one.data(), one.size(), collect, nullptr), "a list of a newer version is refused");
    Bytes none = { 0, 0 };
    check(!bp_sealed_control_local_attempts_decode(v, none.data(), none.size(), collect, nullptr), "a list of no entries is refused");
    Bytes zeroCount = one;
    std::fill(zeroCount.begin() + 12, zeroCount.begin() + 16, 0);
    check(!bp_sealed_control_local_attempts_decode(v, zeroCount.data(), zeroCount.size(), collect, nullptr), "an entry with a count of 0 is refused");
    Bytes noHost = { 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 80, 0, 0, 0, 1, 0 };
    check(!bp_sealed_control_local_attempts_decode(v, noHost.data(), noHost.size(), collect, nullptr), "an entry with an empty host is refused");
    Bytes nul = one;
    nul.back() = 0;
    check(!bp_sealed_control_local_attempts_decode(v, nul.data(), nul.size(), collect, nullptr), "a host with a NUL is refused");
    std::vector<Seen> untouched;
    check(!bp_sealed_control_local_attempts_decode(v, nul.data(), nul.size(), collect, &untouched) && untouched.empty(), "a refused list calls nothing");
    Bytes tooMany = one;
    tooMany[0] = 0x02;
    tooMany[1] = 0x01;
    check(!bp_sealed_control_local_attempts_decode(v, tooMany.data(), tooMany.size(), collect, nullptr), "a list of more than 512 entries is refused");

    // At most 512 unsent destinations: one more is not kept, a known one still counts.
    for (int i = 0; i < BP_SEALED_LOCAL_ATTEMPTS_MAX; ++i)
        bp_sealed_local_attempt_note(session, 1, ("10.0." + std::to_string(i / 256) + "." + std::to_string(i % 256)).c_str(), 1);
    bp_sealed_local_attempt_note(session, 1, "10.9.9.9", 1);
    bp_sealed_local_attempt_note(session, 1, "10.0.0.0", 1);
    auto full = decoded(take(session));
    bool kept = full.size() == BP_SEALED_LOCAL_ATTEMPTS_MAX;
    for (auto& s : full)
        kept = kept && s.host != "10.9.9.9" && (s.host != "10.0.0.0" || s.count == 2);
    check(kept, "past 512 unsent destinations a new one is not kept, and a known one still counts");
    std::vector<std::string> longest;
    for (int i = 0; i < BP_SEALED_LOCAL_ATTEMPTS_MAX; ++i)
        bp_sealed_local_attempt_note(session, i, std::string(255, static_cast<char>('a' + i % 26)).c_str(), 65535);
    auto biggest = take(session);
    check(biggest.size() == BP_SEALED_LOCAL_ATTEMPTS_MAX_BYTES && decoded(biggest).size() == BP_SEALED_LOCAL_ATTEMPTS_MAX, "the longest list is BP_SEALED_LOCAL_ATTEMPTS_MAX_BYTES and reads back");

    // The profile process: an observer gets each attempt with its page's address; none, nothing.
    check(!bp_sealed_local_attempt_deliver("https://example.com/", "192.168.1.1", 80, 1), "with no observer nothing is delivered");
    std::vector<Delivered> delivered;
    bp_sealed_local_attempts_observe(observed, &delivered);
    check(bp_sealed_local_attempt_deliver("https://example.com/", "192.168.1.1", 80, 3) && delivered.size() == 1 && delivered[0].page == "https://example.com/" && delivered[0].host == "192.168.1.1" && delivered[0].port == 80 && delivered[0].count == 3, "an observer gets the page, host, port and count");
    check(bp_sealed_local_attempt_deliver(nullptr, "10.0.0.1", 1, 1) && delivered.back().page.empty(), "an attempt of a page no longer known is delivered with no address");
    check(!bp_sealed_local_attempt_deliver("https://example.com/", "10.0.0.1", 1, 0) && !bp_sealed_local_attempt_deliver("https://example.com/", "", 1, 1), "an attempt with no count or no host is not delivered");
    bp_sealed_local_attempts_observe(nullptr, nullptr);
    check(!bp_sealed_local_attempt_deliver("https://example.com/", "10.0.0.1", 1, 1), "after observing stops nothing is delivered");
}

} // namespace

int main()
{
    const uint32_t kinds[] = { BP_SEALED_CONTROL_UPDATE_TICKET, BP_SEALED_CONTROL_STORE_CUT, BP_SEALED_CONTROL_STORE_CUT_DURABLE, BP_SEALED_CONTROL_CHALLENGE, BP_SEALED_CONTROL_TRAFFIC_COUNTS, BP_SEALED_CONTROL_LOCAL_ATTEMPTS, BP_SEALED_CONTROL_END_WRITE_RIGHT };
    for (auto kind : kinds) {
        auto version = bp_sealed_control_version(kind);
        int direction = kind == BP_SEALED_CONTROL_CHALLENGE || kind == BP_SEALED_CONTROL_LOCAL_ATTEMPTS ? BP_SEALED_CONTROL_TO_PROFILE : BP_SEALED_CONTROL_TO_NETWORK;
        int other = direction == BP_SEALED_CONTROL_TO_NETWORK ? BP_SEALED_CONTROL_TO_PROFILE : BP_SEALED_CONTROL_TO_NETWORK;
        std::string name = bp_sealed_control_name(kind);
        check(version >= 1, name + " has a version");
        check(bp_sealed_control_accepts(kind, version, direction), name + " is read in its direction");
        check(!bp_sealed_control_accepts(kind, version, other), name + " is refused in the other direction");
        check(!bp_sealed_control_accepts(kind, version + 1, direction), name + " of a newer version is refused");
        check(!bp_sealed_control_accepts(kind, version - 1, direction), name + " of an older version is refused");
        check(!bp_sealed_control_accepts(kind, version, 0), name + " with no direction is refused");
    }
    // A number no kind has taken.
    const uint32_t unknown = 0x7fff;
    check(!bp_sealed_control_version(0) && !bp_sealed_control_version(unknown) && !bp_sealed_control_version(0xffffffff), "an unknown kind has no version");
    check(!bp_sealed_control_accepts(unknown, 1, BP_SEALED_CONTROL_TO_NETWORK) && !bp_sealed_control_accepts(unknown, 1, BP_SEALED_CONTROL_TO_PROFILE) && !bp_sealed_control_accepts(0, 0, BP_SEALED_CONTROL_TO_NETWORK), "an unknown kind is refused");
    check(!std::strcmp(bp_sealed_control_name(unknown), "unknown"), "an unknown kind is named unknown in a log");
    check(!std::strcmp(bp_sealed_control_name(BP_SEALED_CONTROL_LOCAL_ATTEMPTS), "LocalAttempts"), "LocalAttempts is named in a log");

    // EndWriteRight: an empty payload, nothing more.
    {
        auto v = bp_sealed_control_version(BP_SEALED_CONTROL_END_WRITE_RIGHT);
        uint8_t one = 0;
        check(!std::strcmp(bp_sealed_control_name(BP_SEALED_CONTROL_END_WRITE_RIGHT), "EndWriteRight"), "EndWriteRight is named in a log");
        check(bp_sealed_control_end_write_right_decode(v, nullptr, 0), "EndWriteRight reads an empty payload");
        check(!bp_sealed_control_end_write_right_decode(v, &one, 1), "EndWriteRight one byte longer is refused");
        check(!bp_sealed_control_end_write_right_decode(v + 1, nullptr, 0), "EndWriteRight of a newer version is refused");
    }

    // UpdateTicket.
    {
        auto v = bp_sealed_control_version(BP_SEALED_CONTROL_UPDATE_TICKET);
        const std::string ticket = "eyJhbGciOiJFUzI1NiJ9.e30.c2ln";
        uint64_t end = 0x0102030405060708ULL;
        auto payload = encoded([&](uint8_t* out, size_t capacity) { return bp_sealed_control_update_ticket_encode(end, reinterpret_cast<const uint8_t*>(ticket.data()), ticket.size(), out, capacity); });
        uint64_t readEnd = 0;
        size_t offset = 0;
        bool read = bp_sealed_control_update_ticket_decode(v, payload.data(), payload.size(), &readEnd, &offset);
        check(read && readEnd == end && std::string(payload.begin() + offset, payload.end()) == ticket, "UpdateTicket reads back its end and ticket");
        check(payload.size() == 8 + ticket.size() && payload[0] == 1 && payload[7] == 8, "UpdateTicket's end is big-endian, first");
        check(!bp_sealed_control_update_ticket_decode(v + 1, payload.data(), payload.size(), &readEnd, &offset), "UpdateTicket of a newer version is refused");
        check(!bp_sealed_control_update_ticket_decode(v, payload.data(), 7, &readEnd, &offset), "UpdateTicket shorter than its end is refused");
        auto empty = encoded([&](uint8_t* out, size_t capacity) { return bp_sealed_control_update_ticket_encode(end, nullptr, 0, out, capacity); });
        check(bp_sealed_control_update_ticket_decode(v, empty.data(), empty.size(), &readEnd, &offset) && offset == empty.size(), "UpdateTicket with an empty ticket reads back empty");
        uint8_t small[4];
        check(bp_sealed_control_update_ticket_encode(end, reinterpret_cast<const uint8_t*>(ticket.data()), ticket.size(), small, sizeof small) == payload.size(), "UpdateTicket's encoder says the length it needs");
    }

    // StoreCut.
    {
        auto v = bp_sealed_control_version(BP_SEALED_CONTROL_STORE_CUT);
        for (bool final : { false, true }) {
            auto payload = encoded([&](uint8_t* out, size_t capacity) { return bp_sealed_control_store_cut_encode(final, out, capacity); });
            bool read = !final;
            check(bp_sealed_control_store_cut_decode(v, payload.data(), payload.size(), &read) && read == final, std::string("StoreCut reads back final ") + (final ? "true" : "false"));
            check(!bp_sealed_control_store_cut_decode(v, longer(payload).data(), payload.size() + 1, &read), "StoreCut one byte longer is refused");
            check(!bp_sealed_control_store_cut_decode(v + 1, payload.data(), payload.size(), &read), "StoreCut of a newer version is refused");
        }
        uint8_t two = 2;
        bool read = false;
        check(!bp_sealed_control_store_cut_decode(v, &two, 1, &read), "StoreCut with a flag that is not 0 or 1 is refused");
        check(!bp_sealed_control_store_cut_decode(v, &two, 0, &read), "an empty StoreCut is refused");
    }

    // StoreCutDurable.
    {
        auto v = bp_sealed_control_version(BP_SEALED_CONTROL_STORE_CUT_DURABLE);
        std::array<uint8_t, BP_SEALED_CONTROL_DIGEST_BYTES> digest;
        for (size_t i = 0; i < digest.size(); ++i)
            digest[i] = static_cast<uint8_t>(0xa0 + i);
        auto payload = encoded([&](uint8_t* out, size_t capacity) { return bp_sealed_control_store_cut_durable_encode(digest.data(), digest.size(), out, capacity); });
        check(bp_sealed_control_store_cut_durable_decode(v, payload.data(), payload.size()) && !std::memcmp(payload.data(), digest.data(), digest.size()), "StoreCutDurable reads back its digest");
        check(!bp_sealed_control_store_cut_durable_decode(v, shorter(payload).data(), payload.size() - 1), "StoreCutDurable cut short is refused");
        check(!bp_sealed_control_store_cut_durable_decode(v, longer(payload).data(), payload.size() + 1), "StoreCutDurable one byte longer is refused");
        check(!bp_sealed_control_store_cut_durable_decode(v + 1, payload.data(), payload.size()), "StoreCutDurable of a newer version is refused");
        check(!bp_sealed_control_store_cut_durable_encode(digest.data(), 31, nullptr, 0), "a digest that is not 32 bytes is not encoded");
    }

    // Challenge and its answer.
    {
        auto v = bp_sealed_control_version(BP_SEALED_CONTROL_CHALLENGE);
        std::array<uint8_t, BP_SEALED_CONTROL_NONCE_BYTES> nonce;
        for (size_t i = 0; i < nonce.size(); ++i)
            nonce[i] = static_cast<uint8_t>(i * 7);
        auto payload = encoded([&](uint8_t* out, size_t capacity) { return bp_sealed_control_challenge_encode(nonce.data(), out, capacity); });
        check(bp_sealed_control_challenge_decode(v, payload.data(), payload.size()) && payload.size() == nonce.size() && !std::memcmp(payload.data(), nonce.data(), nonce.size()), "Challenge reads back its nonce");
        check(!bp_sealed_control_challenge_decode(v, shorter(payload).data(), payload.size() - 1), "Challenge cut short is refused");
        check(!bp_sealed_control_challenge_decode(v, longer(payload).data(), payload.size() + 1), "Challenge one byte longer is refused");
        check(!bp_sealed_control_challenge_decode(v + 1, payload.data(), payload.size()), "Challenge of a newer version is refused");

        struct Shape {
            bool key, front, home;
            size_t length;
        };
        const Shape shapes[] = { { false, false, false, 35 }, { true, false, false, 87 }, { false, true, false, 107 }, { false, true, true, 115 }, { true, true, false, 159 }, { true, true, true, 167 } };
        for (auto shape : shapes) {
            auto written = answer(shape.key, shape.front, shape.home);
            auto bytes = encoded([&](uint8_t* out, size_t capacity) { return bp_sealed_control_answer_encode(&written, out, capacity); });
            std::string label = std::string("an answer") + (shape.key ? " with the store's key" : "") + (shape.front ? " with the front" : "") + (shape.home ? " and the home" : "");
            bp_sealed_control_answer read { };
            check(bytes.size() == shape.length && bp_sealed_control_answer_decode(v, bytes.data(), bytes.size(), &read) && sameAnswer(read, written), label + " reads back (" + std::to_string(bytes.size()) + " bytes)");
            check(!bp_sealed_control_answer_decode(v, bytes.data(), bytes.size() - 1, &read), label + ", cut short, is refused");
            check(!bp_sealed_control_answer_decode(v, longer(bytes).data(), bytes.size() + 1, &read), label + ", one byte longer, is refused");
            check(!bp_sealed_control_answer_decode(v + 1, bytes.data(), bytes.size(), &read), label + ", of a newer version, is refused");
        }
        check(shapes[5].length == BP_SEALED_CONTROL_ANSWER_MAX_BYTES, "the longest answer is BP_SEALED_CONTROL_ANSWER_MAX_BYTES");
        auto homeAlone = answer(false, false, true);
        check(!bp_sealed_control_answer_encode(&homeAlone, nullptr, 0), "an answer with a home and no front is not encoded");
        auto noLane = answer(false, false, false);
        noLane.lane = 0;
        check(!bp_sealed_control_answer_encode(&noLane, nullptr, 0), "an answer on lane 0 is not encoded");

        auto plain = answer(false, false, false);
        auto bytes = encoded([&](uint8_t* out, size_t capacity) { return bp_sealed_control_answer_encode(&plain, out, capacity); });
        bp_sealed_control_answer read { };
        auto withFlags = [&](uint8_t flags, size_t extra) {
            Bytes changed = bytes;
            changed[34] = flags;
            changed.resize(changed.size() + extra, 0x77);
            return bp_sealed_control_answer_decode(v, changed.data(), changed.size(), &read);
        };
        check(!withFlags(4, BP_SEALED_HOME_BLOCK_BYTES), "an answer naming a home block without a front is refused");
        check(!withFlags(8, 0), "an answer naming a block this version does not know is refused");
        Bytes zeroLane = bytes;
        zeroLane[0] = zeroLane[1] = 0;
        check(!bp_sealed_control_answer_decode(v, zeroLane.data(), zeroLane.size(), &read), "an answer on lane 0 is refused");
        check(!bp_sealed_control_answer_decode(v, bytes.data(), 0, &read), "an empty reply is no answer");
        check(bytes[0] == 0x12 && bytes[1] == 0x34, "the lane is big-endian, first");
    }

    localAttempts();

    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
