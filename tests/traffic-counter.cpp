// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// The network process's byte counter per session and hour (TrafficCounter.h), which counts the bytes of profiles without an exit,
// and its report over BPControl's TrafficCounts.
// Counts add up per session and hour and never mix sessions; hours older than the limit go; the report reads back
// whole through the ABI the profile process uses, and bytes that are not one whole report are refused.
//   make build/tests/traffic-counter
//   build/tests/traffic-counter <empty directory>

#include "Control.h"
#include "TrafficCounter.h"
#include <bp/BPSealedABI.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <thread>
#include <vector>

namespace {

int failures = 0;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        ++failures;
}

using BP::TrafficCounter::Hour;
using Bytes = std::vector<uint8_t>;

Bytes report(uint64_t session)
{
    Bytes bytes(bp_sealed_traffic_report(session, nullptr, 0));
    bp_sealed_traffic_report(session, bytes.data(), bytes.size());
    return bytes;
}

struct Read {
    bool ok { false };
    std::array<uint8_t, BP_SEALED_TRAFFIC_GENERATION_BYTES> generation { };
    std::vector<bp_sealed_traffic_hour> hours;
};

Read decode(const Bytes& bytes, uint32_t version = bp_sealed_control_version(BP_SEALED_CONTROL_TRAFFIC_COUNTS))
{
    Read read;
    read.hours.resize(BP_SEALED_TRAFFIC_HOURS);
    size_t count = 0;
    read.ok = bp_sealed_control_traffic_report_decode(version, bytes.data(), bytes.size(), read.generation.data(), read.hours.data(), read.hours.size(), &count);
    read.hours.resize(read.ok ? count : 0);
    return read;
}

} // namespace

int main()
{
    namespace Counter = BP::TrafficCounter;

    // Counting.
    {
        Counter::reset();
        const uint32_t hour = 490000;
        Counter::add(1, 100, 10, hour);
        Counter::add(1, 50, 5, hour);
        Counter::add(1, 7, 0, hour + 1);
        Counter::add(2, 1, 2, hour);
        Counter::add(1, 0, 0, hour + 2);
        check(Counter::hours(1) == std::vector<Hour> { { hour, 150, 15 }, { hour + 1, 7, 0 } }, "a session's bytes add up per hour, oldest first");
        check(Counter::hours(2) == std::vector<Hour> { { hour, 1, 2 } }, "another session's bytes stay its own");
        check(Counter::hours(3).empty(), "a session that carried nothing has no hours");
        Counter::add(1, 3, 3, hour - 1);
        check(Counter::hours(1).front() == Hour { hour - 1, 3, 3 }, "an hour from a clock set back takes its place among the others");
        Counter::add(1, 1, 0, hour + Counter::hourLimit);
        auto kept = Counter::hours(1);
        check(kept.size() == 2 && kept.front().hour == hour + 1 && kept.back().hour == hour + Counter::hourLimit, "hours hourLimit or more before the newest go");
        Counter::add(1, 9, 9, hour);
        check(Counter::hours(1).front().hour == hour + 1, "bytes for an hour already gone are not counted again");
        Counter::add(4, std::numeric_limits<uint64_t>::max(), 1, hour);
        Counter::add(4, 5, 1, hour);
        check(Counter::hours(4) == std::vector<Hour> { { hour, std::numeric_limits<uint64_t>::max(), 2 } }, "a count saturates instead of wrapping");
    }

    // The session bound.
    {
        Counter::reset();
        for (uint64_t session = 1; session <= Counter::sessionLimit; ++session)
            Counter::add(session, 1, 1, 1000 + static_cast<uint32_t>(session));
        Counter::add(Counter::sessionLimit + 1, 1, 1, 5000);
        check(Counter::hours(1).empty() && !Counter::hours(2).empty() && !Counter::hours(Counter::sessionLimit + 1).empty(), "past the session bound the session with the oldest newest hour goes");
    }

    // Threads.
    {
        Counter::reset();
        std::vector<std::thread> threads;
        for (int t = 0; t < 8; ++t)
            threads.emplace_back([] {
                for (int i = 0; i < 10000; ++i)
                    bp_sealed_traffic_add(7, 2, 1);
            });
        for (auto& thread : threads)
            thread.join();
        auto hours = Counter::hours(7);
        uint64_t down = 0, up = 0;
        for (auto& entry : hours) {
            down += entry.down;
            up += entry.up;
        }
        check(down == 160000 && up == 80000, "packets counted from eight threads at once all add up");
        check(!hours.empty() && hours.back().hour == Counter::currentHour(), "bp_sealed_traffic_add counts in the current hour");
    }

    // The report through the ABI.
    {
        Counter::reset();
        auto v = bp_sealed_control_version(BP_SEALED_CONTROL_TRAFFIC_COUNTS);
        check(v >= 1, "TrafficCounts has a version");
        check(bp_sealed_control_accepts(BP_SEALED_CONTROL_TRAFFIC_COUNTS, v, BP_SEALED_CONTROL_TO_NETWORK) && !bp_sealed_control_accepts(BP_SEALED_CONTROL_TRAFFIC_COUNTS, v, BP_SEALED_CONTROL_TO_PROFILE), "TrafficCounts goes to the network process only");
        check(!std::strcmp(bp_sealed_control_name(BP_SEALED_CONTROL_TRAFFIC_COUNTS), "TrafficCounts"), "TrafficCounts is named in a log");
        uint8_t one = 1;
        check(bp_sealed_control_traffic_counts_decode(v, nullptr, 0), "an empty TrafficCounts is read");
        check(!bp_sealed_control_traffic_counts_decode(v, &one, 1), "TrafficCounts with a payload is refused");
        check(!bp_sealed_control_traffic_counts_decode(v + 1, nullptr, 0), "TrafficCounts of a newer version is refused");

        auto empty = decode(report(9));
        check(empty.ok && empty.hours.empty() && report(9).size() == BP_SEALED_TRAFFIC_GENERATION_BYTES + 2, "a session that carried nothing reports its generation and no hours");
        check(empty.generation != std::array<uint8_t, BP_SEALED_TRAFFIC_GENERATION_BYTES> { }, "the generation is not zero");

        const uint32_t hour = 491000;
        Counter::add(9, 0x0102030405060708ULL, 0x1112131415161718ULL, hour);
        Counter::add(9, 5, 6, hour + 1);
        Counter::add(10, 1, 1, hour);
        auto bytes = report(9);
        auto read = decode(bytes);
        check(read.ok && read.generation == empty.generation, "a report of the same process carries the same generation");
        check(read.hours.size() == 2 && read.hours[0].hour == hour && read.hours[0].down == 0x0102030405060708ULL && read.hours[0].up == 0x1112131415161718ULL && read.hours[1].hour == hour + 1 && read.hours[1].down == 5 && read.hours[1].up == 6, "a report reads back the session's hours and only them");
        check(bytes.size() == BP_SEALED_TRAFFIC_GENERATION_BYTES + 2 + 2 * 20 && bytes[17] == 2 && bytes[18 + 4] == 0x01 && bytes[18 + 11] == 0x08, "counts are big-endian, after the hour");
        check(!decode(Bytes(bytes.begin(), bytes.end() - 1)).ok, "a report cut short is refused");
        Bytes longer = bytes;
        longer.push_back(0);
        check(!decode(longer).ok, "a report one byte longer is refused");
        check(!decode(bytes, v + 1).ok, "a report of a newer version is refused");
        Bytes swapped = bytes;
        std::swap_ranges(swapped.begin() + 18, swapped.begin() + 38, swapped.begin() + 38);
        check(!decode(swapped).ok, "a report whose hours are not ascending is refused");
        Bytes tooMany(BP_SEALED_TRAFFIC_GENERATION_BYTES + 2 + (BP_SEALED_TRAFFIC_HOURS + 1) * 20, 0);
        tooMany[16] = 0;
        tooMany[17] = BP_SEALED_TRAFFIC_HOURS + 1;
        for (size_t i = 0; i <= BP_SEALED_TRAFFIC_HOURS; ++i)
            tooMany[18 + i * 20 + 3] = static_cast<uint8_t>(i + 1);
        check(!decode(tooMany).ok, "a report of more hours than the limit is refused");
        bp_sealed_traffic_hour small[1];
        std::array<uint8_t, BP_SEALED_TRAFFIC_GENERATION_BYTES> generation;
        size_t count = 0;
        check(!bp_sealed_control_traffic_report_decode(v, bytes.data(), bytes.size(), generation.data(), small, 1, &count), "a report with more hours than the caller has room for is refused");

        for (uint32_t i = 0; i < 2 * Counter::hourLimit; ++i)
            Counter::add(11, 1, 1, hour + i);
        auto full = report(11);
        check(full.size() == BP_SEALED_CONTROL_TRAFFIC_REPORT_MAX_BYTES && decode(full).hours.size() == BP_SEALED_TRAFFIC_HOURS, "the fullest report is BP_SEALED_CONTROL_TRAFFIC_REPORT_MAX_BYTES");
        uint8_t tiny[4];
        check(bp_sealed_traffic_report(9, tiny, sizeof tiny) == bytes.size(), "the report says the length it needs");
        BP::Control::TrafficReport unordered { { }, { { 2, 1, 1 }, { 1, 1, 1 } } };
        check(BP::Control::encodeTrafficReport(unordered).empty(), "hours not ascending are not encoded");
    }

    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
