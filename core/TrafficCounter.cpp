// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "TrafficCounter.h"

#include <algorithm>
#include <ctime>
#include <limits>
#include <mutex>
#include <stdlib.h>
#include <unordered_map>

namespace BP::TrafficCounter {

namespace {

struct State {
    std::mutex lock;
    // Each session's hours, oldest first.
    std::unordered_map<uint64_t, std::vector<Hour>> sessions;
};

State& state()
{
    static State* shared = new State;
    return *shared;
}

uint64_t saturated(uint64_t value, uint64_t added)
{
    return value > std::numeric_limits<uint64_t>::max() - added ? std::numeric_limits<uint64_t>::max() : value + added;
}

// Under the lock, before a new session is added.
void evictOldestSession(State& shared)
{
    auto oldest = std::ranges::min_element(shared.sessions, { }, [](const auto& entry) { return entry.second.empty() ? 0u : entry.second.back().hour; });
    if (oldest != shared.sessions.end())
        shared.sessions.erase(oldest);
}

} // namespace

uint32_t currentHour()
{
    return static_cast<uint32_t>(std::time(nullptr) / 3600);
}

void add(uint64_t session, uint64_t down, uint64_t up, uint32_t hour)
{
    if (!down && !up)
        return;
    auto& shared = state();
    std::lock_guard guard(shared.lock);
    auto found = shared.sessions.find(session);
    if (found == shared.sessions.end()) {
        if (shared.sessions.size() >= sessionLimit)
            evictOldestSession(shared);
        found = shared.sessions.emplace(session, std::vector<Hour> { }).first;
    }
    auto& hours = found->second;
    // Almost always the newest hour; a clock set back lands in its place among the others.
    auto at = std::ranges::lower_bound(hours, hour, { }, &Hour::hour);
    if (at == hours.end() || at->hour != hour) {
        if (!hours.empty() && static_cast<uint64_t>(hour) + hourLimit <= hours.back().hour)
            return;
        at = hours.insert(at, Hour { hour, 0, 0 });
    }
    at->down = saturated(at->down, down);
    at->up = saturated(at->up, up);
    uint64_t newest = hours.back().hour;
    std::erase_if(hours, [&](const Hour& entry) { return entry.hour + hourLimit <= newest; });
}

std::vector<Hour> hours(uint64_t session)
{
    auto& shared = state();
    std::lock_guard guard(shared.lock);
    auto found = shared.sessions.find(session);
    return found == shared.sessions.end() ? std::vector<Hour> { } : found->second;
}

const std::array<uint8_t, generationBytes>& generation()
{
    static const auto made = [] {
        std::array<uint8_t, generationBytes> bytes;
        arc4random_buf(bytes.data(), bytes.size());
        return bytes;
    }();
    return made;
}

void reset()
{
    auto& shared = state();
    std::lock_guard guard(shared.lock);
    shared.sessions.clear();
}

} // namespace BP::TrafficCounter
