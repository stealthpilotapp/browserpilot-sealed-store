// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "NetworkGate.h"

#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace BP::NetworkGate {

namespace {

struct Entry {
    uint64_t end { 0 };
    bool network { false };
};

struct Watcher {
    uint64_t session { 0 };
    std::function<void()> closed;
};

struct State {
    std::mutex lock;
    std::unordered_map<uint64_t, Entry> entries;
    std::unordered_set<uint64_t> closed;
    std::unordered_map<uint64_t, Watcher> watchers;
    uint64_t nextWatch { 1 };
};

State& state()
{
    static State shared;
    return shared;
}

} // namespace

void set(uint64_t session, uint64_t end, bool network)
{
    auto& s = state();
    std::lock_guard guard(s.lock);
    s.closed.erase(session);
    s.entries[session] = { end, network };
}

void close(uint64_t session)
{
    auto& s = state();
    std::vector<std::function<void()>> told;
    {
        std::lock_guard guard(s.lock);
        s.entries.erase(session);
        s.closed.insert(session);
        for (auto watcher = s.watchers.begin(); watcher != s.watchers.end();) {
            if (watcher->second.session != session) {
                ++watcher;
                continue;
            }
            told.push_back(std::move(watcher->second.closed));
            watcher = s.watchers.erase(watcher);
        }
    }
    // Outside the lock: a watcher closes its sockets, which ask the gate again.
    for (auto& run : told)
        run();
}

bool allows(uint64_t session, uint64_t now, bool sealIsReal)
{
    auto& s = state();
    std::lock_guard guard(s.lock);
    if (s.closed.contains(session))
        return false;
    auto entry = s.entries.find(session);
    if (entry == s.entries.end())
        return !sealIsReal;
    return entry->second.network && now < entry->second.end;
}

std::vector<uint64_t> sessions()
{
    auto& s = state();
    std::lock_guard guard(s.lock);
    std::vector<uint64_t> out;
    out.reserve(s.entries.size());
    for (auto& [session, entry] : s.entries)
        out.push_back(session);
    return out;
}

uint64_t watch(uint64_t session, std::function<void()>&& closed)
{
    auto& s = state();
    std::lock_guard guard(s.lock);
    if (s.closed.contains(session))
        return 0;
    auto id = s.nextWatch++;
    s.watchers.emplace(id, Watcher { session, std::move(closed) });
    return id;
}

void unwatch(uint64_t watch)
{
    auto& s = state();
    std::lock_guard guard(s.lock);
    s.watchers.erase(watch);
}

} // namespace BP::NetworkGate
