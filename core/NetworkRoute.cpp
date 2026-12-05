// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "NetworkRoute.h"

#include "NetworkLock.h"

#include <mutex>
#include <unordered_map>
#include <vector>

namespace BP::NetworkRoute {

namespace {

struct State {
    std::mutex lock;
    std::unordered_map<uint64_t, Route> routes;
};

State& state()
{
    static State shared;
    return shared;
}

Route routeOf(uint64_t session)
{
    auto& s = state();
    std::lock_guard guard(s.lock);
    auto found = s.routes.find(session);
    return found == s.routes.end() ? Route::Direct : found->second;
}

} // namespace

void set(uint64_t session, size_t named, bool putOn)
{
    // An exit is reached only from a process the kernel locks to its relay: one started without the lock
    // would reach anything a path around the exit dials.
    auto route = !named ? Route::Direct : putOn && NetworkLock::confirmed() ? Route::Exit : Route::Broken;
    auto& s = state();
    std::lock_guard guard(s.lock);
    s.routes[session] = route;
}

void forget(uint64_t session)
{
    auto& s = state();
    std::lock_guard guard(s.lock);
    s.routes.erase(session);
}

bool allowsSessionLoads(uint64_t session)
{
    return routeOf(session) != Route::Broken;
}

bool allowsOwnDial(uint64_t session)
{
    return routeOf(session) == Route::Direct;
}

bool anyNamesExit()
{
    auto& s = state();
    std::lock_guard guard(s.lock);
    for (auto& [session, route] : s.routes) {
        if (route != Route::Direct)
            return true;
    }
    return false;
}

bool allowsUnsessioned(const std::vector<uint64_t>& gated, bool (*reaches)(uint64_t session, void* context), void* context, bool sealIsReal)
{
    std::vector<uint64_t> sessions;
    {
        auto& s = state();
        std::lock_guard guard(s.lock);
        for (auto session : gated) {
            if (!s.routes.contains(session))
                return false;
        }
        for (auto& [session, route] : s.routes) {
            if (route != Route::Direct)
                return false;
            sessions.push_back(session);
        }
    }
    if (sealIsReal && sessions.empty())
        return false;
    // Outside the lock: the gate takes its own.
    for (auto session : sessions) {
        if (!reaches(session, context))
            return false;
    }
    return true;
}

} // namespace BP::NetworkRoute
