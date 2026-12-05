// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "Admission.h"

#include <mutex>
#include <unordered_map>
#include <vector>

namespace BP::Admission {

namespace {

struct Making {
    unsigned depth { 0 };
    bool made { false };
    std::vector<std::function<void(bool)>> waiting;
};

std::mutex& lock()
{
    static std::mutex mutex;
    return mutex;
}

std::unordered_map<uint64_t, Making>& makings()
{
    static std::unordered_map<uint64_t, Making> map;
    return map;
}

} // namespace

void begin(uint64_t session)
{
    std::lock_guard guard(lock());
    ++makings()[session].depth;
}

void end(uint64_t session, bool made)
{
    std::vector<std::function<void(bool)>> waiting;
    bool any = false;
    {
        std::lock_guard guard(lock());
        auto making = makings().find(session);
        if (making == makings().end())
            return;
        making->second.made |= made;
        if (--making->second.depth)
            return;
        waiting = std::move(making->second.waiting);
        any = making->second.made;
        makings().erase(making);
    }
    // Outside the lock: a waiter may ask about this session again.
    for (auto& run : waiting)
        run(any);
}

bool pending(uint64_t session)
{
    std::lock_guard guard(lock());
    return makings().contains(session);
}

bool wait(uint64_t session, std::function<void(bool made)>&& run)
{
    std::lock_guard guard(lock());
    auto making = makings().find(session);
    if (making == makings().end())
        return false;
    making->second.waiting.push_back(std::move(run));
    return true;
}

} // namespace BP::Admission
