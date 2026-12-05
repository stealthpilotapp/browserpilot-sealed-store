// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "WriteRight.h"

#include <mutex>

namespace BP::WriteRight {

namespace {

struct Right {
    std::mutex lock;
    State state { State::None };
    uint32_t generation { 0 };
    uint64_t end { 0 };
};

Right& right()
{
    static auto* shared = new Right;
    return *shared;
}

// Under the lock: a held right past its end has ended, for good.
State current(Right& r, uint64_t now)
{
    if (r.state == State::Held && now >= r.end)
        r.state = State::Ended;
    return r.state;
}

} // namespace

bool hold(uint32_t generation, uint64_t end, uint64_t now)
{
    auto& r = right();
    std::lock_guard guard(r.lock);
    auto was = current(r, now);
    if (was == State::Ended)
        return false;
    if ((was == State::Held && generation != r.generation) || end <= now) {
        r.state = State::Ended;
        return false;
    }
    r.state = State::Held;
    r.generation = generation;
    r.end = end;
    return true;
}

void end()
{
    auto& r = right();
    std::lock_guard guard(r.lock);
    r.state = State::Ended;
}

State state(uint64_t now)
{
    auto& r = right();
    std::lock_guard guard(r.lock);
    return current(r, now);
}

bool allows(uint64_t now)
{
    return state(now) != State::Ended;
}

} // namespace BP::WriteRight
