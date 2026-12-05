// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "LocalAttempts.h"

#include <map>
#include <mutex>
#include <string>
#include <tuple>

namespace BP::LocalAttempts {

namespace {

using Key = std::tuple<uint64_t, std::string, uint16_t>;

struct Unsent {
    std::mutex lock;
    std::map<uint64_t, std::map<Key, uint32_t>> bySession;
};

Unsent& unsent()
{
    static Unsent* shared = new Unsent;
    return *shared;
}

struct Watcher {
    std::mutex lock;
    Observer observer { nullptr };
    void* context { nullptr };
};

Watcher& watcher()
{
    static Watcher* shared = new Watcher;
    return *shared;
}

} // namespace

bool note(uint64_t session, uint64_t page, std::string_view host, uint16_t port)
{
    if (host.empty() || host.size() > Control::localHostMax || host.find('\0') != std::string_view::npos)
        return false;
    std::lock_guard locker { unsent().lock };
    auto& attempts = unsent().bySession[session];
    bool first = attempts.empty();
    Key key { page, std::string(host), port };
    if (auto found = attempts.find(key); found != attempts.end()) {
        if (found->second < UINT32_MAX)
            ++found->second;
        return false;
    }
    if (attempts.size() >= Control::localAttemptsMax)
        return false;
    attempts.emplace(std::move(key), 1);
    return first;
}

std::vector<Control::LocalAttempt> take(uint64_t session)
{
    std::map<Key, uint32_t> taken;
    {
        std::lock_guard locker { unsent().lock };
        auto found = unsent().bySession.find(session);
        if (found == unsent().bySession.end())
            return { };
        taken = std::move(found->second);
        unsent().bySession.erase(found);
    }
    std::vector<Control::LocalAttempt> attempts;
    attempts.reserve(taken.size());
    for (auto& [key, count] : taken)
        attempts.push_back({ std::get<0>(key), std::get<1>(key), std::get<2>(key), count });
    return attempts;
}

void observe(Observer observer, void* context)
{
    std::lock_guard locker { watcher().lock };
    watcher().observer = observer;
    watcher().context = context;
}

bool deliver(const char* pageURL, const char* host, uint16_t port, uint32_t count)
{
    Observer observer;
    void* context;
    {
        std::lock_guard locker { watcher().lock };
        observer = watcher().observer;
        context = watcher().context;
    }
    if (!observer || !host || !*host || !count)
        return false;
    observer(context, pageURL ? pageURL : "", host, port, count);
    return true;
}

} // namespace BP::LocalAttempts
