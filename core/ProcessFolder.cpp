// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "ProcessFolder.h"

#include <CommonCrypto/CommonRandom.h>
#include <cerrno>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <removefile.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace BP::ProcessFolder {

namespace {

// The locks this process holds, by folder: open until it ends or releases the folder.
std::map<std::string, int>& heldLocks()
{
    static std::map<std::string, int> locks;
    return locks;
}

std::mutex& heldLocksLock()
{
    static std::mutex lock;
    return lock;
}

void removeFolder(const std::string& path)
{
    removefile(path.c_str(), nullptr, REMOVEFILE_RECURSIVE);
}

std::string randomHex()
{
    uint8_t bytes[8];
    if (CCRandomGenerateBytes(bytes, sizeof bytes) != kCCSuccess)
        abort();
    char text[17];
    for (size_t i = 0; i < sizeof bytes; ++i)
        snprintf(text + 2 * i, 3, "%02x", bytes[i]);
    return std::string(text, 16);
}

// The parent's lock (flock), held by a sweep for all of it and by a maker from its mkdir to its folder's own lock: a
// folder a sweep finds without a lock file is then one whose maker is gone, never one about to be locked.
class ParentLock {
public:
    explicit ParentLock(const std::string& parent)
        : m_fd(open((parent + "/" + parentLockName).c_str(), O_RDONLY | O_CREAT | O_EXLOCK | O_CLOEXEC, 0600))
    {
    }
    ~ParentLock()
    {
        if (m_fd >= 0)
            close(m_fd);
    }
    ParentLock(const ParentLock&) = delete;
    ParentLock& operator=(const ParentLock&) = delete;
    explicit operator bool() const { return m_fd >= 0; }

private:
    int m_fd;
};

void sweepLocked(const std::string& parent, const std::string& prefix)
{
    DIR* folder = opendir(parent.c_str());
    if (!folder)
        return;
    std::vector<std::string> names;
    while (auto* entry = readdir(folder)) {
        std::string name = entry->d_name;
        if (name.size() > prefix.size() && !name.compare(0, prefix.size(), prefix))
            names.push_back(std::move(name));
    }
    closedir(folder);
    for (auto& name : names) {
        auto path = parent + "/" + name;
        int lock = open((path + "/" + lockName).c_str(), O_RDONLY | O_EXLOCK | O_NONBLOCK | O_CLOEXEC);
        if (lock >= 0) {
            // Nobody holds it: its process is gone.
            removeFolder(path);
            close(lock);
            continue;
        }
        // No lock file under the parent's lock: its maker died before it locked the folder, or the folder is of the
        // scheme before the lock.
        if (errno == ENOENT)
            removeFolder(path);
    }
}

} // namespace

void sweep(const std::string& parent, const std::string& prefix)
{
    ParentLock locked(parent);
    if (locked)
        sweepLocked(parent, prefix);
}

std::optional<std::string> make(const std::string& parent, const std::string& prefix)
{
    ParentLock locked(parent);
    if (!locked)
        return std::nullopt;
    sweepLocked(parent, prefix);
    for (int attempt = 0; attempt < 4; ++attempt) {
        auto path = parent + "/" + prefix + randomHex();
        if (mkdir(path.c_str(), 0700)) {
            if (errno == EEXIST)
                continue;
            return std::nullopt;
        }
        // Locked as it is made (O_EXLOCK), so no sweep ever finds it unheld while this process runs.
        int lock = open((path + "/" + lockName).c_str(), O_WRONLY | O_CREAT | O_EXCL | O_EXLOCK | O_CLOEXEC, 0600);
        if (lock < 0) {
            removeFolder(path);
            return std::nullopt;
        }
        std::lock_guard guard(heldLocksLock());
        heldLocks()[path] = lock;
        return path;
    }
    return std::nullopt;
}

void release(const std::string& folder, const std::string& prefix)
{
    auto slash = folder.rfind('/');
    if (slash == std::string::npos)
        return;
    auto parent = folder.substr(0, slash);
    ParentLock locked(parent);
    int lock = -1;
    {
        std::lock_guard guard(heldLocksLock());
        auto held = heldLocks().find(folder);
        if (held == heldLocks().end())
            return;
        lock = held->second;
        heldLocks().erase(held);
    }
    // Removed before the lock goes: a sweep never meets it unheld with something of this process still inside.
    removeFolder(folder);
    close(lock);
    if (locked)
        sweepLocked(parent, prefix);
}

} // namespace BP::ProcessFolder
