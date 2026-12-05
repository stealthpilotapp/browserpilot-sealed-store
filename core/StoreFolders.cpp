// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "StoreFolders.h"

#include "SealSession.h"
#include "StoreCut.h"
#include "StoreVerify.h"

#include <cerrno>
#include <copyfile.h>
#include <fcntl.h>
#include <filesystem>
#include <sys/clonefile.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace BP::Seal::Folders {

namespace fs = std::filesystem;

Beside beside(const std::string& directory, const std::string& suffix)
{
    auto work = directory + suffix;
    return { work, work + "-read", work + "-old" };
}

bool exists(const std::string& path)
{
    struct stat info;
    return !lstat(path.c_str(), &info);
}

bool removeTree(const std::string& path)
{
    std::error_code error;
    fs::remove_all(path, error);
    return !error;
}

bool syncFolder(const std::string& path)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    bool synced = !fsync(fd);
    close(fd);
    return synced;
}

std::string parentOf(const std::string& path)
{
    auto slash = path.rfind('/');
    return slash == std::string::npos ? std::string(".") : path.substr(0, slash ? slash : 1);
}

bool makeParent(const std::string& path)
{
    std::error_code error;
    fs::create_directories(parentOf(path), error);
    return !error;
}

bool cloneFolder(const std::string& from, const std::string& to)
{
    if (!clonefile(from.c_str(), to.c_str(), CLONE_NOFOLLOW | CLONE_NOOWNERCOPY))
        return true;
    if (errno != ENOTSUP && errno != EXDEV)
        return false;
    removeTree(to);
    return !copyfile(from.c_str(), to.c_str(), nullptr, COPYFILE_ALL | COPYFILE_RECURSIVE | COPYFILE_NOFOLLOW);
}

bool emptyWorkFolder(const std::string& work)
{
    std::error_code error;
    if (!fs::exists(work, error))
        return !mkdir(work.c_str(), 0700);
    std::vector<std::string> gone;
    for (auto entry = fs::directory_iterator(work, error); !error && entry != fs::directory_iterator(); entry.increment(error)) {
        auto name = entry->path().filename().string();
        if (name != "store.lock" && name != "store.bpstate")
            gone.push_back(entry->path().string());
    }
    if (error)
        return false;
    for (auto& path : gone) {
        if (!removeTree(path))
            return false;
    }
    return true;
}

std::optional<Stage> stage(const std::string& directory, const Beside& folders)
{
    bool here = exists(directory), work = exists(folders.work), old = exists(folders.old);
    if (!here && work && old) {
        if (rename(folders.work.c_str(), directory.c_str()) || !syncFolder(parentOf(directory)))
            return std::nullopt;
        return Stage::Written;
    }
    if (here && old && !work)
        return Stage::Written;
    if (!old)
        return Stage::Source;
    return std::nullopt;
}

bool swap(const std::string& directory, const Beside& folders)
{
    // A write or sync that failed without a word fails the purpose here, and the content in the folder's
    // place stays there for the purpose to be done again.
    if (StoreSession::writeRightEnded())
        return false;
    auto session = StoreSession::forRoot(folders.work);
    auto held = session && session->role() == StoreRole::Fork ? heldManifest(*session) : std::nullopt;
    if (!held || !verifyStore(*session, *held, VerifyMode::Exact).empty())
        return false;
    if (exists(directory) && rename(directory.c_str(), folders.old.c_str()))
        return false;
    return !rename(folders.work.c_str(), directory.c_str()) && syncFolder(parentOf(directory));
}

bool finish(const std::string& directory, const Beside& folders)
{
    // The clone first: while the old folder is there the purpose still stands Written, so a crash in between leaves it
    // to be finished, never a clone of the old content without a sign of it.
    return removeTree(folders.read) && syncFolder(parentOf(directory)) && removeTree(folders.old) && syncFolder(parentOf(directory));
}

} // namespace BP::Seal::Folders
