// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "config.h"
#include "SealedMediaKeys.h"

#include <bp/BPSealedABI.h>
#include <cstdlib>
#include <limits.h>
#include <removefile.h>
#include <string>
#include <unistd.h>
#include <wtf/NeverDestroyed.h>

// Folder names are walked as C strings the system gives.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-libc-call"

namespace BP {

static constexpr const char* prefix = "bp-mediakeys-";

static std::string temporaryFolder()
{
    char path[PATH_MAX];
    size_t length = confstr(_CS_DARWIN_USER_TEMP_DIR, path, sizeof(path));
    if (!length || length > sizeof(path))
        return { };
    std::string folder(path);
    if (!folder.empty() && folder.back() == '/')
        folder.pop_back();
    return folder;
}

static std::string& madeFolder()
{
    static NeverDestroyed<std::string> folder;
    return folder.get();
}

String sealedMediaKeysDirectory()
{
    auto& made = madeFolder();
    if (!made.empty())
        return String::fromUTF8(made.c_str());
    auto temporary = temporaryFolder();
    char path[PATH_MAX];
    if (temporary.empty() || !bp_sealed_process_folder(temporary.c_str(), prefix, path, sizeof path))
        return { };
    made = path;
    atexit([] {
        removefile(madeFolder().c_str(), nullptr, REMOVEFILE_RECURSIVE);
    });
    return String::fromUTF8(path);
}

bool isSealedMediaKeysDirectory(const String& directory)
{
    auto& made = madeFolder();
    return !made.empty() && directory == String::fromUTF8(made.c_str());
}

} // namespace BP

#pragma clang diagnostic pop
