// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The files and folders the app keeps in a profile's folder and reads itself: in the clear in a sealed profile too,
 * and the only content outside a page's places that stays open. One list for adopt, which copies them as they are, for
 * a fork and the store's check, which take them as the person's whatever their bytes, and for the question whether a
 * path is the store's, so a person's download is read as the file it is.
 *
 * The extensions' storage (`Extensions/Storage`) is the store's: WebKit keeps an extension's storage.local, its
 * registered scripts and its rules there in SQLite databases, which bpvfs seals as any other.
 *
 * Part of the layer's core: no WebKit type.
 */

#pragma once

#include <algorithm>
#include <iterator>
#include <string_view>

namespace BP::Seal {

// `fromRoot` is a path from the profile's folder, without a leading '/'.
inline bool extensionStorage(std::string_view fromRoot)
{
    return fromRoot.starts_with("Extensions/Storage/");
}

// `fromRoot` is a path from the profile's folder, without a leading '/'.
inline bool openInStore(std::string_view fromRoot)
{
    if (extensionStorage(fromRoot))
        return false;
    static constexpr std::string_view folders[] = { "Downloads", "Extensions", "Favicons", "ContentRuleLists", "DownloadThumbnails" };
    static constexpr std::string_view files[] = { "Bookmarks.plist", "PageZoom.plist", "TabSearchUsage.plist", "environment.json", "visits.jsonl", "sites.json",
        "ban-review.json", "ban-review.json.damaged", "manifest.json", "secrets.json", "local-network.json", "webrtc-journal.json", "Preview.json", "Sleep.json",
        ".DS_Store" };
    auto slash = fromRoot.find('/');
    if (slash != std::string_view::npos)
        return std::find(std::begin(folders), std::end(folders), fromRoot.substr(0, slash)) != std::end(folders);
    return std::find(std::begin(files), std::end(files), fromRoot) != std::end(files);
}

} // namespace BP::Seal
