// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The folder steps a purpose that writes a store beside the profile's folder shares (StoreFork.h, StoreAdopt.h): the new
 * store is written in a work folder from a clone of the folder in a read folder, and only a whole new store takes the
 * folder's name, the old content going to an old folder until the purpose is done.
 *
 * Part of the layer's core: no WebKit type.
 */

#pragma once

#include <optional>
#include <string>

namespace BP::Seal::Folders {

// The three folders beside `directory`: `<directory><suffix>` for the new store, `-read` and `-old` after it.
struct Beside {
    std::string work, read, old;
};
Beside beside(const std::string& directory, const std::string& suffix);

bool exists(const std::string& path);
bool removeTree(const std::string& path);
bool syncFolder(const std::string& path);
std::string parentOf(const std::string& path);
bool makeParent(const std::string& path);
// The whole folder as an APFS clone (instant, no space), or copied where the volume cannot clone.
bool cloneFolder(const std::string& from, const std::string& to);
// Everything in the work folder but its lock and state: what an interrupted purpose wrote goes. Made when missing.
bool emptyWorkFolder(const std::string& work);

enum class Stage : int {
    // Nothing of the purpose is in the folder's place, or only a work folder being written: the old content is there.
    Source = 0,
    // The new store took the folder's name; the old content waits in the old folder.
    Written = 1,
};
// Where the purpose stands. A swap a crash cut between its two renames (the old content moved away, the new store not
// yet in place) is finished here first: only a whole store is ever moved. Nothing when the folders are in no state the
// purpose leaves.
std::optional<Stage> stage(const std::string& directory, const Beside&);
// The written store takes the folder's name: `directory` to the old folder, the work folder to `directory`, the parent
// synced. A `directory` that is not there only takes the work folder. Only while the session that wrote it holds its
// write right, and only a store the next open takes as cleanly closed: the work folder passes the exact check against
// the passport this process holds for it. False, and nothing renamed, otherwise.
bool swap(const std::string& directory, const Beside&);
// The read folder goes, then the old one: a crash between them still stands Written.
bool finish(const std::string& directory, const Beside&);

} // namespace BP::Seal::Folders
