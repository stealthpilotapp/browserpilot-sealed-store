// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * A folder that belongs to one running process: a media key store for one open of a sealed profile, the
 * IndexedDB blobs a network process stages in its store. The folder holds a lock file its process keeps locked
 * (flock) for its life; the system lets go of the lock when the process ends, however it ends, so a folder whose lock
 * nobody holds is one a gone process left, whatever process now has its pid.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include <optional>
#include <string>

namespace BP::ProcessFolder {

// The lock file in every such folder.
constexpr const char* lockName = ".bplock";
// The lock file in their parent, which sweeps and makers take in turn.
constexpr const char* parentLockName = ".bpfolders";

// Removes the folders named `prefix`… in `parent` whose lock nobody holds, with all they hold.
void sweep(const std::string& parent, const std::string& prefix);
// A new folder of this process's own in `parent` (0700), named `prefix` and 16 random hex digits, after a sweep of the
// folders gone processes left there. Nothing when `parent` cannot hold it.
std::optional<std::string> make(const std::string& parent, const std::string& prefix);
// Removes `folder`, one this process made, with all it holds, and lets go of its lock; then sweeps what gone processes
// left beside it under `prefix`. For a process done with its folder while it still runs.
void release(const std::string& folder, const std::string& prefix);

} // namespace BP::ProcessFolder
