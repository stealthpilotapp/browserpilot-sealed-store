// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The store's check: the protected files on disk against the last durable passport's manifest. One
 * function for both moments it runs at. Before the session, in the profile process: after a clean close, exactly
 * (every named file as named, nothing beside them); otherwise by the crash rules of §4. At every start of a network
 * process's store, by the crash rules: a launch takes over the files an earlier one left (the lane handover), and its
 * cuts name them from then on.
 *
 * Part of the layer's core: no WebKit type.
 */
#pragma once

#include "StoreCut.h"

#include <string>
#include <vector>

namespace BP::Seal {

// The passport's file in a store's root, written by the profile process.
constexpr const char* passportFileName = "store.bppass";

enum class VerifyMode {
    // After a clean close or towards a restore target: the disk is the manifest.
    Exact,
    // After a crash, and at every network process's start within a session: differences pass only by §4's rules.
    Crash,
};

// The paths from the root of the protected files that do not pass, sorted; empty when the store passes. In Crash
// mode the files of this process's own writer (lane 0 for the profile process, the network lanes for a network
// process) that changed or appeared and pass become this process's: noteDescribed, their tag tables held for the next
// durable passport, a named network file gone noted removed. A file of the other writer is left to that writer's own
// check. A file born in this session is the live session's and is not judged by the profile process's check.
std::vector<std::string> verifyStore(const StoreSession&, const HeldManifest&, VerifyMode);

// The person's "Open Without the Damaged Data", in the profile process where verifyStore found
// damage: every path it names, and a database's companions, renamed to `<name>.bpstale` (which no check reads again),
// the named ones noted removed so the next passport drops their records, then the check once more without them. How
// many paths were set aside (0: nothing was damaged); nothing when a rename failed or the store still does not pass.
std::optional<size_t> setAsideDamaged(const StoreSession&, const HeldManifest&, VerifyMode);

// A network process's store at its start: the manifest of the passport on disk (an empty one before the first),
// checked in Crash mode. A store that does not pass is refused for this process: its lane is spent and it gives no
// cut, so no passport names what it would have written, and the next open finds the damage.
std::vector<std::string> verifyNetworkStart(const StoreSession&);

} // namespace BP::Seal
