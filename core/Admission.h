// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The making of a sealed storage session in the network process (TicketGate): from before its admission
 * until it exists or is refused. What asks for the session meanwhile (a web process's connection) waits, and is told
 * at the end whether the session was made: a refused session gives none of its waiters anything.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include <cstdint>
#include <functional>

namespace BP::Admission {

// Starts one making of `session`; makings of one session nest.
void begin(uint64_t session);
// Ends one making, `made` when it made the session. When the last ends, every waiter runs, once, with whether any of
// them made it.
void end(uint64_t session, bool made);
bool pending(uint64_t session);
// Runs `run` when the session's making ends. False, with `run` not taken, when no making is pending.
bool wait(uint64_t session, std::function<void(bool made)>&& run);

} // namespace BP::Admission
