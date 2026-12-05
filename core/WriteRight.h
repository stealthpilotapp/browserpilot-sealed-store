// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * A process's right to change its sealed stores: the write generation `wg` of the
 * ticket that gave it and the ticket's end, by mach_continuous_time, so a sleep counts. The server gives a session's
 * write generation to another session only after this session's ticket ended or its process is proven dead, so a
 * process that stops at its ticket's end by its own clock never writes beside the next writer, whatever the network
 * and the app do. A final refusal from the server ends it at once.
 *
 * The right is the process's, as its nonce lane is: once it ends, by its end passing or by `end()`, the lane is spent
 * (SealSession.h) and nothing of any store of the process changes again; a later ticket does not bring it back. A
 * process that never held one (a test of the stub's build, a store probe) writes as before: every path that starts a
 * store with a ticket holds the right first.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include <cstdint>

namespace BP::WriteRight {

enum class State : int { None = 0, Held = 1, Ended = 2 };

// A ticket's right: its write generation and its end. The first fixes the generation; a later one of the same
// generation moves the end (a renewed ticket). False, and the right ends, for another generation, an end not after
// `now`, or a right that ended already.
bool hold(uint32_t generation, uint64_t end, uint64_t now);
// A final refusal, or the holder of the right is gone: the right ends now.
void end();
// None, Held before its end, Ended from then on; the first look past the end ends it.
State state(uint64_t now);
// Whether the process may still change its stores at `now`: no right held, or one held before its end.
bool allows(uint64_t now);

} // namespace BP::WriteRight
