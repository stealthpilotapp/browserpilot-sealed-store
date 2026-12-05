// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * A sealed session's network gate as every thread of the network process reads it. TicketGate keeps the
 * session's entry on the main thread; what sends from another thread (a WebRTC socket on its own queue) asks this copy
 * before every send, and is told when the session ends, so that it closes what it holds rather than outlive the ticket.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include <cstdint>
#include <functional>
#include <vector>

namespace BP::NetworkGate {

// The session's ticket: its end (mach_continuous_time) and whether its purpose lets it reach the network.
void set(uint64_t session, uint64_t end, bool network);
// The session ended: it reaches the network no more, and everything watching it is told, once.
void close(uint64_t session);
// Whether the session may send now (mach_continuous_time): a set session before its end and with a network purpose; a
// closed one never; one never set only where the seal is the stub's.
bool allows(uint64_t session, uint64_t now, bool sealIsReal);
// Every session with an open entry: set, and not closed since.
std::vector<uint64_t> sessions();
// `closed` runs when the session closes, on the thread that closes it; 0 when it is closed already (`closed` then never
// runs). Unwatched before what it captures goes.
uint64_t watch(uint64_t session, std::function<void()>&& closed);
void unwatch(uint64_t watch);

} // namespace BP::NetworkGate
