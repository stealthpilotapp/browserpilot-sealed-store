// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The attempts log of WebRTC behind an exit. A session behind an exit sends no WebRTC packet or connection
 * to this Mac or a local network (HomeNetwork::isLocalDestination); the network process notes each such attempt here,
 * and the profile process gets them as one LocalAttempts message a second at most (Control.h), resolves each page to
 * its address and hands them to the app, which keeps them with pages' own attempts.
 *
 * An attempt is one socket naming one destination: a TCP connection, or the first datagram a UDP socket sends to an
 * address and port (WebRTC repeats a check many times; the caller notes a destination once per socket).
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include "Control.h"

#include <cstdint>
#include <string_view>
#include <vector>

namespace BP::LocalAttempts {

// Network process: one attempt of `session`'s page `page` at `host` and `port`. True when it is the session's first
// since its last take, and the caller then sends the session's attempts in a moment. A host the list cannot carry, or a
// new destination past Control::localAttemptsMax unsent ones, is not kept. Any thread.
bool note(uint64_t session, uint64_t page, std::string_view host, uint16_t port);
// Network process: the session's unsent attempts, which are then gone. Any thread.
std::vector<Control::LocalAttempt> take(uint64_t session);

// Profile process: the app's observer of the attempts its network process reported, each with its page's address.
using Observer = void (*)(void* context, const char* pageURL, const char* host, uint16_t port, uint32_t count);
void observe(Observer, void* context);
// False when nothing observes. On the thread that delivers.
bool deliver(const char* pageURL, const char* host, uint16_t port, uint32_t count);

} // namespace BP::LocalAttempts
