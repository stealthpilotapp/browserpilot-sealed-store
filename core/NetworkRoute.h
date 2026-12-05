// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The route of a session's network: whether the session's store names an exit (a proxy, the profile's
 * relay) and whether WebKit could put it on the session. A session that names an exit reaches the network only
 * through it: what dials by itself, outside the session's own NSURLSession, does not run, and a session whose exit
 * could not be put on reaches nothing.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace BP::NetworkRoute {

enum class Route : uint32_t {
    // No exit named: the session goes out as WebKit sends it.
    Direct = 0,
    // The exit is on every NSURLSession of the session.
    Exit = 1,
    // An exit was named and WebKit could not put it on, or the process is not locked to its relay (NetworkLock.h).
    Broken = 2,
};

// The session's route whenever its store names its exits: `named` of them, `putOn` when WebKit put every one on. A
// route through an exit needs the process's confirmed lock (NetworkLock::confirmed) at that moment.
void set(uint64_t session, size_t named, bool putOn);
void forget(uint64_t session);
// A load through the session's own NSURLSession (it carries the exit): on any route but a broken one. A session never
// set is direct.
bool allowsSessionLoads(uint64_t session);
// What dials outside the session's NSURLSession (WebTransport, DNS prefetch, WebRTC's interface probe): only on a
// direct route.
bool allowsOwnDial(uint64_t session);
// Whether any session of the process names an exit (its route through it or broken): what the process does for no one
// session in particular, such as reading a response's certificate, follows it.
bool anyNamesExit();
// What no one session asks for (Private Click Measurement's loader, one NSURLSession for the whole process): only
// while no session of the process names an exit and every one may reach the network (`reaches`, the session's ticket
// gate); where the seal is real, also only while one session at least is set. `gated` are the sessions the ticket gate
// knows: one of them whose route was never set is a session whose exits are not known yet, and nothing runs.
bool allowsUnsessioned(const std::vector<uint64_t>& gated, bool (*reaches)(uint64_t session, void* context), void* context, bool sealIsReal);

} // namespace BP::NetworkRoute
