// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The network process's sandbox lock: a profile behind an exit names the loopback ports of its relay, and
 * its network process starts under a sandbox that lets it connect to those ports and nowhere else, with the system
 * resolver and multicast DNS registration closed to it. A path WebKit opens around the session's exit then fails in
 * the kernel instead of leaving this Mac.
 *
 * The profile process asks for the lock before its first network process starts; every network process it launches
 * carries the lock's value in its launch and compiles its sandbox with it. The network process confirms the lock by a
 * direct connection the kernel must refuse; a session that names an exit reaches it only in a confirmed process.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace BP::NetworkLock {

// The relay's HTTP port and the SOCKS5 front's port, with room to spare.
constexpr size_t maxTCPPorts = 4;

struct Ports {
    std::vector<uint16_t> tcp;
    // The SOCKS5 front's one UDP port; 0 is none, and the process sends no datagram.
    uint16_t udp = 0;
    bool operator==(const Ports&) const = default;
};

// The value a launch carries: "tcp=<port>,<port>;udp=<port>". Nullopt for a port out of range, no TCP port at all, or
// more than maxTCPPorts.
std::optional<std::string> encode(const Ports&);
// The ports a launch's value names; nullopt for a value that is not encode's. The network process then locks to no
// port at all: a lock asked for is never dropped because its value did not read.
std::optional<Ports> decode(std::string_view);

// Profile process: asks for the lock of every network process launched from now on. False when a network process
// was launched already without it, a lock with other ports was asked for, or the ports do not encode.
bool request(const Ports&);
// Profile process, at each network process's launch: the value to carry, empty without a lock. A launch without a
// lock makes a later request fail: that process would run unlocked.
std::string launchValue();

// Network process, once its sandbox is applied: whether the kernel refuses a direct connection (a UDP connect to an
// address of TEST-NET-1, which sends nothing). True records this process as locked for the rest of its life.
bool confirm();
bool confirmed();

} // namespace BP::NetworkLock
