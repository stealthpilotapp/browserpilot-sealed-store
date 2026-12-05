// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The home network a page behind an exit sees. WebRTC shows a page the addresses of the networks
 * its machine is on; behind an exit those of this Mac would tell a site where the profile really is. A session behind
 * an exit gets one network instead: a Wi-Fi interface with one private IPv4 address in the subnet of the profile's
 * router. The address is made by the profile process from a secret the profile keeps, its id and the
 * exit's record id, so the same profile behind the same exit is the same home on every open, and nothing of this Mac goes in.
 *
 * The address reaches the network process with the front (NetworkFront.h): a block after the front's in the answer to
 * the challenge, never in a launch.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace BP::HomeNetwork {

// "BPH1" and the address: fixed, as the front's block is, so an answer's length alone says which blocks it carries.
constexpr size_t blockBytes = 8;
// The subnet's prefix length.
constexpr uint8_t prefixLength = 24;
// The hosts the derived address is chosen from.
constexpr uint8_t firstHost = 100;
constexpr uint8_t hostCount = 100;

using Address = std::array<uint8_t, 4>;

// The home address for the profile `profileID` with its `secret` behind the exit `exitID`, in the subnet of `router` (a
// private IPv4 literal: 10/8, 172.16/12 or 192.168/16); nullopt for a router that is not one or an empty secret. The
// id is in it so a copy of a profile, which carries the secret, is another home.
std::optional<Address> derive(std::span<const uint8_t> secret, std::string_view profileID, std::string_view exitID, std::string_view router);

std::array<uint8_t, blockBytes> encode(const Address&);
// Nullopt for bytes that are not a block, or a block whose address is not private.
std::optional<Address> decode(std::span<const uint8_t>);

// The network process's home addresses by session, set from a session's answer and forgotten with it. Any thread.
void set(uint64_t session, const Address&);
void forget(uint64_t session);

enum class Networks {
    // A direct session: this Mac's own networks, as WebKit gives them.
    Mac,
    // Behind an exit, with its home address: that one network only.
    Home,
    // Behind an exit (or a broken route) with no home address known: no network at all.
    None,
};
// What WebRTC of `session` is shown, and its home address for Networks::Home.
Networks networksOf(uint64_t session, Address& address);

// Whether `host` (an IPv4 or IPv6 literal, brackets allowed, or a name) is this Mac or a local network
// (the same list the app uses for pages' own attempts):
// 0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, 224/3, ::, ::1, IPv4-mapped forms of those, fc00::/7,
// fe80::/10, ff00::/8, `localhost`, `local`, `home.arpa` and names under them. An IPv4 form a resolver takes as an
// address (inet_aton's) is that address; case and a trailing dot do not change a name.
// Behind an exit no WebRTC packet goes to one: the far side of the exit is not the profile's home.
bool isLocalDestination(std::string_view host);

} // namespace BP::HomeNetwork
