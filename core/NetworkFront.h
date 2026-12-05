// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The relay's SOCKS5 front as a session's WebRTC reaches it: a profile behind an exit sends its
 * WebRTC through the front of its relay on 127.0.0.1, the only ports its network process's sandbox lets it reach
 * (NetworkLock.h). UDP goes as SOCKS5 datagrams (RFC 1928 §7) on one association whose control connection carries the
 * front's token (RFC 1929); TCP goes as a CONNECT, made by Network.framework's own SOCKS5 proxy; WebRTC's names are
 * asked of the front's DNS endpoint, `dns.relay.invalid:53`, over TCP.
 *
 * The front's ports and token reach the network process only with the profile process's answer to its challenge, on
 * the network process's own connection to the launch the profile process checked: never in the launch, which other
 * processes of this Mac can read.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace BP::NetworkFront {

// The block the answer carries: "BPF1", the TCP port and the UDP port big-endian, the username and the password
// NUL-padded to their fields. Fixed, so an answer's length alone says which blocks it carries.
constexpr size_t usernameField = 16;
constexpr size_t passwordField = 48;
constexpr size_t blockBytes = 4 + 2 + 2 + usernameField + passwordField;
// The front's DNS endpoint, answered by the relay itself.
constexpr std::string_view dnsHost = "dns.relay.invalid";
constexpr uint16_t dnsPort = 53;

struct Front {
    uint16_t tcp = 0;
    // 0: the front carries no UDP (an HTTP proxy behind the relay), and no datagram is sent.
    uint16_t udp = 0;
    std::string username;
    std::string password;
    bool operator==(const Front&) const = default;
};

// Nullopt for a TCP port 0 or a field too long for its place.
std::optional<std::array<uint8_t, blockBytes>> encode(const Front&);
// Nullopt for bytes that are not a block.
std::optional<Front> decode(std::span<const uint8_t>);

// The network process's fronts by session, set from a session's answer and forgotten with it. Any thread.
void set(uint64_t session, Front&&);
void forget(uint64_t session);
std::optional<Front> of(uint64_t session);

// SOCKS5, as the client of a UDP association: greeting with the username method, the token, and UDP ASSOCIATE naming
// 127.0.0.1:`clientPort`, the port the client's datagrams come from, in one write.
std::vector<uint8_t> associateRequest(const Front&, uint16_t clientPort);
// The front's three replies to associateRequest from the bytes so far: the bytes they took when all succeeded, 0 while
// more are needed, nullopt for a refusal or bytes that are not SOCKS5.
std::optional<size_t> associateReply(std::span<const uint8_t>);

// A datagram's SOCKS5 UDP header to `host` (an IPv4 or IPv6 literal, else a name) and `port`; empty for a name too long.
std::vector<uint8_t> udpHeader(std::string_view host, uint16_t port);
struct Datagram {
    // The source as a literal (IPv4 dotted, IPv6 as inet_ntop writes it) or the name the header carried.
    std::string host;
    uint16_t port = 0;
    size_t payloadOffset = 0;
};
// A datagram from the front: nullopt for one that is fragmented or not a whole SOCKS5 UDP datagram.
std::optional<Datagram> readDatagram(std::span<const uint8_t>);

// DNS over TCP (RFC 1035 §4.2.2): an A query (`ipv6` false) or an AAAA query for `name`, with its length prefix.
// Empty for a name that is not one.
std::vector<uint8_t> dnsQuery(std::string_view name, uint16_t id, bool ipv6);
struct Address {
    bool ipv6 = false;
    std::array<uint8_t, 16> bytes { };
};
// The addresses of the type asked in one answer message (without its length prefix): nullopt for a message that does
// not read, answers another id, or reports an error.
std::optional<std::vector<Address>> dnsAnswer(std::span<const uint8_t>, uint16_t id, bool ipv6);

} // namespace BP::NetworkFront
