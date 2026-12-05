// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "NetworkFront.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <map>
#include <mutex>

namespace BP::NetworkFront {

namespace {

constexpr std::array<uint8_t, 4> magic { 'B', 'P', 'F', '1' };

struct Fronts {
    std::mutex lock;
    std::map<uint64_t, Front> bySession;
};

Fronts& fronts()
{
    static Fronts shared;
    return shared;
}

void putPort(std::vector<uint8_t>& out, uint16_t port)
{
    out.push_back(static_cast<uint8_t>(port >> 8));
    out.push_back(static_cast<uint8_t>(port));
}

uint16_t portAt(std::span<const uint8_t> bytes, size_t at)
{
    return static_cast<uint16_t>(bytes[at] << 8 | bytes[at + 1]);
}

std::string field(std::span<const uint8_t> bytes)
{
    auto end = std::find(bytes.begin(), bytes.end(), 0);
    return { bytes.begin(), end };
}

// A SOCKS5 address (RFC 1928 §5) at `at`: its host, port and the offset after it; nullopt while it is cut.
std::optional<Datagram> readAddress(std::span<const uint8_t> bytes, size_t at)
{
    if (bytes.size() <= at)
        return std::nullopt;
    Datagram address;
    char text[INET6_ADDRSTRLEN] = { };
    size_t length = 0;
    switch (bytes[at]) {
    case 1:
        length = 4;
        if (bytes.size() < at + 1 + length + 2)
            return std::nullopt;
        inet_ntop(AF_INET, bytes.data() + at + 1, text, sizeof text);
        address.host = text;
        break;
    case 4:
        length = 16;
        if (bytes.size() < at + 1 + length + 2)
            return std::nullopt;
        inet_ntop(AF_INET6, bytes.data() + at + 1, text, sizeof text);
        address.host = text;
        break;
    case 3:
        if (bytes.size() < at + 2)
            return std::nullopt;
        length = 1 + bytes[at + 1];
        if (bytes.size() < at + 1 + length + 2)
            return std::nullopt;
        address.host.assign(reinterpret_cast<const char*>(bytes.data() + at + 2), bytes[at + 1]);
        break;
    default:
        return std::nullopt;
    }
    address.port = portAt(bytes, at + 1 + length);
    address.payloadOffset = at + 1 + length + 2;
    return address;
}

} // namespace

std::optional<std::array<uint8_t, blockBytes>> encode(const Front& front)
{
    if (!front.tcp || front.username.size() > usernameField || front.password.size() > passwordField || front.username.find('\0') != std::string::npos || front.password.find('\0') != std::string::npos)
        return std::nullopt;
    std::array<uint8_t, blockBytes> block { };
    std::ranges::copy(magic, block.begin());
    block[4] = static_cast<uint8_t>(front.tcp >> 8);
    block[5] = static_cast<uint8_t>(front.tcp);
    block[6] = static_cast<uint8_t>(front.udp >> 8);
    block[7] = static_cast<uint8_t>(front.udp);
    std::ranges::copy(front.username, block.begin() + 8);
    std::ranges::copy(front.password, block.begin() + 8 + usernameField);
    return block;
}

std::optional<Front> decode(std::span<const uint8_t> bytes)
{
    if (bytes.size() != blockBytes || !std::equal(magic.begin(), magic.end(), bytes.begin()))
        return std::nullopt;
    Front front { portAt(bytes, 4), portAt(bytes, 6), field(bytes.subspan(8, usernameField)), field(bytes.subspan(8 + usernameField, passwordField)) };
    if (!front.tcp)
        return std::nullopt;
    return front;
}

void set(uint64_t session, Front&& front)
{
    std::lock_guard guard(fronts().lock);
    fronts().bySession[session] = std::move(front);
}

void forget(uint64_t session)
{
    std::lock_guard guard(fronts().lock);
    fronts().bySession.erase(session);
}

std::optional<Front> of(uint64_t session)
{
    std::lock_guard guard(fronts().lock);
    auto found = fronts().bySession.find(session);
    if (found == fronts().bySession.end())
        return std::nullopt;
    return found->second;
}

std::vector<uint8_t> associateRequest(const Front& front, uint16_t clientPort)
{
    std::vector<uint8_t> out { 5, 1, 2, 1, static_cast<uint8_t>(front.username.size()) };
    out.insert(out.end(), front.username.begin(), front.username.end());
    out.push_back(static_cast<uint8_t>(front.password.size()));
    out.insert(out.end(), front.password.begin(), front.password.end());
    out.insert(out.end(), { 5, 3, 0, 1, 127, 0, 0, 1 });
    putPort(out, clientPort);
    return out;
}

std::optional<size_t> associateReply(std::span<const uint8_t> bytes)
{
    if (bytes.size() < 2)
        return 0;
    if (bytes[0] != 5 || bytes[1] != 2)
        return std::nullopt;
    if (bytes.size() < 4)
        return 0;
    if (bytes[2] != 1 || bytes[3] != 0)
        return std::nullopt;
    if (bytes.size() < 7)
        return 0;
    if (bytes[4] != 5 || bytes[5] != 0 || bytes[6] != 0)
        return std::nullopt;
    auto bound = readAddress(bytes, 7);
    if (!bound)
        return bytes.size() > 7 && bytes[7] != 1 && bytes[7] != 3 && bytes[7] != 4 ? std::nullopt : std::optional<size_t>(0);
    return bound->payloadOffset;
}

std::vector<uint8_t> udpHeader(std::string_view host, uint16_t port)
{
    std::vector<uint8_t> out { 0, 0, 0 };
    std::string text(host);
    in_addr v4;
    in6_addr v6;
    if (inet_pton(AF_INET, text.c_str(), &v4) == 1) {
        out.push_back(1);
        auto bytes = reinterpret_cast<const uint8_t*>(&v4);
        out.insert(out.end(), bytes, bytes + 4);
    } else if (inet_pton(AF_INET6, text.c_str(), &v6) == 1) {
        out.push_back(4);
        auto bytes = reinterpret_cast<const uint8_t*>(&v6);
        out.insert(out.end(), bytes, bytes + 16);
    } else {
        if (host.empty() || host.size() > 255)
            return { };
        out.push_back(3);
        out.push_back(static_cast<uint8_t>(host.size()));
        out.insert(out.end(), host.begin(), host.end());
    }
    putPort(out, port);
    return out;
}

std::optional<Datagram> readDatagram(std::span<const uint8_t> bytes)
{
    if (bytes.size() < 4 || bytes[0] || bytes[1] || bytes[2])
        return std::nullopt;
    return readAddress(bytes, 3);
}

std::vector<uint8_t> dnsQuery(std::string_view name, uint16_t id, bool ipv6)
{
    if (!name.empty() && name.back() == '.')
        name.remove_suffix(1);
    if (name.empty() || name.size() > 253)
        return { };
    std::vector<uint8_t> message { static_cast<uint8_t>(id >> 8), static_cast<uint8_t>(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    size_t start = 0;
    while (start <= name.size()) {
        auto end = name.find('.', start);
        if (end == std::string_view::npos)
            end = name.size();
        auto label = name.substr(start, end - start);
        if (label.empty() || label.size() > 63)
            return { };
        message.push_back(static_cast<uint8_t>(label.size()));
        message.insert(message.end(), label.begin(), label.end());
        start = end + 1;
    }
    message.insert(message.end(), { 0, 0, static_cast<uint8_t>(ipv6 ? 28 : 1), 0, 1 });
    std::vector<uint8_t> out;
    putPort(out, static_cast<uint16_t>(message.size()));
    out.insert(out.end(), message.begin(), message.end());
    return out;
}

std::optional<std::vector<Address>> dnsAnswer(std::span<const uint8_t> message, uint16_t id, bool ipv6)
{
    if (message.size() < 12 || portAt(message, 0) != id || !(message[2] & 0x80) || (message[3] & 0x0f))
        return std::nullopt;
    size_t questions = portAt(message, 4), answers = portAt(message, 6);
    size_t at = 12;
    // A name: labels, or a pointer that ends it.
    auto skipName = [&]() -> bool {
        while (at < message.size()) {
            uint8_t length = message[at];
            if ((length & 0xc0) == 0xc0)
                return (at += 2) <= message.size();
            ++at;
            if (!length)
                return true;
            at += length;
        }
        return false;
    };
    for (size_t i = 0; i < questions; ++i) {
        if (!skipName() || (at += 4) > message.size())
            return std::nullopt;
    }
    std::vector<Address> addresses;
    uint16_t wanted = ipv6 ? 28 : 1;
    for (size_t i = 0; i < answers; ++i) {
        if (!skipName() || at + 10 > message.size())
            return std::nullopt;
        uint16_t type = portAt(message, at), length = portAt(message, at + 8);
        at += 10;
        if (at + length > message.size())
            return std::nullopt;
        if (type == wanted && length == (ipv6 ? 16 : 4)) {
            Address address { ipv6, { } };
            std::memcpy(address.bytes.data(), message.data() + at, length);
            addresses.push_back(address);
        }
        at += length;
    }
    return addresses;
}

} // namespace BP::NetworkFront
