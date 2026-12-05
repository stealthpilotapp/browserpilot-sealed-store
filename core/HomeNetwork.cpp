// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "HomeNetwork.h"

#include "NetworkRoute.h"

#include <CommonCrypto/CommonHMAC.h>
#include <arpa/inet.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <map>
#include <mutex>
#include <string>

namespace BP::HomeNetwork {

namespace {

constexpr std::array<uint8_t, 4> magic { 'B', 'P', 'H', '1' };
// Domain separation: the profile's secret may key other things.
constexpr std::string_view label = "BrowserPilot home address v1";

struct Homes {
    std::mutex lock;
    std::map<uint64_t, Address> bySession;
};

Homes& homes()
{
    static Homes shared;
    return shared;
}

bool isPrivate(const Address& address)
{
    return address[0] == 10 || (address[0] == 172 && address[1] >= 16 && address[1] <= 31) || (address[0] == 192 && address[1] == 168);
}

} // namespace

std::optional<Address> derive(std::span<const uint8_t> secret, std::string_view profileID, std::string_view exitID, std::string_view router)
{
    in_addr parsed;
    std::string literal { router };
    if (secret.empty() || inet_pton(AF_INET, literal.c_str(), &parsed) != 1)
        return std::nullopt;
    Address address;
    std::memcpy(address.data(), &parsed, 4);
    if (!isPrivate(address))
        return std::nullopt;
    std::string message { label };
    message.push_back('\0');
    message.append(profileID);
    message.push_back('\0');
    message.append(exitID);
    std::array<uint8_t, CC_SHA256_DIGEST_LENGTH> digest;
    CCHmac(kCCHmacAlgSHA256, secret.data(), secret.size(), message.data(), message.size(), digest.data());
    uint32_t value = static_cast<uint32_t>(digest[0]) << 24 | static_cast<uint32_t>(digest[1]) << 16 | static_cast<uint32_t>(digest[2]) << 8 | digest[3];
    address[3] = static_cast<uint8_t>(firstHost + value % hostCount);
    return address;
}

std::array<uint8_t, blockBytes> encode(const Address& address)
{
    std::array<uint8_t, blockBytes> block;
    std::ranges::copy(magic, block.begin());
    std::ranges::copy(address, block.begin() + 4);
    return block;
}

std::optional<Address> decode(std::span<const uint8_t> bytes)
{
    if (bytes.size() != blockBytes || !std::equal(magic.begin(), magic.end(), bytes.begin()))
        return std::nullopt;
    Address address;
    std::copy(bytes.begin() + 4, bytes.end(), address.begin());
    if (!isPrivate(address))
        return std::nullopt;
    return address;
}

void set(uint64_t session, const Address& address)
{
    std::lock_guard locker { homes().lock };
    homes().bySession[session] = address;
}

void forget(uint64_t session)
{
    std::lock_guard locker { homes().lock };
    homes().bySession.erase(session);
}

Networks networksOf(uint64_t session, Address& address)
{
    if (NetworkRoute::allowsOwnDial(session))
        return Networks::Mac;
    std::lock_guard locker { homes().lock };
    auto found = homes().bySession.find(session);
    if (found == homes().bySession.end())
        return Networks::None;
    address = found->second;
    return Networks::Home;
}

namespace {

// 0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16 and 224/3 (multicast, reserved, broadcast).
bool isLocalIPv4(const uint8_t* a)
{
    return !a[0] || a[0] == 10 || a[0] == 127 || (a[0] == 169 && a[1] == 254) || (a[0] == 172 && a[1] >= 16 && a[1] <= 31) || (a[0] == 192 && a[1] == 168) || a[0] >= 224;
}

// The IPv4 forms a resolver takes as an address (inet_aton: one to four parts, decimal, octal or hex), so "127.1",
// "2130706433" and "0x7f.1" are the addresses they name, never names. Strict: nothing else in the text.
std::optional<std::array<uint8_t, 4>> numericIPv4(const std::string& text)
{
    if (text.empty() || text.size() > 64)
        return std::nullopt;
    for (char character : text) {
        if (!std::isxdigit(static_cast<unsigned char>(character)) && character != '.' && character != 'x')
            return std::nullopt;
    }
    in_addr parsed;
    if (inet_aton(text.c_str(), &parsed) != 1)
        return std::nullopt;
    std::array<uint8_t, 4> address;
    std::memcpy(address.data(), &parsed, 4);
    return address;
}

} // namespace

bool isLocalDestination(std::string_view host)
{
    std::string text { host };
    if (text.size() > 2 && text.front() == '[' && text.back() == ']')
        text = text.substr(1, text.size() - 2);
    for (auto& character : text)
        character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    while (!text.empty() && text.back() == '.')
        text.pop_back();
    if (auto v4 = numericIPv4(text))
        return isLocalIPv4(v4->data());
    in6_addr v6;
    if (inet_pton(AF_INET6, text.c_str(), &v6) == 1) {
        const uint8_t* a = v6.s6_addr;
        static constexpr uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        if (!std::memcmp(a, mapped, 12))
            return isLocalIPv4(a + 12);
        bool zeroHead = std::all_of(a, a + 15, [](uint8_t b) { return !b; });
        return (zeroHead && a[15] <= 1) || (a[0] & 0xfe) == 0xfc || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) || a[0] == 0xff;
    }
    auto is = [&](std::string_view name) { return text == name || (text.size() > name.size() && text.compare(text.size() - name.size(), name.size(), name) == 0 && text[text.size() - name.size() - 1] == '.'); };
    return is("localhost") || is("local") || is("home.arpa");
}

} // namespace BP::HomeNetwork
