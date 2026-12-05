// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "NetworkLock.h"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <mutex>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace BP::NetworkLock {

namespace {

struct Requested {
    std::mutex lock;
    std::optional<Ports> ports;
    bool launchedWithout = false;
};

Requested& requested()
{
    static Requested shared;
    return shared;
}

std::atomic<bool> lockConfirmed { false };

std::optional<uint16_t> portOf(std::string_view text)
{
    unsigned value = 0;
    auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (text.empty() || error != std::errc() || end != text.data() + text.size() || text.front() == '0' || value > 65535)
        return std::nullopt;
    return static_cast<uint16_t>(value);
}

bool valid(const Ports& ports)
{
    if (ports.tcp.empty() || ports.tcp.size() > maxTCPPorts)
        return false;
    for (auto port : ports.tcp) {
        if (!port)
            return false;
    }
    return true;
}

} // namespace

std::optional<std::string> encode(const Ports& ports)
{
    if (!valid(ports))
        return std::nullopt;
    std::string value = "tcp=";
    for (size_t i = 0; i < ports.tcp.size(); ++i) {
        if (i)
            value += ',';
        value += std::to_string(ports.tcp[i]);
    }
    return value + ";udp=" + std::to_string(ports.udp);
}

std::optional<Ports> decode(std::string_view value)
{
    constexpr std::string_view tcpKey = "tcp=", udpKey = ";udp=";
    auto udpAt = value.find(udpKey);
    if (!value.starts_with(tcpKey) || udpAt == std::string_view::npos)
        return std::nullopt;
    Ports ports;
    auto list = value.substr(tcpKey.size(), udpAt - tcpKey.size());
    while (true) {
        auto comma = list.find(',');
        auto port = portOf(list.substr(0, comma));
        if (!port || ports.tcp.size() == maxTCPPorts)
            return std::nullopt;
        ports.tcp.push_back(*port);
        if (comma == std::string_view::npos)
            break;
        list.remove_prefix(comma + 1);
    }
    auto udp = value.substr(udpAt + udpKey.size());
    if (udp != "0") {
        auto port = portOf(udp);
        if (!port)
            return std::nullopt;
        ports.udp = *port;
    }
    return ports;
}

bool request(const Ports& ports)
{
    if (!encode(ports))
        return false;
    auto& r = requested();
    std::lock_guard guard(r.lock);
    if (r.launchedWithout || (r.ports && *r.ports != ports))
        return false;
    r.ports = ports;
    return true;
}

std::string launchValue()
{
    auto& r = requested();
    std::lock_guard guard(r.lock);
    if (!r.ports) {
        r.launchedWithout = true;
        return { };
    }
    return *encode(*r.ports);
}

bool confirm()
{
    if (lockConfirmed)
        return true;
    int probe = socket(AF_INET, SOCK_DGRAM, 0);
    if (probe < 0)
        return false;
    sockaddr_in address { };
    address.sin_len = sizeof address;
    address.sin_family = AF_INET;
    address.sin_port = htons(9);
    inet_pton(AF_INET, "192.0.2.1", &address.sin_addr);
    // The sandbox answers before a route is looked up: an unlocked Mac without a network fails with ENETUNREACH,
    // never with EPERM.
    bool refused = connect(probe, reinterpret_cast<sockaddr*>(&address), sizeof address) && errno == EPERM;
    close(probe);
    if (refused)
        lockConfirmed = true;
    return refused;
}

bool confirmed()
{
    return lockConfirmed;
}

} // namespace BP::NetworkLock
