// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// The home network a page behind an exit sees (HomeNetwork.h). The address is the profile's own:
// the same secret behind the same exit gives the same address, another profile or another exit another one, always
// in the router's /24 and the hosts home routers lease; the block the answer carries reads back, and one that is not
// a block, or names an address that is not private, gives none. A direct session is shown this Mac's networks, one
// behind an exit its home address alone, and one behind an exit without a home address no network at all.
//   make build/tests/home-network
//   build/tests/home-network <empty directory>

#include <bp/BPSealedABI.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

int failures = 0;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        ++failures;
}

using Block = std::array<uint8_t, BP_SEALED_HOME_BLOCK_BYTES>;

bool block(const std::string& secret, const char* exit, const char* router, Block& out, const char* profile = "profile-1")
{
    return bp_sealed_home_block(reinterpret_cast<const uint8_t*>(secret.data()), secret.size(), profile, exit, router, out.data());
}

std::string address(const Block& block)
{
    return std::to_string(block[4]) + "." + std::to_string(block[5]) + "." + std::to_string(block[6]) + "." + std::to_string(block[7]);
}

} // namespace

int main()
{
    const std::string one(32, '\x11'), two(32, '\x22');
    Block first, again, other, otherExit;
    check(block(one, "proxy-a", "192.168.178.1", first), "a home address is made for a private router");
    check(!std::memcmp(first.data(), "BPH1", 4), "its block starts with BPH1");
    check(block(one, "proxy-a", "192.168.178.1", again) && first == again, "the same profile behind the same exit gets the same address: " + address(first));
    check(block(two, "proxy-a", "192.168.178.1", other) && address(other) != address(first), "another profile gets another address: " + address(other));
    check(block(one, "proxy-b", "192.168.178.1", otherExit) && address(otherExit) != address(first), "the same profile behind another exit gets another address: " + address(otherExit));
    Block copy;
    check(block(one, "proxy-a", "192.168.178.1", copy, "profile-2") && address(copy) != address(first), "a copy of the profile, with its secret and another id, gets another address: " + address(copy));
    check(first[4] == 192 && first[5] == 168 && first[6] == 178, "the address is in the router's /24");
    check(first[7] >= 100 && first[7] <= 199, "its host is in the range home routers lease");
    bool inRange = true;
    for (int i = 0; i < 400; ++i) {
        Block each;
        inRange &= block(std::to_string(i), "proxy-a", "10.0.0.1", each) && each[4] == 10 && each[5] == 0 && each[6] == 0 && each[7] >= 100 && each[7] <= 199;
    }
    check(inRange, "every profile's host stays in the leased range");
    Block refused;
    check(!block(one, "proxy-a", "203.0.113.1", refused), "a router that is not private gives no address");
    check(!block(one, "proxy-a", "fe80::1", refused), "an IPv6 router gives no address");
    check(!block("", "proxy-a", "192.168.1.1", refused), "an empty secret gives no address");

    uint8_t home[4];
    uint8_t prefix = 0;
    check(bp_sealed_home_network(1, home, &prefix) == -1, "a direct session is shown this Mac's networks");
    bp_sealed_route_set(2, 1, true);
    check(bp_sealed_home_network(2, home, &prefix) == 0, "behind an exit without a home address, no network");
    check(bp_sealed_home_set(2, first.data(), first.size()), "the home block is taken");
    check(bp_sealed_home_network(2, home, &prefix) == 1 && !std::memcmp(home, first.data() + 4, 4) && prefix == 24, "behind an exit, its home address alone, a /24");
    check(bp_sealed_home_network(1, home, &prefix) == -1, "another session keeps this Mac's networks");
    Block wrong = first;
    wrong[0] = 'X';
    check(!bp_sealed_home_set(2, wrong.data(), wrong.size()) && bp_sealed_home_network(2, home, &prefix) == 0, "bytes that are not a block take the home address away");
    Block open = first;
    open[4] = 203, open[5] = 0, open[6] = 113;
    check(!bp_sealed_home_set(3, open.data(), open.size()), "a block naming a public address is refused");
    check(!bp_sealed_home_set(3, first.data(), first.size() - 1), "a block of another length is refused");
    bp_sealed_home_set(2, first.data(), first.size());
    bp_sealed_home_forget(2);
    check(bp_sealed_home_network(2, home, &prefix) == 0, "a forgotten home address leaves no network");
    bp_sealed_route_forget(2);
    for (const char* local : { "10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.1.1", "169.254.169.254", "127.0.0.1", "0.0.0.0", "::1", "::", "[::1]", "::ffff:192.168.0.1", "fd12:3456::1", "fc00::1", "fe80::1", "localhost", "a.localhost", "printer.local", "Router.LOCAL.", "nas.home.arpa",
        "224.0.0.251", "239.255.255.250", "255.255.255.255", "ff02::1", "::ffff:224.0.0.251", "2130706433", "0x7f.1", "0177.0.0.1", "127.1", "10.1",
        "0x7f000001", "127.0.0.1.", "LOCALHOST.", "foo.local.", "local", "home.arpa" })
        check(bp_sealed_is_local_destination(local), std::string("local: ") + local);
    for (const char* far : { "198.51.100.10", "172.32.0.1", "192.169.0.1", "8.8.8.8", "2001:db8::1", "::ffff:8.8.8.8", "stun.example.com", "example.localhost.com", "100.64.0.1", "198.18.0.1", "notlocal", "foolocal",
        "3232235777x", "1.2.3.4.5", "0x7f.1.example" })
        check(!bp_sealed_is_local_destination(far), std::string("not local: ") + far);
    std::printf("%s\n", failures ? "FAILED" : "PASSED");
    return failures ? 1 : 0;
}
