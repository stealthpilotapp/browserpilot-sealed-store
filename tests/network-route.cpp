// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// A session whose store names an exit reaches the network only through it. The route a NetworkSession sets
// as setProxyConfigData puts its exits on (NetworkSessionCocoa.mm) decides, for every path of the network process:
//   - loads, WebSocket and WebRTC sockets go through the session's NSURLSession or its gate: refused on a broken route,
//     where an exit was named and WebKit could not put it on (a system function missing, a configuration not made);
//   - WebTransport, DNS prefetch and WebRTC's interface probe dial by themselves, past the session's exit: they run
//     only on a direct route, as system WebKit 27 refuses WebTransport and DNS prefetch behind a proxy;
//   - Private Click Measurement's loader is one NSURLSession for the whole process: it runs only while no session names
//     an exit and every session's ticket gate lets it reach the network.
// A session without an exit keeps every path it had.
// A route through an exit needs the process locked to its relay by the kernel (NetworkLock.h). The test
// first runs unlocked, where an exit named is a broken route, then applies a sandbox like the lock's to itself.
//   make build/tests/network-route
//   build/tests/network-route <empty directory>

#include <bp/BPSealedABI.h>

extern "C" int sandbox_init_with_parameters(const char* profile, uint64_t flags, const char* const parameters[], char** errorbuf);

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
        failures++;
}

// The session's paths as the hooks ask them, with the ticket gate's answer for the session (TicketGate::allowsNetwork).
struct Paths {
    bool load;
    bool ownDial;
};

Paths paths(uint64_t session, uint64_t now, bool sealIsReal)
{
    bool gate = bp_sealed_network_gate_allows(session, now, sealIsReal);
    return { gate && bp_sealed_route_allows_session_loads(session), gate && bp_sealed_route_allows_own_dial(session) };
}

// setProxyConfigData as the hook makes it: every system function present and every configuration made, or not.
void putExits(uint64_t session, size_t named, bool functions, bool everyMade)
{
    bp_sealed_route_set(session, named, functions && everyMade);
}

void withoutExit()
{
    auto never = paths(100, 1, false);
    check(never.load && never.ownDial, "a session that never named an exit loads and dials as before");
    putExits(101, 0, true, true);
    auto none = paths(101, 1, false);
    check(none.load && none.ownDial, "a session whose store names no exit loads and dials as before");
    putExits(101, 0, false, false);
    check(paths(101, 1, false).load, "naming no exit needs no system function");
    bp_sealed_route_forget(101);
}

void throughExit()
{
    putExits(110, 1, true, true);
    auto exit = paths(110, 1, false);
    check(exit.load, "behind its exit a session's loads run, through the exit");
    check(!exit.ownDial, "behind its exit nothing dials past it: no WebTransport, DNS prefetch or interface probe");
    check(!bp_sealed_route_allows_unsessioned(1, false), "and Private Click Measurement's loader does not run");
    bp_sealed_route_forget(110);
}

void brokenExit()
{
    putExits(120, 1, false, true);
    auto missing = paths(120, 1, false);
    check(!missing.load && !missing.ownDial, "a system function missing: the named exit is not on, and the session reaches nothing");
    check(!bp_sealed_route_allows_unsessioned(1, false), "nor does the process's own loader");
    putExits(121, 2, true, false);
    check(!paths(121, 1, false).load, "a configuration WebKit could not make: the session reaches nothing");
    // The store names its exits again (setProxyConfigData from the UI process) and WebKit puts them on.
    putExits(121, 2, true, true);
    auto again = paths(121, 1, false);
    check(again.load && !again.ownDial, "named again and put on: loads through the exit, nothing past it");
    // A session already behind its exit is configured again, and this time a function is missing or a
    // configuration is not made. The exit it had may stay on its NSURLSessions, but nothing goes out on it.
    putExits(121, 1, false, true);
    check(!paths(121, 1, false).load, "an exit on, reconfigured with a system function missing: the session reaches nothing");
    putExits(121, 1, true, true);
    putExits(121, 1, true, false);
    check(!paths(121, 1, false).load, "an exit on, reconfigured with a configuration not made: the session reaches nothing");
    putExits(121, 1, true, true);
    // The UI process clears the exits: what the profile process asked for is a direct session.
    putExits(121, 0, true, true);
    check(paths(121, 1, false).ownDial, "the exits cleared: the session is direct again");
    bp_sealed_route_forget(120);
    bp_sealed_route_forget(121);
    check(paths(120, 1, false).load, "a forgotten session's route goes with it");
}

void unsessioned()
{
    // The stub's build, no session yet: as before the layer.
    check(bp_sealed_route_allows_unsessioned(1, false), "the stub's build with no session: the process's own loader runs");
    putExits(130, 0, true, true);
    check(bp_sealed_route_allows_unsessioned(1, false), "a direct session with no gate entry in the stub's build: it runs");

    // Where the seal is real every session has a ticket's gate.
    bp_sealed_route_forget(130);
    check(!bp_sealed_route_allows_unsessioned(1, true), "a real seal and no session: it does not run");
    putExits(131, 0, true, true);
    check(!bp_sealed_route_allows_unsessioned(1, true), "a real seal and a session without a ticket: it does not run");
    bp_sealed_network_gate_set(131, 1000, true);
    check(bp_sealed_route_allows_unsessioned(100, true), "a real seal and a direct session under an open ticket: it runs");
    check(!bp_sealed_route_allows_unsessioned(1000, true), "the ticket ended: it does not run");
    putExits(132, 0, true, true);
    bp_sealed_network_gate_set(132, 1000, false);
    check(!bp_sealed_route_allows_unsessioned(100, true), "another session under a ticket for maintenance: it does not run");
    bp_sealed_route_forget(132);
    bp_sealed_network_gate_close(132);
    check(bp_sealed_route_allows_unsessioned(100, true), "that session gone: it runs again");
    // A session the ticket gate knows whose route was never set: its exits are not known, so nothing runs.
    bp_sealed_network_gate_set(134, 1000, true);
    check(!bp_sealed_route_allows_unsessioned(100, true), "a session with a gate and no route: it does not run");
    check(!bp_sealed_route_allows_unsessioned(1, false), "nor in the stub's build");
    putExits(134, 0, true, true);
    check(bp_sealed_route_allows_unsessioned(100, true), "its route set direct: it runs");
    bp_sealed_route_forget(134);
    bp_sealed_network_gate_close(134);
    putExits(133, 1, true, true);
    bp_sealed_network_gate_set(133, 1000, true);
    check(!bp_sealed_route_allows_unsessioned(100, true), "another session behind an exit: it does not run");
    bp_sealed_route_forget(133);
    bp_sealed_network_gate_close(131);
    check(!bp_sealed_route_allows_unsessioned(100, true), "the session's gate closed: it does not run");
    bp_sealed_route_forget(131);
}

// The lock's value as the profile process asks for it and the network process reads it.
void lockValue()
{
    std::array<uint16_t, BP_SEALED_NETWORK_LOCK_TCP_MAX> tcp { };
    size_t count = 9;
    uint16_t udp = 9;
    check(bp_sealed_network_lock_decode("tcp=8080,9090;udp=5353", tcp.data(), &count, &udp) && count == 2 && tcp[0] == 8080 && tcp[1] == 9090 && udp == 5353, "a lock's value reads back its ports");
    check(bp_sealed_network_lock_decode("tcp=8080;udp=0", tcp.data(), &count, &udp) && count == 1 && !udp, "a lock without UDP reads back");
    for (auto bad : { "", "tcp=;udp=0", "tcp=0;udp=0", "tcp=65536;udp=0", "tcp=080;udp=0", "tcp=1,2,3,4,5;udp=0", "tcp=1;udp=", "tcp=1;udp=70000", "udp=1;tcp=1", "tcp=1 ;udp=0", "tcp=1;udp=0;x" }) {
        bool read = bp_sealed_network_lock_decode(bad, tcp.data(), &count, &udp);
        check(!read && !count && !udp && !tcp[0], std::string("a value that is not the lock's locks to no port: '") + bad + "'");
    }
    check(!bp_sealed_network_lock_decode(nullptr, tcp.data(), &count, &udp), "no value is not a lock's");

    char value[64];
    uint16_t none[] = { 0 };
    check(!bp_sealed_network_lock_request(none, 1, 0), "port 0 is no lock");
    check(!bp_sealed_network_lock_request(none, 0, 0), "a lock names one TCP port at least");
    uint16_t ports[] = { 8080, 9090 };
    check(bp_sealed_network_lock_request(ports, 2, 5353), "the profile process asks for a lock");
    check(bp_sealed_network_lock_request(ports, 2, 5353), "asking again for the same lock is the same lock");
    uint16_t other[] = { 8081 };
    check(!bp_sealed_network_lock_request(other, 1, 0), "a lock with other ports is refused");
    check(!bp_sealed_network_lock_launch_value(value, 10), "an out too short takes nothing");
    size_t length = bp_sealed_network_lock_launch_value(value, sizeof value);
    check(length && std::string(value) == "tcp=8080,9090;udp=5353", std::string("each launch carries the lock: ") + value);
}

void unlockedExit()
{
    check(!bp_sealed_network_lock_confirm(), "unsandboxed, the kernel lets the probe through: the process is not locked");
    putExits(140, 1, true, true);
    auto unlocked = paths(140, 1, false);
    check(!unlocked.load && !unlocked.ownDial, "an exit put on in a process that is not locked reaches nothing");
    putExits(141, 0, true, true);
    check(paths(141, 1, false).load, "a session without an exit needs no lock");
    bp_sealed_route_forget(140);
    bp_sealed_route_forget(141);
}

// The lock's own rules, as hooks.patch adds them to the network process's profile, over a profile that allows the rest.
void lockThisProcess()
{
    const char* profile = "(version 1)(allow default)"
                          "(deny network-outbound (remote ip) (literal \"/private/var/run/mDNSResponder\"))"
                          "(deny mach-lookup (global-name \"com.apple.dnssd.service\"))";
    char* error = nullptr;
    int applied = sandbox_init_with_parameters(profile, 0, nullptr, &error);
    check(!applied, std::string("the test's lock is applied: ") + (error ? error : "ok"));
    check(bp_sealed_network_lock_confirm(), "locked, the kernel refuses the probe: the process is locked");
    check(bp_sealed_network_lock_confirm(), "and stays locked");
}

} // namespace

int main()
{
    lockValue();
    withoutExit();
    unlockedExit();
    lockThisProcess();
    throughExit();
    brokenExit();
    unsessioned();
    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
