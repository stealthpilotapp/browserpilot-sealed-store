// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// A session's WebRTC reaches its relay's SOCKS5 front with the token its challenge answer carried
// (NetworkFront.h). The block an answer carries reads back, a block that is not one gives no front, and what the
// network process speaks with the front (a UDP association's opening and replies, datagram headers both ways, DNS
// over TCP to dns.relay.invalid) is the wire as RFC 1928, RFC 1929 and RFC 1035 lay it out.
//   make build/tests/network-front
//   build/tests/network-front <empty directory>

#include <bp/BPSealedABI.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int failures = 0;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        ++failures;
}

std::vector<uint8_t> bytes(std::initializer_list<int> list)
{
    return { list.begin(), list.end() };
}

} // namespace

int main()
{
    uint8_t block[BP_SEALED_FRONT_BLOCK_BYTES];
    check(bp_sealed_front_encode(40001, 40002, "profile", "token-of-thirty-two-characters-x", block), "a front encodes");
    check(!bp_sealed_front_encode(0, 40002, "profile", "x", block), "a front without a TCP port does not");
    check(!bp_sealed_front_encode(1, 0, "profile", std::string(49, 'x').c_str(), block), "a password longer than its field does not");
    check(bp_sealed_front_encode(40001, 40002, "profile", "token-of-thirty-two-characters-x", block), "encoded again");

    uint16_t tcp = 0, udp = 0;
    char username[BP_SEALED_FRONT_USERNAME_MAX + 1], password[BP_SEALED_FRONT_PASSWORD_MAX + 1];
    check(!bp_sealed_front_get(7, &tcp, &udp, username, password), "a session without an answer has no front");
    check(bp_sealed_front_set(7, block, sizeof block), "the answer's block sets the session's front");
    check(bp_sealed_front_get(7, &tcp, &udp, username, password) && tcp == 40001 && udp == 40002 && !std::strcmp(username, "profile") && !std::strcmp(password, "token-of-thirty-two-characters-x"), "the front reads back whole");
    check(!bp_sealed_front_get(8, &tcp, &udp, username, password), "another session has none");
    block[0] = 'X';
    check(!bp_sealed_front_set(7, block, sizeof block) && !bp_sealed_front_get(7, &tcp, &udp, username, password), "bytes that are not a block leave the session without a front");
    block[0] = 'B';
    check(!bp_sealed_front_set(7, block, sizeof block - 1), "a block of another length is none");
    check(bp_sealed_front_set(7, block, sizeof block), "set again");
    bp_sealed_front_forget(7);
    check(!bp_sealed_front_get(7, &tcp, &udp, username, password), "a forgotten session has no front");

    bp_sealed_front_set(9, block, sizeof block);
    uint8_t request[256];
    size_t length = bp_sealed_front_associate_request(9, 50123, request, sizeof request);
    auto expected = bytes({ 5, 1, 2, 1, 7 });
    for (char c : std::string("profile")) expected.push_back(c);
    expected.push_back(32);
    for (char c : std::string("token-of-thirty-two-characters-x")) expected.push_back(c);
    for (int b : { 5, 3, 0, 1, 127, 0, 0, 1, 50123 >> 8, 50123 & 255 }) expected.push_back(b);
    check(length == expected.size() && !std::memcmp(request, expected.data(), length), "the association's opening: username method, token, UDP ASSOCIATE from 127.0.0.1:50123");
    check(!bp_sealed_front_associate_request(10, 50123, request, sizeof request), "no opening for a session without a front");

    auto reply = bytes({ 5, 2, 1, 0, 5, 0, 0, 1, 127, 0, 0, 1, 0x9c, 0x42 });
    check(bp_sealed_front_associate_reply(reply.data(), reply.size()) == 14, "the three replies are taken whole");
    check(bp_sealed_front_associate_reply(reply.data(), 9) == 0, "a cut reply waits for more");
    auto refusedToken = bytes({ 5, 2, 1, 1 });
    check(bp_sealed_front_associate_reply(refusedToken.data(), refusedToken.size()) == -1, "a refused token is a refusal");
    auto refusedCommand = bytes({ 5, 2, 1, 0, 5, 7, 0, 1, 127, 0, 0, 1, 0, 0 });
    check(bp_sealed_front_associate_reply(refusedCommand.data(), refusedCommand.size()) == -1, "a front that carries no UDP refuses");
    auto noMethod = bytes({ 5, 0xff });
    check(bp_sealed_front_associate_reply(noMethod.data(), noMethod.size()) == -1, "no acceptable method is a refusal");

    uint8_t header[300];
    length = bp_sealed_front_udp_header("198.51.100.7", 3478, header, sizeof header);
    auto v4 = bytes({ 0, 0, 0, 1, 198, 51, 100, 7, 3478 >> 8, 3478 & 255 });
    check(length == v4.size() && !std::memcmp(header, v4.data(), length), "an IPv4 destination's header");
    length = bp_sealed_front_udp_header("2001:db8::1", 19302, header, sizeof header);
    check(length == 22 && header[3] == 4 && header[4] == 0x20 && header[5] == 0x01 && header[19] == 1, "an IPv6 destination's header");
    length = bp_sealed_front_udp_header("stun.example", 3478, header, sizeof header);
    check(length == 4 + 1 + 12 + 2 && header[3] == 3 && header[4] == 12, "a name's header");
    check(!bp_sealed_front_udp_header(std::string(256, 'a').c_str(), 1, header, sizeof header), "no header for a name too long");

    auto datagram = bytes({ 0, 0, 0, 1, 203, 0, 113, 9, 0x0d, 0x96, 'h', 'i' });
    char host[64];
    uint16_t port = 0;
    size_t offset = 0;
    check(bp_sealed_front_udp_read(datagram.data(), datagram.size(), host, sizeof host, &port, &offset) && !std::strcmp(host, "203.0.113.9") && port == 3478 && offset == 10, "a datagram's source and payload");
    datagram[2] = 1;
    check(!bp_sealed_front_udp_read(datagram.data(), datagram.size(), host, sizeof host, &port, &offset), "a fragment is dropped");
    check(!bp_sealed_front_udp_read(datagram.data(), 6, host, sizeof host, &port, &offset), "a cut datagram is dropped");

    uint8_t query[300];
    length = bp_sealed_front_dns_query("peer.example.", 0x1234, false, query, sizeof query);
    auto a = bytes({ 0, 30, 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, 'p', 'e', 'e', 'r', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1 });
    check(length == a.size() && !std::memcmp(query, a.data(), length), "an A query over TCP, with its length");
    check(bp_sealed_front_dns_query("peer.example", 1, true, query, sizeof query) && query[length - 3] == 28, "an AAAA query");
    check(!bp_sealed_front_dns_query("bad..name", 1, false, query, sizeof query), "no query for an empty label");

    auto answer = bytes({ 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0, 4, 'p', 'e', 'e', 'r', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1,
        0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12,
        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 20 });
    uint8_t addresses[16 * 4];
    check(bp_sealed_front_dns_answer(answer.data(), answer.size(), 0x1234, false, addresses, 4) == 1 && addresses[0] == 198 && addresses[3] == 20, "an answer's address, past a CNAME");
    check(bp_sealed_front_dns_answer(answer.data(), answer.size(), 0x4321, false, addresses, 4) == -1, "an answer to another id is none");
    answer[3] = 0x83;
    check(bp_sealed_front_dns_answer(answer.data(), answer.size(), 0x1234, false, addresses, 4) == -1, "an error answer is none");

    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
