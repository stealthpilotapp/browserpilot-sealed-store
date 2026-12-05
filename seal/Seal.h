// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// The seal of a sealed profile: the only calls the layer makes into the module that holds the
// release's keys. The public build links SealStub.cpp, whose keys are empty; a release links the private module in its
// place at the engine build's link step, so changing a key generation is a relink of WebKit.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Whether every storage session is sealed whatever its client asks. The private module answers true, so a release
// has no switch to open a session with; the stub answers false, so tests and the public build can compare a sealed
// session with a plain one.
__attribute__((visibility("hidden"))) bool bp_seal_check(void);

// The profile process's answer to the network process's challenge: HMAC-SHA256 with the handshake key over
// nonce (32) || SHA-256 of the ticket (32) || the ticket's end, mach_continuous_time (8) || the network process's pid (4)
// || its nonce lane (2), integers big-endian.
__attribute__((visibility("hidden"))) void bp_seal_answer(const uint8_t nonce[32], const uint8_t ticketHash[32], uint64_t deadline, uint32_t pid, uint16_t lane, uint8_t mac[32]);

// The release seal after a proof: HMAC-SHA256 with the release key over the proof's whole compact JWS.
__attribute__((visibility("hidden"))) void bp_seal_attest(const uint8_t* jws, size_t length, uint8_t mac[32]);

// The server's ticket key named `kid`, an uncompressed P-256 point (65 bytes, X9.63): false for a key the seal does not
// hold. The private module holds the production keys under the same mask as the profile library; the stub
// holds only the test server's key, so a public build opens no profile the production server gave a ticket for.
__attribute__((visibility("hidden"))) bool bp_seal_ticket_key(const char* kid, size_t length, uint8_t point[65]);

// A test build's record of one session-nonce encryption of a sealed store: the first 8 bytes of the key's SHA-256 and
// the 12-byte nonce, one line per call in a file outside the store. The private module records
// nothing: a release has no such file and no code that writes one.
__attribute__((visibility("hidden"))) void bp_seal_trace(const uint8_t* keyPrint, const uint8_t* nonce);

// A test build's count of the plain bytes an HTTP cache body gave once its tags held, for the test that no plain body is read: the
// body's file name (`length` bytes, the hash WebKit names it with) and the bytes, one line per read in a file outside
// the store. The private module counts nothing.
__attribute__((visibility("hidden"))) void bp_seal_count(const char* name, size_t length, uint64_t bytes);

// A test build's search of this process's own readable memory for `count` byte strings, for the test that no key or plain content stays in memory: string i is
// `lengths[i]` bytes of `masked` after the strings before it, each byte XOR `mask`, and the mask comes off one byte at
// a time as it is compared, so the string itself never lies in memory because of the search. `found[i]` tells whether
// string i lies anywhere outside `masked`. False when the walk failed; the private module searches nothing and returns
// false.
__attribute__((visibility("hidden"))) bool bp_seal_scan(const uint8_t* masked, const size_t* lengths, size_t count, uint8_t mask, bool* found);

#ifdef __cplusplus
}

namespace BP {

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
// The message bp_seal_answer authenticates, in the order and widths above.
inline void sealAnswerMessage(const uint8_t nonce[32], const uint8_t ticketHash[32], uint64_t deadline, uint32_t pid, uint16_t lane, uint8_t message[78])
{
    for (size_t i = 0; i < 32; ++i) {
        message[i] = nonce[i];
        message[32 + i] = ticketHash[i];
    }
    for (size_t i = 0; i < 8; ++i)
        message[64 + i] = static_cast<uint8_t>(deadline >> (56 - 8 * i));
    for (size_t i = 0; i < 4; ++i)
        message[72 + i] = static_cast<uint8_t>(pid >> (24 - 8 * i));
    message[76] = static_cast<uint8_t>(lane >> 8);
    message[77] = static_cast<uint8_t>(lane);
}
#pragma clang diagnostic pop

}
#endif
