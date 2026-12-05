// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The TLS trust of a session behind its exit. macOS evaluates a server's certificate chain in trustd,
 * which fetches a missing issuer by the leaf's AIA and OCSP answers over plain HTTP from the Mac's own address, outside
 * the session's exit and the process's lock (measured on the daemon's own traffic). Behind an exit
 * a trust is evaluated with trustd's fetching off (SecTrustSetNetworkFetchAllowed, which stops both: measured on 27.3
 * with a SecTrust client and with NSURLSession's server-trust challenge), and an issuer the server left out is fetched
 * here, through the session's exit, and added to the trust's input certificates. Online OCSP is not asked, as Safari
 * soft-fails it; trustd's offline revocation data (Valid) still applies.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include <cstddef>
#include <cstdint>

namespace BP::TrustFetch {

// The most issuers fetched for one chain, and the largest answer read for one.
constexpr unsigned maximumDepth = 4;
constexpr size_t maximumAnswerBytes = 256 * 1024;
// The most issuer addresses one session fetches at once (one fetch serves every chain that waits for its address), and
// how long one fetch may take: its request's idle time and its whole.
constexpr size_t maximumFetchesPerSession = 4;
constexpr double requestTimeout = 10;
constexpr double fetchTimeout = 15;
// The most issuer addresses one session keeps; past them an issuer is fetched each time it is missing.
constexpr size_t maximumCachedPerSession = 256;

// The session's fetched issuers go with it.
void forget(uint64_t session);

// What turning trustd's fetching off for a trust gave: off now, off already, or not known to be off (reading or setting
// it failed, or it reads back on). A trust that is not known to be off is never evaluated behind an exit.
enum class Restriction { Restricted, AlreadyOff, Failed };
Restriction restrictFetching(void* trust);
// A test's own reading and setting of a trust's fetching in place of Security's (nullptr for Security's again), so the
// failures no real trust gives are tried.
using FetchReader = int32_t (*)(void* trust, unsigned char* allowed);
using FetchSetter = int32_t (*)(void* trust, bool allowed);
void replaceFetchSwitch(FetchReader, FetchSetter);

} // namespace BP::TrustFetch
