// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The cookies of a sealed session: the session keeps them in memory only, and this writes them to
 * Cookies.bpjar, encrypted with the store's jar key. The snapshot is loaded before the session's first request and
 * written again 2 s after a change, at most 15 s after the first unwritten one, and when the process flushes cookies
 * on its way out.
 */

#pragma once

#include "SealCrypto.h"

#include <optional>
#include <string>

#ifdef __OBJC__
@class NSHTTPCookieStorage;
#endif

namespace BP::CookieJarSnapshot {

constexpr const char* fileName = "Cookies.bpjar";

#ifdef __OBJC__
// Loads the store's snapshot into `storage` and starts writing its changes. False when no sealed store holds `path`
// or the snapshot there is unreadable: the session must not start on an empty jar it would then write over.
bool attach(NSHTTPCookieStorage *, const std::string& path);
// Writes the snapshot now if a change is waiting.
void flush(NSHTTPCookieStorage *);
#endif
// The snapshot's plaintext of the cookies in the cookie file CFNetwork keeps for an unsealed session (`cookie.db`):
// what a sealed store's Cookies.bpjar holds for them (StoreAdopt.h). Nothing when the file does not read.
std::optional<Seal::Bytes> snapshotOfCookieFile(const std::string& path);

} // namespace BP::CookieJarSnapshot
