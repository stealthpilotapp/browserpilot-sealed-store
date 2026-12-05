// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * Where a sealed store starts in a process: with the data key the store's two halves opened (the profile
 * process, then its network process from the handshake), or, probe only, with a test data key and session
 * number the profile process gives through the data store's configuration in a stub's build.
 */

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <wtf/Vector.h>
#include <wtf/text/WTFString.h>

namespace BP {

String hexFromBytes(std::span<const uint8_t>);
std::optional<Vector<uint8_t>> bytesFromHex(StringView);

// Starts the sealed store at `root` in this process with its data key, branch and session number on its nonce lane
// and makes bpvfs the process's default VFS; false when it did not, or the process has no lane.
bool startSealedStore(const String& root, std::span<const uint8_t> dataKey, std::span<const uint8_t> branch, uint32_t ssn, std::optional<uint16_t> lane);

// `root` when a sealed store started at it in this process; empty otherwise.
String startedStoreRoot(const String& root);

// "<data key, 64 hex digits>:<ssn>:<store root>", or empty for an unsealed session.
String sealedStoreProbe(const String& dataKeyHex, uint32_t ssn, const String& root);
// Starts the sealed store the probe names in this process on its nonce lane and returns its root; empty when the
// probe is empty or malformed, or the process has no lane: the profile process has lane 0, a network
// process the lane its handshake gave it.
String startSealedStoreProbe(const String& probe, std::optional<uint16_t> lane);

} // namespace BP
