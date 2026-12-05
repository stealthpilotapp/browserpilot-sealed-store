// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * What each session of this network process carried, per hour: the bytes a profile without an exit sent and
 * received. The profile process asks for them over
 * BPControl (Control.h, kind TrafficCounts) and hands them to the app's traffic journal, which takes only what grew
 * since its last read of the same generation.
 *
 * Counts are cumulative for the life of the process and never go down. A new process is a new generation, so the
 * journal never takes one process's totals for another's.
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace BP::TrafficCounter {

constexpr size_t generationBytes = 16;
// Hours kept per session, as the filter kept them: the journal reads every few seconds, older hours it already has.
constexpr size_t hourLimit = 72;
// Sessions kept; a profile's network process has one or two, and the bound keeps a stray caller from growing the map.
constexpr size_t sessionLimit = 64;

struct Hour {
    // Hours since the Unix epoch (UTC), as the journal keys them.
    uint32_t hour { 0 };
    // What came in, what went out.
    uint64_t down { 0 };
    uint64_t up { 0 };
    bool operator==(const Hour&) const = default;
};

// The current hour since the epoch.
uint32_t currentHour();
// Adds to `session`'s `hour`. Hours hourLimit or more before the session's newest are dropped; past sessionLimit the
// session whose newest hour is oldest goes. Any thread.
void add(uint64_t session, uint64_t down, uint64_t up, uint32_t hour);
// The session's hours, oldest first; empty for a session that carried nothing. Any thread.
std::vector<Hour> hours(uint64_t session);
// This process's generation: random, made once. Any thread.
const std::array<uint8_t, generationBytes>& generation();
// Tests only: forget every session.
void reset();

} // namespace BP::TrafficCounter
