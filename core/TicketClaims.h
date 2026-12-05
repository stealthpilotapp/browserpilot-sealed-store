// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * What every sealed process asks of a ticket's claims before it acts on them: `fmt`, the least store
 * format the server lets the profile open with, is one this core reads; `crit` names the claims the ticket must not be
 * taken without, and each is one this core knows. A ticket without `fmt` or `crit` asks neither.
 *
 * Part of the layer's core: no WebKit type.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <set>
#include <string>

namespace BP::TicketClaims {

enum class Verdict { Admitted, Refused, FormatTooNew };
// Claims (their JSON) that do not read, a `fmt` that is not a whole number, or a `crit` that is not an array of claim
// names this core knows are Refused; a `fmt` above the format this core reads is FormatTooNew.
Verdict admit(const uint8_t* claims, size_t length);
// The claim names `crit` may give: a nested field by its path ("src.st").
const std::set<std::string>& known();

} // namespace BP::TicketClaims
