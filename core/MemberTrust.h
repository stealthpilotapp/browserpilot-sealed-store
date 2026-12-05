// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The TLS trust of a session someone other than the profile's owner opened. The ticket names the profile's owner (`own`) and the
 * account that opens it (`sub`); in a session whose opener is not the owner, a server's chain is taken only when it
 * ends at an anchor of the system's own set. A root the Mac's user or admin trusted (trust settings, a configuration
 * profile) would let that opener read the session's traffic, its HttpOnly cookies included, through an interception
 * proxy of their own. A ticket without `own` is the owner's: a session of the owner.
 *
 * The system's set is the certificates of the system trust-settings domain (SecTrustSettingsCopyCertificates,
 * kSecTrustSettingsDomainSystem), read once per process: the read-only system volume's roots, without the user's or the
 * admin's. SecTrustCopyAnchorCertificates is not it: it includes a root the admin trusted (measured on 27.3:
 * an admin-domain root was among its anchors and not among the system domain's).
 *
 * Part of the layer's core: no WebKit type, built outside the engine into libBPSealedCore.a.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace BP::MemberTrust {

enum class Role { Refused, Owner, Member };
// The role a ticket's claims (their JSON) give the session: no `own` is the owner's ticket; `own` names the owner and
// `sub` the opener, both non-empty strings, and the session is the owner's only when they are the same. Anything else
// (claims that do not read, `own` or `sub` of another type or empty) is refused.
Role roleOf(const uint8_t* claims, size_t length);

// Whether an evaluated trust (a SecTrustRef) ends at an anchor of the system's set.
bool anchoredOnSystem(void* trust);
// Whether a member's session takes an evaluated trust (`trusted`: its evaluation's verdict). Its verdict must not owe
// anything to the Mac's user or admin, so all of: it was trusted; it ends at a system anchor; no certificate of its
// chain has trust settings in the user's or the admin's domain (one there can allow an error on a chain that still
// ends at a system root: a hostname mismatch, an expired leaf); and a copy of it (the same chain, policies and time)
// evaluated with the system's set as its only anchors, trustd's fetching off, is trusted too.
bool accepts(void* trust, bool trusted);
// A test's own system set (DER certificates) in place of the system domain's; nullptr for the system domain's again.
void replaceSystemAnchors(const std::vector<std::vector<uint8_t>>* certificates);
// A test's own reading of whether a certificate (a SecCertificateRef) has trust settings in the user's or the admin's
// domain, in place of Security's: writing real ones asks the person's password. nullptr for Security's again.
using SettingsReader = bool (*)(void* certificate);
void replaceSettingsReader(SettingsReader);

} // namespace BP::MemberTrust
