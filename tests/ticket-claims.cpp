// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// What a sealed process asks of a ticket's claims before it acts on them. `crit` names
// claims that must be understood: each must be one this core knows (listed in TicketClaims.h, a nested field by its path), or
// the ticket is refused; `fmt` must be a whole number no larger than the format this core reads, a larger one is
// FORMAT_TOO_NEW (ENGINE_TOO_OLD_FOR_PROFILE). A ticket without either, as every ticket of the stub's tests, is taken.
//   make build/tests/ticket-claims
//   build/tests/ticket-claims <empty directory>

#include "TicketClaims.h"
#include <bp/BPSealedABI.h>

#include <cstdio>
#include <string>

namespace {

int failures = 0;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        ++failures;
}

int admit(const std::string& claims)
{
    return bp_sealed_ticket_claims_admit(reinterpret_cast<const uint8_t*>(claims.data()), claims.size());
}

} // namespace

int main()
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    check(admit(R"({"pid":"p","pur":"open"})") == BP_SEALED_TICKET_ADMITTED, "no fmt and no crit: taken, as every ticket before them");
    check(admit(R"({"fmt":1})") == BP_SEALED_TICKET_ADMITTED, "fmt 1, the format this core reads");
    check(admit(R"({"fmt":0})") == BP_SEALED_TICKET_ADMITTED, "fmt 0");
    check(admit(R"({"fmt":2})") == BP_SEALED_TICKET_FORMAT_TOO_NEW, "fmt 2 is newer than this core reads");
    check(admit(R"({"fmt":1.5})") == BP_SEALED_TICKET_REFUSED, "a fmt that is not whole is refused");
    check(admit(R"({"fmt":-1})") == BP_SEALED_TICKET_REFUSED, "a negative fmt is refused");
    check(admit(R"({"fmt":"1"})") == BP_SEALED_TICKET_REFUSED, "a fmt that is a string is refused");
    check(admit(R"({"fmt":true})") == BP_SEALED_TICKET_REFUSED, "a fmt that is a boolean is refused");
    check(admit(R"({"crit":[]})") == BP_SEALED_TICKET_ADMITTED, "an empty crit names nothing");
    check(admit(R"({"crit":["own","rts","src.st","fmt","crit"]})") == BP_SEALED_TICKET_ADMITTED, "crit of claims this core knows, a nested one by its path");
    check(admit(R"({"crit":["own","hrev2"]})") == BP_SEALED_TICKET_REFUSED, "a crit naming a claim this core does not know refuses the ticket");
    check(admit(R"({"crit":["src.kx"]})") == BP_SEALED_TICKET_REFUSED, "a nested path this core does not know too");
    check(admit(R"({"crit":"own"})") == BP_SEALED_TICKET_REFUSED, "a crit that is not an array is refused");
    check(admit(R"({"crit":[7]})") == BP_SEALED_TICKET_REFUSED, "a crit with a name that is not a string is refused");
    check(admit(R"({"crit":["zzz"],"fmt":2})") == BP_SEALED_TICKET_REFUSED, "an unknown crit refuses before the format is weighed");
    check(admit("[1]") == BP_SEALED_TICKET_REFUSED, "claims that are not an object are refused");
    check(admit("{") == BP_SEALED_TICKET_REFUSED, "claims that are not JSON are refused");
    check(bp_sealed_ticket_claims_admit(nullptr, 0) == BP_SEALED_TICKET_REFUSED, "no claims are refused");
    bool everyKnown = true;
    for (auto& name : BP::TicketClaims::known())
        everyKnown &= admit(R"({"crit":[")" + name + R"("]})") == BP_SEALED_TICKET_ADMITTED;
    check(everyKnown, "each known claim may be named critical");
    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
