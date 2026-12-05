// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#import <Foundation/Foundation.h>

#import "StoreCut.h"
#import "TicketClaims.h"
#import <bp/BPSealedABI.h>

namespace BP::TicketClaims {

const std::set<std::string>& known()
{
    static const auto* names = new std::set<std::string> { "iss", "aud", "sub", "pid", "jti", "iat", "exp", "cnf", "seq", "pur", "kid", "kg", "kx", "ssn", "wg", "st", "wv", "src", "src.st", "own", "rts", "adopt", "fmt", "crit" };
    return *names;
}

Verdict admit(const uint8_t* claims, size_t length)
{
    if (!claims)
        return Verdict::Refused;
    id parsed = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:claims length:length] options:0 error:nil];
    if (![parsed isKindOfClass:NSDictionary.class])
        return Verdict::Refused;
    id critical = parsed[@"crit"];
    if (critical) {
        if (![critical isKindOfClass:NSArray.class])
            return Verdict::Refused;
        for (id name in critical) {
            if (![name isKindOfClass:NSString.class] || !known().contains(std::string([name UTF8String])))
                return Verdict::Refused;
        }
    }
    id format = parsed[@"fmt"];
    if (format) {
        // A JSON number that is a whole one: a boolean is an NSNumber too, and is not a format.
        if (![format isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)format) == CFBooleanGetTypeID())
            return Verdict::Refused;
        double value = [format doubleValue];
        if (!(value >= 0 && value <= UINT32_MAX && value == static_cast<double>(static_cast<uint32_t>(value))))
            return Verdict::Refused;
        if (static_cast<uint32_t>(value) > Seal::formatRead)
            return Verdict::FormatTooNew;
    }
    return Verdict::Admitted;
}

} // namespace BP::TicketClaims

int bp_sealed_ticket_claims_admit(const uint8_t* claims, size_t length)
{
    switch (BP::TicketClaims::admit(claims, length)) {
    case BP::TicketClaims::Verdict::Admitted:
        return BP_SEALED_TICKET_ADMITTED;
    case BP::TicketClaims::Verdict::FormatTooNew:
        return BP_SEALED_TICKET_FORMAT_TOO_NEW;
    case BP::TicketClaims::Verdict::Refused:
        break;
    }
    return BP_SEALED_TICKET_REFUSED;
}
