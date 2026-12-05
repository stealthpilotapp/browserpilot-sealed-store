// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>

#import "MemberTrust.h"
#import <bp/BPSealedABI.h>

#import <array>
#import <atomic>
#import <mutex>
#import <optional>
#import <set>

namespace BP::MemberTrust {

namespace {

using Print = std::array<uint8_t, CC_SHA256_DIGEST_LENGTH>;

Print printOf(NSData *der)
{
    Print print;
    CC_SHA256(der.bytes, static_cast<CC_LONG>(der.length), print.data());
    return print;
}

struct Anchors {
    std::set<Print> prints;
    NSArray *certificates;
};

struct State {
    std::mutex lock;
    std::set<uint64_t> members;
    std::optional<Anchors> system;
    std::optional<Anchors> replaced;
};

State& state()
{
    static State* shared = new State;
    return *shared;
}

Anchors anchorsOf(NSArray *certificates)
{
    Anchors anchors { { }, certificates ?: @[] };
    for (id certificate in anchors.certificates)
        anchors.prints.insert(printOf((__bridge_transfer NSData *)SecCertificateCopyData((__bridge SecCertificateRef)certificate)));
    return anchors;
}

Anchors systemDomain()
{
    CFArrayRef certificates = nullptr;
    OSStatus status = SecTrustSettingsCopyCertificates(kSecTrustSettingsDomainSystem, &certificates);
    Anchors anchors = anchorsOf((__bridge_transfer NSArray *)certificates);
    // An empty set refuses every member connection, which is the right failure, but it must be visible.
    if (anchors.prints.empty())
        NSLog(@"BrowserPilot: the system's trust anchors did not read (%d): every connection of a member's session is refused", static_cast<int>(status));
    return anchors;
}

// The system's set in force: a test's, or the system domain's, read once.
Anchors currentAnchors()
{
    auto& s = state();
    std::lock_guard guard(s.lock);
    if (s.replaced)
        return *s.replaced;
    if (!s.system)
        s.system = systemDomain();
    return *s.system;
}

bool securitySettings(void* certificate)
{
    for (auto domain : { kSecTrustSettingsDomainUser, kSecTrustSettingsDomainAdmin }) {
        CFArrayRef settings = nullptr;
        OSStatus status = SecTrustSettingsCopyTrustSettings(static_cast<SecCertificateRef>(certificate), domain, &settings);
        if (settings)
            CFRelease(settings);
        // Only "none there" clears a domain (none for this certificate, or none in the domain at all): any other
        // failure to read it counts as settings.
        if (status != errSecItemNotFound && status != errSecNoTrustSettings)
            return true;
    }
    return false;
}

std::atomic<SettingsReader> settingsReader { securitySettings };

// The chain evaluated again with the system's set as its only anchors: what it would be without the Mac's user and
// admin. Synchronous, on the caller's queue, never the main one.
bool trustedBySystemAlone(SecTrustRef evaluated, NSArray *chain, NSArray *anchors)
{
    CFArrayRef policies = nullptr;
    if (SecTrustCopyPolicies(evaluated, &policies) != errSecSuccess || !policies)
        return false;
    SecTrustRef copy = nullptr;
    OSStatus made = SecTrustCreateWithCertificates((__bridge CFArrayRef)chain, policies, &copy);
    CFRelease(policies);
    if (made != errSecSuccess || !copy)
        return false;
    bool trusted = false;
    CFDateRef time = CFDateCreate(nullptr, SecTrustGetVerifyTime(evaluated));
    if (SecTrustSetVerifyDate(copy, time) == errSecSuccess && SecTrustSetAnchorCertificates(copy, (__bridge CFArrayRef)anchors) == errSecSuccess
        && SecTrustSetAnchorCertificatesOnly(copy, true) == errSecSuccess && SecTrustSetNetworkFetchAllowed(copy, false) == errSecSuccess)
        trusted = SecTrustEvaluateWithError(copy, nullptr);
    CFRelease(time);
    CFRelease(copy);
    return trusted;
}

dispatch_queue_t evaluationQueue()
{
    static dispatch_queue_t queue = dispatch_queue_create("BrowserPilot member trust", DISPATCH_QUEUE_SERIAL);
    return queue;
}

// The verdict on a challenge, kept on the challenge itself: the challenge taken again from the top is the same object,
// and the verdict goes with it.
char verdictKey;

} // namespace

Role roleOf(const uint8_t* claims, size_t length)
{
    if (!claims)
        return Role::Refused;
    NSData *data = [NSData dataWithBytes:claims length:length];
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![parsed isKindOfClass:NSDictionary.class])
        return Role::Refused;
    id owner = parsed[@"own"];
    if (!owner)
        return Role::Owner;
    id subject = parsed[@"sub"];
    if (![owner isKindOfClass:NSString.class] || ![subject isKindOfClass:NSString.class] || ![owner length] || ![subject length])
        return Role::Refused;
    return [owner isEqualToString:subject] ? Role::Owner : Role::Member;
}

bool anchoredOnSystem(void* trust)
{
    if (!trust)
        return false;
    NSArray *chain = (__bridge_transfer NSArray *)SecTrustCopyCertificateChain(static_cast<SecTrustRef>(trust));
    SecCertificateRef anchor = (__bridge SecCertificateRef)chain.lastObject;
    if (!anchor)
        return false;
    return currentAnchors().prints.contains(printOf((__bridge_transfer NSData *)SecCertificateCopyData(anchor)));
}

bool accepts(void* trust, bool trusted)
{
    if (!trust || !trusted || !anchoredOnSystem(trust))
        return false;
    SecTrustRef evaluated = static_cast<SecTrustRef>(trust);
    NSArray *chain = (__bridge_transfer NSArray *)SecTrustCopyCertificateChain(evaluated);
    for (id certificate in chain) {
        if (settingsReader.load()((__bridge void*)certificate))
            return false;
    }
    return trustedBySystemAlone(evaluated, chain, currentAnchors().certificates);
}

void replaceSettingsReader(SettingsReader reader)
{
    settingsReader = reader ? reader : securitySettings;
}

void replaceSystemAnchors(const std::vector<std::vector<uint8_t>>* certificates)
{
    auto& s = state();
    std::lock_guard guard(s.lock);
    if (!certificates) {
        s.replaced.reset();
        return;
    }
    NSMutableArray *list = [NSMutableArray array];
    for (auto& der : *certificates) {
        if (SecCertificateRef made = SecCertificateCreateWithData(nullptr, (__bridge CFDataRef)[NSData dataWithBytes:der.data() length:der.size()]))
            [list addObject:(__bridge_transfer id)made];
    }
    s.replaced = anchorsOf(list);
}

} // namespace BP::MemberTrust

int bp_sealed_ticket_role(const uint8_t* claims, size_t length)
{
    switch (BP::MemberTrust::roleOf(claims, length)) {
    case BP::MemberTrust::Role::Owner:
        return BP_SEALED_TICKET_ROLE_OWNER;
    case BP::MemberTrust::Role::Member:
        return BP_SEALED_TICKET_ROLE_MEMBER;
    case BP::MemberTrust::Role::Refused:
        break;
    }
    return BP_SEALED_TICKET_ROLE_REFUSED;
}

void bp_sealed_session_member_set(uint64_t session, bool member)
{
    auto& s = BP::MemberTrust::state();
    std::lock_guard guard(s.lock);
    if (member)
        s.members.insert(session);
    else
        s.members.erase(session);
}

bool bp_sealed_session_is_member(uint64_t session)
{
    auto& s = BP::MemberTrust::state();
    std::lock_guard guard(s.lock);
    return s.members.contains(session);
}

int bp_sealed_trust_member_take(uint64_t session, void* challenge, void* trust, void* resume)
{
    if (!bp_sealed_session_is_member(session))
        return 0;
    if (!challenge || !trust || !resume)
        return -1;
    id held = (__bridge id)challenge;
    if (NSNumber *verdict = objc_getAssociatedObject(held, &BP::MemberTrust::verdictKey))
        return verdict.boolValue ? 0 : -1;
    SecTrustRef serverTrust = static_cast<SecTrustRef>(trust);
    CFRetain(serverTrust);
    dispatch_block_t resumed = [(__bridge dispatch_block_t)resume copy];
    // SecTrustEvaluateAsyncWithError is called on the queue it answers on.
    dispatch_async(BP::MemberTrust::evaluationQueue(), ^{
        SecTrustEvaluateAsyncWithError(serverTrust, BP::MemberTrust::evaluationQueue(), ^(SecTrustRef evaluated, bool trusted, CFErrorRef) {
            bool taken = BP::MemberTrust::accepts(evaluated, trusted);
            if (trusted && !taken)
                NSLog(@"BrowserPilot: a connection of the member's session %llu is refused: its trust owes something to the Mac's user or admin", static_cast<unsigned long long>(session));
            objc_setAssociatedObject(held, &BP::MemberTrust::verdictKey, @(taken), OBJC_ASSOCIATION_RETAIN);
            CFRelease(serverTrust);
            dispatch_async(dispatch_get_main_queue(), resumed);
        });
    });
    return 1;
}
