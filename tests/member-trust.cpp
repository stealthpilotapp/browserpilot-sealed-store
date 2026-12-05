// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// The role a ticket's claims give a session (MemberTrust.h), and the TLS trust of a member's session. A
// ticket without `own` is the owner's, as for any ticket of the owner; `own` and `sub` decide it otherwise, and claims that do
// not read are refused. The system's anchors are the system trust-settings domain's: each of its certificates is a
// system anchor, and no certificate the Mac's user or admin trusted that the system does not hold is one. A member's
// challenge is evaluated, then taken again with its verdict: a chain that ends at a root the system does not hold (the
// fixtures' root, given as the trust's own anchor as a user's trusted root is) is cancelled, one that ends at a system
// anchor goes on, an untrusted one is cancelled; the owner's challenge is never taken. A verdict that owes anything to
// the Mac's user or admin is refused even at a system anchor: a certificate of the chain with user or admin trust
// settings (an allowance for a hostname mismatch, an expired leaf), and a chain that is not trusted with the system's
// set as its only anchors. Writing real trust settings asks the person's password, so those rows put their own
// reading of the settings in place (MemberTrust::replaceSettingsReader) and give the verdict such settings would give.
//   make build/tests/member-trust
//   build/tests/member-trust <empty directory>

#include "MemberTrust.h"
#include <bp/BPSealedABI.h>

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

int failures = 0;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        ++failures;
}

const std::string vectors = std::string(__FILE__).substr(0, std::string(__FILE__).rfind('/')) + "/vectors/trust/";

std::vector<uint8_t> readFile(const std::string& name)
{
    std::ifstream in(vectors + name, std::ios::binary);
    return { std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>() };
}

SecCertificateRef certificate(const std::vector<uint8_t>& bytes)
{
    CFDataRef data = CFDataCreate(nullptr, bytes.data(), bytes.size());
    SecCertificateRef made = SecCertificateCreateWithData(nullptr, data);
    CFRelease(data);
    return made;
}

int role(const std::string& claims)
{
    return bp_sealed_ticket_role(reinterpret_cast<const uint8_t*>(claims.data()), claims.size());
}

// 1 Jan 2027 and 1 Jan 2029, inside and past the fixtures' leaf.
constexpr double inside = 820454400;
constexpr double expired = 883612800;

// The fixtures' chain for `host` at `time`, with `anchor` as its own anchor (none: Security's).
SecTrustRef chainTrust(SecCertificateRef leaf, SecCertificateRef intermediate, SecCertificateRef anchor, CFStringRef host = CFSTR("trust-fetch.example"), double time = inside)
{
    const void* input[] = { leaf, intermediate };
    CFArrayRef certificates = CFArrayCreate(nullptr, input, 2, &kCFTypeArrayCallBacks);
    SecPolicyRef policy = SecPolicyCreateSSL(true, host);
    SecTrustRef trust = nullptr;
    SecTrustCreateWithCertificates(certificates, policy, &trust);
    if (anchor) {
        const void* anchors[] = { anchor };
        CFArrayRef anchorArray = CFArrayCreate(nullptr, anchors, 1, &kCFTypeArrayCallBacks);
        SecTrustSetAnchorCertificates(trust, anchorArray);
        CFRelease(anchorArray);
    }
    CFDateRef date = CFDateCreate(nullptr, time);
    SecTrustSetVerifyDate(trust, date);
    SecTrustSetNetworkFetchAllowed(trust, false);
    CFRelease(date);
    CFRelease(policy);
    CFRelease(certificates);
    return trust;
}

// A self-signed certificate evaluated as its own anchor: the evaluated chain ends at it, whatever the verdict.
// `accepted` gets whether a member's session takes it (MemberTrust::accepts, with Security's own reading of settings).
bool selfAnchoredOnSystem(SecCertificateRef root, bool* accepted = nullptr, bool* trustedItself = nullptr)
{
    const void* input[] = { root };
    CFArrayRef certificates = CFArrayCreate(nullptr, input, 1, &kCFTypeArrayCallBacks);
    SecPolicyRef policy = SecPolicyCreateBasicX509();
    SecTrustRef trust = nullptr;
    SecTrustCreateWithCertificates(certificates, policy, &trust);
    SecTrustSetAnchorCertificates(trust, certificates);
    SecTrustSetNetworkFetchAllowed(trust, false);
    bool trusted = SecTrustEvaluateWithError(trust, nullptr);
    bool system = BP::MemberTrust::anchoredOnSystem(trust);
    if (accepted)
        *accepted = BP::MemberTrust::accepts(trust, trusted);
    if (trustedItself)
        *trustedItself = trusted;
    CFRelease(trust);
    CFRelease(policy);
    CFRelease(certificates);
    return system;
}

std::vector<SecCertificateRef> domain(SecTrustSettingsDomain which)
{
    CFArrayRef found = nullptr;
    SecTrustSettingsCopyCertificates(which, &found);
    std::vector<SecCertificateRef> list;
    for (CFIndex i = 0; found && i < CFArrayGetCount(found); ++i) {
        auto each = static_cast<SecCertificateRef>(const_cast<void*>(CFArrayGetValueAtIndex(found, i)));
        CFRetain(each);
        list.push_back(each);
    }
    if (found)
        CFRelease(found);
    return list;
}

bool sameCertificate(SecCertificateRef a, SecCertificateRef b)
{
    CFDataRef x = SecCertificateCopyData(a), y = SecCertificateCopyData(b);
    bool same = CFEqual(x, y);
    CFRelease(x);
    CFRelease(y);
    return same;
}

// The challenge as the network process's hook takes it: 1 taken and resumed on the main queue, then taken again; the
// second answer is the verdict (0 go on, -1 cancel).
struct Taken {
    int first { 0 };
    bool resumed { false };
    int again { 0 };
};

Taken take(uint64_t session, CFTypeRef challenge, SecTrustRef trust)
{
    __block bool resumed = false;
    void (^resume)(void) = ^{
        resumed = true;
    };
    Taken result;
    result.first = bp_sealed_trust_member_take(session, const_cast<void*>(challenge), trust, (void*)resume);
    for (int i = 0; result.first > 0 && !resumed && i < 400; ++i)
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, false);
    result.resumed = resumed;
    result.again = result.first > 0 ? bp_sealed_trust_member_take(session, const_cast<void*>(challenge), trust, (void*)resume) : result.first;
    return result;
}

// Settings the test puts in place: the leaf's, or none.
SecCertificateRef leafWithSettings = nullptr;
bool leafHasSettings(void* certificate)
{
    return leafWithSettings && CFEqual(certificate, leafWithSettings);
}
bool noSettings(void*)
{
    return false;
}

CFTypeRef newChallenge()
{
    static const uint8_t byte = 0;
    return CFDataCreate(nullptr, &byte, 1);
}

} // namespace

int main()
{
    setvbuf(stdout, nullptr, _IOLBF, 0);

    check(role(R"({"sub":"a","pid":"p"})") == BP_SEALED_TICKET_ROLE_OWNER, "no own: the owner's ticket, as for any ticket of the owner");
    check(role(R"({"pid":"p"})") == BP_SEALED_TICKET_ROLE_OWNER, "no own and no sub: the owner's");
    check(role(R"({"own":"a","sub":"a"})") == BP_SEALED_TICKET_ROLE_OWNER, "own equal to sub: the owner's");
    check(role(R"({"own":"a","sub":"b"})") == BP_SEALED_TICKET_ROLE_MEMBER, "own other than sub: a member's");
    check(role(R"({"own":"A","sub":"a"})") == BP_SEALED_TICKET_ROLE_MEMBER, "own and sub are compared exactly");
    check(role(R"({"own":"a"})") == BP_SEALED_TICKET_ROLE_REFUSED, "own without sub is refused");
    check(role(R"({"own":"","sub":"a"})") == BP_SEALED_TICKET_ROLE_REFUSED, "an empty own is refused");
    check(role(R"({"own":"a","sub":""})") == BP_SEALED_TICKET_ROLE_REFUSED, "an empty sub beside own is refused");
    check(role(R"({"own":null,"sub":"a"})") == BP_SEALED_TICKET_ROLE_REFUSED, "a null own is refused");
    check(role(R"({"own":7,"sub":"a"})") == BP_SEALED_TICKET_ROLE_REFUSED, "an own that is not a string is refused");
    check(role(R"({"own":"a","sub":7})") == BP_SEALED_TICKET_ROLE_REFUSED, "a sub that is not a string beside own is refused");
    check(role(R"(["own"])") == BP_SEALED_TICKET_ROLE_REFUSED, "claims that are not an object are refused");
    check(role("{own") == BP_SEALED_TICKET_ROLE_REFUSED, "claims that are not JSON are refused");
    check(bp_sealed_ticket_role(nullptr, 0) == BP_SEALED_TICKET_ROLE_REFUSED, "no claims are refused");

    check(!bp_sealed_session_is_member(5), "a session never set is the owner's");
    bp_sealed_session_member_set(5, true);
    check(bp_sealed_session_is_member(5), "a member's session is one");
    bp_sealed_session_member_set(5, false);
    check(!bp_sealed_session_is_member(5), "a session set again as the owner's is not");

    auto system = domain(kSecTrustSettingsDomainSystem);
    check(!system.empty(), "the system trust-settings domain reads");
    std::vector<SecCertificateRef> userOrAdmin;
    for (auto which : { kSecTrustSettingsDomainUser, kSecTrustSettingsDomainAdmin }) {
        for (auto trusted : domain(which))
            userOrAdmin.push_back(trusted);
    }
    auto hasSettings = [&](SecCertificateRef certificate) {
        for (auto trusted : userOrAdmin) {
            if (sameCertificate(certificate, trusted))
                return true;
        }
        return false;
    };
    bool everySystem = true, everyAccepted = true;
    for (auto root : system) {
        bool accepted = false, trustedItself = false;
        everySystem &= selfAnchoredOnSystem(root, &accepted, &trustedItself);
        // A root the system itself does not trust (an expired one an older macOS still lists) is no member's to take.
        if (!hasSettings(root) && trustedItself)
            everyAccepted &= accepted;
    }
    check(everySystem, "every certificate of the system domain is a system anchor");
    check(everyAccepted, "a member takes every system root with no user or admin settings: Security reads none for it, and the system's set alone trusts it");
    int others = 0;
    bool noOther = true, noneAccepted = true;
    for (auto trusted : userOrAdmin) {
        bool alsoSystem = false;
        for (auto root : system)
            alsoSystem |= sameCertificate(trusted, root);
        if (!alsoSystem) {
            ++others;
            bool accepted = true;
            noOther &= !selfAnchoredOnSystem(trusted, &accepted);
            noneAccepted &= !accepted;
        }
    }
    check(noOther && noneAccepted, "no certificate only the user or the admin trusted is a system anchor or taken (" + std::to_string(others) + " on this Mac)");
    for (auto trusted : userOrAdmin)
        CFRelease(trusted);

    auto rootBytes = readFile("root.der");
    SecCertificateRef root = certificate(rootBytes);
    SecCertificateRef intermediate = certificate(readFile("int.der"));
    SecCertificateRef leaf = certificate(readFile("leaf.der"));
    check(root && intermediate && leaf, "the fixtures read");
    {
        SecTrustRef trust = chainTrust(leaf, intermediate, root);
        check(SecTrustEvaluateWithError(trust, nullptr), "the fixtures' chain is trusted with their root as its anchor");
        check(!BP::MemberTrust::anchoredOnSystem(trust), "it ends at a root the system does not hold");
        std::vector<std::vector<uint8_t>> replaced { rootBytes };
        BP::MemberTrust::replaceSystemAnchors(&replaced);
        check(BP::MemberTrust::anchoredOnSystem(trust), "with the root as the system's own it ends at a system anchor");
        BP::MemberTrust::replaceSystemAnchors(nullptr);
        CFRelease(trust);
    }

    {
        // The fixtures' root stands for a system root from here: a chain at it is system-rooted.
        std::vector<std::vector<uint8_t>> replaced { rootBytes };
        BP::MemberTrust::replaceSystemAnchors(&replaced);
        SecTrustRef good = chainTrust(leaf, intermediate, root);
        bool goodTrusted = SecTrustEvaluateWithError(good, nullptr);
        BP::MemberTrust::replaceSettingsReader(noSettings);
        check(goodTrusted && BP::MemberTrust::accepts(good, true), "a system-rooted chain with no settings is taken");
        check(!BP::MemberTrust::accepts(good, false), "an untrusted verdict is never taken");
        leafWithSettings = leaf;
        BP::MemberTrust::replaceSettingsReader(leafHasSettings);
        check(!BP::MemberTrust::accepts(good, true), "a system-rooted chain whose leaf has user or admin trust settings is refused");
        // What a user's allowance for a hostname mismatch gives: the default verdict trusted, for another host.
        SecTrustRef mismatch = chainTrust(leaf, intermediate, root, CFSTR("bank.example"));
        check(!SecTrustEvaluateWithError(mismatch, nullptr), "the fixtures' leaf is not for bank.example");
        check(!BP::MemberTrust::accepts(mismatch, true), "a mismatched host trusted by a leaf's allowance is refused by its settings");
        BP::MemberTrust::replaceSettingsReader(noSettings);
        check(!BP::MemberTrust::accepts(mismatch, true), "and refused by the system's set alone, with no settings read");
        SecTrustRef old = chainTrust(leaf, intermediate, root, CFSTR("trust-fetch.example"), expired);
        check(!BP::MemberTrust::accepts(old, true), "an expired leaf trusted by an allowance is refused by the system's set alone");
        BP::MemberTrust::replaceSettingsReader(nullptr);
        leafWithSettings = nullptr;
        BP::MemberTrust::replaceSystemAnchors(nullptr);
        CFRelease(good);
        CFRelease(mismatch);
        CFRelease(old);
    }

    {
        SecTrustRef trust = chainTrust(leaf, intermediate, root);
        CFTypeRef challenge = newChallenge();
        check(bp_sealed_trust_member_take(6, const_cast<void*>(challenge), trust, nullptr) == 0, "the owner's challenge is never taken");
        CFRelease(challenge);
        CFRelease(trust);
    }
    bp_sealed_session_member_set(6, true);
    {
        SecTrustRef trust = chainTrust(leaf, intermediate, root);
        CFTypeRef challenge = newChallenge();
        auto taken = take(6, challenge, trust);
        check(taken.first == 1 && taken.resumed && taken.again == -1, "a member's chain at a root the user trusted: taken, resumed, then cancelled");
        check(bp_sealed_trust_member_take(6, const_cast<void*>(challenge), trust, nullptr) == -1, "the verdict stays with its challenge");
        CFRelease(challenge);
        CFRelease(trust);
    }
    {
        std::vector<std::vector<uint8_t>> replaced { rootBytes };
        BP::MemberTrust::replaceSystemAnchors(&replaced);
        SecTrustRef trust = chainTrust(leaf, intermediate, root);
        CFTypeRef challenge = newChallenge();
        auto taken = take(6, challenge, trust);
        check(taken.first == 1 && taken.resumed && taken.again == 0, "a member's chain at a system anchor: taken, resumed, then goes on");
        BP::MemberTrust::replaceSystemAnchors(nullptr);
        CFRelease(challenge);
        CFRelease(trust);
    }
    {
        SecTrustRef trust = chainTrust(leaf, intermediate, nullptr);
        CFTypeRef challenge = newChallenge();
        auto taken = take(6, challenge, trust);
        check(taken.first == 1 && taken.resumed && taken.again == -1, "a member's untrusted chain is cancelled");
        CFRelease(challenge);
        CFRelease(trust);
    }
    {
        CFTypeRef challenge = newChallenge();
        check(bp_sealed_trust_member_take(6, const_cast<void*>(challenge), nullptr, nullptr) == -1, "a member's challenge with no trust is cancelled");
        CFRelease(challenge);
    }
    bp_sealed_session_member_set(6, false);

    for (auto each : system)
        CFRelease(each);
    CFRelease(root);
    CFRelease(intermediate);
    CFRelease(leaf);
    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
