// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// The layer's HSTS record (the HSTS snapshot): the header's rules, matching, removal and the snapshot's
// open content. Builds without the engine:
//   make build/tests/hsts-test
//   build/tests/hsts-test <empty directory>

#include "HSTSPolicy.h"
#include "SealSession.h"
#include <bp/BPSealedABI.h>

#include <CoreFoundation/CoreFoundation.h>
#include <cstdio>
#include <ctime>
#include <objc/message.h>
#include <objc/runtime.h>
#include <string>
#include <sys/stat.h>

using namespace BP::HSTS;

namespace {

int failures = 0;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        failures++;
}

constexpr double now = 1800000000;

// -[_NSHSTSStorage shouldPromoteHostToHTTPS:], the answer CFNetwork's own upgrade follows.
bool promotes(void* storage, const char* host)
{
    CFStringRef name = CFStringCreateWithCString(nullptr, host, kCFStringEncodingUTF8);
    bool out = reinterpret_cast<BOOL (*)(void*, SEL, CFStringRef)>(objc_msgSend)(storage, sel_registerName("shouldPromoteHostToHTTPS:"), name);
    CFRelease(name);
    return out;
}

// A snapshot written in a store comes back as CFNetwork's own upgrade at the next open; a snapshot that does not read
// is left as it is, and no store, no snapshot is written.
void snapshot(const std::string& folder)
{
    auto root = folder + "/store";
    mkdir(root.c_str(), 0700);
    auto session = BP::Seal::StoreSession::start(root, BP::Seal::Bytes(32, 7), BP::Seal::Bytes(16, 0x42), 9, 3);
    check(!!session, "a store starts on lane 3");
    if (!session)
        return;
    double wall = static_cast<double>(std::time(nullptr));
    Policy kept;
    kept.note("kept.test", "max-age=600; includeSubDomains", true, wall);
    auto plain = encode(kept, wall);
    auto file = root + "/" + bp_sealed_hsts_file_name();
    check(session->writeSingleFile(file, BP::Seal::FileKind::HSTS, BP::Seal::ByteSpan(plain.data(), plain.size())), "a snapshot is written");
    void* storage = bp_sealed_hsts_storage(nullptr);
    check(storage && promotes(storage, "kept.test") && promotes(storage, "www.kept.test") && !promotes(storage, "other.test"), "the snapshot's hosts upgrade in CFNetwork's store of the next open");
    char names[64] = { };
    size_t length = storage ? bp_sealed_hsts_hosts(storage, names, sizeof names) : 0;
    check(length == 10 && std::string(names) == "kept.test", "the record lists its hosts");
    if (storage) {
        bp_sealed_hsts_remove(storage, "kept.test");
        bp_sealed_hsts_flush();
        auto back = session->readSingleFile(file, BP::Seal::FileKind::HSTS);
        auto decoded = back ? decode(*back) : std::nullopt;
        check(decoded && decoded->hosts(wall).empty(), "a removed host leaves the snapshot when it is written");
        CFRelease(storage);
    }
    FILE* broken = std::fopen(file.c_str(), "r+b");
    if (broken) {
        std::fseek(broken, 5000, SEEK_SET);
        std::fputc(0x55, broken);
        std::fclose(broken);
    }
    struct stat before;
    stat(file.c_str(), &before);
    void* unread = bp_sealed_hsts_storage(nullptr);
    check(!!unread, "a snapshot that does not read still gives a store in memory");
    if (unread) {
        bp_sealed_hsts_remove(unread, "x.test");
        bp_sealed_hsts_flush();
        CFRelease(unread);
    }
    struct stat after;
    stat(file.c_str(), &after);
    check(before.st_ino == after.st_ino && before.st_size == after.st_size, "and the snapshot that does not read is not written over");
}

// A session's HSTS records leave the network process's memory at its end, and only its own store's: two
// sessions of two stores in one process, one ended, the other's records still there. The end is by the session alone,
// so a session whose store key was already wiped (TicketGate::storeAdmits wipes it once the store starts) still ends
// its HSTS; a store two sessions use ends with the last of them.
void sessionEnd(const std::string& folder)
{
    double wall = static_cast<double>(std::time(nullptr));
    auto storeWith = [&](const std::string& name, const char* host) -> std::pair<std::string, void*> {
        auto root = folder + "/" + name;
        mkdir(root.c_str(), 0700);
        auto session = BP::Seal::StoreSession::start(root, BP::Seal::Bytes(32, 7), BP::Seal::Bytes(16, 0x42), 9, 3);
        Policy kept;
        kept.note(host, "max-age=600", true, wall);
        auto plain = encode(kept, wall);
        auto file = root + "/" + bp_sealed_hsts_file_name();
        bool written = session && session->writeSingleFile(file, BP::Seal::FileKind::HSTS, BP::Seal::ByteSpan(plain.data(), plain.size()));
        return { root, written ? bp_sealed_hsts_storage(file.c_str()) : nullptr };
    };
    auto [rootA, storageA] = storeWith("end-a", "a.test");
    auto [rootB, storageB] = storeWith("end-b", "b.test");
    check(storageA && storageB && bp_sealed_hsts_hosts(storageA, nullptr, 0) == 7 && bp_sealed_hsts_hosts(storageB, nullptr, 0) == 7, "two stores' HSTS records are in memory");
    if (!storageA || !storageB)
        return;
    bp_sealed_hsts_bind(1, rootA.c_str());
    bp_sealed_hsts_bind(2, rootB.c_str());
    bp_sealed_hsts_bind(3, rootB.c_str());
    bp_sealed_hsts_end_session(4);
    check(bp_sealed_hsts_hosts(storageA, nullptr, 0) == 7 && bp_sealed_hsts_hosts(storageB, nullptr, 0) == 7, "ending a session never bound ends nothing");
    bp_sealed_hsts_end_session(1);
    check(!bp_sealed_hsts_hosts(storageA, nullptr, 0), "the ended session's records leave the layer");
    check(bp_sealed_hsts_hosts(storageB, nullptr, 0) == 7, "the other live session's records stay");
    bp_sealed_hsts_end_session(2);
    check(bp_sealed_hsts_hosts(storageB, nullptr, 0) == 7, "a store another bound session still uses keeps its records");
    // Session 3's key went at its store's start; its end needs only the session.
    bp_sealed_hsts_end_session(3);
    check(!bp_sealed_hsts_hosts(storageB, nullptr, 0), "the last session of a store ends its records, whatever became of its key");
    bp_sealed_hsts_note_response(storageB, nullptr);
    bp_sealed_hsts_flush();
    check(!bp_sealed_hsts_hosts(storageB, nullptr, 0), "an ended store takes no answer and writes nothing");
    CFRelease(storageA);
    CFRelease(storageB);
}

} // namespace

int main(int argc, char** argv)
{
    {
        Policy policy;
        check(policy.note("example.com", "max-age=600", true, now), "a trusted https answer with max-age is noted");
        check(policy.upgrades("example.com", now), "the host upgrades");
        check(policy.upgrades("EXAMPLE.com.", now), "case and a trailing dot do not matter");
        check(!policy.upgrades("www.example.com", now), "a subdomain does not without includeSubDomains");
        check(!policy.upgrades("example.com", now + 601), "the record ends at max-age");
        check(!policy.upgrades("notexample.com", now), "a name that only ends the same is another host");
    }
    {
        Policy policy;
        policy.note("example.com", "max-age=600; includeSubDomains", true, now);
        check(policy.upgrades("a.b.example.com", now), "includeSubDomains covers every subdomain");
        policy.note("www.example.com", "max-age=0", true, now);
        check(policy.upgrades("www.example.com", now), "a subdomain's max-age=0 leaves its parent's includeSubDomains");
        policy.note("example.com", "max-age=0", true, now);
        check(!policy.upgrades("example.com", now) && policy.hosts(now).empty(), "max-age=0 removes the record");
    }
    {
        Policy policy;
        check(!policy.note("example.com", "max-age=600", false, now), "an answer with a certificate error is not noted");
        check(!policy.note("127.0.0.1", "max-age=600", true, now), "an IPv4 address is not noted");
        check(!policy.note("::1", "max-age=600", true, now), "an IPv6 address is not noted");
        check(!policy.note("[::1]", "max-age=600", true, now), "a bracketed IPv6 address is not noted");
        check(!policy.note("example.com", "includeSubDomains", true, now), "without max-age the header is ignored");
        check(!policy.note("example.com", "max-age=600; max-age=700", true, now), "a directive twice ignores the header");
        check(!policy.note("example.com", "max-age=abc", true, now), "a max-age that is not digits ignores the header");
        check(!policy.note("example.com", "max-age=-1", true, now), "a negative max-age ignores the header");
        check(!policy.note("example.com", "includeSubDomains=1; max-age=60", true, now), "includeSubDomains with a value ignores the header");
        check(policy.hosts(now).empty(), "nothing was noted");
        check(policy.note("example.com", "MAX-AGE=\"600\"; IncludeSubdomains; preload; foo=bar", true, now), "names are case-free, a quoted value counts, unknown directives are ignored");
        check(policy.upgrades("x.example.com", now), "and includeSubDomains in any case is taken");
    }
    {
        Policy policy;
        policy.note("example.com", "max-age=600, max-age=0", true, now);
        check(policy.upgrades("example.com", now), "only the first of two headers joined by a comma counts");
        policy.note("example.org", "max-age=99999999999999999999999", true, now);
        check(policy.upgrades("example.org", now + 1e9), "a max-age too large for the clock is held at its largest");
    }
    {
        Policy policy;
        policy.note("a.test", "max-age=600", true, now);
        policy.note("b.test", "max-age=600; includeSubDomains", true, now + 100);
        policy.note("c.test", "max-age=10", true, now);
        auto hosts = policy.hosts(now + 50);
        check(hosts.size() == 2 && hosts[0] == "a.test" && hosts[1] == "b.test", "hosts lists the live records in order");
        auto removed = policy.removeModifiedSince(now + 50);
        check(removed.size() == 1 && removed[0] == "b.test" && !policy.upgrades("b.test", now + 101), "removeModifiedSince removes the ones changed since");
        policy.remove("a.test");
        check(!policy.upgrades("a.test", now), "remove takes the host away");

        Policy kept;
        kept.note("one.test", "max-age=600; includeSubDomains", true, now);
        kept.note("two.test", "max-age=60", true, now);
        kept.note("gone.test", "max-age=5", true, now);
        auto plain = encode(kept, now + 10);
        auto back = decode(plain);
        check(back.has_value(), "the snapshot's content decodes");
        if (back) {
            check(back->hosts(now + 10) == std::vector<std::string> { "one.test", "two.test" }, "an ended record does not go into the snapshot");
            check(back->upgrades("x.one.test", now + 10) && !back->upgrades("two.test", now + 61), "expiry and includeSubDomains come back");
            auto seeds = back->seeds(now + 30);
            check(seeds.size() == 2 && seeds[0].header == "max-age=570; includeSubDomains" && seeds[1].header == "max-age=30", "the seeds for CFNetwork's store carry the time left");
        }
        check(!decode(Bytes { 1, 2, 3 }), "bytes that are no snapshot do not decode");
    }
    if (argc == 2) {
        snapshot(argv[1]);
        sessionEnd(argv[1]);
    }
    std::printf("%s: %d failures\n", failures ? "FAIL" : "ok", failures);
    return failures ? 1 : 0;
}
