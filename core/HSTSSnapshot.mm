// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#import <Foundation/Foundation.h>
#import <Security/Security.h>

#import "HSTSPolicy.h"
#import <bp/BPSealedABI.h>
#import "SealSession.h"

#import <algorithm>
#import <cerrno>
#import <dlfcn.h>
#import <cstring>
#import <dispatch/dispatch.h>
#import <map>
#import <memory>
#import <string>
#import <time.h>
#import <vector>

// A sealed session's HSTS: CFNetwork's store is in memory and learns within an open as Safari's does; the
// layer keeps its own record of every Strict-Transport-Security answer and writes it to HSTS.bphs, encrypted with the
// store's HSTS key, in the cookie snapshot's rhythm. At the next open the record is given back to CFNetwork's store
// (`handleSTSHeader:forURL:` with the time left), so the upgrade is CFNetwork's own, on WebKit's own path.

@interface _NSHSTSStorage : NSObject
- (instancetype)initInMemoryStore;
- (void)handleSTSHeader:(NSString *)header forURL:(NSURL *)url;
@end

typedef const struct _CFURLResponse* CFURLResponseRef;

@interface NSURLResponse (BPHSTS)
- (CFURLResponseRef)_CFURLResponse;
@end


#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-container"

namespace BP::HSTSSnapshot {

namespace {

constexpr const char* fileName = "HSTS.bphs";
constexpr int64_t quietNanoseconds = 2 * NSEC_PER_SEC;
constexpr int64_t latestNanoseconds = 15 * NSEC_PER_SEC;

struct Store {
    _NSHSTSStorage *storage;
    std::string path;
    std::shared_ptr<const Seal::StoreSession> session;
    HSTS::Policy policy;
    uint64_t generation { 0 };
    uint64_t firstUnwritten { 0 };
    bool waiting { false };
    uint64_t id { 0 };
};

std::vector<Store*>& stores()
{
    static auto* list = new std::vector<Store*>;
    return *list;
}

// The store each sealed session of this process uses, by session: an HSTS store ends with the last of them.
std::map<uint64_t, std::shared_ptr<const Seal::StoreSession>>& bindings()
{
    static auto* map = new std::map<uint64_t, std::shared_ptr<const Seal::StoreSession>>;
    return *map;
}

Store* withId(uint64_t id)
{
    for (auto* store : stores()) {
        if (store->id == id)
            return store;
    }
    return nullptr;
}

Store* find(void* storage)
{
    for (auto* store : stores()) {
        if ((__bridge void*)store->storage == storage)
            return store;
    }
    return nullptr;
}

double wallNow()
{
    return [NSDate date].timeIntervalSince1970;
}

uint64_t uptimeNow()
{
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

void seed(Store& store)
{
    for (auto& seed : store.policy.seeds(wallNow()))
        [store.storage handleSTSHeader:@(seed.header.c_str()) forURL:[NSURL URLWithString:[NSString stringWithFormat:@"https://%s/", seed.host.c_str()]]];
}

void write(Store& store)
{
    store.waiting = false;
    auto plain = HSTS::encode(store.policy, wallNow());
    if (plain.empty() || !store.session->writeSingleFile(store.path, Seal::FileKind::HSTS, Seal::ByteSpan(plain.data(), plain.size())))
        NSLog(@"Sealed HSTS: the snapshot cannot be written (%d)", errno);
}

// The cookie snapshot's rhythm: 2 s after the last change, at most 15 s after the first unwritten one; on the network
// process's main thread, where its responses arrive.
void changed(Store& store)
{
    uint64_t now = uptimeNow();
    if (!store.waiting) {
        store.waiting = true;
        store.firstUnwritten = now;
    }
    uint64_t generation = ++store.generation;
    int64_t delay = std::min<int64_t>(quietNanoseconds, static_cast<int64_t>(store.firstUnwritten + latestNanoseconds) - static_cast<int64_t>(now));
    uint64_t id = store.id;
    // By its id: a store the session's end removed meanwhile is no longer there to write.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, std::max<int64_t>(delay, 0)), dispatch_get_main_queue(), ^{
        auto* target = withId(id);
        if (target && target->waiting && (target->generation == generation || uptimeNow() >= target->firstUnwritten + latestNanoseconds))
            write(*target);
    });
}

// The connection had no certificate error: the trust CFNetwork evaluated says so, as WebCore reads it for a response's
// certificate info. A trust the app accepted over an error is not one.
bool trusted(NSURLResponse *response)
{
    if (![response respondsToSelector:@selector(_CFURLResponse)])
        return false;
    // CFNetwork's, found where it runs: the core library links no CFNetwork of its own.
    using Context = CFDictionaryRef (*)(CFURLResponseRef);
    static auto context = reinterpret_cast<Context>(dlsym(RTLD_DEFAULT, "_CFURLResponseGetSSLCertificateContext"));
    static auto peerTrust = static_cast<const CFStringRef*>(dlsym(RTLD_DEFAULT, "kCFStreamPropertySSLPeerTrust"));
    if (!context || !peerTrust)
        return false;
    CFURLResponseRef cfResponse = [response _CFURLResponse];
    CFDictionaryRef certificates = cfResponse ? context(cfResponse) : nullptr;
    auto value = certificates ? CFDictionaryGetValue(certificates, *peerTrust) : nullptr;
    if (!value || CFGetTypeID(value) != SecTrustGetTypeID())
        return false;
    // Reading the result evaluates a trust CFNetwork left unevaluated: behind an exit without trustd's fetching.
    bp_sealed_trust_prepare_peer(const_cast<void*>(value));
    SecTrustResultType result = kSecTrustResultInvalid;
    if (SecTrustGetTrustResult((SecTrustRef)value, &result) != errSecSuccess)
        return false;
    return result == kSecTrustResultProceed || result == kSecTrustResultUnspecified;
}

} // namespace

} // namespace BP::HSTSSnapshot

using namespace BP::HSTSSnapshot;

const char* bp_sealed_hsts_file_name(void)
{
    return fileName;
}

void* bp_sealed_hsts_storage(const char* path)
{
    Class type = NSClassFromString(@"_NSHSTSStorage");
    if (![type instancesRespondToSelector:@selector(initInMemoryStore)] || ![type instancesRespondToSelector:@selector(handleSTSHeader:forURL:)])
        return nullptr;
    _NSHSTSStorage *storage = [[type alloc] initInMemoryStore];
    if (!storage)
        return nullptr;
    auto session = path ? BP::Seal::StoreSession::forPath(path) : BP::Seal::StoreSession::only();
    std::string file = path ? std::string(path) : session ? session->root() + "/" + fileName : std::string();
    if (!session) {
        NSLog(@"Sealed HSTS: no sealed store holds the snapshot; this open's HSTS stays in memory");
        return (__bridge_retained void*)storage;
    }
    BP::HSTS::Policy policy;
    if ([NSFileManager.defaultManager fileExistsAtPath:@(file.c_str())]) {
        auto plain = session->readSingleFile(file, BP::Seal::FileKind::HSTS);
        auto decoded = plain ? BP::HSTS::decode(*plain) : std::nullopt;
        // Never an empty record written over one that does not read: the snapshot stays as it is for the open's check.
        if (!decoded) {
            NSLog(@"Sealed HSTS: the snapshot is unreadable; this open's HSTS stays in memory");
            return (__bridge_retained void*)storage;
        }
        policy = *decoded;
    }
    static uint64_t lastId;
    auto* store = new Store { storage, file, session, policy };
    store->id = ++lastId;
    seed(*store);
    stores().push_back(store);
    return (__bridge_retained void*)storage;
}

void bp_sealed_hsts_note_response(void* storage, void* response)
{
    auto* store = find(storage);
    NSHTTPURLResponse *answer = (__bridge NSHTTPURLResponse *)response;
    if (!store || ![answer isKindOfClass:NSHTTPURLResponse.class] || ![answer.URL.scheme.lowercaseString isEqualToString:@"https"] || !answer.URL.host.length)
        return;
    NSString *header = [answer valueForHTTPHeaderField:@"Strict-Transport-Security"];
    if (!header.length)
        return;
    if (store->policy.note(answer.URL.host.UTF8String, header.UTF8String, trusted(answer), wallNow()))
        changed(*store);
}

size_t bp_sealed_hsts_hosts(void* storage, char* buffer, size_t capacity)
{
    auto* store = find(storage);
    if (!store)
        return 0;
    size_t length = 0;
    for (auto& host : store->policy.hosts(wallNow())) {
        if (buffer && length + host.size() + 1 <= capacity) {
            std::memcpy(buffer + length, host.c_str(), host.size() + 1);
        }
        length += host.size() + 1;
    }
    return length;
}

void bp_sealed_hsts_remove(void* storage, const char* host)
{
    auto* store = find(storage);
    if (store && host && store->policy.remove(host))
        changed(*store);
}

void bp_sealed_hsts_clear_since(void* storage, double since)
{
    auto* store = find(storage);
    if (!store)
        return;
    if (!store->policy.removeModifiedSince(since).empty())
        changed(*store);
    // CFNetwork counts a record given back at this open as changed now: what the layer keeps goes back to it.
    seed(*store);
}

void bp_sealed_hsts_bind(uint64_t session, const char* root)
{
    auto store = root ? BP::Seal::StoreSession::forRoot(root) : nullptr;
    if (store)
        bindings()[session] = store;
}

// What is not written by the end is dropped on purpose: a session ends after its store's final cut (the close flushes
// the snapshot with the cookies before it), and nothing written after that cut is a file any passport names.
// CFNetwork's in-memory store is the session's NSURLSession's and goes with it; the Store's strong reference to it is
// the last the layer holds, so no later storage at the same address meets an old record.
void bp_sealed_hsts_end_session(uint64_t session)
{
    auto bound = bindings().find(session);
    if (bound == bindings().end())
        return;
    auto ending = bound->second;
    bindings().erase(bound);
    for (auto& [other, store] : bindings()) {
        if (store == ending)
            return;
    }
    std::erase_if(stores(), [&](Store* store) {
        if (store->session != ending)
            return false;
        store->policy.clear();
        delete store;
        return true;
    });
}

void bp_sealed_hsts_flush(void)
{
    for (auto* store : stores()) {
        if (store->waiting)
            write(*store);
    }
}

#pragma clang diagnostic pop
