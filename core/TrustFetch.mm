// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#import <Foundation/Foundation.h>
#import <Network/NSURLSession+Network.h>
#import <Network/Network.h>
#import <Security/CMSDecoder.h>
#import <Security/Security.h>

#import "MemberTrust.h"
#import "NetworkRoute.h"
#import "TrustFetch.h"
#import <bp/BPSealedABI.h>

#import <atomic>
#import <map>
#import <mutex>
#import <string>
#import <utility>

// Security's SPI, exported on macOS 27 (checked with dlsym on 27.3): an issuer added to a trust's input is a
// certificate the chain may use, never an anchor; and the AIA caIssuers addresses of a certificate.
extern "C" OSStatus SecTrustAddToInputCertificates(SecTrustRef, CFTypeRef certificates);
extern "C" CFArrayRef SecCertificateGetCAIssuers(SecCertificateRef);
extern "C" OSStatus SecTrustCopyInputCertificates(SecTrustRef, CFArrayRef*);

namespace BP::TrustFetch {

namespace {

struct Cache {
    std::mutex lock;
    // Per session: an issuer address and the certificates its answer held.
    std::map<uint64_t, std::map<std::string, NSArray *>> issuers;
};

Cache& cache()
{
    static Cache* shared = new Cache;
    return *shared;
}

NSArray *cached(uint64_t session, const std::string& address)
{
    auto& c = cache();
    std::lock_guard guard(c.lock);
    auto found = c.issuers.find(session);
    if (found == c.issuers.end())
        return nil;
    auto entry = found->second.find(address);
    return entry == found->second.end() ? nil : entry->second;
}

// An issuer any session of the process fetched: a response's certificate names no session.
NSArray *cachedByAnySession(const std::string& address)
{
    auto& c = cache();
    std::lock_guard guard(c.lock);
    for (auto& [session, issuers] : c.issuers) {
        if (auto entry = issuers.find(address); entry != issuers.end())
            return entry->second;
    }
    return nil;
}

void keep(uint64_t session, const std::string& address, NSArray *certificates)
{
    auto& c = cache();
    std::lock_guard guard(c.lock);
    auto& issuers = c.issuers[session];
    if (issuers.size() < maximumCachedPerSession)
        issuers[address] = certificates;
}

dispatch_queue_t evaluationQueue()
{
    static dispatch_queue_t queue = dispatch_queue_create("BrowserPilot trust", DISPATCH_QUEUE_SERIAL);
    return queue;
}

NSArray *certificatesIn(NSData *answer)
{
    NSMutableArray *found = [NSMutableArray array];
    if (SecCertificateRef single = SecCertificateCreateWithData(nullptr, (__bridge CFDataRef)answer)) {
        [found addObject:(__bridge_transfer id)single];
        return found;
    }
    NSString *text = [[NSString alloc] initWithData:answer encoding:NSASCIIStringEncoding];
    NSString *begin = @"-----BEGIN CERTIFICATE-----";
    NSString *end = @"-----END CERTIFICATE-----";
    for (NSRange at = [text rangeOfString:begin]; text && at.location != NSNotFound; at = [text rangeOfString:begin options:0 range:NSMakeRange(at.location + at.length, text.length - at.location - at.length)]) {
        NSUInteger from = at.location + at.length;
        NSRange stop = [text rangeOfString:end options:0 range:NSMakeRange(from, text.length - from)];
        if (stop.location == NSNotFound)
            break;
        NSData *der = [[NSData alloc] initWithBase64EncodedString:[text substringWithRange:NSMakeRange(from, stop.location - from)] options:NSDataBase64DecodingIgnoreUnknownCharacters];
        if (SecCertificateRef certificate = der ? SecCertificateCreateWithData(nullptr, (__bridge CFDataRef)der) : nullptr)
            [found addObject:(__bridge_transfer id)certificate];
    }
    if (found.count)
        return found;
    // A PKCS#7 bundle of certificates (.p7c), as some CAs publish their issuers.
    CMSDecoderRef decoder = nullptr;
    if (CMSDecoderCreate(&decoder) != errSecSuccess)
        return nil;
    CFArrayRef bundled = nullptr;
    if (CMSDecoderUpdateMessage(decoder, answer.bytes, answer.length) == errSecSuccess && CMSDecoderFinalizeMessage(decoder) == errSecSuccess)
        CMSDecoderCopyAllCerts(decoder, &bundled);
    CFRelease(decoder);
    NSArray *all = (__bridge_transfer NSArray *)bundled;
    return all.count ? all : nil;
}

// The http AIA address of `certificate`'s issuer, when it is not self-issued. trustd fetches only http, and an https
// fetch would need a trust of its own.
NSURL *issuerAddress(SecCertificateRef last)
{
    if (!last)
        return nil;
    NSData *subject = (__bridge_transfer NSData *)SecCertificateCopyNormalizedSubjectSequence(last);
    NSData *issuer = (__bridge_transfer NSData *)SecCertificateCopyNormalizedIssuerSequence(last);
    if (!issuer || [issuer isEqualToData:subject])
        return nil;
    for (NSURL *address in (__bridge NSArray *)SecCertificateGetCAIssuers(last)) {
        if ([address.scheme.lowercaseString isEqualToString:@"http"] && address.host.length)
            return address;
    }
    return nil;
}

// The issuer the evaluated chain lacks: its last certificate's.
NSURL *missingIssuer(SecTrustRef trust)
{
    NSArray *chain = (__bridge_transfer NSArray *)SecTrustCopyCertificateChain(trust);
    return issuerAddress((__bridge SecCertificateRef)chain.lastObject);
}

int32_t securityReader(void* trust, unsigned char* allowed)
{
    return SecTrustGetNetworkFetchAllowed(static_cast<SecTrustRef>(trust), allowed);
}

int32_t securitySetter(void* trust, bool allowed)
{
    return SecTrustSetNetworkFetchAllowed(static_cast<SecTrustRef>(trust), allowed);
}

std::atomic<FetchReader> reader { securityReader };
std::atomic<FetchSetter> setter { securitySetter };

} // namespace

void forget(uint64_t session)
{
    auto& c = cache();
    std::lock_guard guard(c.lock);
    c.issuers.erase(session);
}

void replaceFetchSwitch(FetchReader read, FetchSetter set)
{
    reader = read ? read : securityReader;
    setter = set ? set : securitySetter;
}

Restriction restrictFetching(void* trust)
{
    Boolean allowed = true;
    if (!trust || reader.load()(trust, &allowed) != errSecSuccess)
        return Restriction::Failed;
    if (!allowed)
        return Restriction::AlreadyOff;
    // Read back: only a trust that says its fetching is off is evaluated as one.
    if (setter.load()(trust, false) != errSecSuccess || reader.load()(trust, &allowed) != errSecSuccess || allowed)
        return Restriction::Failed;
    return Restriction::Restricted;
}

} // namespace BP::TrustFetch

// One fetch's own NSURLSession: the session's exit, no cookie, cache or credential, its traffic counted for the
// session, and the trust of an https answer (an upgrade or a redirect) evaluated without trustd's fetching too. The
// answer is read as it comes and the task cancelled the moment it says or grows past maximumAnswerBytes: any site's
// certificate may name any address, so its server decides nothing about the process's memory.
@interface BPTrustFetchDelegate : NSObject <NSURLSessionDataDelegate>
- (instancetype)initWithSession:(uint64_t)session address:(NSURL *)address done:(void (^)(NSData *))done;
@end

@implementation BPTrustFetchDelegate {
    uint64_t _session;
    NSURL *_address;
    NSMutableData *_answer;
    void (^_done)(NSData *);
}

- (instancetype)initWithSession:(uint64_t)session address:(NSURL *)address done:(void (^)(NSData *))done
{
    if ((self = [super init])) {
        _session = session;
        _address = address;
        _answer = [NSMutableData data];
        _done = [done copy];
    }
    return self;
}

- (void)refuse:(NSURLSessionTask *)task why:(NSString *)why
{
    NSLog(@"BrowserPilot: the issuer at %@ for session %llu was not fetched through the exit: %@", _address.host, static_cast<unsigned long long>(_session), why);
    _answer = nil;
    [task cancel];
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveResponse:(NSURLResponse *)response completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler
{
    NSInteger status = [response isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)response).statusCode : 0;
    if (status != 200 || response.expectedContentLength > static_cast<long long>(BP::TrustFetch::maximumAnswerBytes)) {
        NSLog(@"BrowserPilot: the issuer at %@ for session %llu was not fetched through the exit: status %ld, %lld bytes said", _address.host, static_cast<unsigned long long>(_session), static_cast<long>(status), response.expectedContentLength);
        _answer = nil;
        return completionHandler(NSURLSessionResponseCancel);
    }
    completionHandler(NSURLSessionResponseAllow);
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveData:(NSData *)data
{
    if (!_answer)
        return;
    if (_answer.length + data.length > BP::TrustFetch::maximumAnswerBytes)
        return [self refuse:dataTask why:@"the answer grew past its limit"];
    [_answer appendData:data];
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error
{
    if (error && _answer)
        NSLog(@"BrowserPilot: the issuer at %@ for session %llu was not fetched through the exit: %@", _address.host, static_cast<unsigned long long>(_session), error.localizedDescription);
    auto done = std::exchange(_done, nil);
    if (done)
        done(error || !_answer.length ? nil : _answer);
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completionHandler
{
    NSString *method = challenge.protectionSpace.authenticationMethod;
    if ([method isEqualToString:NSURLAuthenticationMethodServerTrust]) {
        if (BP::TrustFetch::restrictFetching(challenge.protectionSpace.serverTrust) == BP::TrustFetch::Restriction::Failed) {
            [self refuse:task why:@"trustd's fetching could not be turned off for the answer's trust"];
            return completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
        }
        return completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
    }
    if (challenge.protectionSpace.isProxy)
        return completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
    completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didFinishCollectingMetrics:(NSURLSessionTaskMetrics *)metrics
{
    bp_sealed_traffic_add_metrics(_session, (__bridge void*)task, (__bridge void*)metrics);
}

@end

namespace {

struct Taken {
    uint64_t session;
    SecTrustRef trust;
    NSArray *proxies;
    bool mayFetch;
    dispatch_block_t resume;
};

void finish(Taken* taken)
{
    dispatch_block_t resume = taken->resume;
    CFRelease(taken->trust);
    delete taken;
    dispatch_async(dispatch_get_main_queue(), resume);
}

// Fetches in flight per session, by address: the connections a page opens at once to one host share one fetch, and a
// session has at most maximumFetchesPerSession addresses in flight; past them a missing issuer stays missing.
std::map<uint64_t, std::map<std::string, NSMutableArray *>>& inFlight()
{
    static auto* fetches = new std::map<uint64_t, std::map<std::string, NSMutableArray *>>;
    return *fetches;
}

// On the evaluation queue; `done` is called there.
void fetch(NSURL *address, std::string key, Taken* taken, void (^done)(NSArray *))
{
    auto& fetches = inFlight()[taken->session];
    if (auto found = fetches.find(key); found != fetches.end())
        return [found->second addObject:[done copy]];
    if (fetches.size() >= BP::TrustFetch::maximumFetchesPerSession) {
        NSLog(@"BrowserPilot: the issuer at %@ for session %llu was not fetched: %zu fetches are in flight", address.host, static_cast<unsigned long long>(taken->session), fetches.size());
        return done(nil);
    }
    fetches[key] = [NSMutableArray arrayWithObject:[done copy]];
    uint64_t owner = taken->session;
    NSURLSessionConfiguration *configuration = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    configuration.proxyConfigurations = taken->proxies;
    configuration.HTTPCookieStorage = nil;
    configuration.HTTPShouldSetCookies = NO;
    configuration.URLCache = nil;
    configuration.URLCredentialStorage = nil;
    configuration.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    configuration.timeoutIntervalForRequest = BP::TrustFetch::requestTimeout;
    configuration.timeoutIntervalForResource = BP::TrustFetch::fetchTimeout;
    auto* delegate = [[BPTrustFetchDelegate alloc] initWithSession:owner address:address done:^(NSData *answer) {
        NSArray *certificates = answer ? BP::TrustFetch::certificatesIn(answer) : nil;
        dispatch_async(BP::TrustFetch::evaluationQueue(), ^{
            auto& sessionFetches = inFlight()[owner];
            NSArray *waiting = sessionFetches[key];
            sessionFetches.erase(key);
            if (sessionFetches.empty())
                inFlight().erase(owner);
            for (void (^each)(NSArray *) in waiting)
                each(certificates);
        });
    }];
    NSURLSession *session = [NSURLSession sessionWithConfiguration:configuration delegate:delegate delegateQueue:nil];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:address];
    // What a CA sees of trustd's own fetch from Safari (measured on 27.3).
    [request setValue:@"com.apple.trustd/3.0" forHTTPHeaderField:@"User-Agent"];
    [request setValue:NSUUID.UUID.UUIDString forHTTPHeaderField:@"X-Apple-Request-UUID"];
    [request setValue:@"*/*" forHTTPHeaderField:@"Accept"];
    [[session dataTaskWithRequest:request] resume];
    [session finishTasksAndInvalidate];
}

void complete(Taken* taken, unsigned depth)
{
    SecTrustEvaluateAsyncWithError(taken->trust, BP::TrustFetch::evaluationQueue(), ^(SecTrustRef, bool trusted, CFErrorRef) {
        NSURL *address = trusted || depth >= BP::TrustFetch::maximumDepth ? nil : BP::TrustFetch::missingIssuer(taken->trust);
        if (!address)
            return finish(taken);
        std::string key = address.absoluteString.UTF8String;
        void (^add)(NSArray *) = ^(NSArray *certificates) {
            dispatch_async(BP::TrustFetch::evaluationQueue(), ^{
                if (!certificates.count || SecTrustAddToInputCertificates(taken->trust, (__bridge CFArrayRef)certificates) != errSecSuccess)
                    return finish(taken);
                complete(taken, depth + 1);
            });
        };
        if (NSArray *known = BP::TrustFetch::cached(taken->session, key))
            return add(known);
        if (!taken->mayFetch || !taken->proxies.count)
            return finish(taken);
        fetch(address, key, taken, ^(NSArray *certificates) {
            if (certificates.count)
                BP::TrustFetch::keep(taken->session, key, certificates);
            add(certificates);
        });
    });
}

} // namespace

bool bp_sealed_trust_take(uint64_t session, void* trust, void* proxies, bool may_fetch, void* resume)
{
    return bp_sealed_trust_take_checked(session, trust, proxies, may_fetch, resume) > 0;
}

int bp_sealed_trust_take_checked(uint64_t session, void* trust, void* proxies, bool may_fetch, void* resume)
{
    if (!trust || bp_sealed_route_allows_own_dial(session))
        return 0;
    switch (BP::TrustFetch::restrictFetching(trust)) {
    case BP::TrustFetch::Restriction::Failed:
        NSLog(@"BrowserPilot: trustd's fetching could not be turned off for a trust of session %llu: the challenge is refused", static_cast<unsigned long long>(session));
        return -1;
    // A trust taken before has its fetching off already: the challenge is on its second pass.
    case BP::TrustFetch::Restriction::AlreadyOff:
        return 0;
    case BP::TrustFetch::Restriction::Restricted:
        break;
    }
    // Fetching is off, so WebKit's own evaluation is safe without the issuer this would have fetched.
    if (!resume)
        return 0;
    SecTrustRef serverTrust = static_cast<SecTrustRef>(trust);
    CFRetain(serverTrust);
    auto* taken = new Taken { session, serverTrust, [(__bridge NSArray *)proxies copy], may_fetch, [(__bridge dispatch_block_t)resume copy] };
    // SecTrustEvaluateAsyncWithError is called on the queue it answers on.
    dispatch_async(BP::TrustFetch::evaluationQueue(), ^{
        complete(taken, 0);
    });
    return 1;
}

void bp_sealed_trust_lock_parameters(uint64_t session, void* parameters)
{
    bool behindExit = !bp_sealed_route_allows_own_dial(session);
    bool member = bp_sealed_session_is_member(session);
    if (!parameters || (!behindExit && !member))
        return;
    nw_protocol_stack_t stack = nw_parameters_copy_default_protocol_stack((__bridge nw_parameters_t)parameters);
    nw_protocol_stack_iterate_application_protocols(stack, ^(nw_protocol_options_t options) {
        nw_protocol_definition_t tls = nw_protocol_copy_tls_definition();
        if (!nw_protocol_definition_is_equal(nw_protocol_options_copy_definition(options), tls))
            return;
        sec_protocol_options_t security = nw_tls_copy_sec_protocol_options(options);
        // The default verification, the same trust and policies, with trustd's fetching off behind an exit.
        sec_protocol_options_set_verify_block(security, ^(sec_protocol_metadata_t, sec_trust_t peer, sec_protocol_verify_complete_t verified) {
            SecTrustRef trust = sec_trust_copy_ref(peer);
            if (!trust)
                return verified(false);
            if (behindExit &&BP::TrustFetch::restrictFetching(trust) == BP::TrustFetch::Restriction::Failed) {
                NSLog(@"BrowserPilot: trustd's fetching could not be turned off for a connection of session %llu: its peer is refused", static_cast<unsigned long long>(session));
                CFRelease(trust);
                return verified(false);
            }
            SecTrustEvaluateAsyncWithError(trust, BP::TrustFetch::evaluationQueue(), ^(SecTrustRef evaluated, bool trusted, CFErrorRef) {
                // A member's session takes only a chain that ends at a system anchor.
                bool taken = member ? BP::MemberTrust::accepts(evaluated, trusted) : trusted;
                CFRelease(evaluated);
                verified(taken);
            });
        }, BP::TrustFetch::evaluationQueue());
    });
}

void bp_sealed_trust_prepare_peer(void* trust)
{
    bp_sealed_trust_restrict_peer(trust);
}

bool bp_sealed_trust_restrict_peer(void* trust)
{
    if (!trust || !BP::NetworkRoute::anyNamesExit())
        return true;
    SecTrustRef peer = static_cast<SecTrustRef>(trust);
    // Not SecTrustGetTrustResult: on macOS 27 it evaluates a trust never evaluated, fetching included (measured on 27.3).
    switch (BP::TrustFetch::restrictFetching(trust)) {
    case BP::TrustFetch::Restriction::Failed:
        NSLog(@"BrowserPilot: trustd's fetching could not be turned off for a response's trust: it is not evaluated");
        return false;
    case BP::TrustFetch::Restriction::AlreadyOff:
        return true;
    case BP::TrustFetch::Restriction::Restricted:
        break;
    }
    CFArrayRef input = nullptr;
    if (SecTrustCopyInputCertificates(peer, &input) != errSecSuccess)
        return true;
    NSArray *certificates = (__bridge_transfer NSArray *)input;
    SecCertificateRef last = (__bridge SecCertificateRef)certificates.lastObject;
    for (unsigned depth = 0; depth < BP::TrustFetch::maximumDepth; ++depth) {
        NSURL *address = BP::TrustFetch::issuerAddress(last);
        NSArray *issuers = address ? BP::TrustFetch::cachedByAnySession(address.absoluteString.UTF8String) : nil;
        if (!issuers.count || SecTrustAddToInputCertificates(peer, (__bridge CFArrayRef)issuers) != errSecSuccess)
            return true;
        last = (__bridge SecCertificateRef)issuers.firstObject;
    }
    return true;
}
