// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// The TLS trust of a session behind its exit (TrustFetch.h). A trust of a session on a direct route
// is left as it is; behind an exit trustd's fetching is off, and an issuer the server left out is fetched through the
// session's exit (a CONNECT proxy in this test that answers the AIA request itself) with trustd's user agent, kept for
// the session, and added to the trust, which then evaluates. A known issuer is not fetched again until the session
// goes; nothing is fetched where the session may not reach the network or has no exit; a DER, PEM or PKCS#7 answer
// gives its certificates; chains waiting for one issuer at once share one fetch; an answer that says a length past the
// limit, or never ends, is cancelled and the process does not grow with it. The fixtures (tests/vectors/trust) are a root, an intermediate and a leaf whose AIA names
// http://bp-trust-fetch.invalid/int.cer, evaluated at 1 Jan 2027 against the root as the test's own anchor.
//   make build/tests/trust-fetch
//   build/tests/trust-fetch <empty directory>

#include "TrustFetch.h"
#include <bp/BPSealedABI.h>

#include <CoreFoundation/CoreFoundation.h>
#include <Network/Network.h>
#include <Security/Security.h>
#include <arpa/inet.h>
#include <atomic>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <mutex>
#include <libproc.h>
#include <netinet/in.h>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <tuple>
#include <unistd.h>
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

SecCertificateRef certificate(const std::string& name)
{
    auto bytes = readFile(name);
    CFDataRef data = CFDataCreate(nullptr, bytes.data(), bytes.size());
    SecCertificateRef made = SecCertificateCreateWithData(nullptr, data);
    CFRelease(data);
    return made;
}

// The exit: a CONNECT proxy whose tunnel to port 80 answers the request in it with the issuer's bytes; an
// absolute-form request is answered the same. Every request it saw is recorded.
struct Exit {
    int listener { -1 };
    uint16_t port { 0 };
    std::mutex lock;
    std::vector<std::string> seen;
    std::vector<uint8_t> answer;
    // A hostile issuer: its answer says no length and never ends, or says a length past the limit; `written` is what
    // reached the socket before the reader went.
    enum class Hostile { No, Endless, TooLong };
    std::atomic<Hostile> hostile { Hostile::No };
    std::atomic<size_t> written { 0 };
    std::atomic<bool> stop { false };
    std::thread thread;

    static std::string head(int socket)
    {
        std::string text;
        char c;
        while (text.find("\r\n\r\n") == std::string::npos && read(socket, &c, 1) == 1)
            text += c;
        return text;
    }

    void serve(int socket)
    {
        std::string request = head(socket);
        if (request.rfind("CONNECT ", 0) == 0) {
            record(request);
            const char* established = "HTTP/1.1 200 Connection Established\r\n\r\n";
            write(socket, established, strlen(established));
            request = head(socket);
        }
        if (request.empty())
            return;
        record(request);
        if (hostile != Hostile::No) {
            std::string head = hostile == Hostile::Endless ? "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\nConnection: close\r\n\r\n" : "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\nContent-Length: 67108864\r\n\r\n";
            write(socket, head.data(), head.size());
            std::vector<uint8_t> chunk(64 * 1024, 0x30);
            for (size_t total = 0; total < 64 * 1024 * 1024 && !stop; total += chunk.size()) {
                ssize_t sent = write(socket, chunk.data(), chunk.size());
                if (sent <= 0)
                    break;
                written += static_cast<size_t>(sent);
            }
            return;
        }
        std::string reply = "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\nConnection: close\r\nContent-Length: " + std::to_string(answer.size()) + "\r\n\r\n";
        write(socket, reply.data(), reply.size());
        write(socket, answer.data(), answer.size());
    }

    void record(const std::string& request)
    {
        std::lock_guard guard(lock);
        seen.push_back(request);
    }

    size_t count()
    {
        std::lock_guard guard(lock);
        return seen.size();
    }

    std::string all()
    {
        std::lock_guard guard(lock);
        std::string text;
        for (auto& one : seen)
            text += one;
        return text;
    }

    void start()
    {
        listener = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in address { };
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof address);
        listen(listener, 8);
        socklen_t length = sizeof address;
        getsockname(listener, reinterpret_cast<sockaddr*>(&address), &length);
        port = ntohs(address.sin_port);
        thread = std::thread([this] {
            while (!stop) {
                int client = accept(listener, nullptr, nullptr);
                if (client < 0)
                    break;
                // Each connection its own thread: a hostile answer the reader left must not hold the next request.
                std::thread([this, client] {
                    serve(client);
                    close(client);
                }).detach();
            }
        });
    }

    ~Exit()
    {
        stop = true;
        shutdown(listener, SHUT_RDWR);
        close(listener);
        if (thread.joinable())
            thread.join();
    }
};

CFArrayRef proxiesTo(uint16_t port)
{
    nw_endpoint_t endpoint = nw_endpoint_create_host("127.0.0.1", std::to_string(port).c_str());
    nw_proxy_config_t config = nw_proxy_config_create_http_connect(endpoint, nullptr);
    const void* values[] = { config };
    return CFArrayCreate(nullptr, values, 1, &kCFTypeArrayCallBacks);
}

SecTrustRef trustOf(std::vector<SecCertificateRef> input, SecCertificateRef root)
{
    CFArrayRef certificates = CFArrayCreate(nullptr, const_cast<const void**>(reinterpret_cast<void**>(input.data())), input.size(), &kCFTypeArrayCallBacks);
    SecPolicyRef policy = SecPolicyCreateSSL(true, CFSTR("trust-fetch.example"));
    SecTrustRef trust = nullptr;
    SecTrustCreateWithCertificates(certificates, policy, &trust);
    const void* anchors[] = { root };
    CFArrayRef anchorArray = CFArrayCreate(nullptr, anchors, 1, &kCFTypeArrayCallBacks);
    SecTrustSetAnchorCertificates(trust, anchorArray);
    CFDateRef date = CFDateCreate(nullptr, 820454400);
    SecTrustSetVerifyDate(trust, date);
    CFRelease(date);
    CFRelease(anchorArray);
    CFRelease(policy);
    CFRelease(certificates);
    return trust;
}

// Takes the trust as the network process's challenge does and waits for its resume on the main queue.
struct Taken {
    bool taken { false };
    bool resumed { false };
};

Taken take(uint64_t session, SecTrustRef trust, CFArrayRef proxies, bool mayFetch)
{
    __block bool resumed = false;
    void (^resume)(void) = ^{
        resumed = true;
    };
    Taken result;
    result.taken = bp_sealed_trust_take(session, trust, const_cast<void*>(static_cast<const void*>(proxies)), mayFetch, (void*)resume);
    for (int i = 0; result.taken && !resumed && i < 400; ++i)
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, false);
    result.resumed = resumed;
    return result;
}

std::string base64(const std::vector<uint8_t>& bytes)
{
    static const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string text;
    for (size_t at = 0; at < bytes.size(); at += 3) {
        uint32_t block = bytes[at] << 16 | (at + 1 < bytes.size() ? bytes[at + 1] << 8 : 0) | (at + 2 < bytes.size() ? bytes[at + 2] : 0);
        for (size_t i = 0; i < 4; ++i)
            text += i < 2 || at + i - 1 < bytes.size() ? alphabet[(block >> (18 - 6 * i)) & 63] : '=';
    }
    return text;
}

uint64_t footprint()
{
    rusage_info_v4 usage { };
    proc_pid_rusage(getpid(), RUSAGE_INFO_V4, reinterpret_cast<rusage_info_t*>(&usage));
    return usage.ri_phys_footprint;
}

bool fetchAllowed(SecTrustRef trust)
{
    Boolean allowed = false;
    SecTrustGetNetworkFetchAllowed(trust, &allowed);
    return allowed;
}

bool evaluates(SecTrustRef trust, CFIndex length)
{
    bool ok = SecTrustEvaluateWithError(trust, nullptr);
    CFArrayRef chain = SecTrustCopyCertificateChain(trust);
    CFIndex count = chain ? CFArrayGetCount(chain) : 0;
    if (chain)
        CFRelease(chain);
    return ok && count == length;
}

} // namespace

int main()
{
    SecCertificateRef root = certificate("root.der");
    SecCertificateRef intermediate = certificate("int.der");
    SecCertificateRef leaf = certificate("leaf.der");
    check(root && intermediate && leaf, "the fixtures read");

    setvbuf(stdout, nullptr, _IOLBF, 0);
    // A reader that goes mid-answer must not end the test with SIGPIPE.
    signal(SIGPIPE, SIG_IGN);
    Exit exit;
    exit.answer = readFile("int.der");
    exit.start();
    CFArrayRef proxies = proxiesTo(exit.port);

    {
        // A session never set, and one set direct: a direct route.
        SecTrustRef trust = trustOf({ leaf }, root);
        check(!take(1, trust, proxies, true).taken && fetchAllowed(trust), "a session never set is direct: its trust is not taken, trustd's fetching stays on");
        bp_sealed_route_set(2, 0, true);
        check(!take(2, trust, proxies, true).taken && fetchAllowed(trust), "a session set direct: the same");
        CFRelease(trust);
    }

    // Behind an exit (named and put on; this process is not locked, so the route is broken: dials of its own are refused
    // either way).
    bp_sealed_route_set(3, 1, true);
    check(!bp_sealed_route_allows_own_dial(3), "the session behind its exit dials nothing by itself");
    {
        SecTrustRef trust = trustOf({ leaf }, root);
        auto taken = take(3, trust, proxies, true);
        check(taken.taken && taken.resumed, "behind the exit the trust is taken and resumed on the main queue");
        check(!fetchAllowed(trust), "trustd's fetching is off for it");
        check(exit.count() == 2, "one fetch went through the exit, a CONNECT and its request: " + std::to_string(exit.count()));
        std::string seen = exit.all();
        check(seen.find("CONNECT bp-trust-fetch.invalid:80") != std::string::npos, "the CONNECT names the AIA's host and port 80");
        check(seen.find("GET /int.cer") != std::string::npos, "the request is the AIA's path");
        check(seen.find("User-Agent: com.apple.trustd/3.0") != std::string::npos, "with trustd's user agent");
        check(seen.find("X-Apple-Request-UUID: ") != std::string::npos, "and a request id as trustd sends");
        check(seen.find("Cookie") == std::string::npos, "and no cookie");
        check(evaluates(trust, 3), "the trust then evaluates to the root through the fetched issuer");
        check(!take(3, trust, proxies, true).taken, "the same trust a second time (the challenge's second pass) is not taken again");
        CFRelease(trust);
    }
    {
        SecTrustRef trust = trustOf({ leaf }, root);
        auto taken = take(3, trust, proxies, true);
        check(taken.taken && taken.resumed && exit.count() == 2, "a second trust of the session uses the kept issuer: nothing fetched");
        check(evaluates(trust, 3), "and evaluates");
        CFRelease(trust);
    }
    {
        SecTrustRef trust = trustOf({ leaf, intermediate }, root);
        bp_sealed_route_set(4, 1, true);
        auto taken = take(4, trust, proxies, true);
        check(taken.taken && taken.resumed && exit.count() == 2, "a chain the server sent whole fetches nothing");
        check(evaluates(trust, 3), "and evaluates");
        CFRelease(trust);
    }
    {
        bp_sealed_route_set(5, 1, true);
        SecTrustRef trust = trustOf({ leaf }, root);
        auto taken = take(5, trust, proxies, false);
        check(taken.taken && taken.resumed && exit.count() == 2, "a session that may not reach the network fetches nothing");
        check(!SecTrustEvaluateWithError(trust, nullptr), "and its trust, its issuer missing, does not evaluate");
        CFRelease(trust);
        CFArrayRef none = CFArrayCreate(nullptr, nullptr, 0, &kCFTypeArrayCallBacks);
        trust = trustOf({ leaf }, root);
        taken = take(5, trust, none, true);
        check(taken.taken && taken.resumed && exit.count() == 2, "a session with no exit to fetch through fetches nothing");
        CFRelease(trust);
        CFRelease(none);
    }
    {
        bp_sealed_route_forget(3);
        bp_sealed_route_set(3, 1, true);
        SecTrustRef trust = trustOf({ leaf }, root);
        auto taken = take(3, trust, proxies, true);
        check(taken.taken && exit.count() == 4, "a session gone takes its kept issuers with it: fetched again");
        CFRelease(trust);
    }
    for (auto [name, session] : { std::pair { "int.p7c", 6 }, std::pair { "PEM", 7 } }) {
        if (std::string(name) == "PEM") {
            std::string pem = "-----BEGIN CERTIFICATE-----\n" + base64(readFile("int.der")) + "\n-----END CERTIFICATE-----\n";
            exit.answer.assign(pem.begin(), pem.end());
        } else
            exit.answer = readFile(name);
        bp_sealed_route_set(session, 1, true);
        SecTrustRef trust = trustOf({ leaf }, root);
        size_t before = exit.count();
        auto taken = take(session, trust, proxies, true);
        check(taken.taken && exit.count() == before + 2 && evaluates(trust, 3), std::string("an issuer answered as ") + name + " is read");
        CFRelease(trust);
    }
    {
        // Two trusts of one session waiting for the same issuer at once (a page's connections to one host): one fetch.
        bp_sealed_route_set(8, 1, true);
        exit.answer = readFile("int.der");
        SecTrustRef first = trustOf({ leaf }, root);
        SecTrustRef second = trustOf({ leaf }, root);
        size_t before = exit.count();
        __block int resumed = 0;
        void (^resume)(void) = ^{
            ++resumed;
        };
        bool both = bp_sealed_trust_take(8, first, const_cast<void*>(static_cast<const void*>(proxies)), true, (void*)resume) && bp_sealed_trust_take(8, second, const_cast<void*>(static_cast<const void*>(proxies)), true, (void*)resume);
        for (int i = 0; resumed < 2 && i < 400; ++i)
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, false);
        check(both && resumed == 2 && exit.count() == before + 2, "two chains waiting for one issuer at once share one fetch: " + std::to_string(exit.count() - before) + " requests");
        check(evaluates(first, 3) && evaluates(second, 3), "and both evaluate");
        CFRelease(first);
        CFRelease(second);
    }
    uint64_t beforeHostile = footprint();
    for (auto [hostile, name, session] : { std::tuple { Exit::Hostile::Endless, "an answer with no length that never ends", 9 }, std::tuple { Exit::Hostile::TooLong, "an answer that says a length past the limit", 10 }, std::tuple { Exit::Hostile::Endless, "a second endless answer", 11 }, std::tuple { Exit::Hostile::Endless, "a third endless answer", 12 } }) {
        exit.hostile = hostile;
        exit.written = 0;
        bp_sealed_route_set(session, 1, true);
        SecTrustRef trust = trustOf({ leaf }, root);
        uint64_t before = footprint();
        auto taken = take(session, trust, proxies, true);
        usleep(300000);
        size_t written = exit.written;
        int64_t grown = static_cast<int64_t>(footprint()) - static_cast<int64_t>(before);
        // Measured: about 4.5 MiB at the first endless answer (CFNetwork's buffers, made once), 0.1-0.3 MiB at the next.
        check(grown < 8 * 1024 * 1024, std::string(name) + ": the process grew " + std::to_string(grown) + " bytes while it was read, under 8 MiB of the 64 MiB sent");
        check(taken.taken && taken.resumed && !SecTrustEvaluateWithError(trust, nullptr), std::string(name) + " is refused: the trust resumes without an issuer");
        check(written < 16 * 1024 * 1024, std::string(name) + ": the reader went long before the answer's end (" + std::to_string(written) + " bytes reached the socket, the limit is " + std::to_string(256 * 1024) + ")");
        CFRelease(trust);
    }
    exit.hostile = Exit::Hostile::No;
    for (int i = 0; i < 40; ++i)
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, false);
    int64_t kept = static_cast<int64_t>(footprint()) - static_cast<int64_t>(beforeHostile);
    check(kept < 12 * 1024 * 1024, "hostile answers do not add up: " + std::to_string(kept) + " bytes after four, under 12 MiB");
    {
        // The peer trust CFNetwork keeps for a response, apart from the challenge's, which WebKit evaluates when it is
        // not evaluated yet (ResourceResponse::platformCertificateInfo): measured on the built engine as the one
        // remaining trustd fetch for the profile's network process (incomplete-chain.badssl.com).
        SecTrustRef fresh = trustOf({ leaf }, root);
        SecTrustSetNetworkFetchAllowed(fresh, false);
        SecTrustResultType read = kSecTrustResultInvalid;
        check(SecTrustGetTrustResult(fresh, &read) == errSecSuccess && read != kSecTrustResultInvalid, "SecTrustGetTrustResult evaluates a trust never evaluated (macOS 27): a read is an evaluation");
        CFRelease(fresh);
        SecTrustRef peer = trustOf({ leaf }, root);
        size_t before = exit.count();
        bp_sealed_trust_prepare_peer(peer);
        check(!fetchAllowed(peer), "a response's unevaluated trust in a process with a session behind an exit: trustd's fetching is off");
        SecTrustResultType result = kSecTrustResultInvalid;
        check(SecTrustGetTrustResult(peer, &result) == errSecSuccess && (result == kSecTrustResultUnspecified || result == kSecTrustResultProceed), "WebKit's read of its result (which evaluates it) trusts it through the issuer the process fetched for a session");
        check(evaluates(peer, 3) && exit.count() == before, "with nothing fetched");
        CFRelease(peer);
        SecTrustRef evaluated = trustOf({ leaf, intermediate }, root);
        SecTrustSetNetworkFetchAllowed(evaluated, false);
        bp_sealed_trust_prepare_peer(evaluated);
        check(evaluates(evaluated, 3), "a trust whose fetching is off already is left as it is");
        CFRelease(evaluated);
        SecTrustRef unknown = trustOf({ certificate("root.der") }, root);
        bp_sealed_trust_prepare_peer(unknown);
        check(!fetchAllowed(unknown) && exit.count() == before, "a trust whose issuer the process never fetched: fetching off, nothing fetched");
        CFRelease(unknown);
    }
    {
        nw_parameters_t parameters = nw_parameters_create_secure_tcp(NW_PARAMETERS_DEFAULT_CONFIGURATION, NW_PARAMETERS_DEFAULT_CONFIGURATION);
        bp_sealed_trust_lock_parameters(3, parameters);
        bp_sealed_trust_lock_parameters(2, parameters);
        check(true, "a TLS connection's parameters take the verification without trustd's fetching (no crash; the live check is workspace's)");
    }

    {
        // A trust whose fetching is not known to be off is never handed back to be evaluated with it on. Security
        // gives no failure on a real trust, so the test's own switch stands in for it: setting fails, setting succeeds
        // and reads back on, reading fails.
        using BP::TrustFetch::replaceFetchSwitch;
        auto failingSet = +[](void*, bool) -> int32_t { return errSecParam; };
        auto ignoredSet = +[](void*, bool) -> int32_t { return errSecSuccess; };
        auto alwaysOn = +[](void*, unsigned char* allowed) -> int32_t { *allowed = true; return errSecSuccess; };
        auto failingRead = +[](void*, unsigned char*) -> int32_t { return errSecParam; };
        struct Case {
            const char* name;
            BP::TrustFetch::FetchReader read;
            BP::TrustFetch::FetchSetter set;
        };
        for (auto [name, read, set] : { Case { "setting it fails", nullptr, failingSet }, Case { "it reads back on", alwaysOn, ignoredSet }, Case { "reading it fails", failingRead, nullptr } }) {
            replaceFetchSwitch(read, set);
            SecTrustRef trust = trustOf({ leaf }, root);
            size_t before = exit.count();
            __block bool resumed = false;
            void (^resume)(void) = ^{
                resumed = true;
            };
            int taken = bp_sealed_trust_take_checked(3, trust, const_cast<void*>(static_cast<const void*>(proxies)), true, (void*)resume);
            for (int i = 0; !resumed && i < 20; ++i)
                CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, false);
            check(taken == -1 && !resumed && exit.count() == before, std::string("the challenge is refused when ") + name + ", nothing fetched or resumed");
            check(!bp_sealed_trust_restrict_peer(trust), std::string("a response's trust is not evaluated when ") + name);
            replaceFetchSwitch(nullptr, nullptr);
            check(fetchAllowed(trust), std::string("and the trust was left unevaluated as it came (") + name + ")");
            CFRelease(trust);
        }
        SecTrustRef trust = trustOf({ leaf }, root);
        check(bp_sealed_trust_restrict_peer(trust) && !fetchAllowed(trust), "with Security's own switch a response's trust is restricted and evaluated");
        check(bp_sealed_trust_take_checked(3, trust, const_cast<void*>(static_cast<const void*>(proxies)), true, nullptr) == 0, "a trust off already is WebKit's own to evaluate (the second pass)");
        check(bp_sealed_trust_take_checked(2, trust, const_cast<void*>(static_cast<const void*>(proxies)), true, nullptr) == 0, "a direct session's trust is WebKit's own");
        CFRelease(trust);
    }

    for (uint64_t session = 2; session <= 12; ++session)
        bp_sealed_route_forget(session);
    {
        SecTrustRef peer = trustOf({ leaf }, root);
        bp_sealed_trust_prepare_peer(peer);
        check(fetchAllowed(peer), "with no session behind an exit a response's trust is left as it is");
        CFRelease(peer);
    }

    CFRelease(proxies);
    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
