// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The network process's gate of a sealed profile: a sealed storage session exists only with the server's
 * ticket for its profile and with the profile process's answer to a challenge, both checked here, and it ends at the
 * ticket's end the profile process counted. Network requests are its only for a ticket whose purpose is `open`.
 *
 * Both halves live in WebKit.framework: the network process's (TicketGate) and the profile process's (the store's
 * ticket and the responder that answers for it).
 */

#pragma once

#include <array>
#include <mach/message.h>
#include <optional>
#include <pal/SessionID.h>
#include <span>
#include <wtf/Forward.h>
#include <wtf/Noncopyable.h>
#include <wtf/text/WTFString.h>

namespace WebKit {
class NetworkConnectionToWebProcess;
class NetworkProcess;
struct NetworkSessionCreationParameters;
struct WebsiteDataStoreParameters;
}

namespace BP {

class TicketGate {
public:
    // Whether the session `parameters` make may be made. A session that is not sealed is made as before. A sealed one
    // is made only after its ticket verifies and the profile process answers the challenge for it; otherwise it is never
    // made, so no load runs and no file of its store is opened.
    static bool admit(WebKit::NetworkProcess&, const WebKit::WebsiteDataStoreParameters&);
    // Whether the session's store lets it be made: a persistent session of an engine whose seal is real only
    // on its sealed store, started in this process. A store the profile process keyed starts here with the key its
    // handshake gave, on the handshake's lane, and the key is then wiped. A refused session's entry goes.
    static bool storeAdmits(const WebKit::WebsiteDataStoreParameters&);
    // The root of the session's sealed store started in this process; empty for a session without one.
    static String sealedRoot(const WebKit::WebsiteDataStoreParameters&);
    // Whether the session's files are a sealed store's: every persistent session where the seal is real, and one the
    // profile gave a store to where it is the stub's.
    static bool storeIsSealed(const WebKit::NetworkSessionCreationParameters&);
    // A renewed ticket and its end (BPControl, kind UpdateTicket): taken once it verifies for the same profile and key and the profile
    // process answers a new challenge for it on the same lane. Anything else ends the session.
    static void update(WebKit::NetworkProcess&, PAL::SessionID, const String& ticket, uint64_t end);
    // The profile process's write right ended (BPControl, kind EndWriteRight): this process's ends
    // now, and the session with it. The right also ends with the session that holds the store, by any way it ends.
    static void endWriteRight(WebKit::NetworkProcess&, PAL::SessionID);
    // Whether a load or socket of the session may reach the network: with a live entry whose purpose is `open`, or,
    // in the stub's build, for a session that was never sealed. An ended sealed session never.
    static bool allowsNetwork(WebKit::NetworkProcess&, PAL::SessionID);
    // The same for a web process's request outside a load (a DNS prefetch, WebTransport, WebRTC sockets and names):
    // the session of its connection, and none at all in a release's engine. A session whose named exit WebKit could
    // not put on reaches nothing.
    static bool allowsNetwork(WebKit::NetworkConnectionToWebProcess&);
    // allowsNetwork for what dials by itself, past the session's NSURLSession and so past its exit (WebTransport, a DNS
    // prefetch): only for a session that names no exit, and never for a member's.
    static bool allowsOwnDial(WebKit::NetworkConnectionToWebProcess&);
    // A request no session asks for (the UI process's DNS prefetch): never in a release's engine, nor while a session
    // of the process names an exit.
    static bool allowsUnsessionedNetwork();
    // Private Click Measurement's loader, one NSURLSession for the whole process: only while every session of the
    // process may reach the network and none names an exit.
    static bool allowsPrivateClickMeasurement();
    // The session is gone: its entry and its watch with it.
    static void forget(PAL::SessionID);
    // The nonce lane the profile process gave this launch for the session; nothing for a plain session.
    static std::optional<uint16_t> lane(PAL::SessionID);

    // The session's making, from before `admit` until the session exists or is refused. The challenge's synchronous wait
    // dispatches the UI process's messages marked AllowedWhenWaitingForSyncReply, among them a web process's connection
    // request; made then, before its session, the connection would have no storage receiver and no cookie policy, and
    // the page's first LocalStorage message would be an invalid one that ends its process. Stock WebKit never waits
    // there, so its connections always follow their session; here what asks meanwhile runs once the making ends, and is
    // told whether the session was made: a refused one gives its waiters nothing.
    class Admission {
        WTF_MAKE_NONCOPYABLE(Admission);
    public:
        explicit Admission(PAL::SessionID);
        ~Admission();
        // The session exists: called once it does.
        void made() { m_made = true; }
    private:
        PAL::SessionID m_sessionID;
        bool m_made { false };
    };
    static bool isAdmitting(PAL::SessionID);
    static void afterAdmission(PAL::SessionID, Function<void(bool made)>&&);
};

// The data key, branch and session number of the store the profile process opened from its two halves:
// given only to the launch the profile process checked, after its answer.
struct StoreKey {
    std::array<uint8_t, 32> key;
    std::array<uint8_t, 16> branch;
    uint32_t ssn { 0 };
    // The bytes as the answer carries them after its MAC: key, branch, ssn big-endian.
    static constexpr size_t size = 32 + 16 + 4;
    // Nothing for bytes of another length.
    static std::optional<StoreKey> decode(std::span<const uint8_t>);
    void appendTo(Vector<uint8_t>&) const;
    void wipe();
};

// The profile process's side.
// The front block (BP_SEALED_FRONT_BLOCK_BYTES): the ports and token of the relay's SOCKS5 front, last in
// an answer, after the store's key.
constexpr size_t frontBlockSize = 72;
// The home block (BP_SEALED_HOME_BLOCK_BYTES): the private address a page behind the exit sees as its machine's,
// only after a front block.
constexpr size_t homeBlockSize = 8;
struct ChallengeAnswer {
    std::array<uint8_t, 32> mac;
    uint16_t lane { 0 };
    std::optional<StoreKey> storeKey;
    std::optional<std::array<uint8_t, frontBlockSize>> front;
    std::optional<std::array<uint8_t, homeBlockSize>> home;
};
// Answers a network process's challenge (nonce, the audit token of the network process's own connection to this
// process: the kernel's, so no message names a launch it is not); nothing when the profile process will not answer.
using ChallengeResponder = Function<std::optional<ChallengeAnswer>(std::span<const uint8_t>, const audit_token_t&)>;
void setChallengeResponder(ChallengeResponder&&);
std::optional<ChallengeAnswer> answerChallenge(std::span<const uint8_t> nonce, const audit_token_t& networkProcess);

// The ticket a data store's sessions are made with, by its general storage directory: the configuration's copy and the
// store's own name the same folder, and a network process launched again gets the latest ticket.
struct StoreTicket {
    bool sealed { false };
    String ticket;
    uint64_t end { 0 };
};
void setStoreTicket(const String& directory, StoreTicket&&);
StoreTicket storeTicket(const String& directory);

} // namespace BP
