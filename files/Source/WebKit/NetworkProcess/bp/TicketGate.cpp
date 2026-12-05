// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "config.h"
#include "TicketGate.h"

#include "NetworkConnectionToWebProcess.h"
#include "NetworkProcess.h"
#include "NetworkControl.h"
#include "NetworkSession.h"
#include "Shared/bp/SealedSessionFields.h"
#include "Shared/bp/SealedStoreProbe.h"
#include "WebsiteDataStoreParameters.h"
#include <CommonCrypto/CommonDigest.h>
#include <Security/Security.h>
#include <WebCore/SealedFileSystem.h>
#include <bp/BPSealedABI.h>
#include <bp/Seal.h>
#include <limits>
#include <mach/mach_time.h>
#include <unistd.h>
#include <wtf/Function.h>
#include <wtf/HashMap.h>
#include <wtf/FileSystem.h>
#include <wtf/HashSet.h>
#include <wtf/JSONValues.h>
#include <wtf/NeverDestroyed.h>
#include <wtf/RunLoop.h>
#include <wtf/Scope.h>
#include <wtf/Vector.h>
#include <wtf/text/Base64.h>
#include <wtf/text/CString.h>

WTF_ALLOW_UNSAFE_BUFFER_USAGE_BEGIN

namespace BP {

namespace {

// The server's longest ticket, as the profile library takes it.
constexpr double longestTicket = 3600;
constexpr Seconds answerWait = 5_s;
// A timer does not run while the Mac sleeps; the end is looked at again at least this often, and before every load.
constexpr double longestWatch = 30;

double secondsOf(uint64_t ticks)
{
    static const mach_timebase_info_data_t base = [] {
        mach_timebase_info_data_t value;
        mach_timebase_info(&value);
        return value;
    }();
    return static_cast<double>(ticks) * base.numer / base.denom / 1e9;
}

struct Claims {
    String profile;
    String key;
    bool network { false };
    // The write generation of the session; 0 in a ticket that names none.
    uint32_t writeGeneration { 0 };
    // The ticket names an owner (`own`) other than its opener (`sub`): a session of someone other than the owner.
    bool member { false };
};

struct Entry {
    String ticket;
    Claims claims;
    uint64_t end { 0 };
    uint16_t lane { 0 };
    RefPtr<RunLoop::DispatchTimer> watch;
    // The keyed store's key from the handshake, until storeAdmits starts the store with it.
    std::optional<StoreKey> storeKey;
    // The session's keyed store started in this process: the process's write right is this session's (WriteRight.h).
    bool writes { false };
};

HashMap<PAL::SessionID, Entry>& entries()
{
    static NeverDestroyed<HashMap<PAL::SessionID, Entry>> map;
    return map;
}

// Sealed sessions that ended: their network stays closed after the entry is gone, whatever still holds the session.
HashSet<PAL::SessionID>& ended()
{
    static NeverDestroyed<HashSet<PAL::SessionID>> set;
    return set;
}

bool beforeEnd(uint64_t end)
{
    return secondsOf(mach_continuous_time()) < secondsOf(end);
}

bool refuse(PAL::SessionID sessionID, const char* why)
{
    WTFLogAlways("BrowserPilot: the sealed session %llu is refused: %s", static_cast<unsigned long long>(sessionID.toUInt64()), why);
    return false;
}

RefPtr<JSON::Object> partObject(StringView part)
{
    auto bytes = base64URLDecode(part);
    if (!bytes)
        return nullptr;
    auto value = JSON::Value::parseJSON(String::fromUTF8(bytes->span()));
    return value ? value->asObject() : nullptr;
}

bool signatureVerifies(const String& kid, const CString& signedPart, std::span<const uint8_t> signature)
{
    auto name = kid.utf8();
    uint8_t point[65];
    if (!bp_seal_ticket_key(reinterpret_cast<const char*>(name.span().data()), name.span().size(), point))
        return false;
    int bits = 256;
    RetainPtr size = adoptCF(CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &bits));
    const void* keys[] = { kSecAttrKeyType, kSecAttrKeyClass, kSecAttrKeySizeInBits };
    const void* values[] = { kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPublic, size.get() };
    RetainPtr attributes = adoptCF(CFDictionaryCreate(kCFAllocatorDefault, keys, values, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    RetainPtr pointData = adoptCF(CFDataCreate(kCFAllocatorDefault, point, sizeof point));
    RetainPtr key = adoptCF(SecKeyCreateWithData(pointData.get(), attributes.get(), nullptr));
    if (!key)
        return false;
    RetainPtr message = adoptCF(CFDataCreate(kCFAllocatorDefault, reinterpret_cast<const UInt8*>(signedPart.span().data()), signedPart.span().size()));
    RetainPtr signatureData = adoptCF(CFDataCreate(kCFAllocatorDefault, signature.data(), signature.size()));
    return SecKeyVerifySignature(key.get(), kSecKeyAlgorithmECDSASignatureMessageRFC4754SHA256, message.get(), signatureData.get(), nullptr);
}

// The ticket's claims once its signature verifies: the server's, for a profile, for the profile whose folder the store
// lies in, living no longer than the server gives one.
std::optional<Claims> verifiedClaims(const String& ticket, const String& storeDirectory, const char*& why)
{
    auto fail = [&](const char* reason) -> std::optional<Claims> {
        why = reason;
        return std::nullopt;
    };
    auto parts = ticket.split('.');
    if (parts.size() != 3)
        return fail("the ticket is not a compact JWS");
    auto header = partObject(parts[0]);
    if (!header || header->getString("alg"_s) != "ES256"_s)
        return fail("the ticket is not ES256");
    auto signature = base64URLDecode(parts[2]);
    if (!signature || signature->size() != 64)
        return fail("the ticket's signature is malformed");
    auto signedPart = ticket.left(parts[0].length() + 1 + parts[1].length()).utf8();
    if (!signatureVerifies(header->getString("kid"_s), signedPart, signature->span()))
        return fail("the ticket's signature does not verify");
    auto claims = partObject(parts[1]);
    if (!claims)
        return fail("the ticket's claims are not JSON");
    auto claimBytes = base64URLDecode(parts[1]);
    // `crit` and `fmt` first: a claim this engine must understand and does not, or a store format newer
    // than it reads, refuses the ticket before any claim is acted on.
    switch (claimBytes ? bp_sealed_ticket_claims_admit(claimBytes->span().data(), claimBytes->size()) : BP_SEALED_TICKET_REFUSED) {
    case BP_SEALED_TICKET_ADMITTED:
        break;
    case BP_SEALED_TICKET_FORMAT_TOO_NEW:
        return fail("the ticket's format is newer than this engine reads");
    default:
        return fail("the ticket names a critical claim this engine does not know, or its format is not one");
    }
    int role = claimBytes ? bp_sealed_ticket_role(claimBytes->span().data(), claimBytes->size()) : BP_SEALED_TICKET_ROLE_REFUSED;
    if (role == BP_SEALED_TICKET_ROLE_REFUSED)
        return fail("the ticket's owner and opener do not read");
    if (claims->getString("iss"_s) != "api.stealthpilot.app"_s || claims->getString("aud"_s) != "browserpilot-profile"_s)
        return fail("the ticket is not the server's for a profile");
    auto profile = claims->getString("pid"_s);
    bool inFolder = false;
    for (auto& component : storeDirectory.split('/'))
        inFolder |= !profile.isEmpty() && equalIgnoringASCIICase(component, profile);
    if (!inFolder)
        return fail("the ticket is for another profile's store");
    auto key = claims->getString("cnf"_s);
    if (key.isEmpty())
        return fail("the ticket is held by no process key");
    auto issued = claims->getDouble("iat"_s);
    auto expires = claims->getDouble("exp"_s);
    if (!issued || !expires || !(*expires - *issued > 0 && *expires - *issued <= longestTicket))
        return fail("the ticket's lifetime is not one the server gives");
    auto purpose = claims->getString("pur"_s);
    if (purpose != "open"_s && purpose != "maint"_s && purpose != "fork"_s && purpose != "rewrap"_s && purpose != "pre"_s)
        return fail("the ticket names no purpose this layer knows");
    auto generation = claims->getDouble("wg"_s).value_or(0);
    if (!(generation >= 0 && generation <= std::numeric_limits<uint32_t>::max() && generation == static_cast<double>(static_cast<uint32_t>(generation))))
        return fail("the ticket's write generation is not one");
    return Claims { profile.convertToASCIILowercase(), key, purpose == "open"_s, static_cast<uint32_t>(generation), role == BP_SEALED_TICKET_ROLE_MEMBER };
}

// The end is the profile process's: taken as it is, never counted from now. One beyond any ticket's life
// is not a ticket's end.
bool endIsTicketLike(uint64_t end)
{
    return secondsOf(end) - secondsOf(mach_continuous_time()) <= longestTicket;
}

// Sends a challenge for `ticket` and `end` and waits for the profile process's answer (BPNetworkControl, kind
// Challenge): true with the answer's lane when its MAC verifies and, for a renewal, its lane is the one this launch was
// given. The store's key the answer carries goes into `storeKey`, and the relay front's block, with the home block
// after it when the answer has one, into `front`. An answer that does not decode whole is no answer.
bool answered(WebKit::NetworkProcess& process, PAL::SessionID sessionID, const String& ticket, uint64_t end, std::optional<uint16_t> expectedLane, uint16_t& lane, std::optional<StoreKey>& storeKey, Vector<uint8_t>& front)
{
    std::array<uint8_t, BP_SEALED_CONTROL_NONCE_BYTES> nonce;
    if (SecRandomCopyBytes(kSecRandomDefault, nonce.size(), nonce.data()))
        return false;
    Vector<uint8_t> challenge(bp_sealed_control_challenge_encode(nonce.data(), nullptr, 0));
    bp_sealed_control_challenge_encode(nonce.data(), challenge.mutableSpan().data(), challenge.size());
    auto reply = NetworkControl::askProfile(process, sessionID, BP_SEALED_CONTROL_CHALLENGE, WTF::move(challenge), answerWait);
    if (!reply)
        return false;
    auto wipeReply = makeScopeExit([&reply] { secureZeroSpan(reply->mutableSpan()); });
    bp_sealed_control_answer answer { };
    auto wipeAnswer = makeScopeExit([&answer] { secureZeroSpan(asMutableByteSpan(answer)); });
    if (!bp_sealed_control_answer_decode(bp_sealed_control_version(BP_SEALED_CONTROL_CHALLENGE), reply->span().data(), reply->size(), &answer))
        return false;
    if (expectedLane && *expectedLane != answer.lane)
        return false;
    auto ticketBytes = ticket.utf8();
    uint8_t ticketHash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(ticketBytes.span().data(), static_cast<CC_LONG>(ticketBytes.span().size()), ticketHash);
    uint8_t expected[32];
    bp_seal_answer(nonce.data(), ticketHash, end, static_cast<uint32_t>(getpid()), answer.lane, expected);
    uint8_t differs = 0;
    for (size_t i = 0; i < sizeof expected; ++i)
        differs |= expected[i] ^ answer.mac[i];
    if (differs)
        return false;
    lane = answer.lane;
    storeKey.reset();
    front.clear();
    if (answer.has_front)
        front.append(std::span<const uint8_t>(answer.front));
    if (answer.has_home)
        front.append(std::span<const uint8_t>(answer.home));
    if (answer.has_store_key)
        storeKey = StoreKey::decode(std::span<const uint8_t>(answer.store_key));
    return true;
}

// The process's write right (WriteRight.h) by the ticket: its generation and its end, the same end the network gate
// takes. Only a keyed store's session holds it, and ends without it; a session with no keyed store (an ephemeral one,
// a store probe of the stub's tests) holds none, so its close writes as before.
bool holdsWriteRight(const Claims& claims, uint64_t end, bool keyed)
{
    return !keyed || bp_sealed_write_right_hold(claims.writeGeneration, end);
}

void endSession(WebKit::NetworkProcess& process, PAL::SessionID sessionID, const char* why)
{
    WTFLogAlways("BrowserPilot: the sealed session %llu ends: %s", static_cast<unsigned long long>(sessionID.toUInt64()), why);
    TicketGate::forget(sessionID);
    process.destroySession(sessionID, [] { });
}

// A one-shot timer's handle on every version the layer builds on: 27.0 and 27.3 return it from dispatchAfter, 27.2
// from scheduleTimer, its dispatchAfter returning nothing.
template<typename Loop, typename Work>
Ref<RunLoop::DispatchTimer> timerAfter(Loop& loop, Seconds delay, Work&& work)
{
    if constexpr (requires { loop.scheduleTimer(delay, Function<void()> { }); })
        return loop.scheduleTimer(delay, std::forward<Work>(work));
    else
        return loop.dispatchAfter(delay, std::forward<Work>(work));
}

void watch(WebKit::NetworkProcess& process, PAL::SessionID sessionID)
{
    auto entry = entries().find(sessionID);
    if (entry == entries().end())
        return;
    double left = secondsOf(entry->value.end) - secondsOf(mach_continuous_time());
    if (left <= 0)
        return endSession(process, sessionID, "the ticket has ended");
    entry->value.watch = timerAfter(RunLoop::mainSingleton(), Seconds(std::min(left, longestWatch)), [process = Ref { process }, sessionID] {
        watch(process, sessionID);
    }).ptr();
}

} // namespace

bool TicketGate::admit(WebKit::NetworkProcess& process, const WebKit::WebsiteDataStoreParameters& parameters)
{
    auto& session = parameters.networkSessionParameters;
    auto layer = decodeSessionFields(session.bpLayer.span());
    // A store with a key is written only on a lane, and a network process has a lane only from a handshake.
    if (!bp_seal_check() && !layer.sealed)
        return (layer.storeProbe.isEmpty() && layer.keyedStore.isEmpty()) || refuse(session.sessionID, "its sealed store has no ticket to give it a lane");
    if (layer.ticket.isEmpty())
        return refuse(session.sessionID, "it has no ticket");
    const char* why = nullptr;
    auto claims = verifiedClaims(layer.ticket, session.generalStorageDirectory, why);
    if (!claims)
        return refuse(session.sessionID, why);
    if (!endIsTicketLike(layer.ticketEnd))
        return refuse(session.sessionID, "its end is not a ticket's");
    uint16_t lane = 0;
    std::optional<StoreKey> storeKey;
    Vector<uint8_t> front;
    auto wipeFront = makeScopeExit([&front] { secureZeroSpan(front.mutableSpan()); });
    if (!answered(process, session.sessionID, layer.ticket, layer.ticketEnd, std::nullopt, lane, storeKey, front))
        return refuse(session.sessionID, "the profile process did not answer for its ticket");
    auto wipeKey = makeScopeExit([&storeKey] {
        if (storeKey)
            storeKey->wipe();
    });
    // The profile process answers every session of its launch with its store's key: one of its other sessions (an
    // ephemeral store) keeps none.
    if (layer.keyedStore.isEmpty() && storeKey) {
        storeKey->wipe();
        storeKey.reset();
    }
    if (!layer.keyedStore.isEmpty() && !storeKey)
        return refuse(session.sessionID, "the profile process gave no key to its keyed store");
    // The answer can take up to its wait: a ticket that ended meanwhile makes no session, and the watch below never
    // ends a session before it exists.
    if (!beforeEnd(layer.ticketEnd))
        return refuse(session.sessionID, "its ticket ended before the profile process answered");
    if (!holdsWriteRight(*claims, layer.ticketEnd, !layer.keyedStore.isEmpty()))
        return refuse(session.sessionID, "the process's write right ended, or the ticket's write generation is another");
    ended().remove(session.sessionID);
    // The relay's front and the home address reach the session only here, on the connection the profile process
    // checked.
    auto sessionNumber = session.sessionID.toUInt64();
    bp_sealed_home_forget(sessionNumber);
    if (front.isEmpty())
        bp_sealed_front_forget(sessionNumber);
    else if (!bp_sealed_front_set(sessionNumber, front.span().data(), frontBlockSize))
        return refuse(session.sessionID, "the profile process's front block does not read");
    else if (front.size() > frontBlockSize && !bp_sealed_home_set(sessionNumber, front.span().subspan(frontBlockSize).data(), homeBlockSize))
        return refuse(session.sessionID, "the profile process's home block does not read");
    // Before the session exists: its first connection already meets the member's trust.
    bp_sealed_session_member_set(sessionNumber, claims->member);
    bp_sealed_network_gate_set(session.sessionID.toUInt64(), layer.ticketEnd, claims->network);
    // The key goes straight into the map's entry: a temporary Entry would leave a copy of it on the stack.
    auto& stored = entries().set(session.sessionID, Entry { layer.ticket, WTF::move(*claims), layer.ticketEnd, lane, nullptr, std::nullopt }).iterator->value;
    stored.storeKey = storeKey;
    watch(process, session.sessionID);
    return true;
}

void TicketGate::update(WebKit::NetworkProcess& process, PAL::SessionID sessionID, const String& ticket, uint64_t end)
{
    auto entry = entries().find(sessionID);
    if (entry == entries().end())
        return;
    auto directory = entry->value.claims.profile;
    const char* why = nullptr;
    // The store's folder was checked when the session was made; the renewal must name the same profile and key.
    auto claims = verifiedClaims(ticket, makeString('/', directory), why);
    if (!claims)
        return endSession(process, sessionID, why);
    if (claims->key != entry->value.claims.key)
        return endSession(process, sessionID, "the renewed ticket is held by another process key");
    if (claims->member != entry->value.claims.member)
        return endSession(process, sessionID, "the renewed ticket names another owner or opener");
    if (!endIsTicketLike(end))
        return endSession(process, sessionID, "the renewed end is not a ticket's");
    uint16_t lane = 0;
    std::optional<StoreKey> storeKey;
    // The front and the home address are the ones the session was made with: the renewal's copies are not kept.
    Vector<uint8_t> front;
    bool answer = answered(process, sessionID, ticket, end, entry->value.lane, lane, storeKey, front);
    secureZeroSpan(front.mutableSpan());
    // The store started with the session; a renewal's answer carries its key again, and it is not kept.
    if (storeKey)
        storeKey->wipe();
    if (!answer)
        return endSession(process, sessionID, "the profile process did not answer for its renewed ticket");
    if (!beforeEnd(end))
        return endSession(process, sessionID, "the renewed ticket ended before the profile process answered");
    entry = entries().find(sessionID);
    if (entry == entries().end())
        return;
    // A renewal moves the right's end; one after the end, or of another generation, ends the right and the session.
    if (!holdsWriteRight(*claims, end, entry->value.writes))
        return endSession(process, sessionID, "the renewed ticket does not hold the process's write right");
    entry->value.ticket = ticket;
    entry->value.claims = WTF::move(*claims);
    entry->value.end = end;
    bp_sealed_network_gate_set(sessionID.toUInt64(), end, entry->value.claims.network);
    if (RefPtr timer = std::exchange(entry->value.watch, nullptr))
        timer->stop();
    watch(process, sessionID);
}

void TicketGate::endWriteRight(WebKit::NetworkProcess& process, PAL::SessionID sessionID)
{
    bp_sealed_write_right_end();
    if (entries().contains(sessionID))
        endSession(process, sessionID, "the profile process's write right ended");
}

bool TicketGate::allowsNetwork(WebKit::NetworkProcess& process, PAL::SessionID sessionID)
{
    if (!bp_sealed_route_allows_session_loads(sessionID.toUInt64()))
        return false;
    auto entry = entries().find(sessionID);
    // No entry: a plain session of the stub's build. An ended sealed session, and any session of a release's engine,
    // has no network without one.
    if (entry == entries().end())
        return !bp_seal_check() && !ended().contains(sessionID);
    if (!beforeEnd(entry->value.end)) {
        // A sleep outlasted the watch's timer: the end is taken now, after the caller has refused its load.
        RunLoop::mainSingleton().dispatch([process = Ref { process }, sessionID] {
            if (entries().contains(sessionID))
                endSession(process, sessionID, "the ticket has ended");
        });
        return false;
    }
    return entry->value.claims.network;
}

bool TicketGate::allowsNetwork(WebKit::NetworkConnectionToWebProcess& connection)
{
    CheckedPtr session = connection.networkSession();
    if (!session)
        return !bp_seal_check();
    return allowsNetwork(session->networkProcess(), session->sessionID());
}

bool TicketGate::allowsOwnDial(WebKit::NetworkConnectionToWebProcess& connection)
{
    // A member's session dials nothing by itself: WebTransport's own TLS is outside the member's trust.
    return allowsNetwork(connection) && bp_sealed_route_allows_own_dial(connection.sessionID().toUInt64()) && !bp_sealed_session_is_member(connection.sessionID().toUInt64());
}

bool TicketGate::allowsUnsessionedNetwork()
{
    return !bp_seal_check() && bp_sealed_route_allows_unsessioned(mach_continuous_time(), false);
}

bool TicketGate::allowsPrivateClickMeasurement()
{
    return bp_sealed_route_allows_unsessioned(mach_continuous_time(), bp_seal_check());
}

void TicketGate::forget(PAL::SessionID sessionID)
{
    bp_sealed_route_forget(sessionID.toUInt64());
    bp_sealed_front_forget(sessionID.toUInt64());
    bp_sealed_home_forget(sessionID.toUInt64());
    // The session's HSTS does not outlive it: by the root storeAdmits bound it to, whether or not its key
    // was still held, and only its own store's records, never another live session's.
    bp_sealed_hsts_end_session(sessionID.toUInt64());
    auto entry = entries().find(sessionID);
    if (entry == entries().end())
        return;
    if (entry->value.watch)
        entry->value.watch->stop();
    if (entry->value.storeKey)
        entry->value.storeKey->wipe();
    // The session that holds the store ends: nothing of the store changes after it, by any thread or open file.
    if (entry->value.writes)
        bp_sealed_write_right_end();
    entries().remove(entry);
    ended().add(sessionID);
    // What sends off the main thread (WebRTC sockets, mDNS names) is closed with the session.
    bp_sealed_network_gate_close(sessionID.toUInt64());
}

bool TicketGate::storeAdmits(const WebKit::WebsiteDataStoreParameters& parameters)
{
    auto& session = parameters.networkSessionParameters;
    // Both images' adapters say the core's ABI they were compiled against before anything reaches the store or the
    // network: a mismatch closes the core for the process (bp_sealed_abi_accept), and the session is refused.
    if (!BP_SEALED_ACCEPTED() || !BP::SealedFileSystem::coreAccepted()) {
        forget(session.sessionID);
        return refuse(session.sessionID, "its layer's adapters were built against another core");
    }
    auto layer = decodeSessionFields(session.bpLayer.span());
    // The store's check at its start reads the store's root: its passport and every folder in it. The
    // sandbox opens the root to this process only by the extension of the cookie file's folder, which is the root (the
    // sealed cookie snapshot lies there too), and the storage session that would otherwise take it is made only after the
    // store starts. Without it the passport does not read and every keyed store is refused.
    if (!session.sessionID.isEphemeral() && (!layer.keyedStore.isEmpty() || !layer.storeProbe.isEmpty()))
        WebKit::SandboxExtension::consumePermanently(parameters.cookieStoragePathExtensionHandle);
    String root;
    if (!layer.keyedStore.isEmpty()) {
        auto entry = entries().find(session.sessionID);
        if (entry != entries().end() && entry->value.storeKey) {
            auto& key = *entry->value.storeKey;
            if (startSealedStore(layer.keyedStore, key.key, key.branch, key.ssn, entry->value.lane)) {
                root = layer.keyedStore;
                entry->value.writes = true;
            }
            key.wipe();
            entry->value.storeKey.reset();
        }
        // A keyed store that did not start makes no session, whatever the seal.
        if (root.isEmpty()) {
            forget(session.sessionID);
            return refuse(session.sessionID, "its keyed store did not start");
        }
    } else
        root = startSealedStoreProbe(layer.storeProbe, lane(session.sessionID));
    CString rootPath = FileSystem::fileSystemRepresentation(root);
    if (bp_sealed_store_gate(root.isEmpty() ? nullptr : rootPath.data(), bp_seal_check(), session.sessionID.isEphemeral())) {
        if (!root.isEmpty())
            bp_sealed_hsts_bind(session.sessionID.toUInt64(), rootPath.data());
        return true;
    }
    forget(session.sessionID);
    return refuse(session.sessionID, "its persistent store is not sealed");
}

String TicketGate::sealedRoot(const WebKit::WebsiteDataStoreParameters& parameters)
{
    auto& session = parameters.networkSessionParameters;
    auto layer = decodeSessionFields(session.bpLayer.span());
    if (layer.keyedStore.isEmpty())
        return startSealedStoreProbe(layer.storeProbe, lane(session.sessionID));
    return startedStoreRoot(layer.keyedStore);
}

bool TicketGate::storeIsSealed(const WebKit::NetworkSessionCreationParameters& parameters)
{
    if (parameters.sessionID.isEphemeral())
        return false;
    auto layer = decodeSessionFields(parameters.bpLayer.span());
    return bp_seal_check() || !layer.storeProbe.isEmpty() || !layer.keyedStore.isEmpty();
}

std::optional<uint16_t> TicketGate::lane(PAL::SessionID sessionID)
{
    auto entry = entries().find(sessionID);
    if (entry == entries().end())
        return std::nullopt;
    return entry->value.lane;
}

TicketGate::Admission::Admission(PAL::SessionID sessionID)
    : m_sessionID(sessionID)
{
    bp_sealed_admission_begin(sessionID.toUInt64());
}

TicketGate::Admission::~Admission()
{
    bp_sealed_admission_end(m_sessionID.toUInt64(), m_made);
}

bool TicketGate::isAdmitting(PAL::SessionID sessionID)
{
    return bp_sealed_admission_pending(sessionID.toUInt64());
}

void TicketGate::afterAdmission(PAL::SessionID sessionID, Function<void(bool made)>&& run)
{
    auto waiter = makeUnique<Function<void(bool)>>(WTF::move(run));
    auto* context = waiter.get();
    bool waits = bp_sealed_admission_wait(sessionID.toUInt64(), [](void* context, bool made) {
        std::unique_ptr<Function<void(bool)>> run(static_cast<Function<void(bool)>*>(context));
        (*run)(made);
    }, context);
    if (waits) {
        static_cast<void>(waiter.release());
        return;
    }
    (*waiter)(true);
}

namespace {

ChallengeResponder& responder()
{
    static NeverDestroyed<ChallengeResponder> function;
    return function;
}

HashMap<String, StoreTicket>& storeTickets()
{
    static NeverDestroyed<HashMap<String, StoreTicket>> map;
    return map;
}

} // namespace

std::optional<StoreKey> StoreKey::decode(std::span<const uint8_t> bytes)
{
    if (bytes.size() != size)
        return std::nullopt;
    StoreKey key;
    std::ranges::copy(bytes.first(32), key.key.begin());
    std::ranges::copy(bytes.subspan(32, 16), key.branch.begin());
    key.ssn = (static_cast<uint32_t>(bytes[48]) << 24) | (static_cast<uint32_t>(bytes[49]) << 16) | (static_cast<uint32_t>(bytes[50]) << 8) | bytes[51];
    return key;
}

void StoreKey::appendTo(Vector<uint8_t>& bytes) const
{
    bytes.append(std::span<const uint8_t>(key));
    bytes.append(std::span<const uint8_t>(branch));
    for (int shift = 24; shift >= 0; shift -= 8)
        bytes.append(static_cast<uint8_t>(ssn >> shift));
}

void StoreKey::wipe()
{
    secureZeroSpan(std::span { key });
    secureZeroSpan(std::span { branch });
    ssn = 0;
}

void setChallengeResponder(ChallengeResponder&& function)
{
    responder() = WTF::move(function);
}

std::optional<ChallengeAnswer> answerChallenge(std::span<const uint8_t> nonce, const audit_token_t& networkProcess)
{
    if (!responder() || nonce.size() != 32)
        return std::nullopt;
    return responder()(nonce, networkProcess);
}

void setStoreTicket(const String& directory, StoreTicket&& ticket)
{
    if (!directory.isEmpty())
        storeTickets().set(directory, WTF::move(ticket));
}

StoreTicket storeTicket(const String& directory)
{
    return directory.isEmpty() ? StoreTicket { } : storeTickets().get(directory);
}

} // namespace BP

WTF_ALLOW_UNSAFE_BUFFER_USAGE_END
