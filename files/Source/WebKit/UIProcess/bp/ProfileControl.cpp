// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "config.h"
#include "ProfileControl.h"

#include "NetworkProcess/bp/TicketGate.h"
#include "NetworkProcessMessages.h"
#include "NetworkProcessProxy.h"
#include "WebPageProxy.h"
#include "WebProcessProxy.h"
#include <bp/BPSealedABI.h>
#include <limits>
#include <wtf/text/CString.h>
#include <wtf/text/WTFString.h>

WTF_ALLOW_UNSAFE_BUFFER_USAGE_BEGIN

namespace BP {

namespace {

template<typename Encode>
Vector<uint8_t> encoded(Encode encode)
{
    Vector<uint8_t> bytes(encode(nullptr, 0));
    if (!bytes.isEmpty())
        encode(bytes.mutableSpan().data(), bytes.size());
    return bytes;
}

void send(WebKit::NetworkProcessProxy& networkProcess, PAL::SessionID sessionID, uint32_t kind, Vector<uint8_t>&& payload, CompletionHandler<void(Vector<uint8_t>&&)>&& reply)
{
    networkProcess.sendWithAsyncReply(Messages::NetworkProcess::BPControl(sessionID, kind, bp_sealed_control_version(kind), WTF::move(payload)), WTF::move(reply));
}

// The profile process's answer to its network process's challenge for its own ticket: the MAC and lane,
// then, for a store its two halves opened, its data key, branch and session number, then, behind an exit,
// the relay front's block and after it the home block. No bytes: no answer, and the sealed session is not made.
Vector<uint8_t> answer(std::span<const uint8_t> nonce, const std::optional<audit_token_t>& token)
{
    auto answer = token ? answerChallenge(nonce, *token) : std::nullopt;
    if (!answer)
        return { };
    bp_sealed_control_answer wire { };
    wire.lane = answer->lane;
    std::ranges::copy(answer->mac, wire.mac);
    if (auto& key = answer->storeKey) {
        Vector<uint8_t> bytes;
        key->appendTo(bytes);
        key->wipe();
        if (bytes.size() == sizeof wire.store_key) {
            std::ranges::copy(bytes, wire.store_key);
            wire.has_store_key = true;
        }
        secureZeroSpan(bytes.mutableSpan());
    }
    if (auto& front = answer->front) {
        std::ranges::copy(*front, wire.front);
        wire.has_front = true;
        secureZeroSpan(std::span { *front });
        if (auto& home = answer->home) {
            std::ranges::copy(*home, wire.home);
            wire.has_home = true;
        }
    }
    auto bytes = encoded([&](uint8_t* out, size_t capacity) { return bp_sealed_control_answer_encode(&wire, out, capacity); });
    secureZeroSpan(asMutableByteSpan(wire));
    return bytes;
}

// One WebRTC attempt its network process refused behind an exit, handed to the app with the address of the
// page that made it, so the profile's attempts log names it by the tab's site as it names a page's own requests.
void deliverAttempt(void*, uint64_t page, const char* host, uint16_t port, uint32_t count)
{
    String address;
    if (page && page != std::numeric_limits<uint64_t>::max()) {
        if (RefPtr webPage = WebKit::WebProcessProxy::webPage(WebKit::WebPageProxyIdentifier { page }))
            address = webPage->currentURL();
    }
    CString url = address.utf8();
    bp_sealed_local_attempt_deliver(url.data(), host, port, count);
}

} // namespace

void ProfileControl::receive(WebKit::NetworkProcessProxy&, PAL::SessionID sessionID, uint32_t kind, uint32_t version, std::span<const uint8_t> payload, const std::optional<audit_token_t>& token, CompletionHandler<void(Vector<uint8_t>&&)>&& reply)
{
    if (bp_sealed_control_accepts(kind, version, BP_SEALED_CONTROL_TO_PROFILE)) {
        switch (kind) {
        case BP_SEALED_CONTROL_CHALLENGE:
            if (!bp_sealed_control_challenge_decode(version, payload.data(), payload.size()))
                break;
            return reply(answer(payload, token));
        case BP_SEALED_CONTROL_LOCAL_ATTEMPTS:
            if (!bp_sealed_control_local_attempts_decode(version, payload.data(), payload.size(), deliverAttempt, nullptr))
                break;
            return reply({ });
        }
    }
    WTFLogAlways("BrowserPilot: BPNetworkControl %s (kind %u, version %u) for the session %llu is refused", bp_sealed_control_name(kind), kind, version, static_cast<unsigned long long>(sessionID.toUInt64()));
    reply({ });
}

void ProfileControl::updateTicket(WebKit::NetworkProcessProxy& networkProcess, PAL::SessionID sessionID, const String& ticket, uint64_t end)
{
    auto bytes = ticket.utf8();
    auto ticketBytes = byteCast<uint8_t>(bytes.span());
    send(networkProcess, sessionID, BP_SEALED_CONTROL_UPDATE_TICKET, encoded([&](uint8_t* out, size_t capacity) { return bp_sealed_control_update_ticket_encode(end, ticketBytes.data(), ticketBytes.size(), out, capacity); }), [](Vector<uint8_t>&&) { });
}

void ProfileControl::storeCut(WebKit::NetworkProcessProxy& networkProcess, PAL::SessionID sessionID, bool final, CompletionHandler<void(Vector<uint8_t>&&)>&& reply)
{
    send(networkProcess, sessionID, BP_SEALED_CONTROL_STORE_CUT, encoded([&](uint8_t* out, size_t capacity) { return bp_sealed_control_store_cut_encode(final, out, capacity); }), WTF::move(reply));
}

void ProfileControl::storeCutDurable(WebKit::NetworkProcessProxy& networkProcess, PAL::SessionID sessionID, std::span<const uint8_t> digest)
{
    auto payload = encoded([&](uint8_t* out, size_t capacity) { return bp_sealed_control_store_cut_durable_encode(digest.data(), digest.size(), out, capacity); });
    if (payload.isEmpty())
        return;
    send(networkProcess, sessionID, BP_SEALED_CONTROL_STORE_CUT_DURABLE, WTF::move(payload), [](Vector<uint8_t>&&) { });
}

void ProfileControl::trafficCounts(WebKit::NetworkProcessProxy& networkProcess, PAL::SessionID sessionID, CompletionHandler<void(Vector<uint8_t>&&)>&& reply)
{
    send(networkProcess, sessionID, BP_SEALED_CONTROL_TRAFFIC_COUNTS, { }, WTF::move(reply));
}

void ProfileControl::endWriteRight(WebKit::NetworkProcessProxy& networkProcess, PAL::SessionID sessionID, CompletionHandler<void()>&& done)
{
    send(networkProcess, sessionID, BP_SEALED_CONTROL_END_WRITE_RIGHT, { }, [done = WTF::move(done)](Vector<uint8_t>&&) mutable {
        done();
    });
}

} // namespace BP

WTF_ALLOW_UNSAFE_BUFFER_USAGE_END
