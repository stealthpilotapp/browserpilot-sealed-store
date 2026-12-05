// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "config.h"
#include "NetworkControl.h"

#include "NetworkProcess.h"
#include "NetworkProcessProxyMessages.h"
#include "NetworkSession.h"
#include "NetworkStorageManager.h"
#include "TicketGate.h"
#include <bp/BPSealedABI.h>
#include <wtf/text/WTFString.h>

WTF_ALLOW_UNSAFE_BUFFER_USAGE_BEGIN

namespace BP {

namespace {

void refuse(WebKit::NetworkProcess& process, PAL::SessionID sessionID, uint32_t kind, uint32_t version, CompletionHandler<void(Vector<uint8_t>&&)>&& reply)
{
    WTFLogAlways("BrowserPilot: BPControl %s (kind %u, version %u) is refused; the session %llu ends", bp_sealed_control_name(kind), kind, version, static_cast<unsigned long long>(sessionID.toUInt64()));
    reply({ });
    TicketGate::forget(sessionID);
    if (process.networkSession(sessionID))
        process.destroySession(sessionID, [] { });
}

} // namespace

// The network process's cut of its sealed store for the profile process's manifest, the cookies a change
// still waits for written first (and, for the final cut, LocalStorage's open transactions); empty when it has no store.
// `final` is the session's last write.
void NetworkControl::storeCut(WebKit::NetworkProcess& process, PAL::SessionID sessionID, bool final, CompletionHandler<void(Vector<uint8_t>&&)>&& reply)
{
    auto cut = [final, reply = WTF::move(reply)]() mutable {
        Vector<uint8_t> cut(1 << 20);
        size_t length = 0;
        bool made = bp_sealed_store_cut(nullptr, final, cut.mutableSpan().data(), cut.size(), &length);
        if (!made && length > cut.size()) {
            cut.grow(length);
            made = bp_sealed_store_cut(nullptr, final, cut.mutableSpan().data(), cut.size(), &length);
        }
        if (!made)
            return reply({ });
        cut.shrink(length);
        reply(WTF::move(cut));
    };
    auto flushCookies = [process = Ref { process }, sessionID, cut = WTF::move(cut)]() mutable {
        process->platformFlushCookies(sessionID, WTF::move(cut));
    };
    // The final cut spends the lane, so nothing writes after it. LocalStorage commits its open transaction by itself
    // only 500 ms after the first change; a site's setItem shortly before the close would then find no nonce and roll
    // back. Its transactions are committed first, as WebKit's own close of the process commits them (didClose).
    CheckedPtr session = process.networkSession(sessionID);
    if (final && session)
        return session->storageManager().syncLocalStorage(WTF::move(flushCookies));
    flushCookies();
}

void NetworkControl::receive(WebKit::NetworkProcess& process, PAL::SessionID sessionID, uint32_t kind, uint32_t version, Vector<uint8_t>&& payload, CompletionHandler<void(Vector<uint8_t>&&)>&& reply)
{
    if (!bp_sealed_control_accepts(kind, version, BP_SEALED_CONTROL_TO_NETWORK))
        return refuse(process, sessionID, kind, version, WTF::move(reply));
    auto bytes = payload.span();
    switch (kind) {
    case BP_SEALED_CONTROL_UPDATE_TICKET: {
        uint64_t end = 0;
        size_t ticketOffset = 0;
        if (!bp_sealed_control_update_ticket_decode(version, bytes.data(), bytes.size(), &end, &ticketOffset))
            break;
        reply({ });
        return TicketGate::update(process, sessionID, String::fromUTF8(byteCast<char8_t>(bytes.subspan(ticketOffset))), end);
    }
    case BP_SEALED_CONTROL_STORE_CUT: {
        bool final = false;
        if (!bp_sealed_control_store_cut_decode(version, bytes.data(), bytes.size(), &final))
            break;
        return storeCut(process, sessionID, final, WTF::move(reply));
    }
    case BP_SEALED_CONTROL_STORE_CUT_DURABLE:
        if (!bp_sealed_control_store_cut_durable_decode(version, bytes.data(), bytes.size()))
            break;
        // The passport that carries the cut whose bytes hash to the digest is durable: the store's tag
        // tables take the journal blocks that cut described.
        bp_sealed_store_cut_durable(nullptr, bytes.data());
        return reply({ });
    case BP_SEALED_CONTROL_END_WRITE_RIGHT:
        if (!bp_sealed_control_end_write_right_decode(version, bytes.data(), bytes.size()))
            break;
        // The reply follows the end of the right: once the profile process has it, nothing of the store changes here.
        TicketGate::endWriteRight(process, sessionID);
        return reply({ });
    case BP_SEALED_CONTROL_TRAFFIC_COUNTS: {
        if (!bp_sealed_control_traffic_counts_decode(version, bytes.data(), bytes.size()))
            break;
        // What the session carried per hour: counted where its loads, WebSockets and WebRTC sockets pass.
        Vector<uint8_t> report(BP_SEALED_CONTROL_TRAFFIC_REPORT_MAX_BYTES);
        report.shrink(bp_sealed_traffic_report(sessionID.toUInt64(), report.mutableSpan().data(), report.size()));
        return reply(WTF::move(report));
    }
    }
    refuse(process, sessionID, kind, version, WTF::move(reply));
}

std::optional<Vector<uint8_t>> NetworkControl::askProfile(WebKit::NetworkProcess& process, PAL::SessionID sessionID, uint32_t kind, Vector<uint8_t>&& payload, Seconds wait)
{
    RefPtr connection = process.parentProcessConnection();
    if (!connection)
        return std::nullopt;
    auto sent = connection->sendSync(Messages::NetworkProcessProxy::BPNetworkControl(sessionID, kind, bp_sealed_control_version(kind), WTF::move(payload)), 0, wait);
    if (!sent.succeeded())
        return std::nullopt;
    auto [reply] = sent.takeReply();
    return WTF::move(reply);
}

} // namespace BP

WTF_ALLOW_UNSAFE_BUFFER_USAGE_END
