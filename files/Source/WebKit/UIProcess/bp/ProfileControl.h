// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The profile process's end of the layer's two IPC messages: it sends BPControl to its network
 * process and answers the BPNetworkControl that process sends back. The hooks pass a kind, its payload's version and the
 * payload through as bytes; only this file, NetworkProcess/bp/NetworkControl.h and the core's codec (BPSealedABI.h,
 * bp_sealed_control_*) know what a kind means.
 */

#pragma once

#include <mach/message.h>
#include <optional>
#include <pal/SessionID.h>
#include <span>
#include <wtf/CompletionHandler.h>
#include <wtf/Forward.h>
#include <wtf/Vector.h>

namespace WebKit {
class NetworkProcessProxy;
}

namespace BP {

struct ProfileControl {
    // A BPNetworkControl message from the network process at the other end of `networkProcess` (`token`: that
    // connection's audit token, as the kernel names it). One the core does not read is refused: logged by its kind's
    // name and answered with no bytes, which the network process takes as no answer.
    static void receive(WebKit::NetworkProcessProxy&, PAL::SessionID, uint32_t kind, uint32_t version, std::span<const uint8_t> payload, const std::optional<audit_token_t>& token, CompletionHandler<void(Vector<uint8_t>&&)>&&);

    // A renewed ticket and its end for the store's sessions (TicketGate::update).
    static void updateTicket(WebKit::NetworkProcessProxy&, PAL::SessionID, const String& ticket, uint64_t end);
    // The network process's cut of its store; empty when it has no store. `final` is its last write.
    static void storeCut(WebKit::NetworkProcessProxy&, PAL::SessionID, bool final, CompletionHandler<void(Vector<uint8_t>&&)>&&);
    // The passport carrying the cut whose bytes hash to `digest` (32 bytes) is durable.
    static void storeCutDurable(WebKit::NetworkProcessProxy&, PAL::SessionID, std::span<const uint8_t> digest);
    // What the session carried per hour, as the network process's report (bp_sealed_traffic_report); empty
    // when the network process gave none.
    static void trafficCounts(WebKit::NetworkProcessProxy&, PAL::SessionID, CompletionHandler<void(Vector<uint8_t>&&)>&&);
    // The write right ended: the network process's ends too; `done` once it did, or the network
    // process is gone.
    static void endWriteRight(WebKit::NetworkProcessProxy&, PAL::SessionID, CompletionHandler<void()>&&);
};

} // namespace BP
