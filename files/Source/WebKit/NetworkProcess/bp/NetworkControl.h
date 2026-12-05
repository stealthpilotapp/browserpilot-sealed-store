// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The network process's end of the layer's two IPC messages. BPControl comes from the profile
 * process as a kind, its payload's version and the payload; NetworkProcess::bPControl hands it here whole, and only this
 * file and the core's codec (BPSealedABI.h, bp_sealed_control_*) know what a kind means. BPNetworkControl goes the other
 * way, to the profile process (UIProcess/bp/ProfileControl.h). A new need is a new kind here and in the core, never an
 * edit of WebKit's headers or of its *.messages.in.
 */

#pragma once

#include <optional>
#include <pal/SessionID.h>
#include <wtf/CompletionHandler.h>
#include <wtf/Seconds.h>
#include <wtf/Vector.h>

namespace WebKit {
class NetworkProcess;
}

namespace BP {

struct NetworkControl {
    // A BPControl message. One the core does not read (an unknown kind, another version, a payload that does not decode
    // whole) is refused: logged by its kind's name, answered with no bytes, and the session it names ends.
    static void receive(WebKit::NetworkProcess&, PAL::SessionID, uint32_t kind, uint32_t version, Vector<uint8_t>&& payload, CompletionHandler<void(Vector<uint8_t>&&)>&&);
    // Sends a BPNetworkControl message of `kind` at the core's version for it and waits for the profile process's reply;
    // nothing when no reply came within `wait`.
    static std::optional<Vector<uint8_t>> askProfile(WebKit::NetworkProcess&, PAL::SessionID, uint32_t kind, Vector<uint8_t>&& payload, Seconds wait);

private:
    // A member, as NetworkProcess's friend, because it flushes cookies through a private NetworkProcess function.
    static void storeCut(WebKit::NetworkProcess&, PAL::SessionID, bool final, CompletionHandler<void(Vector<uint8_t>&&)>&&);
};

} // namespace BP
