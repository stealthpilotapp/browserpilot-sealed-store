// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * A session's WebRTC through its relay's SOCKS5 front (core/NetworkFront.h). A session behind an exit
 * sends nothing by itself: its network process's sandbox lets it reach only the relay's ports (core/NetworkLock.h).
 *
 * - UDP: one association with the front per WebRTC socket. Its datagrams go from one local port to the front's one UDP
 *   port with a SOCKS5 header naming the far side, and come back with one naming their source, which the page sees as
 *   the packet's address. The association's control connection carries the front's token and lives as the socket does.
 * - TCP: Network.framework's own SOCKS5 proxy with the token puts a CONNECT through the front on the connection's
 *   parameters (measured under the lock).
 * - Names: A and AAAA queries over TCP to the front's dns.relay.invalid:53, answered at the exit by the relay.
 *
 * - The home address (core/HomeNetwork.h): the page's sockets are bound to it, and a datagram one sends to it goes to
 *   the session's socket with that port inside this process, as on a machine's own address: two peer connections of
 *   one profile connect by their host candidates without the front.
 *
 * - This Mac and a local network: nothing goes there behind an exit, and each such attempt is noted for the profile's
 *   attempts log (core/LocalAttempts.h), sent to the profile process a second at most as BPNetworkControl LocalAttempts.
 *
 * A session with no front gets none of these, and behind an exit then sends no WebRTC at all.
 */

#pragma once

#if USE(LIBWEBRTC) && PLATFORM(COCOA)

#include "NetworkRTCProvider.h"
#include <Network/Network.h>
#include <string>
#include <wtf/CompletionHandler.h>
#include <wtf/Vector.h>

namespace WebKit {
class NetworkProcess;
}

namespace WebKit::BPRTCFront {

// The network process the attempts go to its profile process through. On the main run loop, as each WebRTC provider
// is made.
void attach(NetworkProcess&);
// Whether `host` (a literal or a name) is this Mac or a local network, which behind an exit no WebRTC reaches; if so,
// the attempt of `session`'s page `page` at it is noted for the log. Any thread.
bool refusesLocal(uint64_t session, uint64_t page, const std::string& host, uint16_t port);

// Whether `session` has a front, and with UDP.
bool hasFront(uint64_t session);
bool carriesUDP(uint64_t session);
// Puts `session`'s front on TCP parameters as their SOCKS5 proxy; false when the session has none. Behind an exit a TLS
// connection of the parameters verifies its peer without trustd's fetching, with a front or without.
bool putOn(nw_parameters_t, uint64_t session);
// A WebRTC UDP socket of `session`'s page `page` (its WebPageProxyIdentifier) through its front, which the session must
// carry UDP for.
std::unique_ptr<NetworkRTCProvider::Socket> createUDPSocket(uint64_t session, uint64_t page, WebCore::LibWebRTCSocketIdentifier, NetworkRTCProvider&, const webrtc::SocketAddress& localAddress, Ref<IPC::Connection>&&);
// `name`'s addresses at the exit, A and AAAA; an empty list when neither resolved. On the main run loop.
void resolve(uint64_t session, const String& name, CompletionHandler<void(Vector<RTCNetwork::IPAddress>&&)>&&);

} // namespace WebKit::BPRTCFront

#endif
