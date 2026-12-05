// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#import "config.h"
#import "RTCFront.h"

#if USE(LIBWEBRTC) && PLATFORM(COCOA)

#import "LibWebRTCNetworkMessages.h"
#import "Logging.h"
#import "NetworkControl.h"
#import "NetworkProcess.h"
#import <arpa/inet.h>
#import <map>
#import <set>
#import <bp/BPSealedABI.h>
#import <webrtc/rtc_base/async_packet_socket.h>
#import <webrtc/rtc_base/time_utils.h>
#import <wtf/BlockPtr.h>
#import <wtf/Lock.h>
#import <wtf/MainThread.h>
#import <wtf/RetainPtr.h>
#import <wtf/TZoneMallocInlines.h>
#import <wtf/ThreadSafeRefCounted.h>
#import <wtf/cocoa/SpanCocoa.h>
#import <wtf/darwin/DispatchExtras.h>
#import <wtf/darwin/DispatchOSObject.h>
#import <wtf/text/CString.h>

namespace WebKit::BPRTCFront {

namespace {

struct Front {
    uint16_t tcp { 0 };
    uint16_t udp { 0 };
    char username[BP_SEALED_FRONT_USERNAME_MAX + 1] { };
    char password[BP_SEALED_FRONT_PASSWORD_MAX + 1] { };
};

std::optional<Front> frontOf(uint64_t session)
{
    Front front;
    if (!bp_sealed_front_get(session, &front.tcp, &front.udp, front.username, front.password))
        return std::nullopt;
    return front;
}

dispatch_queue_t queue()
{
    static NeverDestroyed<OSObjectPtr<dispatch_queue_t>> queue = adoptOSObject(dispatch_queue_create("BrowserPilot WebRTC front", DISPATCH_QUEUE_SERIAL));
    return queue.get().get();
}

// The session's home address, the one its page is shown as its machine's.
std::optional<webrtc::IPAddress> homeOf(uint64_t session)
{
    std::array<uint8_t, 4> home { };
    uint8_t prefixLength = 0;
    if (bp_sealed_home_network(session, home.data(), &prefixLength) != 1)
        return std::nullopt;
    in_addr address;
    memcpySpan(asMutableByteSpan(address), std::span { home });
    return webrtc::IPAddress { address };
}

// The network process the attempts go through to the profile process; the main run loop only.
RefPtr<NetworkProcess>& attachedProcess()
{
    static NeverDestroyed<RefPtr<NetworkProcess>> process;
    return process.get();
}

// The network process's main run loop waits this long at most for the profile process to take the attempts; a later
// reply is dropped, and the profile process still reads the message.
const Seconds attemptsWait = Seconds::fromMilliseconds(250);

void sendAttempts(uint64_t session)
{
    Vector<uint8_t> payload(BP_SEALED_LOCAL_ATTEMPTS_MAX_BYTES);
    size_t length = bp_sealed_local_attempts_take(session, payload.mutableSpan().data(), payload.size());
    RefPtr process = attachedProcess();
    if (!length || !process)
        return;
    payload.shrink(length);
    if (!BP::NetworkControl::askProfile(*process, PAL::SessionID { session }, BP_SEALED_CONTROL_LOCAL_ATTEMPTS, WTF::move(payload), attemptsWait))
        RELEASE_LOG_ERROR(WebRTC, "BPRTCFront: the profile process did not answer the attempts of session %" PRIu64 " in time", session);
}

// One refused attempt at this Mac or a local network: the session's first since its last send sends them all a second
// later, so a page that scans sends at most one message a second.
void noteRefused(uint64_t session, uint64_t page, const std::string& host, uint16_t port)
{
    if (!bp_sealed_local_attempt_note(session, page, host.c_str(), port))
        return;
    callOnMainRunLoop([session] {
        RunLoop::mainSingleton().dispatchAfter(Seconds(1), [session] {
            sendAttempts(session);
        });
    });
}

class Association;
void keepAssociation(uint64_t session, uint16_t port, Association&);
void forgetAssociation(uint64_t session, uint16_t port, Association*);
RefPtr<Association> associationAt(uint64_t session, uint16_t port);

RetainPtr<nw_endpoint_t> loopback(uint16_t port)
{
    return adoptNS(nw_endpoint_create_host("127.0.0.1", std::to_string(port).c_str()));
}

std::span<const uint8_t> spanOf(dispatch_data_t data, Vector<uint8_t>& into)
{
    into.clear();
    dispatch_data_apply_span(data, [&](std::span<const uint8_t> part) {
        into.append(part);
        return true;
    });
    return into.span();
}

// Sends a datagram to the page's socket. WebKit 27.3's SignalReadPacket names the far side as one SocketAddress,
// earlier WebKit's as an IPAddress and a port; the message's own argument types say which, so this file serves every
// recipe. A template, so the form the message does not have is never instantiated. The message is made and sent in one
// expression: a generated message holds references to its arguments, so one returned from here would outlive them.
template<typename Message = Messages::LibWebRTCNetwork::SignalReadPacket>
void sendReadPacket(IPC::Connection& connection, WebCore::LibWebRTCSocketIdentifier identifier, std::span<const uint8_t> data, const webrtc::SocketAddress& from)
{
    if constexpr (std::is_same_v<std::tuple_element_t<2, typename Message::Arguments>, WebRTCNetwork::SocketAddress>)
        connection.send(Message { identifier, data, RTCNetwork::SocketAddress(from), webrtc::TimeMicros(), WebRTCNetwork::EcnMarking::kNotEct }, 0);
    else
        connection.send(Message { identifier, data, RTCNetwork::IPAddress(from.ipaddr()), static_cast<uint16_t>(from.port()), webrtc::TimeMicros(), WebRTCNetwork::EcnMarking::kNotEct }, 0);
}

// One WebRTC UDP socket's association with the front. Every callback runs on queue(); the IPC connection is safe to
// send on from there, as WebKit's own UDP sockets do from theirs.
class Association : public ThreadSafeRefCounted<Association> {
public:
    static Ref<Association> create(uint64_t session, uint64_t page, WebCore::LibWebRTCSocketIdentifier identifier, NetworkRTCProvider& provider, const webrtc::SocketAddress& local, Ref<IPC::Connection>&& connection)
    {
        return adoptRef(*new Association(session, page, identifier, provider, local, WTF::move(connection)));
    }

    void start()
    {
        auto front = frontOf(m_session);
        if (!front || !front->udp)
            return fail("the session's front carries no UDP");
        RetainPtr parameters = adoptNS(nw_parameters_create_secure_udp(NW_PARAMETERS_DISABLE_PROTOCOL, NW_PARAMETERS_DEFAULT_CONFIGURATION));
        nw_parameters_set_local_endpoint(parameters.get(), loopback(0).get());
        RetainPtr datagrams = adoptNS(nw_connection_create(loopback(front->udp).get(), parameters.get()));
        {
            Locker locker { m_lock };
            if (m_closed)
                return;
            m_datagrams = datagrams;
        }
        nw_connection_set_queue(datagrams.get(), queue());
        nw_connection_set_state_changed_handler(datagrams.get(), makeBlockPtr([protectedThis = Ref { *this }](nw_connection_state_t state, nw_error_t error) {
            if (state == nw_connection_state_ready)
                return protectedThis->openControl();
            if (state == nw_connection_state_failed)
                protectedThis->fail("its datagram connection failed", error);
        }).get());
        nw_connection_start(datagrams.get());
    }

    void sendTo(std::span<const uint8_t> data, const webrtc::SocketAddress& to, const webrtc::AsyncSocketPacketOptions& options)
    {
        // The page's own home address is this machine: the datagram stays in the process and never reaches the front.
        if (auto home = homeOf(m_session); home && to.ipaddr() == *home) {
            RefPtr<Association> target = associationAt(m_session, static_cast<uint16_t>(to.port()));
            uint16_t clientPort = 0;
            {
                Locker locker { m_lock };
                if (m_associated && !m_closed)
                    clientPort = m_clientPort;
            }
            if (target && clientPort)
                target->deliver(data, webrtc::SocketAddress { *home, clientPort });
            m_connection->send(Messages::LibWebRTCNetwork::SignalSentPacket { m_identifier, options.packet_id, webrtc::TimeMillis() }, 0);
            return;
        }
        auto host = to.ipaddr().IsNil() ? to.hostname() : to.ipaddr().ToString();
        // This Mac and the local network are not behind the exit: such a datagram is
        // dropped here, before the front, as a lost one. The socket's first datagram to a destination is its attempt
        // there; WebRTC's repeats of a check are not.
        if (bp_sealed_is_local_destination(host.c_str())) {
            if (firstRefusal(host, static_cast<uint16_t>(to.port())))
                noteRefused(m_session, m_page, host, static_cast<uint16_t>(to.port()));
            m_connection->send(Messages::LibWebRTCNetwork::SignalSentPacket { m_identifier, options.packet_id, webrtc::TimeMillis() }, 0);
            return;
        }
        uint8_t header[262];
        size_t headerLength = bp_sealed_front_udp_header(host.c_str(), static_cast<uint16_t>(to.port()), header, sizeof header);
        RetainPtr<nw_connection_t> datagrams;
        {
            Locker locker { m_lock };
            if (m_associated && !m_closed)
                datagrams = m_datagrams;
        }
        // Before the front took the association, or for a destination it cannot name, nothing leaves: a lost datagram is
        // what WebRTC expects of UDP.
        if (!datagrams || !headerLength) {
            m_connection->send(Messages::LibWebRTCNetwork::SignalSentPacket { m_identifier, options.packet_id, webrtc::TimeMillis() }, 0);
            return;
        }
        Vector<uint8_t> datagram(std::span<const uint8_t> { header }.first(headerLength));
        datagram.append(data);
        auto bytes = datagram.span();
        OSObjectPtr value = adoptOSObject(dispatch_data_create(bytes.data(), bytes.size(), nullptr, DISPATCH_DATA_DESTRUCTOR_DEFAULT));
        nw_connection_send(datagrams.get(), value.get(), NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT, true, makeBlockPtr([identifier = m_identifier, connection = m_connection.copyRef(), packet = options.packet_id](nw_error_t error) {
            RELEASE_LOG_ERROR_IF(error, WebRTC, "BPRTCFront: a datagram was not sent (%d)", error ? nw_error_get_error_code(error) : 0);
            connection->send(Messages::LibWebRTCNetwork::SignalSentPacket { identifier, packet, webrtc::TimeMillis() }, 0);
        }).get());
    }

    // A datagram from another socket of the session to this one's port on the home address.
    void deliver(std::span<const uint8_t> data, const webrtc::SocketAddress& from)
    {
        {
            Locker locker { m_lock };
            if (!m_associated || m_closed)
                return;
        }
        sendReadPacket(m_connection.get(), m_identifier, data, from);
    }

    void close()
    {
        RetainPtr<nw_connection_t> datagrams, control;
        bool wasAssociated = false;
        {
            Locker locker { m_lock };
            m_closed = true;
            wasAssociated = m_associated;
            datagrams = std::exchange(m_datagrams, nullptr);
            control = std::exchange(m_control, nullptr);
        }
        // Closed first, so the association never takes its port again once it is given up here.
        if (wasAssociated)
            forgetAssociation(m_session, m_clientPort, this);
        if (datagrams)
            nw_connection_cancel(datagrams.get());
        if (control)
            nw_connection_cancel(control.get());
    }

private:
    Association(uint64_t session, uint64_t page, WebCore::LibWebRTCSocketIdentifier identifier, NetworkRTCProvider& provider, const webrtc::SocketAddress& local, Ref<IPC::Connection>&& connection)
        : m_session(session)
        , m_page(page)
        , m_identifier(identifier)
        , m_provider(provider)
        , m_local(local)
        , m_connection(WTF::move(connection))
    {
    }

    // The datagram connection is ready: its local port is the one the association names.
    void openControl()
    {
        auto front = frontOf(m_session);
        RetainPtr<nw_connection_t> datagrams;
        {
            Locker locker { m_lock };
            datagrams = m_datagrams;
        }
        if (!front || !datagrams)
            return fail("the session's front is gone");
        RetainPtr path = adoptNS(nw_connection_copy_current_path(datagrams.get()));
        RetainPtr local = path ? adoptNS(nw_path_copy_effective_local_endpoint(path.get())) : nullptr;
        m_clientPort = local ? nw_endpoint_get_port(local.get()) : 0;
        if (!m_clientPort)
            return fail("its datagram connection has no local port");
        RetainPtr parameters = adoptNS(nw_parameters_create_secure_tcp(NW_PARAMETERS_DISABLE_PROTOCOL, NW_PARAMETERS_DEFAULT_CONFIGURATION));
        RetainPtr control = adoptNS(nw_connection_create(loopback(front->tcp).get(), parameters.get()));
        {
            Locker locker { m_lock };
            if (m_closed)
                return;
            m_control = control;
        }
        nw_connection_set_queue(control.get(), queue());
        nw_connection_set_state_changed_handler(control.get(), makeBlockPtr([protectedThis = Ref { *this }](nw_connection_state_t state, nw_error_t error) {
            if (state == nw_connection_state_ready)
                return protectedThis->requestAssociation();
            if (state == nw_connection_state_failed)
                protectedThis->fail("its control connection failed", error);
        }).get());
        nw_connection_start(control.get());
    }

    void requestAssociation()
    {
        uint8_t request[256];
        size_t length = bp_sealed_front_associate_request(m_session, m_clientPort, request, sizeof request);
        RetainPtr<nw_connection_t> control;
        {
            Locker locker { m_lock };
            control = m_control;
        }
        if (!length || !control)
            return fail("the session's front is gone");
        OSObjectPtr value = adoptOSObject(dispatch_data_create(request, length, nullptr, DISPATCH_DATA_DESTRUCTOR_DEFAULT));
        secureZeroSpan(std::span { request });
        nw_connection_send(control.get(), value.get(), NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT, true, ^(nw_error_t) { });
        readReplies(control.get());
    }

    void readReplies(nw_connection_t control)
    {
        nw_connection_receive(control, 1, 512, makeBlockPtr([protectedThis = Ref { *this }, control = RetainPtr { control }](dispatch_data_t content, nw_content_context_t, bool complete, nw_error_t error) {
            if (content) {
                Vector<uint8_t> part;
                protectedThis->m_replies.append(spanOf(content, part));
            }
            long taken = bp_sealed_front_associate_reply(protectedThis->m_replies.span().data(), protectedThis->m_replies.size());
            if (taken < 0)
                return protectedThis->fail("the front refused the association");
            if (taken > 0)
                return protectedThis->associated(control.get());
            if (complete || error)
                return protectedThis->fail("the front closed before it answered", error);
            protectedThis->readReplies(control.get());
        }).get());
    }

    void associated(nw_connection_t control)
    {
        RetainPtr<nw_connection_t> datagrams;
        {
            Locker locker { m_lock };
            if (m_closed)
                return;
            m_associated = true;
            datagrams = m_datagrams;
            keepAssociation(m_session, m_clientPort, *this);
        }
        // The control connection only keeps the association: when the front ends it, the socket ends.
        watchControl(control);
        auto address = m_local;
        address.SetPort(m_clientPort);
        m_connection->send(Messages::LibWebRTCNetwork::SignalAddressReady(m_identifier, RTCNetwork::SocketAddress(address)), 0);
        receive(datagrams.get());
    }

    void watchControl(nw_connection_t control)
    {
        nw_connection_receive(control, 1, 512, makeBlockPtr([protectedThis = Ref { *this }, control = RetainPtr { control }](dispatch_data_t, nw_content_context_t, bool complete, nw_error_t error) {
            if (complete || error)
                return protectedThis->fail("the front ended the association", error);
            protectedThis->watchControl(control.get());
        }).get());
    }

    void receive(nw_connection_t datagrams)
    {
        nw_connection_receive_message(datagrams, makeBlockPtr([protectedThis = Ref { *this }, datagrams = RetainPtr { datagrams }](dispatch_data_t content, nw_content_context_t, bool, nw_error_t error) {
            {
                Locker locker { protectedThis->m_lock };
                if (protectedThis->m_closed)
                    return;
            }
            if (content) {
                Vector<uint8_t> bytes;
                auto datagram = spanOf(content, bytes);
                char host[INET6_ADDRSTRLEN + 1];
                uint16_t port = 0;
                size_t offset = 0;
                // Only a whole SOCKS5 datagram from the front; its header names the far side the page then sees.
                if (bp_sealed_front_udp_read(datagram.data(), datagram.size(), host, sizeof host, &port, &offset)) {
                    webrtc::SocketAddress from { host, port };
                    sendReadPacket(protectedThis->m_connection.get(), protectedThis->m_identifier, datagram.subspan(offset), from);
                }
            }
            if (error && nw_error_get_error_domain(error) != nw_error_domain_posix)
                return protectedThis->fail("its datagram connection failed", error);
            protectedThis->receive(datagrams.get());
        }).get());
    }

    // Whether this socket names `host` and `port` for the first time; past refusedLimit destinations none is new, so a
    // socket's memory of them stays small.
    bool firstRefusal(const std::string& host, uint16_t port)
    {
        static constexpr size_t refusedLimit = 1024;
        Locker locker { m_lock };
        if (m_refused.size() >= refusedLimit)
            return false;
        return m_refused.emplace(host, port).second;
    }

    void fail(const char* why, nw_error_t error = nullptr)
    {
        {
            Locker locker { m_lock };
            if (m_closed)
                return;
        }
        RELEASE_LOG_ERROR(WebRTC, "BPRTCFront: socket %" PRIu64 " closes: %s (%d)", m_identifier.toUInt64(), why, error ? nw_error_get_error_code(error) : 0);
        close();
        m_connection->send(Messages::LibWebRTCNetwork::SignalClose(m_identifier, -1), 0);
        m_provider->callOnRTCNetworkThread([provider = m_provider, identifier = m_identifier] {
            provider->closeSocket(identifier);
        });
    }

    const uint64_t m_session;
    const uint64_t m_page;
    const WebCore::LibWebRTCSocketIdentifier m_identifier;
    const Ref<NetworkRTCProvider> m_provider;
    const webrtc::SocketAddress m_local;
    const Ref<IPC::Connection> m_connection;
    uint16_t m_clientPort { 0 };
    // The control connection's bytes until the front's three replies are whole; queue() only.
    Vector<uint8_t> m_replies;
    Lock m_lock;
    RetainPtr<nw_connection_t> m_datagrams WTF_GUARDED_BY_LOCK(m_lock);
    RetainPtr<nw_connection_t> m_control WTF_GUARDED_BY_LOCK(m_lock);
    bool m_associated WTF_GUARDED_BY_LOCK(m_lock) { false };
    bool m_closed WTF_GUARDED_BY_LOCK(m_lock) { false };
    std::set<std::pair<std::string, uint16_t>> m_refused WTF_GUARDED_BY_LOCK(m_lock);
};

// The session's associations by the port their page was given on the home address: a datagram to the home address goes
// to the session's socket that has its port, inside this process, as on a machine's own address.
struct Homes {
    Lock lock;
    std::map<uint64_t, std::map<uint16_t, RefPtr<Association>>> bySession WTF_GUARDED_BY_LOCK(lock);
};

Homes& homes()
{
    static NeverDestroyed<Homes> shared;
    return shared.get();
}

void keepAssociation(uint64_t session, uint16_t port, Association& association)
{
    Locker locker { homes().lock };
    homes().bySession[session][port] = &association;
}

void forgetAssociation(uint64_t session, uint16_t port, Association* association)
{
    Locker locker { homes().lock };
    auto sessions = homes().bySession.find(session);
    if (sessions == homes().bySession.end())
        return;
    auto found = sessions->second.find(port);
    if (found != sessions->second.end() && found->second == association)
        sessions->second.erase(found);
    if (sessions->second.empty())
        homes().bySession.erase(sessions);
}

RefPtr<Association> associationAt(uint64_t session, uint16_t port)
{
    Locker locker { homes().lock };
    auto sessions = homes().bySession.find(session);
    if (sessions == homes().bySession.end())
        return nullptr;
    auto found = sessions->second.find(port);
    return found == sessions->second.end() ? nullptr : found->second;
}

class UDPSocket final : public NetworkRTCProvider::Socket {
    WTF_MAKE_TZONE_ALLOCATED(UDPSocket);
public:
    UDPSocket(WebCore::LibWebRTCSocketIdentifier identifier, NetworkRTCProvider& provider, Ref<Association>&& association)
        : m_identifier(identifier)
        , m_provider(provider)
        , m_association(WTF::move(association))
    {
        m_association->start();
    }

private:
    WebCore::LibWebRTCSocketIdentifier identifier() const final { return m_identifier; }
    Type type() const final { return Type::UDP; }
    void close() final
    {
        m_association->close();
        Ref { m_provider.get() }->takeSocket(m_identifier);
    }
    // DSCP marks nothing on loopback: the front's own packets to the exit carry none.
    void setOption(int, int) final { }
    void sendTo(std::span<const uint8_t> data, const webrtc::SocketAddress& to, const webrtc::AsyncSocketPacketOptions& options) final { m_association->sendTo(data, to, options); }

    WebCore::LibWebRTCSocketIdentifier m_identifier;
    CheckedRef<NetworkRTCProvider> m_provider;
    const Ref<Association> m_association;
};

WTF_MAKE_TZONE_ALLOCATED_IMPL(UDPSocket);

// A and AAAA queries for one name over one TCP connection to the front's DNS endpoint.
class Lookup : public ThreadSafeRefCounted<Lookup> {
public:
    static Ref<Lookup> create(CompletionHandler<void(Vector<RTCNetwork::IPAddress>&&)>&& completion) { return adoptRef(*new Lookup(WTF::move(completion))); }

    void start(uint64_t session, const String& name)
    {
        arc4random_buf(&m_ids, sizeof m_ids);
        std::array<uint8_t, 2 * 260> queries;
        CString utf8 = name.utf8();
        size_t a = bp_sealed_front_dns_query(utf8.data(), m_ids[0], false, queries.data(), 260);
        size_t aaaa = a ? bp_sealed_front_dns_query(utf8.data(), m_ids[1], true, std::span { queries }.subspan(a).data(), 260) : 0;
        RetainPtr parameters = adoptNS(nw_parameters_create_secure_tcp(NW_PARAMETERS_DISABLE_PROTOCOL, NW_PARAMETERS_DEFAULT_CONFIGURATION));
        if (!aaaa || !putOn(parameters.get(), session))
            return finish();
        RetainPtr endpoint = adoptNS(nw_endpoint_create_host("dns.relay.invalid", "53"));
        m_connection = adoptNS(nw_connection_create(endpoint.get(), parameters.get()));
        nw_connection_set_queue(m_connection.get(), queue());
        nw_connection_set_state_changed_handler(m_connection.get(), makeBlockPtr([protectedThis = Ref { *this }](nw_connection_state_t state, nw_error_t) {
            if (state == nw_connection_state_failed || state == nw_connection_state_cancelled)
                protectedThis->finish();
        }).get());
        nw_connection_start(m_connection.get());
        OSObjectPtr value = adoptOSObject(dispatch_data_create(queries.data(), a + aaaa, nullptr, DISPATCH_DATA_DESTRUCTOR_DEFAULT));
        nw_connection_send(m_connection.get(), value.get(), NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT, true, ^(nw_error_t) { });
        read();
        // The relay answers from its resolver at the exit within its own timeout; a lookup never waits longer.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 6 * NSEC_PER_SEC), queue(), makeBlockPtr([protectedThis = Ref { *this }] {
            protectedThis->finish();
        }).get());
    }

private:
    explicit Lookup(CompletionHandler<void(Vector<RTCNetwork::IPAddress>&&)>&& completion)
        : m_completion(WTF::move(completion))
    {
    }

    void read()
    {
        nw_connection_receive(m_connection.get(), 1, 65536, makeBlockPtr([protectedThis = Ref { *this }](dispatch_data_t content, nw_content_context_t, bool complete, nw_error_t error) {
            if (content) {
                Vector<uint8_t> part;
                protectedThis->m_buffer.append(spanOf(content, part));
            }
            protectedThis->takeAnswers();
            if (protectedThis->m_answered == 2 || complete || error)
                return protectedThis->finish();
            protectedThis->read();
        }).get());
    }

    void takeAnswers()
    {
        while (m_buffer.size() >= 2) {
            size_t length = m_buffer[0] << 8 | m_buffer[1];
            if (m_buffer.size() < 2 + length)
                return;
            auto message = m_buffer.span().subspan(2, length);
            for (bool ipv6 : { false, true }) {
                std::array<uint8_t, 16 * 8> addresses;
                long count = bp_sealed_front_dns_answer(message.data(), message.size(), m_ids[ipv6], ipv6, addresses.data(), 8);
                if (count < 0)
                    continue;
                ++m_answered;
                auto slots = std::span { addresses };
                for (long i = 0; i < count; ++i) {
                    if (ipv6) {
                        in6_addr address;
                        memcpySpan(asMutableByteSpan(address), slots.subspan(16 * i, 16));
                        m_addresses.append(RTCNetwork::IPAddress { webrtc::IPAddress { address } });
                    } else {
                        in_addr address;
                        memcpySpan(asMutableByteSpan(address), slots.subspan(16 * i, 4));
                        m_addresses.append(RTCNetwork::IPAddress { webrtc::IPAddress { address } });
                    }
                }
                break;
            }
            m_buffer.removeAt(0, 2 + length);
        }
    }

    void finish()
    {
        if (m_finished)
            return;
        m_finished = true;
        if (m_connection)
            nw_connection_cancel(m_connection.get());
        callOnMainRunLoop([completion = WTF::move(m_completion), addresses = WTF::move(m_addresses)]() mutable {
            completion(WTF::move(addresses));
        });
    }

    CompletionHandler<void(Vector<RTCNetwork::IPAddress>&&)> m_completion;
    RetainPtr<nw_connection_t> m_connection;
    std::array<uint16_t, 2> m_ids { };
    Vector<uint8_t> m_buffer;
    Vector<RTCNetwork::IPAddress> m_addresses;
    int m_answered { 0 };
    bool m_finished { false };
};

} // namespace

void attach(NetworkProcess& process)
{
    ASSERT(isMainRunLoop());
    attachedProcess() = &process;
}

bool refusesLocal(uint64_t session, uint64_t page, const std::string& host, uint16_t port)
{
    if (!bp_sealed_is_local_destination(host.c_str()))
        return false;
    noteRefused(session, page, host, port);
    return true;
}

bool hasFront(uint64_t session)
{
    return !!frontOf(session);
}

bool carriesUDP(uint64_t session)
{
    auto front = frontOf(session);
    return front && front->udp;
}

bool putOn(nw_parameters_t parameters, uint64_t session)
{
    // A TURN server over TLS: its trust is evaluated without trustd's fetching, as the session's loads are.
    bp_sealed_trust_lock_parameters(session, (__bridge void*)parameters);
    auto front = frontOf(session);
    if (!front)
        return false;
    RetainPtr proxy = adoptNS(nw_proxy_config_create_socksv5(loopback(front->tcp).get()));
    nw_proxy_config_set_username_and_password(proxy.get(), front->username, front->password);
    secureZeroSpan(std::span { front->password });
    RetainPtr context = adoptNS(nw_privacy_context_create("BrowserPilot WebRTC front"));
    nw_privacy_context_add_proxy(context.get(), proxy.get());
    nw_parameters_set_privacy_context(parameters, context.get());
    return true;
}

std::unique_ptr<NetworkRTCProvider::Socket> createUDPSocket(uint64_t session, uint64_t page, WebCore::LibWebRTCSocketIdentifier identifier, NetworkRTCProvider& provider, const webrtc::SocketAddress& local, Ref<IPC::Connection>&& connection)
{
    return makeUnique<UDPSocket>(identifier, provider, Association::create(session, page, identifier, provider, local, WTF::move(connection)));
}

void resolve(uint64_t session, const String& name, CompletionHandler<void(Vector<RTCNetwork::IPAddress>&&)>&& completion)
{
    Lookup::create(WTF::move(completion))->start(session, name);
}

} // namespace WebKit::BPRTCFront

#endif
