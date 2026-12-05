// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// What waits for a sealed session's making (a web process's connection, TicketGate::afterAdmission) is told
// whether the session was made. A refusal gives the waiter nothing to connect with; a making runs the waiter only after
// it ends, once. As NetworkProcess::createNetworkConnectionToWebProcess uses it: `made` false answers with an empty
// handle and makes no connection.
// And the network gate a WebRTC socket asks before every send (NetworkRTCProvider): a socket opened while the ticket
// held is refused its next send once the ticket ends or the session is forgotten, and is closed.
//   make build/tests/ticket-gate
//   build/tests/ticket-gate <empty directory>

#include <bp/BPSealedABI.h>

#include <cstdio>
#include <string>

namespace {

int failures = 0;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        failures++;
}

// A web process's connection request as the hook queues it: a connection is made only for a made session; otherwise
// the answer is an empty handle.
struct Request {
    int answers { 0 };
    bool connection { false };
    bool emptyHandle { false };
};

void answer(void* context, bool made)
{
    auto& request = *static_cast<Request*>(context);
    ++request.answers;
    if (made)
        request.connection = true;
    else
        request.emptyHandle = true;
}

// A WebRTC socket as NetworkRTCProvider keeps it: every send and option asks the gate first; refused, the socket
// closes. The provider watches the session and closes all it holds when the gate closes.
struct Socket {
    uint64_t session;
    bool open { true };
    int sent { 0 };
    bool send(uint64_t now)
    {
        if (!open)
            return false;
        if (!bp_sealed_network_gate_allows(session, now, true)) {
            open = false;
            return false;
        }
        ++sent;
        return true;
    }
};

void closeAll(void* context)
{
    static_cast<Socket*>(context)->open = false;
}

void rtc()
{
    // A ticket that ends at 1000.
    bp_sealed_network_gate_set(10, 1000, true);
    Socket expiring { 10 };
    check(expiring.send(100), "a socket opened while the ticket holds sends");
    check(!expiring.send(1000) && !expiring.open, "the ticket ended: the next send is refused and the socket is closed");
    check(!expiring.send(100), "and it stays closed");

    bp_sealed_network_gate_set(11, 1000, true);
    Socket forgotten { 11 }, idle { 11 };
    auto watch = bp_sealed_network_gate_watch(11, closeAll, &idle);
    check(watch && forgotten.send(100), "another session's socket sends, and its provider watches the gate");
    bp_sealed_network_gate_close(11);
    check(!idle.open, "TicketGate::forget closes the gate: a socket that sends nothing is closed all the same");
    check(!forgotten.send(100) && !forgotten.open, "the next send of the forgotten session's socket is refused and closes it");
    check(!bp_sealed_network_gate_watch(11, closeAll, &idle), "a closed session is watched no more");
    bp_sealed_network_gate_set(12, 1000, false);
    Socket maintenance { 12 };
    check(!maintenance.send(100), "a ticket whose purpose is not open sends nothing");
    check(!bp_sealed_network_gate_allows(13, 100, true) && bp_sealed_network_gate_allows(13, 100, false), "a session never gated: nothing where the seal is real, as before with the stub");
    auto unwatched = bp_sealed_network_gate_watch(14, closeAll, &maintenance);
    bp_sealed_network_gate_unwatch(unwatched);
    maintenance.open = true;
    bp_sealed_network_gate_close(14);
    check(maintenance.open, "an unwatched provider is not called");
}

} // namespace

int main(int, char**)
{
    rtc();
    Request early;
    check(!bp_sealed_admission_wait(1, answer, &early) && !early.answers, "no making pending: nothing waits, the caller goes on itself");

    bp_sealed_admission_begin(1);
    check(bp_sealed_admission_pending(1), "a making is pending from its start");
    Request refused;
    check(bp_sealed_admission_wait(1, answer, &refused) && !refused.answers, "a connection request asked during the handshake waits");
    bp_sealed_admission_end(1, false);
    check(refused.answers == 1 && refused.emptyHandle && !refused.connection, "admit refused: the request gets an empty handle, no connection is made");
    check(!bp_sealed_admission_pending(1), "and the making is over");

    bp_sealed_admission_begin(2);
    Request admitted;
    bp_sealed_admission_wait(2, answer, &admitted);
    check(!admitted.answers, "a made session's waiter does not run before its making ends");
    bp_sealed_admission_end(2, true);
    check(admitted.answers == 1 && admitted.connection && !admitted.emptyHandle, "admit passed and the session exists: the request gets its connection");

    bp_sealed_admission_begin(3);
    bp_sealed_admission_begin(3);
    Request nested;
    bp_sealed_admission_wait(3, answer, &nested);
    bp_sealed_admission_end(3, false);
    check(!nested.answers && bp_sealed_admission_pending(3), "a nested making's end leaves the outer one pending");
    bp_sealed_admission_end(3, false);
    check(nested.answers == 1 && nested.emptyHandle, "neither made it: refused, once");

    Request other;
    bp_sealed_admission_begin(4);
    bp_sealed_admission_wait(4, answer, &other);
    bp_sealed_admission_end(5, true);
    check(!other.answers, "another session's end runs none of its waiters");
    bp_sealed_admission_end(4, false);
    check(other.answers == 1 && !other.connection, "its own refusal does");
    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
