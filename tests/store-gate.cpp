// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// An engine whose seal is real makes no persistent storage session before a sealed store has started at its
// root (bp_sealed_store_gate, what NetworkProcess::addWebsiteDataStore and the profile process's configuration ask);
// an ephemeral one is made as before, and so is every session where the seal is the stub's.
//   make build/tests/store-gate
//   build/tests/store-gate <empty directory>

#include <bp/BPSealedABI.h>

#include <cstdio>
#include <limits.h>
#include <stdlib.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

int failures = 0;

void check(bool ok, const std::string& what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok)
        failures++;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2)
        return 2;
    std::string root = argv[1];
    std::string profile = root + "/profile", other = root + "/other";
    mkdir(profile.c_str(), 0700);
    mkdir(other.c_str(), 0700);
    const bool real = true, stub = false, ephemeral = true, persistent = false;

    check(!bp_sealed_store_gate(profile.c_str(), real, persistent), "a real seal, a persistent session, no store started: no session");
    check(!bp_sealed_store_gate(nullptr, real, persistent), "a real seal, a persistent session naming no store: no session");
    check(bp_sealed_store_gate(nullptr, real, ephemeral), "a real seal, an ephemeral session: made");
    check(bp_sealed_store_gate(nullptr, stub, persistent), "the stub seal, a persistent session without a store: made as before");

    uint8_t key[BP_SEALED_KEY_BYTES], branch[BP_SEALED_BRANCH_BYTES] = { };
    for (size_t i = 0; i < sizeof key; ++i)
        key[i] = static_cast<uint8_t>(i);
    check(bp_sealed_store_start(profile.c_str(), key, sizeof key, branch, sizeof branch, 5, true, 1), "the store starts at the profile's root");
    check(bp_sealed_store_gate(profile.c_str(), real, persistent), "a real seal, a persistent session on the started store: made");
    check(bp_sealed_store_gate((profile + "/").c_str(), real, persistent), "named with a trailing slash too");
    char resolved[PATH_MAX];
    check(realpath(profile.c_str(), resolved) && bp_sealed_store_gate(resolved, real, persistent), "and as the file system resolves it");
    check(!bp_sealed_store_gate(other.c_str(), real, persistent), "another root, with no store of its own: no session");
    check(!bp_sealed_store_gate((profile + "/IndexedDB").c_str(), real, persistent), "a folder inside the store is not its root: no session");

    // A consumer of the core compiled against another BP_SEALED_ABI, newer or older, is refused as it says its
    // number, before any store or network: from then on this process's core starts no store, makes no persistent
    // session on a real seal and lets no session send. Each direction in a process of its own.
    check(bp_sealed_abi_accept(BP_SEALED_ABI), "a consumer of the core's own ABI is accepted");
    uint64_t session = 7, far = UINT64_MAX / 2;
    bp_sealed_network_gate_set(session, far, true);
    check(bp_sealed_network_gate_allows(session, 1, real), "before any refusal a set session sends");
    for (uint32_t consumer : { static_cast<uint32_t>(BP_SEALED_ABI + 1), static_cast<uint32_t>(BP_SEALED_ABI - 1) }) {
        pid_t child = fork();
        if (!child) {
            int wrong = 0;
            wrong += bp_sealed_abi_accept(consumer);
            wrong += bp_sealed_network_gate_allows(session, 1, real);
            wrong += bp_sealed_store_gate(profile.c_str(), real, persistent);
            auto late = root + "/late-" + std::to_string(consumer);
            mkdir(late.c_str(), 0700);
            wrong += bp_sealed_store_start(late.c_str(), key, sizeof key, branch, sizeof branch, 5, true, 1);
            wrong += bp_sealed_abi_accept(BP_SEALED_ABI);
            _exit(wrong);
        }
        int status = -1;
        waitpid(child, &status, 0);
        check(WIFEXITED(status) && !WEXITSTATUS(status), "a consumer of ABI " + std::to_string(consumer) + " against the core's " + std::to_string(BP_SEALED_ABI)
            + ": refused, and the process's core starts no store, makes no persistent session, lets nothing send, and stays refused");
    }
    std::printf("%d failures\n", failures);
    return failures ? 1 : 0;
}
