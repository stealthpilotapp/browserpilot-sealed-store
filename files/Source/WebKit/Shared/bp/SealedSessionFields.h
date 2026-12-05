// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The sealed layer's fields carried in WebKit's two opaque bytes fields: `bpLayer` of
 * NetworkSessionCreationParameters (what a network session is made with) and of WebsiteDataStoreConfiguration (what the
 * profile process's store configuration keeps). The layer's next need is a field here and the next version of its
 * encoding, not another field of WebKit's types and of their generated serialization. Both ends are this build.
 */

#pragma once

#include <span>
#include <wtf/Vector.h>
#include <wtf/text/WTFString.h>

namespace BP {

struct SessionFields {
    // The test key's store as sealedStoreProbe makes it; empty for a session that is not sealed.
    String storeProbe;
    // Whether the store's sessions are sealed (only where the seal is the stub's), and the ticket and its end,
    // mach_continuous_time, they are made with.
    bool sealed { false };
    String ticket;
    uint64_t ticketEnd { 0 };
    // The root of the store the profile process started with the key its two halves opened; empty
    // otherwise. Its network process gets the key only from the handshake, and makes no cookie file for it.
    String keyedStore;
};

Vector<uint8_t> encodeSessionFields(const SessionFields&);
// Every field empty when `bytes` are not of this encoding's version or do not decode whole.
SessionFields decodeSessionFields(std::span<const uint8_t> bytes);

// What a store configuration keeps for the layer (WebsiteDataStoreConfiguration::bpLayer, copied with it).
struct ConfigurationFields {
    // Probe only: the sealed store's test data key (hex) and session number.
    String probeKey;
    uint32_t probeSsn { 0 };
};

Vector<uint8_t> encodeConfigurationFields(const ConfigurationFields&);
// Every field empty for no bytes, bytes of another version or ones that do not decode whole.
ConfigurationFields decodeConfigurationFields(std::span<const uint8_t> bytes);

} // namespace BP
