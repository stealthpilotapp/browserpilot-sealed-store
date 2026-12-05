// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "config.h"
#include "SealedSessionFields.h"

#include <wtf/persistence/PersistentCoders.h>
#include <wtf/persistence/PersistentDecoder.h>
#include <wtf/persistence/PersistentEncoder.h>

namespace BP {

// Both ends are one build; the version makes bytes of another layout decode as no fields rather than as wrong ones.
static constexpr uint8_t fieldsVersion = 2;

Vector<uint8_t> encodeSessionFields(const SessionFields& fields)
{
    WTF::Persistence::Encoder encoder;
    encoder << fieldsVersion << fields.storeProbe << fields.sealed << fields.ticket << fields.ticketEnd << fields.keyedStore;
    return Vector<uint8_t> { encoder.span() };
}

SessionFields decodeSessionFields(std::span<const uint8_t> bytes)
{
    WTF::Persistence::Decoder decoder(bytes);
    std::optional<uint8_t> version;
    decoder >> version;
    if (version != fieldsVersion)
        return { };
    std::optional<String> storeProbe;
    std::optional<bool> sealed;
    std::optional<String> ticket;
    std::optional<uint64_t> ticketEnd;
    std::optional<String> keyedStore;
    decoder >> storeProbe >> sealed >> ticket >> ticketEnd >> keyedStore;
    if (!storeProbe || !sealed || !ticket || !ticketEnd || !keyedStore || decoder.currentOffset() != decoder.length())
        return { };
    return { WTF::move(*storeProbe), *sealed, WTF::move(*ticket), *ticketEnd, WTF::move(*keyedStore) };
}

static constexpr uint8_t configurationVersion = 1;

Vector<uint8_t> encodeConfigurationFields(const ConfigurationFields& fields)
{
    WTF::Persistence::Encoder encoder;
    encoder << configurationVersion << fields.probeKey << fields.probeSsn;
    return Vector<uint8_t> { encoder.span() };
}

ConfigurationFields decodeConfigurationFields(std::span<const uint8_t> bytes)
{
    WTF::Persistence::Decoder decoder(bytes);
    std::optional<uint8_t> version;
    decoder >> version;
    if (version != configurationVersion)
        return { };
    std::optional<String> probeKey;
    std::optional<uint32_t> probeSsn;
    decoder >> probeKey >> probeSsn;
    if (!probeKey || !probeSsn || decoder.currentOffset() != decoder.length())
        return { };
    return { WTF::move(*probeKey), *probeSsn };
}

} // namespace BP
