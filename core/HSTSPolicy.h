// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The layer's own HSTS record of a sealed session (the HSTS snapshot). CFNetwork keeps HSTS in a store
 * nobody can read entries from, so the layer notes every Strict-Transport-Security answer as RFC 6797 §8.1 says and
 * keeps what CFNetwork would: host, includeSubDomains, expiry and the time of the last change. Times are seconds since
 * 1970. The snapshot's open content is a binary property list of those records; encoding needs CoreFoundation.
 */

#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace BP::HSTS {

using Bytes = std::vector<uint8_t>;

struct Record {
    bool includeSubDomains { false };
    double expiry { 0 };
    double modified { 0 };
};

// What CFNetwork's in-memory store is given at an open so it upgrades by itself (`handleSTSHeader:forURL:` on
// `https://host/`): the time left as max-age.
struct Seed {
    std::string host;
    std::string header;
};

class Policy {
public:
    // The first Strict-Transport-Security header of an https answer for `host`; `trusted` when its connection had no
    // certificate error. True when a record was set or removed.
    bool note(std::string_view host, std::string_view header, bool trusted, double now);
    bool upgrades(std::string_view host, double now) const;
    // The live records' hosts, in order.
    std::vector<std::string> hosts(double now) const;
    bool remove(std::string_view host);
    // The hosts whose record changed at `since` or later, removed.
    std::vector<std::string> removeModifiedSince(double since);
    void clear() { m_records.clear(); }
    std::vector<Seed> seeds(double now) const;

    const std::map<std::string, Record>& records() const { return m_records; }
    void set(std::string host, Record record) { m_records[std::move(host)] = record; }

private:
    std::map<std::string, Record> m_records;
};

// Lower case, no trailing dot; nothing for an address literal or an empty name.
std::optional<std::string> canonicalHost(std::string_view);

// The snapshot's open content: the records live at `now`.
Bytes encode(const Policy&, double now);
std::optional<Policy> decode(const Bytes&);

} // namespace BP::HSTS
