// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#include "HSTSPolicy.h"

#include <CoreFoundation/CoreFoundation.h>
#include <arpa/inet.h>
#include <cctype>
#include <cmath>

namespace BP::HSTS {

namespace {

// CFNetwork keeps an expiry as a date; a max-age beyond this would only overflow it.
constexpr double longestMaxAge = 1e10;

std::string lower(std::string_view text)
{
    std::string out(text);
    for (auto& c : out)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string_view trim(std::string_view text)
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t'))
        text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t'))
        text.remove_suffix(1);
    return text;
}

// Two answers' headers come joined by a comma; a comma never stands in a directive outside a quoted string.
std::string_view firstHeader(std::string_view header)
{
    bool quoted = false;
    for (size_t i = 0; i < header.size(); i++) {
        if (header[i] == '"')
            quoted = !quoted;
        else if (header[i] == ',' && !quoted)
            return header.substr(0, i);
    }
    return header;
}

struct Directives {
    double maxAge { 0 };
    bool includeSubDomains { false };
};

// RFC 6797 §6.1: directives split by ';', names without case, each at most once, max-age required and digits only
// (a quoted string allowed), includeSubDomains without a value; unknown directives ignored.
std::optional<Directives> parse(std::string_view header)
{
    Directives out;
    bool sawMaxAge = false, sawSubDomains = false;
    std::vector<std::string> seen;
    while (true) {
        size_t end = header.find(';');
        auto part = trim(header.substr(0, end));
        if (!part.empty()) {
            size_t equals = part.find('=');
            auto name = lower(trim(part.substr(0, equals)));
            std::optional<std::string_view> value;
            if (equals != std::string_view::npos)
                value = trim(part.substr(equals + 1));
            for (auto& earlier : seen) {
                if (earlier == name)
                    return std::nullopt;
            }
            seen.push_back(name);
            if (name == "max-age") {
                if (!value)
                    return std::nullopt;
                auto digits = *value;
                if (digits.size() >= 2 && digits.front() == '"' && digits.back() == '"')
                    digits = digits.substr(1, digits.size() - 2);
                if (digits.empty())
                    return std::nullopt;
                double seconds = 0;
                for (char c : digits) {
                    if (c < '0' || c > '9')
                        return std::nullopt;
                    seconds = std::min(seconds * 10 + (c - '0'), longestMaxAge);
                }
                out.maxAge = seconds;
                sawMaxAge = true;
            } else if (name == "includesubdomains") {
                if (value)
                    return std::nullopt;
                sawSubDomains = true;
            }
        }
        if (end == std::string_view::npos)
            break;
        header.remove_prefix(end + 1);
    }
    if (!sawMaxAge)
        return std::nullopt;
    out.includeSubDomains = sawSubDomains;
    return out;
}

bool live(const Record& record, double now)
{
    return record.expiry > now;
}

} // namespace

std::optional<std::string> canonicalHost(std::string_view host)
{
    auto name = lower(host);
    while (!name.empty() && name.back() == '.')
        name.pop_back();
    if (name.empty() || name.front() == '[' || name.find(':') != std::string::npos)
        return std::nullopt;
    in_addr v4;
    if (inet_pton(AF_INET, name.c_str(), &v4) == 1)
        return std::nullopt;
    return name;
}

bool Policy::note(std::string_view host, std::string_view header, bool trusted, double now)
{
    auto name = canonicalHost(host);
    if (!trusted || !name)
        return false;
    auto directives = parse(firstHeader(header));
    if (!directives)
        return false;
    if (!directives->maxAge)
        return m_records.erase(*name) > 0;
    m_records[*name] = { directives->includeSubDomains, now + directives->maxAge, now };
    return true;
}

bool Policy::upgrades(std::string_view host, double now) const
{
    auto name = canonicalHost(host);
    if (!name)
        return false;
    if (auto exact = m_records.find(*name); exact != m_records.end() && live(exact->second, now))
        return true;
    for (size_t dot = name->find('.'); dot != std::string::npos; dot = name->find('.', dot + 1)) {
        auto parent = m_records.find(name->substr(dot + 1));
        if (parent != m_records.end() && parent->second.includeSubDomains && live(parent->second, now))
            return true;
    }
    return false;
}

std::vector<std::string> Policy::hosts(double now) const
{
    std::vector<std::string> out;
    for (auto& [host, record] : m_records) {
        if (live(record, now))
            out.push_back(host);
    }
    return out;
}

bool Policy::remove(std::string_view host)
{
    auto name = canonicalHost(host);
    return name && m_records.erase(*name) > 0;
}

std::vector<std::string> Policy::removeModifiedSince(double since)
{
    std::vector<std::string> out;
    for (auto it = m_records.begin(); it != m_records.end();) {
        if (it->second.modified >= since) {
            out.push_back(it->first);
            it = m_records.erase(it);
        } else
            ++it;
    }
    return out;
}

std::vector<Seed> Policy::seeds(double now) const
{
    std::vector<Seed> out;
    for (auto& [host, record] : m_records) {
        if (!live(record, now))
            continue;
        auto left = static_cast<long long>(std::ceil(record.expiry - now));
        out.push_back({ host, "max-age=" + std::to_string(left) + (record.includeSubDomains ? "; includeSubDomains" : "") });
    }
    return out;
}

namespace {

CFStringRef hostKey = CFSTR("host");
CFStringRef subDomainsKey = CFSTR("includeSubDomains");
CFStringRef expiryKey = CFSTR("expiry");
CFStringRef modifiedKey = CFSTR("modified");

std::optional<double> number(CFDictionaryRef entry, CFStringRef key)
{
    auto value = static_cast<CFTypeRef>(CFDictionaryGetValue(entry, key));
    double out = 0;
    if (!value || CFGetTypeID(value) != CFNumberGetTypeID() || !CFNumberGetValue(static_cast<CFNumberRef>(value), kCFNumberDoubleType, &out) || !std::isfinite(out))
        return std::nullopt;
    return out;
}

} // namespace

Bytes encode(const Policy& policy, double now)
{
    CFMutableArrayRef list = CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks);
    for (auto& [host, record] : policy.records()) {
        if (!live(record, now))
            continue;
        CFMutableDictionaryRef entry = CFDictionaryCreateMutable(nullptr, 4, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFStringRef name = CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(host.data()), static_cast<CFIndex>(host.size()), kCFStringEncodingUTF8, false);
        CFNumberRef expiry = CFNumberCreate(nullptr, kCFNumberDoubleType, &record.expiry);
        CFNumberRef modified = CFNumberCreate(nullptr, kCFNumberDoubleType, &record.modified);
        CFDictionarySetValue(entry, hostKey, name);
        CFDictionarySetValue(entry, subDomainsKey, record.includeSubDomains ? kCFBooleanTrue : kCFBooleanFalse);
        CFDictionarySetValue(entry, expiryKey, expiry);
        CFDictionarySetValue(entry, modifiedKey, modified);
        CFArrayAppendValue(list, entry);
        CFRelease(name);
        CFRelease(expiry);
        CFRelease(modified);
        CFRelease(entry);
    }
    Bytes out;
    if (CFDataRef data = CFPropertyListCreateData(nullptr, list, kCFPropertyListBinaryFormat_v1_0, 0, nullptr)) {
        out.assign(CFDataGetBytePtr(data), CFDataGetBytePtr(data) + CFDataGetLength(data));
        CFRelease(data);
    }
    CFRelease(list);
    return out;
}

std::optional<Policy> decode(const Bytes& bytes)
{
    CFDataRef data = CFDataCreateWithBytesNoCopy(nullptr, bytes.data(), static_cast<CFIndex>(bytes.size()), kCFAllocatorNull);
    CFPropertyListRef list = CFPropertyListCreateWithData(nullptr, data, kCFPropertyListImmutable, nullptr, nullptr);
    CFRelease(data);
    if (!list)
        return std::nullopt;
    std::optional<Policy> out;
    if (CFGetTypeID(list) == CFArrayGetTypeID()) {
        out = Policy { };
        auto array = static_cast<CFArrayRef>(list);
        for (CFIndex i = 0; out && i < CFArrayGetCount(array); i++) {
            auto entry = static_cast<CFDictionaryRef>(CFArrayGetValueAtIndex(array, i));
            if (CFGetTypeID(entry) != CFDictionaryGetTypeID()) {
                out.reset();
                break;
            }
            auto name = static_cast<CFStringRef>(CFDictionaryGetValue(entry, hostKey));
            auto subDomains = static_cast<CFTypeRef>(CFDictionaryGetValue(entry, subDomainsKey));
            auto expiry = number(entry, expiryKey);
            auto modified = number(entry, modifiedKey);
            char host[256];
            if (!name || CFGetTypeID(name) != CFStringGetTypeID() || !CFStringGetCString(name, host, sizeof host, kCFStringEncodingUTF8) || !subDomains
                || CFGetTypeID(subDomains) != CFBooleanGetTypeID() || !expiry || !modified || !canonicalHost(host) || *canonicalHost(host) != host) {
                out.reset();
                break;
            }
            out->set(host, { CFBooleanGetValue(static_cast<CFBooleanRef>(subDomains)) != 0, *expiry, *modified });
        }
    }
    CFRelease(list);
    return out;
}

} // namespace BP::HSTS
