// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// The public build's seal: the same calls as the private module, with empty keys. It verifies with the
// test server and never with ours, and it leaves the session switch in place.
// memset_s, so clearing the scan buffer is not optimized away.
#define __STDC_WANT_LIB_EXT1__ 1
#include "Seal.h"

#include <CommonCrypto/CommonHMAC.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern "C" {

bool bp_seal_check(void)
{
    return false;
}

void bp_seal_answer(const uint8_t nonce[32], const uint8_t ticketHash[32], uint64_t deadline, uint32_t pid, uint16_t lane, uint8_t mac[32])
{
    uint8_t message[78];
    BP::sealAnswerMessage(nonce, ticketHash, deadline, pid, lane, message);
    CCHmac(kCCHmacAlgSHA256, nullptr, 0, message, sizeof message, mac);
}

void bp_seal_attest(const uint8_t* jws, size_t length, uint8_t mac[32])
{
    CCHmac(kCCHmacAlgSHA256, nullptr, 0, jws, length, mac);
}

// <the process's own temporary folder>/<folder>/<pid>.log, opened once for appending.
static int testLog(const char* name)
{
    char folder[PATH_MAX];
    size_t length = confstr(_CS_DARWIN_USER_TEMP_DIR, folder, sizeof folder);
    if (!length || length > sizeof folder - 32)
        return -1;
    strlcat(folder, name, sizeof folder);
    mkdir(folder, 0700);
    char path[PATH_MAX];
    snprintf(path, sizeof path, "%s/%d.log", folder, getpid());
    return open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
}

// <the process's own temporary folder>/bp-nonces/<pid>.log, one hex line per encryption: 8 bytes of the key's print, a
// space, the nonce. The folder is the one the process's sandbox lets it write; the test looks in every such folder.
void bp_seal_trace(const uint8_t* keyPrint, const uint8_t* nonce)
{
    static int fd = testLog("bp-nonces");
    if (fd < 0)
        return;
    static const char digits[] = "0123456789abcdef";
    char line[8 * 2 + 1 + 12 * 2 + 1];
    for (int i = 0; i < 8; ++i) {
        line[2 * i] = digits[keyPrint[i] >> 4];
        line[2 * i + 1] = digits[keyPrint[i] & 15];
    }
    line[16] = ' ';
    for (int i = 0; i < 12; ++i) {
        line[17 + 2 * i] = digits[nonce[i] >> 4];
        line[17 + 2 * i + 1] = digits[nonce[i] & 15];
    }
    line[sizeof line - 1] = '\n';
    // One write per line: a process killed between two lines leaves only whole ones.
    (void)write(fd, line, sizeof line);
}

// <the process's own temporary folder>/bp-cache-reads/<pid>.log: "<name> <bytes>" per read.
void bp_seal_count(const char* name, size_t length, uint64_t bytes)
{
    static int fd = testLog("bp-cache-reads");
    if (fd < 0 || length > 200)
        return;
    char line[256];
    int size = snprintf(line, sizeof line, "%.*s %llu\n", static_cast<int>(length), name, static_cast<unsigned long long>(bytes));
    if (size > 0)
        (void)write(fd, line, static_cast<size_t>(size));
}

// Whether any page of the range is in memory or paged out.
static bool holdsPages(mach_vm_address_t address, mach_vm_size_t size)
{
    mach_vm_size_t page = vm_page_size, first = address / page * page, pages = (address + size - first + page - 1) / page;
    int dispositions[512];
    for (mach_vm_size_t done = 0; done < pages;) {
        mach_vm_size_t count = pages - done < 512 ? pages - done : 512;
        mach_vm_size_t got = count;
        if (mach_vm_page_range_query(mach_task_self(), first + done * page, count * page, reinterpret_cast<mach_vm_address_t>(dispositions), &got) != KERN_SUCCESS)
            return true;
        for (mach_vm_size_t i = 0; i < got; ++i) {
            if (dispositions[i] & (VM_PAGE_QUERY_PAGE_PRESENT | VM_PAGE_QUERY_PAGE_PAGED_OUT))
                return true;
        }
        done += count;
    }
    return false;
}

// Regions are copied into one buffer of the scan's own (mach_vm_read_overwrite: a mapped but unreadable page fails the
// copy, not the process); the buffer's own region is skipped and it is cleared after each copy.
bool bp_seal_scan(const uint8_t* masked, const size_t* lengths, size_t count, uint8_t mask, bool* found)
{
    size_t longest = 0, total = 0;
    for (size_t i = 0; i < count; ++i) {
        found[i] = false;
        longest = lengths[i] > longest ? lengths[i] : longest;
        total += lengths[i];
    }
    if (!longest)
        return true;
    constexpr mach_vm_size_t window = 1 << 20;
    mach_vm_address_t buffer = 0;
    if (mach_vm_allocate(mach_task_self(), &buffer, window + longest, VM_FLAGS_ANYWHERE) != KERN_SUCCESS)
        return false;
    auto* bytes = reinterpret_cast<uint8_t*>(buffer);
    auto ownStart = reinterpret_cast<mach_vm_address_t>(masked), ownEnd = ownStart + total;
    mach_vm_address_t address = 0;
    natural_t depth = 0;
    bool walked = true;
    while (true) {
        mach_vm_size_t size = 0;
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t infoCount = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t result = mach_vm_region_recurse(mach_task_self(), &address, &size, &depth, reinterpret_cast<vm_region_recurse_info_t>(&info), &infoCount);
        if (result == KERN_INVALID_ADDRESS)
            break;
        if (result != KERN_SUCCESS) {
            walked = false;
            break;
        }
        if (info.is_submap) {
            ++depth;
            continue;
        }
        // Untouched reservations (the allocators keep gigabytes of them) hold nothing: only pages that are in memory or
        // paged out are read, so the walk does not fault in zero pages. Read-only maps of files (libraries, the shared
        // cache) hold no key: the walk covers anonymous memory and everything writable.
        bool skip = !(info.protection & VM_PROT_READ) || (address <= buffer && buffer < address + size) || (!info.pages_resident && !info.pages_swapped_out && !info.pages_dirtied)
            || (!(info.protection & VM_PROT_WRITE) && info.external_pager);
        for (mach_vm_size_t at = 0; !skip && at < size; at += window) {
            mach_vm_size_t take = size - at < window + longest - 1 ? size - at : window + longest - 1;
            if (!holdsPages(address + at, take))
                continue;
            mach_vm_size_t copied = 0;
            if (mach_vm_read_overwrite(mach_task_self(), address + at, take, buffer, &copied) != KERN_SUCCESS)
                continue;
            size_t offset = 0;
            for (size_t i = 0; i < count; offset += lengths[i], ++i) {
                if (found[i] || !lengths[i] || copied < lengths[i])
                    continue;
                const uint8_t* needle = masked + offset;
                uint8_t first = needle[0] ^ mask;
                for (mach_vm_size_t p = 0; p + lengths[i] <= copied && !found[i]; ++p) {
                    auto* next = static_cast<const uint8_t*>(memchr(bytes + p, first, static_cast<size_t>(copied - lengths[i] + 1 - p)));
                    if (!next)
                        break;
                    p = static_cast<mach_vm_size_t>(next - bytes);
                    mach_vm_address_t where = address + at + p;
                    if (where >= ownStart && where < ownEnd)
                        continue;
                    size_t k = 1;
                    while (k < lengths[i] && bytes[p + k] == (needle[k] ^ mask))
                        ++k;
                    found[i] = k == lengths[i];
                }
            }
            memset_s(bytes, window + longest, 0, copied);
        }
        address += size;
    }
    mach_vm_deallocate(mach_task_self(), buffer, window + longest);
    return walked;
}

// The page bundle's door to the memory scan (BPSealSelfScan), found by dlsym in a test build's page process; a release's seal
// has no such symbol, so its page process has nothing to call.
__attribute__((visibility("default"))) bool BPSealSelfScan(const uint8_t* masked, const size_t* lengths, size_t count, uint8_t mask, bool* found)
{
    return bp_seal_scan(masked, lengths, count, mask, found);
}

// The test server's key, public as the test fixture it comes from is.
bool bp_seal_ticket_key(const char* kid, size_t length, uint8_t point[65])
{
    static const char testKid[] = "pt-test-only";
    static const uint8_t testPoint[65] = {
        0x04, 0xcd, 0xd2, 0xc5, 0xf2, 0x19, 0xd8, 0x3d, 0x43, 0x23, 0xa8, 0x68, 0x2e, 0x9c, 0xa9, 0x6d, 0x83, 0x87, 0xd3, 0xd4, 0x7f, 0xf5,
        0x3f, 0x10, 0xf5, 0x83, 0x37, 0x3a, 0xf6, 0x61, 0x8d, 0xd3, 0xe1, 0x8d, 0x6c, 0xb5, 0xcd, 0xac, 0x15, 0x15, 0x38, 0x95, 0x7c, 0x97,
        0x38, 0x28, 0x1f, 0xfb, 0xbc, 0x27, 0xf7, 0xbf, 0xbc, 0x73, 0x30, 0x06, 0xcf, 0xbc, 0xd8, 0xaf, 0xb8, 0x2e, 0x84, 0x3e, 0xbe,
    };
    if (length != sizeof testKid - 1 || memcmp(kid, testKid, length))
        return false;
    memcpy(point, testPoint, sizeof testPoint);
    return true;
}

}
