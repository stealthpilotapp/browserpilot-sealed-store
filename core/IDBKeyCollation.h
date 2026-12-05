// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * WebKit's IDBKEY collation, which every IndexedDB database's schema names (SQLiteIDBBackingStore.cpp: the Records and
 * IndexRecords key and value columns are `TEXT COLLATE IDBKEY`). SQLite refuses to build an index or check one of such
 * a table on a connection without it, so the adopt's copy of an open IndexedDB database registers the same order WebKit
 * registers (idbKeyCollate over IDBKeyData's `<=>`).
 *
 * The serialized key (IDBSerialization.cpp): a version byte 0x00, then a key: one type byte (Min 0x00, Number 0x20,
 * Date 0x40, String 0x60, Binary 0x80, Array 0xA0, Max 0xFF) and its data (a little-endian double; a uint32 count of
 * UTF-16 code units and the units; a uint64 size and the bytes; a uint64 count and the keys). Types order as their
 * bytes; strings by code unit, binaries by byte, arrays by element, each then by length. A key that does not decode
 * sorts after the other one, as WebKit's does. Keys are a site's data and read as hostile: every size is checked against
 * what is left, and arrays nest at most 2000 deep (WebKit makes no deeper key). What is not decoded here (a malformed
 * key, one nested deeper, or one of WebKit's format before 2016, a property list whose first byte is 'b') is counted,
 * and the adopt refuses that database rather than order it otherwise than WebKit would.
 *
 * Part of the layer's core: no WebKit type.
 */

#pragma once

#include "SealCrypto.h"

#include <atomic>

struct sqlite3;

namespace BP::Seal::IDBKeyCollation {

// The order of two serialized keys, as WebKit's collation answers it: negative, zero or positive.
int compare(ByteSpan a, ByteSpan b);

// Registers IDBKEY on `db`; every comparison it is asked for with a key it does not decode adds one to `undecoded`.
bool install(sqlite3* db, std::atomic<uint64_t>& undecoded);

} // namespace BP::Seal::IDBKeyCollation
