// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The one door from WebKit into the sealed layer's core: libBPSealedCore.a, linked whole into
 * WebCore.framework. Only the places of the layer's hooks and its adapters include this file.
 *
 * Frozen: the signature of a function here never changes. A new need is a new function at the end of the file and the
 * next BP_SEALED_ABI. C only: paths are NUL-terminated in the file system's representation, data is a pointer and a
 * length, a descriptor stays its caller's, an object with a lifetime is an opaque pointer with an open and a close.
 * Memory never crosses: what one side allocates, that side frees. Nothing throws; a failure is false or NULL.
 */

#ifndef BP_SEALED_ABI_H
#define BP_SEALED_ABI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BP_SEALED_ABI 26

#define BP_SEALED_EXPORT __attribute__((visibility("default")))

// A data key and a branch, as a store starts with them.
#define BP_SEALED_KEY_BYTES 32
#define BP_SEALED_BRANCH_BYTES 16

#ifdef __cplusplus
extern "C" {
#endif

// The BP_SEALED_ABI the library was built with: a WebKit compiled against another header is refused at packing, and
// at run time by bp_sealed_abi_accept. Any thread.
BP_SEALED_EXPORT uint32_t bp_sealed_abi(void);

// Starts the sealed store at `root` in this process on its nonce lane. Without a session number or a lane
// (`has_lane` false) nothing starts. A second start for the same root with the same keys succeeds and changes nothing;
// with other keys, or on another lane than the process already has, it is refused. Any thread.
BP_SEALED_EXPORT bool bp_sealed_store_start(const char* root, const uint8_t* data_key, size_t data_key_length, const uint8_t* branch, size_t branch_length, uint32_t ssn, bool has_lane, uint16_t lane);
// A test build's record of every session-nonce encryption: the first 8 bytes of the key's SHA-256 and the 12-byte
// nonce. NULL records nothing. Any thread; set before the store starts.
BP_SEALED_EXPORT void bp_sealed_set_nonce_trace(void (*trace)(const uint8_t* key_print, const uint8_t* nonce));
// Whether a started store holds `path`: then its file is written and read through this library, never by WebKit's own
// file code and never mapped. Any thread.
BP_SEALED_EXPORT bool bp_sealed_store_holds(const char* path);
// The size WebKit counts for a file of a sealed store, `physical_size` on disk: what the file would take without the
// layer. A path outside every store keeps its size. Any thread.
BP_SEALED_EXPORT uint64_t bp_sealed_logical_file_size(const char* path, uint64_t physical_size);

// A file encrypted once (the WebCrypto key, the proxy) of FileKind `kind`: a new file, written under a temporary name,
// synced and renamed over `path`. False when no store holds `path`. Any thread.
// The name is not bp_sealed_: the profile process finds it by this name with dlsym (in the profile process's WebCrypto master-key code), in
// engines built before this header as well.
BP_SEALED_EXPORT bool BPSealedStoreWriteFile(const char* path, uint32_t kind, const uint8_t* plain, size_t size);
// Its content into `out` and its length into `size`; false when no store holds `path`, the file is absent, of another
// kind or branch, altered, or longer than `capacity`. Any thread. Named as BPSealedStoreWriteFile, for the same reason.
BP_SEALED_EXPORT bool BPSealedStoreReadFile(const char* path, uint32_t kind, uint8_t* out, size_t capacity, size_t* size);

// Immutable files (BPBL1): HTTP cache bodies and records, salts, origin files, service-worker scripts.

// Writes `content` as a new immutable file at `path`, replacing what was there. False on any failure, and then nothing
// is left at `path` or at the temporary name. Any thread.
BP_SEALED_EXPORT bool bp_sealed_file_write(const char* path, const uint8_t* content, size_t length);
// The whole content of the file at `path` into memory `allocate` returns for its length, for a consumer that holds the
// content whole anyway. `allocate` is called once, with 0 for an empty file (it may then return NULL); a NULL for a
// length above 0 fails the read. A file longer than `limit` is refused unread, before any allocation. False when the
// file is absent, cut, altered or of another store; memory already allocated then holds zeros and stays the caller's
// to free. Any thread; `allocate` runs on the calling thread.
BP_SEALED_EXPORT bool bp_sealed_file_read_into(const char* path, uint64_t limit, uint8_t* (*allocate)(void* context, size_t length), void* context);

// A new immutable file written as a stream of parts. Nothing is at `path` until finish; a writer closed unfinished
// leaves nothing behind.
struct bp_sealed_file_writer;
// NULL when no store holds `path` or the temporary file cannot be made. One thread at a time per writer.
BP_SEALED_EXPORT struct bp_sealed_file_writer* bp_sealed_file_writer_create(const char* path);
BP_SEALED_EXPORT bool bp_sealed_file_writer_append(struct bp_sealed_file_writer*, const uint8_t* data, size_t length);
// Seals the last part, syncs the file, renames it over `path` and syncs the folder.
BP_SEALED_EXPORT bool bp_sealed_file_writer_finish(struct bp_sealed_file_writer*);
BP_SEALED_EXPORT void bp_sealed_file_writer_close(struct bp_sealed_file_writer*);

// A file of a store read as its plain content by position, whatever its kind: an immutable file or an OPFS file.
// What WebKit's blob registry reads a file-backed Blob with.
struct bp_sealed_stream;
// NULL when no store holds `path`, the file is absent, of another kind or store, or does not open. An empty file is an
// empty content. One thread at a time per stream.
BP_SEALED_EXPORT struct bp_sealed_stream* bp_sealed_stream_open(const char* path);
BP_SEALED_EXPORT uint64_t bp_sealed_stream_length(struct bp_sealed_stream*);
// Bytes [offset, offset + length) of the content into `out`; false when the range is beyond it or does not decrypt.
BP_SEALED_EXPORT bool bp_sealed_stream_read(struct bp_sealed_stream*, uint64_t offset, uint8_t* out, size_t length);
BP_SEALED_EXPORT void bp_sealed_stream_close(struct bp_sealed_stream*);
// The content's length of a store's file into `length`; false when the path is not sealed or the file does not open.
// Any thread.
BP_SEALED_EXPORT bool bp_sealed_stream_content_length(const char* path, uint64_t* length);
// Every byte of a store's file at `path`, in parts of at most 1 MiB, to `sink`; a `sink` that returns false stops the
// walk. False when a part does not read or `sink` stopped it. Any thread; `sink` runs on the calling thread.
BP_SEALED_EXPORT bool bp_sealed_stream_each_part(const char* path, bool (*sink)(void* context, const uint8_t* part, size_t length), void* context);
// A new immutable file at `to` holding the plain file `from`, streamed in parts of at most 1 MiB: how an IndexedDB blob
// written to a temporary file enters the store. Nothing is at `to` on failure. Any thread.
BP_SEALED_EXPORT bool bp_sealed_stream_seal_copy(const char* from, const char* to);

// Files of the origin private file system (BPOF1).

// Network process: the key of the OPFS file at `path` into `key` and its length into `length`, after giving a new
// (empty) file its header. False when no store holds the path, the file's header is not this store's, or the key is
// longer than `capacity`. Any thread.
BP_SEALED_EXPORT bool bp_sealed_opfs_prepare(const char* path, uint8_t* key, size_t capacity, size_t* length);

// Page process: the file behind `fd`, with the key prepare gave. Every call names its position; the descriptor's own
// offset is moved and must not be relied on. The descriptor stays the caller's and outlives the file.
struct bp_sealed_opfs_file;
// One thread at a time per file.
BP_SEALED_EXPORT struct bp_sealed_opfs_file* bp_sealed_opfs_file_open(int fd, const uint8_t* key, size_t key_length);
BP_SEALED_EXPORT bool bp_sealed_opfs_file_size(struct bp_sealed_opfs_file*, uint64_t* size);
// Reads up to `length` bytes at `at` into `out`; `got` is how many, short only at the end of the content.
BP_SEALED_EXPORT bool bp_sealed_opfs_file_read(struct bp_sealed_opfs_file*, uint8_t* out, size_t length, uint64_t at, size_t* got);
BP_SEALED_EXPORT bool bp_sealed_opfs_file_write(struct bp_sealed_opfs_file*, const uint8_t* data, size_t length, uint64_t at, size_t* written);
BP_SEALED_EXPORT bool bp_sealed_opfs_file_truncate(struct bp_sealed_opfs_file*, uint64_t length);
BP_SEALED_EXPORT bool bp_sealed_opfs_file_flush(struct bp_sealed_opfs_file*);
BP_SEALED_EXPORT void bp_sealed_opfs_file_close(struct bp_sealed_opfs_file*);

// Network process: a writable stream on the OPFS file `target` (createWritable). The writes go to a new file of the
// store outside every OPFS folder; it replaces `target` only on commit. A stream closed before commit leaves nothing
// behind.
struct bp_sealed_opfs_writable;
// NULL when no store holds `target` or the stream's file cannot be made. One thread at a time per stream.
BP_SEALED_EXPORT struct bp_sealed_opfs_writable* bp_sealed_opfs_writable_create(const char* target, bool keep_existing_data);
// At `offset` when `has_offset`, else where the last call left the stream; the position then follows the bytes written.
BP_SEALED_EXPORT bool bp_sealed_opfs_writable_write(struct bp_sealed_opfs_writable*, const uint8_t* data, size_t length, bool has_offset, uint64_t offset);
BP_SEALED_EXPORT bool bp_sealed_opfs_writable_seek(struct bp_sealed_opfs_writable*, uint64_t position);
// A position past the new end moves to it.
BP_SEALED_EXPORT bool bp_sealed_opfs_writable_truncate(struct bp_sealed_opfs_writable*, uint64_t length);
BP_SEALED_EXPORT uint64_t bp_sealed_opfs_writable_position(struct bp_sealed_opfs_writable*);
BP_SEALED_EXPORT bool bp_sealed_opfs_writable_commit(struct bp_sealed_opfs_writable*);
BP_SEALED_EXPORT void bp_sealed_opfs_writable_close(struct bp_sealed_opfs_writable*);

// bpvfs, the SQLite VFS of a sealed store.

// Makes bpvfs this process's default VFS (outside sealed stores it is the system's). Called when the process starts a
// sealed store. Any thread.
BP_SEALED_EXPORT bool bp_sealed_vfs_install(void);
// The name of the VFS to open `path` with: bpvfs when a store holds the path, NULL (the system's) otherwise. A static
// string, never freed. Any thread.
BP_SEALED_EXPORT const char* bp_sealed_vfs_for(const char* path);
// `database`, a sqlite3*, right after sqlite3_open_v2 with bpvfs and before any statement: a new database gets its
// reserved bytes and WAL. The thread that opened the connection.
BP_SEALED_EXPORT bool bp_sealed_vfs_prepare(void* database);
// Removes the files beside a sealed database that bpvfs owns (its tag table), with the database. Any thread.
BP_SEALED_EXPORT void bp_sealed_vfs_remove_companions(const char* database_path);

// The cookie snapshot of a sealed session.

// The snapshot's file name in a store's root, a static string.
BP_SEALED_EXPORT const char* bp_sealed_cookie_jar_file_name(void);
// Loads the snapshot at `path` into `storage`, an NSHTTPCookieStorage* borrowed for the call and held by the jar
// after, and starts writing its changes. False when no store holds `path` or the snapshot is unreadable: the session
// must not start on an empty jar it would then write over. The network process's main thread.
BP_SEALED_EXPORT bool bp_sealed_cookie_jar_attach(void* storage, const char* path);
// Writes the snapshot of `storage`, an NSHTTPCookieStorage*, now if a change is waiting. The network process's main
// thread.
BP_SEALED_EXPORT void bp_sealed_cookie_jar_flush(void* storage);

// The store gate, placed and staged immutable files, process folders, a session's admission and network gate.

// Whether a storage session at `root` may be made: an ephemeral one always, and any where the seal is the
// stub's (`seal_is_real` false); a persistent one where the seal is real only once a sealed store has started at
// `root` in this process. NULL `root` names no store. Any thread.
BP_SEALED_EXPORT bool bp_sealed_store_gate(const char* root, bool seal_is_real, bool ephemeral);

// bp_sealed_file_read_into for a consumer that requires the file's place: the file opens only at the path
// its header names, as a service-worker script must; a file with no place, or put there from another, is refused.
BP_SEALED_EXPORT bool bp_sealed_file_read_placed_into(const char* path, uint64_t limit, uint8_t* (*allocate)(void* context, size_t length), void* context);

// IndexedDB blobs of a sealed store: written straight into an immutable file staged in the process's
// store before WebKit names them, and given their stored name, durably, before the records that name them commit.
// Whether this process has started a sealed store: then an IndexedDB blob is staged in it and never written to a plain
// file. Any thread.
BP_SEALED_EXPORT bool bp_sealed_process_has_store(void);
// A writer of a new staged blob, with where the file will lie into `path` (NUL-terminated, at most `capacity` bytes
// with the NUL). NULL when the process has no store or more than one, or the file cannot be made: the blob is then not
// written at all. Finished, written and closed as any writer. One thread at a time per writer.
BP_SEALED_EXPORT struct bp_sealed_file_writer* bp_sealed_staged_writer_create(char* path, size_t capacity);
// Gives the staged blob `staged` the name `to` in the same store: renamed and both folders synced. False on any
// failure, and then nothing at `to` is this blob. Any thread.
BP_SEALED_EXPORT bool bp_sealed_staged_publish(const char* staged, const char* to);

// A folder of this process's own in `parent`, named `prefix` and 16 random hex digits, holding a lock file the
// process keeps locked for its life; the folders of `prefix` whose lock nobody holds, left by processes that are gone,
// are removed first. Its path into `path` (NUL-terminated, at most `capacity` bytes with the NUL); false when it cannot
// be made. Any thread.
BP_SEALED_EXPORT bool bp_sealed_process_folder(const char* parent, const char* prefix, char* path, size_t capacity);

// The making of a sealed session in the network process (TicketGate.h), by its session identifier: makings nest,
// and when the last ends every waiter runs once with whether the session was made. The network process's main thread.
BP_SEALED_EXPORT void bp_sealed_admission_begin(uint64_t session);
BP_SEALED_EXPORT void bp_sealed_admission_end(uint64_t session, bool made);
BP_SEALED_EXPORT bool bp_sealed_admission_pending(uint64_t session);
// `run(context, made)` once the making ends; false, with `run` never called, when none is pending.
BP_SEALED_EXPORT bool bp_sealed_admission_wait(uint64_t session, void (*run)(void* context, bool made), void* context);

// A sealed session's network gate as every thread reads it (TicketGate.h): what sends off the main thread (a WebRTC
// socket) asks it before every send and is told when the session ends. Times are mach_continuous_time.
// TicketGate's: the session's ticket end and whether its purpose reaches the network; and its end. Any thread.
BP_SEALED_EXPORT void bp_sealed_network_gate_set(uint64_t session, uint64_t end, bool network);
BP_SEALED_EXPORT void bp_sealed_network_gate_close(uint64_t session);
// Whether the session may send at `now`: a set one before its end with a network purpose, a closed one never, one never
// set only where the seal is the stub's. Any thread.
BP_SEALED_EXPORT bool bp_sealed_network_gate_allows(uint64_t session, uint64_t now, bool seal_is_real);
// `closed(context)` runs once when the session closes, on the closing thread; 0 when it is closed already (it then never
// runs). Unwatched before `context` goes. Any thread.
BP_SEALED_EXPORT uint64_t bp_sealed_network_gate_watch(uint64_t session, void (*closed)(void* context), void* context);
BP_SEALED_EXPORT void bp_sealed_network_gate_unwatch(uint64_t watch);

// Every network path of a session that names an exit goes through it.

// The route of a session's network (NetworkRoute.h), as its NetworkSession sets it whenever the store names its exits:
// `named` exits, `put_on` when WebKit put every one on the session's NSURLSessions. None named is a direct route; named
// and put on, a route through the exit; named and not put on, a broken route, which reaches nothing. A session never
// set is direct; forgotten with the session. Any thread.
BP_SEALED_EXPORT void bp_sealed_route_set(uint64_t session, size_t named, bool put_on);
BP_SEALED_EXPORT void bp_sealed_route_forget(uint64_t session);
// Whether a load through the session's own NSURLSession may run: on any route but a broken one. Any thread.
BP_SEALED_EXPORT bool bp_sealed_route_allows_session_loads(uint64_t session);
// Whether what dials outside the session's NSURLSession (WebTransport, DNS prefetch, WebRTC's interface probe) may run:
// only on a direct route. Any thread.
BP_SEALED_EXPORT bool bp_sealed_route_allows_own_dial(uint64_t session);
// Whether what no one session asks for (Private Click Measurement's loader) may run at `now`: no session of the process
// names an exit, and every one's network gate allows it (bp_sealed_network_gate_allows); where the seal is real, one
// session at least is set. A session with an open network gate whose route was never set (bp_sealed_route_set) refuses
// it: its exits are not known yet. Any thread.
BP_SEALED_EXPORT bool bp_sealed_route_allows_unsessioned(uint64_t now, bool seal_is_real);

// A consumer's ABI checked at run time, and IndexedDB blob files no record names.

// What every consumer of this header calls with its own BP_SEALED_ABI, as it was compiled, before its first call that
// reaches a store or the network. False when the number is not the core's, newer or older: from then on, for
// the process's life, the core starts no store, makes no storage session (bp_sealed_store_gate) and lets no session
// send (bp_sealed_network_gate_allows), and every later accept is false too. Any thread.
BP_SEALED_EXPORT bool bp_sealed_abi_accept(uint32_t consumer_abi);
#define BP_SEALED_ACCEPTED() bp_sealed_abi_accept(BP_SEALED_ABI)

// An IndexedDB database's folder of a store held to the stored blobs its BlobFiles table names: every file
// named by digits and ".blob" that is none of the `count` `names` is removed, every other file stays. A blob takes its
// stored name before the records that name it commit, so a crash or a failed commit leaves bodies no record names.
// Called when the database opens, before any transaction. False when no store holds `directory`, it does not list or a
// file does not go. Any thread.
BP_SEALED_EXPORT bool bp_sealed_blob_files_keep(const char* directory, const char* const* names, size_t count);

// The store's key from its two halves and the store's state files.
// Profile process. The data key D into `data_key` (32 bytes) and the wrap W the ticket's sk carried into `wrap` (60):
// S and W from `sk`, P_k for (`key_id`, `generation`) from the person's half `ph`, K from both, D from W
// under K with the store's `branch`. `sk_shared_x` and `ph_shared_x` are the X coordinates (32 bytes) of the agreement
// of the process's agreement key with each sender's one-time key (bytes 1–65 of `sk` and `ph`); `ticket` is the
// ticket as it came, NUL-terminated; `profile_id` its 16 bytes. S, P_k and K stay inside and are wiped. Any thread.
#define BP_SEALED_KEY_OPENED 0
#define BP_SEALED_KEY_SK_INVALID 1
#define BP_SEALED_KEY_PH_INVALID 2
#define BP_SEALED_KEY_PERSON_HALF_WRONG 3
#define BP_SEALED_KEY_NO_WRAP 4
BP_SEALED_EXPORT int bp_sealed_data_key_open(const uint8_t* sk_shared_x, const uint8_t* ph_shared_x, const char* ticket, const uint8_t* profile_id, const uint8_t* sk, size_t sk_length, const uint8_t* ph, size_t ph_length, const uint8_t* key_id, uint32_t generation, const uint8_t* branch, uint8_t* data_key, uint8_t* wrap);
// store.bpstate. `operation` 0 has no `op` and no `wrap` (zeros); 1, a birth, carries both.
struct bp_sealed_state {
    uint8_t branch[16];
    uint8_t cur[16];
    uint8_t next[16];
    uint8_t root[32];
    uint64_t rseq;
    uint64_t hrev;
    bool dirty;
    uint8_t operation;
    uint8_t op[16];
    uint8_t wrap[60];
};
#define BP_SEALED_STATE_MAX_BYTES 188
// Its bytes into `out` and their length into `length`; false for a state the format does not hold. Any thread.
BP_SEALED_EXPORT bool bp_sealed_state_encode(const struct bp_sealed_state*, uint8_t* out, size_t capacity, size_t* length);
// False for bytes the format does not hold, the state then untouched. Any thread.
BP_SEALED_EXPORT bool bp_sealed_state_decode(const uint8_t* data, size_t length, struct bp_sealed_state*);
// Profile process: the passport store.bppass of the store started at `root`, written by the caller. Its
// manifest is this process's cut: `rseq`, `prev` (32), `wg`, `cur` (16), the store's ssn, and hw0 the last
// value this process's lane 0 has given; its sealed part is encrypted under the store's manifest key with a lane 0
// nonce. `pending` holds `pending_count` entries of rseq (8, big-endian) ‖ root (32). The file into `out`, its length
// into `length`, the manifest's root into `manifest_root` (32). False when no store was started at `root` on lane 0,
// an input is not the format's, or `out` is shorter than the file. Any thread.
BP_SEALED_EXPORT bool bp_sealed_passport_seal(const char* root, const uint8_t* key_id, uint32_t generation, const uint8_t* wrap, const uint8_t* pending, size_t pending_count, uint64_t rseq, const uint8_t* prev, uint32_t wg, const uint8_t* cur, uint8_t* out, size_t capacity, size_t* length, uint8_t* manifest_root);

// The manifest's file records and the cut.
// This process's cut of the store at `root` (NULL: the process's one store) as SPEC.md's bytes ("The cut"): writes of
// protected files held off, the last nonce its lane gave, every protected file it wrote or opened described and synced.
// With NULL and no store started the cut is empty (no hw, no record), and a final one spends the process's lane all the
// same. `final` spends the lane after it: the process writes nothing more in any store (the close). The bytes into `out`,
// their length into `length` even when `out` is too short (then false): that cut is kept, and the next call of the same
// `final` with room for it gives those bytes without cutting again. The network process's main thread
// or any.
BP_SEALED_EXPORT bool bp_sealed_store_cut(const char* root, bool final, uint8_t* out, size_t capacity, size_t* length);
// Profile process: keeps the manifest and pending roots of the passport `file` of the store started at `root`. False
// when it does not open under the store's key. Any thread.
// Superseded by bp_sealed_passport_load_bound, which binds the passport to the server's state.
BP_SEALED_EXPORT bool bp_sealed_passport_load(const char* root, const uint8_t* file, size_t file_length);
// Profile process: the next passport of the store at `root`: the kept manifest with the network
// process's cut `network_cut` (NULL: none came), taken only from `network_lane`, the lane this process gave the network
// process that cut it, and this process's own (`final` spends lane 0 after it), rseq one above
// the kept one, pending roots pruned at the server's committed `committed_rseq` (0: none). The file into `out` and its
// length into `length` (even when `out` is too short), the manifest's root (32) and rseq, and into `changed` whether
// its records or hw differ from the kept manifest's. Nothing is kept until bp_sealed_passport_adopt says the file is on
// disk. A passport `out` is too short for is kept: the next call with the same inputs and room for it gives that
// passport without composing again. Any thread.
BP_SEALED_EXPORT bool bp_sealed_passport_compose(const char* root, const uint8_t* key_id, uint32_t generation, const uint8_t* wrap, uint32_t wg, const uint8_t* cur, const uint8_t* network_cut, size_t network_cut_length, uint16_t network_lane, bool final, uint64_t committed_rseq, uint8_t* out, size_t capacity, size_t* length, uint8_t* manifest_root, uint64_t* manifest_rseq, bool* changed);
// The last composed passport of `root`, whose root is `manifest_root`, is on disk: its manifest is the one kept. False
// for another root. Any thread.
BP_SEALED_EXPORT bool bp_sealed_passport_adopt(const char* root, const uint8_t* manifest_root);


// The network process's sandbox lock (NetworkLock.h).

#define BP_SEALED_NETWORK_LOCK_TCP_MAX 4
// Profile process: every network process launched from now on starts locked to these loopback ports, `tcp_count` of
// them over TCP (1 to BP_SEALED_NETWORK_LOCK_TCP_MAX) and `udp` over UDP (0: none). False when a network process was
// launched already without the lock, a lock with other ports was asked for, or a port is 0. Any thread.
BP_SEALED_EXPORT bool bp_sealed_network_lock_request(const uint16_t* tcp, size_t tcp_count, uint16_t udp);
// Profile process, at a network process's launch: the lock's value into `out` with its NUL, its length returned; 0
// without a lock, or for an `out` too short. A launch without the lock makes a later request fail. Any thread.
BP_SEALED_EXPORT size_t bp_sealed_network_lock_launch_value(char* out, size_t capacity);
// Network process: the ports a launch's value names, into `tcp` (BP_SEALED_NETWORK_LOCK_TCP_MAX of room), `tcp_count`
// and `udp`. False for a value that is not the lock's, every output then 0: the process locks to no port at all.
BP_SEALED_EXPORT bool bp_sealed_network_lock_decode(const char* value, uint16_t* tcp, size_t* tcp_count, uint16_t* udp);
// Network process, once its sandbox is applied: whether the kernel refuses a direct connection; true records the
// process as locked for its life. A session that names an exit reaches it only in a locked process
// (bp_sealed_route_set). Any thread.
BP_SEALED_EXPORT bool bp_sealed_network_lock_confirm(void);

// The HSTS of a sealed session (SPEC.md "HSTS"). The network process's main
// thread.

// The snapshot's file name in a store's root, a static string.
BP_SEALED_EXPORT const char* bp_sealed_hsts_file_name(void);
// A new in-memory _NSHSTSStorage*, retained for the caller, given the record of the snapshot at `path` (NULL: HSTS.bphs
// in the process's one store) and writing it from then on. With no store, or a snapshot that does not read, the
// storage is given and nothing is written: the snapshot on disk stays for the open's check. NULL only
// when CFNetwork has no in-memory store: the session must then not keep a persistent one of CFNetwork's.
BP_SEALED_EXPORT void* bp_sealed_hsts_storage(const char* path);
// Notes the Strict-Transport-Security answer of `response`, an NSURLResponse*, for `storage`; nothing for a storage
// bp_sealed_hsts_storage did not make.
BP_SEALED_EXPORT void bp_sealed_hsts_note_response(void* storage, void* response);
// The hosts of `storage`'s record, each NUL-terminated one after another into `buffer` while they fit; answers the
// length all of them need.
BP_SEALED_EXPORT size_t bp_sealed_hsts_hosts(void* storage, char* buffer, size_t capacity);
// After CFNetwork's resetHSTSForHost: the host leaves the record.
BP_SEALED_EXPORT void bp_sealed_hsts_remove(void* storage, const char* host);
// After CFNetwork's resetHSTSHostsSinceDate: the records changed at `since` (seconds since 1970) or later leave, the
// others go back to CFNetwork's store.
BP_SEALED_EXPORT void bp_sealed_hsts_clear_since(void* storage, double since);
// Writes every snapshot a change still waits for.
BP_SEALED_EXPORT void bp_sealed_hsts_flush(void);

// A session's WebRTC through its relay's SOCKS5 front (NetworkFront.h).
// The front block a challenge answer carries after its MAC and the store's key: "BPF1", the TCP and UDP ports, the
// username and the password in fixed fields.
#define BP_SEALED_FRONT_BLOCK_BYTES 72
// The longest username and password, without the NUL.
#define BP_SEALED_FRONT_USERNAME_MAX 16
#define BP_SEALED_FRONT_PASSWORD_MAX 48
// Profile process: the block for the front's TCP port `tcp`, its UDP port `udp` (0: it carries no UDP) and its token,
// into `out` (BP_SEALED_FRONT_BLOCK_BYTES). False for a TCP port 0 or a field too long. Any thread.
BP_SEALED_EXPORT bool bp_sealed_front_encode(uint16_t tcp, uint16_t udp, const char* username, const char* password, uint8_t* out);
// Network process: `session`'s front from the block its answer carried; false for bytes that are not a block, and the
// session then has none. Any thread.
BP_SEALED_EXPORT bool bp_sealed_front_set(uint64_t session, const uint8_t* block, size_t length);
BP_SEALED_EXPORT void bp_sealed_front_forget(uint64_t session);
// Network process: `session`'s front, its token NUL-terminated into `username` and `password` (their MAX + 1 of room);
// false when the session has none. Any thread.
BP_SEALED_EXPORT bool bp_sealed_front_get(uint64_t session, uint16_t* tcp, uint16_t* udp, char* username, char* password);
// The opening of a UDP association with `session`'s front, from the client port `client_port` on 127.0.0.1: greeting,
// token and UDP ASSOCIATE in one write, into `out`; its length, 0 without a front or for `out` too short. Any thread.
BP_SEALED_EXPORT size_t bp_sealed_front_associate_request(uint64_t session, uint16_t client_port, uint8_t* out, size_t capacity);
// The front's replies to that opening from the bytes so far: the bytes they took when all succeeded, 0 while more are
// needed, -1 for a refusal. Any thread.
BP_SEALED_EXPORT long bp_sealed_front_associate_reply(const uint8_t* bytes, size_t length);
// A datagram's SOCKS5 UDP header (RFC 1928 §7) to `host` (a literal, else a name) and `port` into `out`; its length, 0
// for a name too long or `out` too short. Any thread.
BP_SEALED_EXPORT size_t bp_sealed_front_udp_header(const char* host, uint16_t port, uint8_t* out, size_t capacity);
// A datagram from the front: its source into `host` (NUL-terminated, `host_capacity` of room) and `port`, where its
// payload starts into `payload_offset`; false for a fragment or bytes that are not a SOCKS5 datagram. Any thread.
BP_SEALED_EXPORT bool bp_sealed_front_udp_read(const uint8_t* datagram, size_t length, char* host, size_t host_capacity, uint16_t* port, size_t* payload_offset);
// DNS over TCP to the front's endpoint (dns.relay.invalid:53): an A (`ipv6` false) or AAAA query for `name` with `id`,
// with its length prefix, into `out`; its length, 0 for a name that is not one or `out` too short. Any thread.
BP_SEALED_EXPORT size_t bp_sealed_front_dns_query(const char* name, uint16_t id, bool ipv6, uint8_t* out, size_t capacity);
// The addresses of the type asked in an answer `message` (without its length prefix), 4 or 16 bytes each in
// `addresses` (16 bytes a slot, `capacity` slots); how many, or -1 for a message that does not read, answers another
// id or reports an error. Any thread.
BP_SEALED_EXPORT long bp_sealed_front_dns_answer(const uint8_t* message, size_t length, uint16_t id, bool ipv6, uint8_t* addresses, size_t capacity);

// The tag tables follow the durable passport.

// Network process: the passport that carries the cut whose bytes (as bp_sealed_store_cut gave them) hash to
// `cut_sha256` (32 bytes) is durable, so the store's tag tables take the journal blocks that cut described. False for
// a cut this process did not give or forgot (it keeps its few newest). Any thread.
BP_SEALED_EXPORT bool bp_sealed_store_cut_durable(const char* root, const uint8_t* cut_sha256);

// The home network a page behind an exit sees (HomeNetwork.h).
// The home block an answer carries after the front's: "BPH1" and one private IPv4 address.
#define BP_SEALED_HOME_BLOCK_BYTES 8
// Profile process: the block of the home address for the profile `profile_id` with its `secret` (`secret_length`
// bytes) behind the exit whose record id is `exit_id`, in the /24 of `router` (a private IPv4 literal), into `out`
// (BP_SEALED_HOME_BLOCK_BYTES). False for a router that is not a private IPv4 literal or an empty secret. Any thread.
BP_SEALED_EXPORT bool bp_sealed_home_block(const uint8_t* secret, size_t secret_length, const char* profile_id, const char* exit_id, const char* router, uint8_t* out);
// Network process: `session`'s home address from the block its answer carried; false for bytes that are not a block,
// and the session then has none. Any thread.
BP_SEALED_EXPORT bool bp_sealed_home_set(uint64_t session, const uint8_t* block, size_t length);
BP_SEALED_EXPORT void bp_sealed_home_forget(uint64_t session);
// Network process: the networks `session`'s WebRTC is shown. 1: behind an exit, the one Wi-Fi network of its home
// address, into `address` (4 bytes, network order) and `prefix_length`; 0: behind an exit (or on a broken route)
// with no home address known, no network at all; -1: a direct session, this Mac's own networks. Any thread.
BP_SEALED_EXPORT int bp_sealed_home_network(uint64_t session, uint8_t* address, uint8_t* prefix_length);
// Whether `host` (a literal, brackets allowed, or a name) is this Mac or a local network (HomeNetwork.h): behind an
// exit no WebRTC packet or connection goes to one, but to the home address itself. Any thread.
BP_SEALED_EXPORT bool bp_sealed_is_local_destination(const char* host);

// The frozen hook surface (Control.h). The layer's IPC is two messages,
// BPControl (profile process to its network process) and BPNetworkControl (back), each a kind, the version its payload
// is written in and the payload. A new need is a new kind or the next version of one, never a new message.
#define BP_SEALED_CONTROL_TO_NETWORK 1
#define BP_SEALED_CONTROL_TO_PROFILE 2
#define BP_SEALED_CONTROL_UPDATE_TICKET 1
#define BP_SEALED_CONTROL_STORE_CUT 2
#define BP_SEALED_CONTROL_STORE_CUT_DURABLE 3
#define BP_SEALED_CONTROL_CHALLENGE 4
#define BP_SEALED_CONTROL_NONCE_BYTES 32
#define BP_SEALED_CONTROL_MAC_BYTES 32
#define BP_SEALED_CONTROL_DIGEST_BYTES 32
// The store's data key, branch and session number an answer may carry.
#define BP_SEALED_CONTROL_STORE_KEY_BYTES 52
// The longest answer: lane, MAC, its block byte, the store's key, the front's block and the home block.
#define BP_SEALED_CONTROL_ANSWER_MAX_BYTES (2 + 32 + 1 + 52 + 72 + 8)
// The version this core writes `kind` in; 0 for a kind it does not know. Any thread.
BP_SEALED_EXPORT uint32_t bp_sealed_control_version(uint32_t kind);
// Whether a message of `kind` at `version` travelling `direction` (BP_SEALED_CONTROL_TO_*) is one this core reads: a
// known kind, its own version, neither newer nor older, and its own direction. Any thread.
BP_SEALED_EXPORT bool bp_sealed_control_accepts(uint32_t kind, uint32_t version, int direction);
// The kind's name for a log line; "unknown" for any other. A static string. Any thread.
BP_SEALED_EXPORT const char* bp_sealed_control_name(uint32_t kind);
// Every encoder below returns the payload's length and writes it into `out` only when `capacity` holds it; 0 for
// arguments it cannot encode. Every decoder is false for a payload that is not one whole payload of its kind at
// `version`. Any thread.
// UpdateTicket: the ticket's end (mach_continuous_time) and its UTF-8 bytes. Decoded, the ticket is the payload's
// bytes from `ticket_offset` on.
BP_SEALED_EXPORT size_t bp_sealed_control_update_ticket_encode(uint64_t end, const uint8_t* ticket, size_t ticket_length, uint8_t* out, size_t capacity);
BP_SEALED_EXPORT bool bp_sealed_control_update_ticket_decode(uint32_t version, const uint8_t* payload, size_t length, uint64_t* end, size_t* ticket_offset);
// StoreCut: whether the cut is the session's last write. Its reply is the cut as bp_sealed_store_cut gave it.
BP_SEALED_EXPORT size_t bp_sealed_control_store_cut_encode(bool final, uint8_t* out, size_t capacity);
BP_SEALED_EXPORT bool bp_sealed_control_store_cut_decode(uint32_t version, const uint8_t* payload, size_t length, bool* final);
// StoreCutDurable: the SHA-256 of the cut's bytes (BP_SEALED_CONTROL_DIGEST_BYTES); decoded, the payload is the digest.
BP_SEALED_EXPORT size_t bp_sealed_control_store_cut_durable_encode(const uint8_t* digest, size_t digest_length, uint8_t* out, size_t capacity);
BP_SEALED_EXPORT bool bp_sealed_control_store_cut_durable_decode(uint32_t version, const uint8_t* payload, size_t length);
// Challenge: the nonce (BP_SEALED_CONTROL_NONCE_BYTES); decoded, the payload is the nonce.
BP_SEALED_EXPORT size_t bp_sealed_control_challenge_encode(const uint8_t* nonce, uint8_t* out, size_t capacity);
BP_SEALED_EXPORT bool bp_sealed_control_challenge_decode(uint32_t version, const uint8_t* payload, size_t length);
// The reply to a challenge. A lane of 0 is no answer; a home block goes only with a front block.
typedef struct bp_sealed_control_answer {
    uint16_t lane;
    uint8_t mac[BP_SEALED_CONTROL_MAC_BYTES];
    bool has_store_key;
    uint8_t store_key[BP_SEALED_CONTROL_STORE_KEY_BYTES];
    bool has_front;
    uint8_t front[BP_SEALED_FRONT_BLOCK_BYTES];
    bool has_home;
    uint8_t home[BP_SEALED_HOME_BLOCK_BYTES];
} bp_sealed_control_answer;
BP_SEALED_EXPORT size_t bp_sealed_control_answer_encode(const bp_sealed_control_answer* answer, uint8_t* out, size_t capacity);
BP_SEALED_EXPORT bool bp_sealed_control_answer_decode(uint32_t version, const uint8_t* reply, size_t length, bp_sealed_control_answer* answer);

// The windowless purposes rewrap and fork (StoreFork.h).
#define BP_SEALED_PURPOSE_DONE 0
#define BP_SEALED_PURPOSE_SK_INVALID 1
#define BP_SEALED_PURPOSE_PH_INVALID 2
#define BP_SEALED_PURPOSE_PERSON_HALF_WRONG 3
#define BP_SEALED_PURPOSE_NO_WRAP 4
#define BP_SEALED_PURPOSE_NO_TARGET 5
#define BP_SEALED_PURPOSE_TRANSFER_WRONG 6
#define BP_SEALED_PURPOSE_SOURCE_WRONG 7
// Whether a ticket whose signed purpose is `ticket_purpose` and whose end is `expires` (seconds since 1970) admits the
// job `purpose` (rewrap or fork) at `now`. Any thread.
BP_SEALED_EXPORT bool bp_sealed_purpose_admits(const char* purpose, const char* ticket_purpose, double expires, double now);
// Profile process, a rewrap: D from sk's S and W and ph's P_k for (`key_id`, `generation`) under `branch`, then the
// wrap the server named a target for into `wrap` (60 bytes): W of the next generation (sk 0x03, ph 0x02;
// `next_generation` true) or a transfer's W_t (sk 0x04, ph 0x04, the transfer token's SHA-256 `token_hash`, 32 bytes,
// NULL when there is none). Arguments as bp_sealed_data_key_open's. D and every half stay inside. Any thread.
BP_SEALED_EXPORT int bp_sealed_rewrap(const uint8_t* sk_shared_x, const uint8_t* ph_shared_x, const char* ticket, const uint8_t* profile_id, const uint8_t* sk, size_t sk_length, const uint8_t* ph, size_t ph_length, const uint8_t* key_id, uint32_t generation, const uint8_t* branch, const uint8_t* token_hash, uint8_t* wrap, bool* next_generation);
// Profile process, the fork of a transfer: the sender's data key into `source_key` (32) from sk's S_t and W_t, ph's T,
// `token_hash` and the sender's store branch `source_branch` (16); this record's data key into `target_key` (32) and its
// wrap into `target_wrap` (60), from sk's W under the record's branch `target_branch` (16), else from `kept_wrap` (60,
// NULL for none) under `target_branch`, else new: then `target_branch` is written with a new branch and `born` is true.
// Any thread.
BP_SEALED_EXPORT int bp_sealed_fork_keys(const uint8_t* sk_shared_x, const uint8_t* ph_shared_x, const char* ticket, const uint8_t* profile_id, const uint8_t* sk, size_t sk_length, const uint8_t* ph, size_t ph_length, const uint8_t* key_id, uint32_t generation, const uint8_t* token_hash, const uint8_t* source_branch, const uint8_t* kept_wrap, uint8_t* target_branch, uint8_t* source_key, uint8_t* target_key, uint8_t* target_wrap, bool* born);
// Profile process, the fork of a copy of an own profile (a backup restored as a copy): the source's data
// key into `source_key` (32) from sk's source S (0x06) and W (0x07) with ph's source P_k (0x03), for the ticket's `src`
// key record `source_key_id` (16) and generation, under the copied store's branch `source_branch` (16); the target as
// bp_sealed_fork_keys makes it. BP_SEALED_PURPOSE_SOURCE_WRONG when the source does not open. Any thread.
BP_SEALED_EXPORT int bp_sealed_fork_copy_keys(const uint8_t* sk_shared_x, const uint8_t* ph_shared_x, const char* ticket, const uint8_t* profile_id, const uint8_t* sk, size_t sk_length, const uint8_t* ph, size_t ph_length, const uint8_t* source_key_id, uint32_t source_generation, const uint8_t* source_branch, const uint8_t* key_id, uint32_t generation, const uint8_t* kept_wrap, uint8_t* target_branch, uint8_t* source_key, uint8_t* target_key, uint8_t* target_wrap, bool* born);
// Where a fork of the profile folder `directory` stands: 0 nothing written in its place (the source is there), 1 the new
// store took its place and waits for its activation, -1 a state no fork leaves. A swap a crash cut is finished first.
BP_SEALED_EXPORT int bp_sealed_fork_stage(const char* directory);
// Profile process: writes the new store in `directory`.fork from the store at `source_root` (read through a clone in
// `directory`.fork-read), starting it there as this process's fork target with `target_key`, `target_branch` and `ssn`
// (lane 0 for what the profile process owns, lane 1 for what a network process owns, as the source's records say); `progress(context, done, total)` after each file, on the calling thread. The failure's English reason into
// `failure` (NUL-terminated, `capacity` bytes) when false. Then the caller writes its passport (bp_sealed_passport_compose
// on that root, final) and calls bp_sealed_fork_swap.
BP_SEALED_EXPORT bool bp_sealed_fork_store(const char* source_root, const char* directory, const uint8_t* source_key, const uint8_t* source_branch, const uint8_t* target_key, const uint8_t* target_branch, uint32_t ssn, void (*progress)(void* context, uint64_t done, uint64_t total), void* context, char* failure, size_t capacity);
// The written store takes `directory`'s name; the source goes to `directory`.fork-old. False, with nothing renamed, when
// the written store does not pass the exact check of a clean close against this process's passport for it. Any thread.
BP_SEALED_EXPORT bool bp_sealed_fork_swap(const char* directory);
// Once the new store is active: `directory`.fork-old and `directory`.fork-read go. Any thread.
BP_SEALED_EXPORT bool bp_sealed_fork_finish(const char* directory);

// The store's check (StoreVerify.h) and the end of a session's HSTS.
// bp_sealed_store_start on a network lane runs the check of the store's first start in the process, against the passport
// on disk: the files earlier launches left are this launch's from then on, and a store that does not pass is refused
// (false; its lane spent, no cut). A network lane's cut always carries hw, (ssn, lane, 0) before its first nonce.
// Profile process, after bp_sealed_passport_load (none: an empty manifest) and before the store's session: the paths
// from the root of the protected files that do not pass (`clean`: the last close was clean, or the open restores, so
// the disk must be the manifest exactly; otherwise the crash rules), NUL-terminated one after another into `out`; how
// many, or -1 off lane 0 or when `out` is too short. A tag table whose passport is durable but which had not taken its
// cut's blocks takes them here; a lane-0 file the crash rules admit is this process's from then on. Main thread.
BP_SEALED_EXPORT long bp_sealed_store_verify(const char* root, bool clean, char* out, size_t capacity);
// Profile process, in place of bp_sealed_store_verify when the person chose to open without the damaged data:
// every path the check names, and a database's companions, renamed to `<name>.bpstale`, which no check
// reads again; the named ones leave the next passport. How many paths were set aside (0: none was damaged), or -1 off
// lane 0, when a rename failed, or when the store still does not pass. Main thread.
BP_SEALED_EXPORT long bp_sealed_store_set_aside(const char* root, bool clean);
// Network process, main thread: the sealed session `session` uses the store at `root` (its storeAdmits), and its end
// (TicketGate::forget, whether or not its key is still held): every HSTS store of that root leaves the process's
// memory, its records unwritten, once no other bound session uses the root. Ending an unbound session does nothing.
BP_SEALED_EXPORT void bp_sealed_hsts_bind(uint64_t session, const char* root);
BP_SEALED_EXPORT void bp_sealed_hsts_end_session(uint64_t session);

// The bytes a session carried (TrafficCounter.h), counted in the engine, not outside it. The network process counts where its session's bytes pass; the
// profile process asks with the TrafficCounts kind of BPControl, whose payload is empty and whose reply is the report.
#define BP_SEALED_CONTROL_TRAFFIC_COUNTS 5
#define BP_SEALED_TRAFFIC_GENERATION_BYTES 16
// Hours a report carries at most.
#define BP_SEALED_TRAFFIC_HOURS 72
#define BP_SEALED_CONTROL_TRAFFIC_REPORT_MAX_BYTES (16 + 2 + 72 * 20)
// Adds what `session` received (`down`) and sent (`up`) to the current hour. Any thread; cheap enough for every packet.
BP_SEALED_EXPORT void bp_sealed_traffic_add(uint64_t session, uint64_t down, uint64_t up);
// The report of `session`'s hours, written into `out` only when `capacity` holds it; its length. Any thread.
BP_SEALED_EXPORT size_t bp_sealed_traffic_report(uint64_t session, uint8_t* out, size_t capacity);
// TrafficCounts: false for a payload that is not empty, or another version.
BP_SEALED_EXPORT bool bp_sealed_control_traffic_counts_decode(uint32_t version, const uint8_t* payload, size_t length);
typedef struct bp_sealed_traffic_hour {
    // Hours since the Unix epoch (UTC).
    uint32_t hour;
    uint64_t down;
    uint64_t up;
} bp_sealed_traffic_hour;
// The reply to TrafficCounts: the generation into `generation` (BP_SEALED_TRAFFIC_GENERATION_BYTES), the hours,
// oldest first, into `hours` (room for BP_SEALED_TRAFFIC_HOURS), their number into `count`. False for bytes that are
// not one whole report of `version`.
BP_SEALED_EXPORT bool bp_sealed_control_traffic_report_decode(uint32_t version, const uint8_t* reply, size_t length, uint8_t* generation, bp_sealed_traffic_hour* hours, size_t capacity, size_t* count);
// Network process, -[WKNetworkSessionDelegate URLSession:task:didFinishCollectingMetrics:]: what the NSURLSessionTask
// `task` carried over the network by its NSURLSessionTaskMetrics `metrics`, every transaction (redirects too), headers
// and bodies; a WebSocket task only its handshake headers. Any thread.
BP_SEALED_EXPORT void bp_sealed_traffic_add_metrics(uint64_t session, void* task, void* metrics);
// Network process: a received NSURLSessionWebSocketMessage's payload, UTF-8 for a string. Any thread.
BP_SEALED_EXPORT void bp_sealed_traffic_add_message(uint64_t session, void* message);

// The attempts log of WebRTC behind an exit (LocalAttempts.h).
// LocalAttempts, network process to profile process: the attempts a session's WebRTC made at this Mac or a local
// network, refused behind its exit. No reply.
#define BP_SEALED_CONTROL_LOCAL_ATTEMPTS 6
// The most entries one message carries, the longest host, and the longest payload.
#define BP_SEALED_LOCAL_ATTEMPTS_MAX 512
#define BP_SEALED_LOCAL_HOST_MAX 255
#define BP_SEALED_LOCAL_ATTEMPTS_MAX_BYTES (2 + BP_SEALED_LOCAL_ATTEMPTS_MAX * (8 + 2 + 4 + 1 + BP_SEALED_LOCAL_HOST_MAX))
// Network process: one refused attempt of `session`'s page (its WebPageProxyIdentifier) at `host` (a literal or a
// name) and `port`. True when it is the session's first since the last take: the caller sends them in a moment. An
// attempt at a destination already unsent counts on it. Any thread.
BP_SEALED_EXPORT bool bp_sealed_local_attempt_note(uint64_t session, uint64_t page, const char* host, uint16_t port);
// Network process: the session's unsent attempts as a LocalAttempts payload, which are then gone; 0 with none, and
// nothing is taken into an `out` shorter than BP_SEALED_LOCAL_ATTEMPTS_MAX_BYTES. Any thread.
BP_SEALED_EXPORT size_t bp_sealed_local_attempts_take(uint64_t session, uint8_t* out, size_t capacity);
// Calls `each` for every entry of a whole LocalAttempts payload of `version`, only once all of it decodes; false, and
// no call, for one that does not. Any thread.
typedef void (*bp_sealed_local_attempt_fn)(void* context, uint64_t page, const char* host, uint16_t port, uint32_t count);
BP_SEALED_EXPORT bool bp_sealed_control_local_attempts_decode(uint32_t version, const uint8_t* payload, size_t length, bp_sealed_local_attempt_fn each, void* context);
// Profile process: the app's observer of the attempts, each with the address of the page that made it (empty for a
// page the process no longer has). NULL stops observing. Any thread.
typedef void (*bp_sealed_local_attempts_observer)(void* context, const char* page_url, const char* host, uint16_t port, uint32_t count);
BP_SEALED_EXPORT void bp_sealed_local_attempts_observe(bp_sealed_local_attempts_observer observer, void* context);
// Profile process: hands one attempt to the observer, on the calling thread; false when nothing observes.
BP_SEALED_EXPORT bool bp_sealed_local_attempt_deliver(const char* page_url, const char* host, uint16_t port, uint32_t count);

// The TLS trust of a session behind its exit (TrustFetch.h).
// Network process, -[WKNetworkSessionDelegate URLSession:task:didReceiveChallenge:completionHandler:] for a server's
// trust (`trust`, a SecTrustRef) of `session`. On a direct route nothing changes and the answer is false. Behind an
// exit, or on a broken route, trustd's network fetching (AIA issuers, OCSP) is turned off for the trust; the trust is
// then evaluated, and while its chain stops at a certificate whose issuer is missing, that issuer is fetched by its
// http AIA address through `proxies` (an NSArray of the session's nw_proxy_config_t), only when `may_fetch`, kept for
// the session, and added to the trust's input certificates. True: the trust was taken, and `resume` (a block,
// void (^)(void)) is called once on the main queue when it is ready, where the caller takes the challenge again from
// the top; false: the caller goes on now, also for a trust taken before. Main thread.
// Superseded by bp_sealed_trust_take_checked: a trust whose fetching cannot be turned off gives false here, as a
// direct route does.
BP_SEALED_EXPORT bool bp_sealed_trust_take(uint64_t session, void* trust, void* proxies, bool may_fetch, void* resume);
// Network process: a TLS connection the session makes by itself (WebRTC's TURN over TLS; `parameters`, an
// nw_parameters_t) verifies its peer's trust with trustd's fetching off behind its exit, and in a member's session
// (bp_sealed_session_is_member) takes it only as bp_sealed_trust_member_take does. Nothing on a direct route
// of the owner's session. Any thread, before the connection is made.
BP_SEALED_EXPORT void bp_sealed_trust_lock_parameters(uint64_t session, void* parameters);
// Network process, ResourceResponse::platformCertificateInfo: a connection's peer trust (`trust`, a SecTrustRef) that
// CFNetwork keeps for a response, apart from the challenge's, which WebKit evaluates there when it is not evaluated
// yet, and reading its result evaluates it too (SecTrustGetTrustResult does on macOS 27). Called before either: while
// any session of the process names an exit, trustd's fetching goes off for it and the issuers the process fetched
// (bp_sealed_trust_take) that its chain names are added; a trust whose fetching is off already is left as it is. Any
// thread.
// Superseded by bp_sealed_trust_restrict_peer, which says when the trust must not be evaluated.
BP_SEALED_EXPORT void bp_sealed_trust_prepare_peer(void* trust);

// The birth of a store opened for use.
// Profile process, a store whose record is unborn: sk carries S and no W. D into `data_key` (32) and its wrap W into
// `wrap` (60) under `branch` (16, in and out). With `kept_wrap` (60, NULL for none), the birth store.bpstate kept and
// the server has not answered, under the `branch` given: D is that wrap opened, the key of the earlier birth, and
// `born` is false. Otherwise, or when the kept wrap does not open (a reset gave the record a new S), D and `branch` are
// new and `born` is true. Codes as bp_sealed_data_key_open's; an sk that carries a W is BP_SEALED_KEY_SK_INVALID, and
// BP_SEALED_KEY_NO_WRAP is never the answer. S, P_k and K stay inside and are wiped. Any thread.
BP_SEALED_EXPORT int bp_sealed_data_key_birth(const uint8_t* sk_shared_x, const uint8_t* ph_shared_x, const char* ticket, const uint8_t* profile_id, const uint8_t* sk, size_t sk_length, const uint8_t* ph, size_t ph_length, const uint8_t* key_id, uint32_t generation, const uint8_t* kept_wrap, uint8_t* branch, uint8_t* data_key, uint8_t* wrap, bool* born);

// A sealed profile's open bound to its ticket's state, and a TLS trust behind an exit refused unless its
// fetching is off.
#define BP_SEALED_PASSPORT_BOUND 0
#define BP_SEALED_PASSPORT_DOES_NOT_OPEN 1
#define BP_SEALED_PASSPORT_NOT_THE_SERVERS 2
// The passport's min_reader is above the format this core reads: ENGINE_TOO_OLD_FOR_PROFILE.
#define BP_SEALED_PASSPORT_TOO_NEW 3
// Profile process, in place of bp_sealed_passport_load: keeps the manifest of the passport `file` (NULL: none on disk)
// of the store started at `root` only when it is the state the server's signed ticket names: of its
// `branch` (16); with no committed root (`server_root` NULL) any passport or none; otherwise exactly `server_root` (32)
// and `server_rseq` when `exact` (a clean close, a restore's target), and after a crash that root or a later passport
// that names it among its pending roots. BP_SEALED_PASSPORT_NOT_THE_SERVERS refuses the whole store; nothing is kept
// then, nor when the passport does not open. It refuses too a passport written under the session's ssn or a later one
// by another process: the lanes' counters would give their nonces again.
BP_SEALED_EXPORT int bp_sealed_passport_load_bound(const char* root, const uint8_t* file, size_t file_length, const uint8_t* branch, const uint8_t* server_root, uint64_t server_rseq, bool exact);
// Network process, in place of bp_sealed_trust_take in the server-trust challenge: 1 when the trust is taken (resumed
// later, as bp_sealed_trust_take), 0 when WebKit's own handling goes on (a direct route, or trustd's fetching off
// already), -1 when trustd's fetching could not be turned off or read back off for it: the challenge is cancelled, and
// the trust never evaluated with fetching on. Any thread.
BP_SEALED_EXPORT int bp_sealed_trust_take_checked(uint64_t session, void* trust, void* proxies, bool may_fetch, void* resume);
// Network process, in place of bp_sealed_trust_prepare_peer: the same preparation; false when trustd's fetching could
// not be turned off for it while a session names an exit, and then the trust is not evaluated (no certificate info).
// Any thread.
BP_SEALED_EXPORT bool bp_sealed_trust_restrict_peer(void* trust);

// The write right (WriteRight.h).
#define BP_SEALED_WRITE_RIGHT_NONE 0
#define BP_SEALED_WRITE_RIGHT_HELD 1
#define BP_SEALED_WRITE_RIGHT_ENDED 2
#define BP_SEALED_CONTROL_END_WRITE_RIGHT 7
// Profile and network process: the right of the ticket of write generation `generation` to change this process's
// stores until `end` (mach_continuous_time). The first fixes the generation; a renewed ticket of the same generation
// moves the end. False for another generation, an end not in the future or a right that ended: the right ends then,
// and with it the process's nonce lane, for good. Any thread.
BP_SEALED_EXPORT bool bp_sealed_write_right_hold(uint32_t generation, uint64_t end);
// A final refusal from the server, or the right's holder is gone: the right and the lane end now. Any thread.
BP_SEALED_EXPORT void bp_sealed_write_right_end(void);
// BP_SEALED_WRITE_RIGHT_*: none held, held before its end, or ended (a look past the end ends it). Any thread.
BP_SEALED_EXPORT int bp_sealed_write_right_state(void);
// EndWriteRight: an empty payload. Any thread.
BP_SEALED_EXPORT bool bp_sealed_control_end_write_right_decode(uint32_t version, const uint8_t* payload, size_t length);

// Adopt: a profile from before sealing written again as a sealed store
// (StoreAdopt.h; bp_sealed_fork_copy_keys serves the same copy). The record is born as any new one (bp_sealed_data_key_birth, then bp_sealed_data_key_open
// once the server holds W); these write the store, put it in the folder's place and remove the open folder.
// Whether an open ticket (`ticket_purpose`) admits the job at `now`: with its `adopt` field, or without it once this Mac
// began the job (`begun`), before its end `expires` (seconds since 1970). Any thread.
BP_SEALED_EXPORT bool bp_sealed_adopt_admits(const char* ticket_purpose, bool adopt, bool begun, double expires, double now);
// Where an adopt of the profile folder `directory` stands: 0 the open folder is in its place, 1 the sealed store took it
// and waits for its activation, -1 a state no adopt leaves. A swap a crash cut is finished first. Any thread.
BP_SEALED_EXPORT int bp_sealed_adopt_stage(const char* directory);
// Profile process: writes the sealed store in `directory`.adopt from the open folder `directory` (read through a clone
// in `directory`.adopt-read), starting it there as this process's fork target on lane 0 with `target_key`,
// `target_branch` and `ssn`, and reads every file back; `progress` as bp_sealed_fork_store's. The failure's English
// reason into `failure` when false. Then the caller writes its passport, final, and calls bp_sealed_adopt_swap.
BP_SEALED_EXPORT bool bp_sealed_adopt_store(const char* directory, const uint8_t* target_key, const uint8_t* target_branch, uint32_t ssn, void (*progress)(void* context, uint64_t done, uint64_t total), void* context, char* failure, size_t capacity);
// The written store takes `directory`'s name; the open folder goes to `directory`.adopt-old. Any thread.
BP_SEALED_EXPORT bool bp_sealed_adopt_swap(const char* directory);
// Once the sealed store is active: `directory`.adopt-old (the open folder) and `directory`.adopt-read go. Any thread.
BP_SEALED_EXPORT bool bp_sealed_adopt_finish(const char* directory);

// A session opened by someone other than the profile's owner trusts only the system's anchors (MemberTrust.h).
#define BP_SEALED_TICKET_ROLE_REFUSED 0
#define BP_SEALED_TICKET_ROLE_OWNER 1
#define BP_SEALED_TICKET_ROLE_MEMBER 2
// The role a ticket's claims (`claims`, the JSON of its middle part) give its session: BP_SEALED_TICKET_ROLE_OWNER without
// `own` or with `own` equal to `sub`; BP_SEALED_TICKET_ROLE_MEMBER with both non-empty strings and different;
// BP_SEALED_TICKET_ROLE_REFUSED for anything else. Any thread.
BP_SEALED_EXPORT int bp_sealed_ticket_role(const uint8_t* claims, size_t length);
// Network process, TicketGate: whether the session is a member's, set before it is made. A session never set is the
// owner's. Any thread.
BP_SEALED_EXPORT void bp_sealed_session_member_set(uint64_t session, bool member);
BP_SEALED_EXPORT bool bp_sealed_session_is_member(uint64_t session);
// Network process, in the server-trust challenge after bp_sealed_trust_take_checked: 0 when WebKit's own handling goes on
// (the owner's session, or a member's whose `trust` was taken and ends at a system anchor), 1 when the trust is taken:
// it is evaluated as it is, and `resume` (a block, void (^)(void)) is called once on the main queue, where the caller
// takes `challenge` (any Objective-C object that comes back the same, which the verdict is kept on) again from the top;
// -1 when the challenge is to be cancelled: the trust did not evaluate, or its verdict owes something to the Mac's user
// or admin (MemberTrust::accepts: its chain ends at an anchor the system's set, the system trust-settings domain, does
// not hold; a certificate of it has user or admin trust settings; or it is not trusted with the system's set as its
// only anchors). Main thread.
BP_SEALED_EXPORT int bp_sealed_trust_member_take(uint64_t session, void* challenge, void* trust, void* resume);


// What a store and its ticket carry beyond the basics: claims the core must understand, a head revision, bound forks
// (SPEC.md "Tickets: crit and fmt", "The passport's head", "A fork bound to the source's state").
#define BP_SEALED_TICKET_ADMITTED 0
#define BP_SEALED_TICKET_REFUSED 1
#define BP_SEALED_TICKET_FORMAT_TOO_NEW 2
// Whether a ticket's claims (the JSON of its middle part) may be acted on: BP_SEALED_TICKET_REFUSED for claims that do
// not read, a `fmt` that is not a whole number, or a `crit` that is not an array of claim names this core knows (the
// names listed in TicketClaims.h, a nested field by its path, "src.st"); BP_SEALED_TICKET_FORMAT_TOO_NEW for a `fmt` above the format this
// core reads. A ticket without `fmt` or `crit` asks neither. Any thread.
BP_SEALED_EXPORT int bp_sealed_ticket_claims_admit(const uint8_t* claims, size_t length);
// Profile process: the head revision `hrev` and unpublished-changes flag `dirty` every passport of the store at `root`
// composed or sealed after this carries. Without it a passport carries what the loaded passport did (0
// and false for a store never given one). False when no store was started at `root` on lane 0. Any thread.
BP_SEALED_EXPORT bool bp_sealed_passport_set_head(const char* root, uint64_t hrev, bool dirty);
// Profile process: bp_sealed_fork_store whose source passport must also be the state the server committed for the
// source, by bp_sealed_passport_load_bound's rule: of `source_branch`; with no committed root (`source_committed_root`
// NULL) any passport; otherwise exactly that root (32) and `source_rseq` when `source_exact`, and after a crash that
// root or a later passport naming it among its pending roots. Any thread.
BP_SEALED_EXPORT bool bp_sealed_fork_store_bound(const char* source_root, const char* directory, const uint8_t* source_key, const uint8_t* source_branch, const uint8_t* source_committed_root, uint64_t source_rseq, bool source_exact, const uint8_t* target_key, const uint8_t* target_branch, uint32_t ssn, void (*progress)(void* context, uint64_t done, uint64_t total), void* context, char* failure, size_t capacity);

// After a store's last cut WebKit removes nothing of it (ITP, eviction, its own cleanup).
#define BP_SEALED_REMOVAL_ALLOWED 1
#define BP_SEALED_REMOVAL_REFUSED 0
#define BP_SEALED_REMOVAL_REFUSED_FIRST (-1)
// Whether WebKit may remove, rename away or truncate the file or folder at `path`: BP_SEALED_REMOVAL_ALLOWED when no
// store of this process holds it or this process's lane is not spent; once it is spent (the process's last cut, its
// write right's end, a store its check refused) BP_SEALED_REMOVAL_REFUSED_FIRST the first time this process is asked
// for `path`, for the caller to log once, and BP_SEALED_REMOVAL_REFUSED after. Any thread.
BP_SEALED_EXPORT int bp_sealed_store_removal(const char* path);

#ifdef __cplusplus
}
#endif

#endif
