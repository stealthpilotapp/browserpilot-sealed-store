# The BrowserPilot sealed store

Format version 1. This document specifies how BrowserPilot keeps a profile's site data on disk, the keys that data is
encrypted under, the protocol between the app and the server that decides which state of a store may open, and every
field about a profile that leaves the Mac. Code cites it as "SPEC.md §N".

Where this document and the code disagree, the code is right and this document has a bug.

## Contents

1. [Overview and threat model](#1-overview-and-threat-model)
2. [Conventions](#2-conventions)
3. [Keys and derivation](#3-keys-and-derivation)
4. [File formats](#4-file-formats)
5. [Store state protocol](#5-store-state-protocol)
6. [Tickets and proofs](#6-tickets-and-proofs)
7. [Person key](#7-person-key)
8. [What leaves the Mac](#8-what-leaves-the-mac)
9. [Readable files](#9-readable-files)
10. [The WebKit layer](#10-the-webkit-layer)
11. [Versioning](#11-versioning)
12. [Test vectors](#12-test-vectors)

## 1. Overview and threat model

### 1.1 What the store is

A profile is a folder. The sites a profile visits keep data in it through WebKit: cookies, LocalStorage, IndexedDB,
Cache Storage, service workers, the origin private file system (OPFS), the HTTP cache, HSTS records and small files
such as device-id salts. In a sealed profile every one of these is written through the layer this repository holds and
is encrypted from its first byte under keys derived from the profile's **data key** D.

D exists in readable form only inside the processes of an open profile. On disk and on the server it exists only as a
**wrap** W: D encrypted under a key K derived from two halves, the **server half** S that the server holds and the
**person half** P_k derived from a root key P that only the person's Macs hold (§3). Opening a profile needs both.

The parties:

| Party | Role |
|---|---|
| Profile process | One per open profile. Holds the ticket, P_k for the profile, the agreement key that receives S, derives D, writes the store's state files and the passport (lane 0) |
| Network process | WebKit's network process of that profile, launched by the profile process. Receives D from the profile process over WebKit's own IPC after a challenge, writes cookies, HSTS and the databases it opens (its own lane) |
| Web processes | Render pages. Read and write OPFS sectors with a per-file key the network process hands them; hold no other key |
| Window host | The app's native process that holds the person's root P in the Keychain (§7). It hands a profile process P_k sealed to that process's agreement key, never P |
| Controller | The app's logic. Carries proofs and tickets between the processes and the server. It never holds S, P_k, K or D. It holds P only as the spare key's text (§7.4), on its way between the window host and the app's own page: while the spare key sheet shows it, and when a person types a spare key back or enters one on a new Mac |
| Server | `api.stealthpilot.app`. Signs tickets, keeps S and W per key record, the store record (§5.1) and the ticket's limits |
| Seal | A small private module linked into the release's WebKit. See §1.5 |

### 1.2 Attackers

The design considers these attackers:

1. **A thief of a profile folder**: someone who has a copy of the folder, from a backup, a stolen disk or a shared
   file, and nothing else.
2. **A holder of the server's data**: someone who has the whole server database, its backups and every object in the
   server's storage, including someone inside the operator. This attacker also controls the server's answers.
3. **A network observer** between the Mac and the server, or between a profile and the sites it visits.
4. **A copied or rolled-back folder** presented to the app by the folder's own owner or by anyone with write access to
   the disk: an older copy, a copy opened on two Macs, a file removed or replaced.

### 1.3 What is protected

- Against (1) and (2), separately and together: the content of every file of the store (§4) and the names of the
  files whose plain names would be a site's (§4.13). Neither attacker holds both halves of K: (1) has no S and no P;
  (2) has S and W but no P, and P is never sent to the server in readable form (§7).
- Against (2): the server can refuse to give S (that is how plan limits and deletion work) and can delay or deny
  service; it cannot obtain D. It cannot give a new Mac a root of its own either: the new Mac opens only an envelope
  made with the private key of the Mac whose code the person confirmed on both Macs, and keeps its root only when
  that root's mark is the account's (§7.5).
- Against (3): requests travel over TLS; the fields in §8 are all the server receives. The fields that carry key
  material (sk, ph, envelopes) are encrypted to keys that the receiving process alone holds.
- Against (4): a passport authenticates the set of protected files and their state (§4.11); the server keeps the
  root of the latest committed passport and refuses an older one (§5). Every encryption under a session key takes a
  nonce no other encryption under that key has taken (§5.3). One process writes a store at a time (§5.9).

### 1.4 Out of scope

- **An open profile inside the app.** A browser reads what it shows: while a profile is open, D is in the memory of its
  profile and network processes, and a page's data is in the memory of its web process. A changed build of the app,
  or an update the person installs, can read what is open in it. Browser extensions in a profile see its pages.
- **A changed build.** These guarantees hold for the code in this repository in an app that contains it. A release
  records which layer it was built with (§11.4).
- **A Mac without System Integrity Protection, or a virtual machine.** Other software there can read a process's
  memory.
- **The person's own keys.** The person holds P, so the person can open their own profiles and, with tools, read
  their D. Taking the app apart or reading memory on one's own Mac yields the keys of one's own profiles, not anyone
  else's. The person who opens a profile sees everything the site shows.
- **Loss of every copy of P.** With the Keychain record, the spare key (§7.4) and every Mac that held P gone, nobody
  can open those profiles.
- **Files outside the store.** The files of §9 stay readable on purpose.

### 1.5 The seal

The seal is a private module of a few functions (§6.8) linked into the release's WebKit. It proves to the server that a
request comes from a release of the app and not from a script, and it makes the network process accept only its own
profile process's answer. It protects plan limits, not data: it holds no key to any profile's data, and if it were
published every profile's data would stay exactly as sealed. Published, it would let a person take the data key of
their own profiles out of the app outside the limits. The public build links `seal/SealStub.cpp`, which passes every
test, verifies tickets of a test server only, and opens nothing the production server gave a ticket for.

## 2. Conventions

- **Integers** are unsigned and big-endian unless a field says otherwise. The one exception is the AES-XTS tweak,
  whose data unit number is little-endian as IEEE 1619 defines it (§3.6).
- `‖` is concatenation. `0` in a byte string is one byte 0x00. `"label"` is the ASCII bytes of the label without a
  terminator.
- `info(label, f1, f2, …)` = `"label" ‖ 0x00 ‖ f1 ‖ f2 ‖ …`: every field after the zero byte has a fixed length, so
  the encoding is unambiguous.
- **Magic**: a file's first 8 bytes are a 5-character ASCII magic followed by three zero bytes, e.g.
  `42 50 44 42 31 00 00 00` for `BPDB1`.
- **base64url** is RFC 4648 §5 without padding. Every reader accepts exactly one spelling: a value that does not
  re-encode to the same text is refused. `.wmprofile` envelopes (§7.6) use standard base64 with the same rule.
- Sizes: keys 32 bytes; XTS keys 64 bytes (two AES-256 keys, data key first); ids, branches, tokens and salts 16 bytes;
  roots and hashes 32 bytes; GCM nonces 12 bytes; GCM tags 16 bytes; P-256 public keys 65 bytes (X9.63 uncompressed,
  `04 ‖ X ‖ Y`).
- A uuid (a profile id `pid`) is its 16 bytes when it is an input to a derivation, and its lowercase text form in JSON.

**Primitives.**

| Primitive | Definition | Implementations |
|---|---|---|
| AES-256-GCM | NIST SP 800-38D, 12-byte nonce, 16-byte tag; output `ciphertext ‖ tag` | CommonCrypto `CCCryptorGCMOneshotEncrypt/Decrypt`; Go `crypto/cipher` |
| AES-256-XTS | IEEE 1619, 4096-byte or shorter data units | CommonCrypto `kCCModeXTS` |
| HKDF-SHA256 | RFC 5869. An absent salt is 32 zero bytes | CommonCrypto `CCDeriveKey`; Go `crypto/hkdf` |
| HMAC-SHA256, SHA-256 | FIPS 198-1, FIPS 180-4 | CommonCrypto; Go `crypto/hmac`, `crypto/sha256` |
| ECDH P-256 | The shared secret is the X coordinate (32 bytes), as RFC 5903 takes it | Security framework `kSecKeyAlgorithmECDHKeyExchangeStandard`; Go `crypto/ecdh` |
| ECDSA P-256 (ES256) | JWS signatures, raw `r ‖ s` (64 bytes) | Security framework (process keys in the Secure Enclave); Go `crypto/ecdsa` |
| X25519, Ed25519 | `.wmprofile` envelopes (§7.6) | Go `crypto/ecdh`, `crypto/ed25519` |
| Random bytes | The system CSPRNG | `CCRandomGenerateBytes`, `SecRandomCopyBytes`; Go `crypto/rand` |

The core never falls back: a wrong input size or a failed authentication is a refusal.

## 3. Keys and derivation

### 3.1 The key tree

```
P  person root, 32 random bytes, per account                  (§7.1)
├── key_check   = HKDF(P, info("bp/person/check/v1"))                         8 bytes
├── proxy salt  = HKDF(P, info("bp/proxy-fp-salt/v1"))                       32
├── K_app       = HKDF(P, info("bp/app/files/v1"))                           32   (§4.12)
│   └── K_prof  = HKDF(K_app, info("bp/app/profile/v1", pid))                32
│       ├── name key = HKDF(K_prof, info("bp/app/name/v1"))                  32
│       └── file key = HKDF(K_prof, salt, info("bp/file/v1"))                32
└── P_k         = HKDF(P, info("bp/person/half/v1", kid, be32(kg)))          32   person half of key record (kid, kg)
    ├── K_card  = HKDF(P_k, info("bp/card/v1"))                              32
    └── K_sm    = HKDF(P_k, info("bp/sync-manifest/v1"))                     32

S   server half of key record (kid, kg), 32 random bytes, held by the server
K   = HKDF(S ‖ P_k, info("bp/wrap/v1", kid, be32(kg)))                      32   wrap key
W   = wrap of D under K                                                      60   (§3.3)

D   data key, 32 random bytes, per store
└── store key[kind] = HKDF(D, salt = br, info(label[kind]))                 32 or 64   (§3.4)
    ├── file key    = HKDF(store key, salt = file salt, info("bp/file/v1")) same size  (§3.4)
    └── (jar, webcrypto, proxy, hsts, manifest_enc, manifest_mac, header_mac are used directly)

S_t transfer half, 32 random bytes, per transfer, held by the server
T   transfer secret, 32 random bytes, made by the sender's window host, never sent to the server
K_t = HKDF(S_t ‖ T, info("bp/wrap-transfer/v1", SHA-256(token)))            32
W_t = wrap of the sender's D under K_t                                      60   (§3.3)
```

- `kid` (key id, 16 random bytes) and `kg` (generation, u32) name a profile's key record on the server. A profile has
  one key record at a time; a new generation gives a new S and a new P_k.
- `br` (branch, 16 random bytes) is made with D at a store's birth (§5.4) and changes only when a new D is made. It is
  the HKDF salt of every store key, so a passport or file of one branch never opens as another branch's.
- Neither half alone gives K. The server holds S and W; the person's Macs hold P. D is derived where both meet: in the
  profile process of an open profile.
- K_card, K_sm and the store key `digest` are derived by every implementation and pinned by the vectors (§12); no
  component in this repository uses them yet. The proxy salt is given to the app on request and not used by any
  component in this repository.

### 3.2 Labels

Every label is a contract between the layer, the server's package and the app: changing one makes every existing key
unreadable.

| Label | Use | IKM | Salt | Info fields | Output |
|---|---|---|---|---|---|
| `bp/person/check/v1` | key_check | P | — | — | 8 |
| `bp/person/half/v1` | P_k | P | — | kid (16), be32(kg) | 32 |
| `bp/proxy-fp-salt/v1` | proxy salt | P | — | — | 32 |
| `bp/wrap/v1` | K | S ‖ P_k | — | kid (16), be32(kg) | 32 |
| `bp/wrap-transfer/v1` | K_t | S_t ‖ T | — | SHA-256(token) (32) | 32 |
| `bp/store/<kind>/v1` … | store keys, §3.4 | D | br | — | 32 or 64 |
| `bp/file/v1` | file key | store key or K_prof | file salt (16) | — | as the IKM |
| `bp/card/v1` | K_card | P_k | — | — | 32 |
| `bp/sync-manifest/v1` | K_sm | P_k | — | — | 32 |
| `bp/app/files/v1` | K_app | P | — | — | 32 |
| `bp/app/profile/v1` | K_prof | K_app | — | pid (16) | 32 |
| `bp/app/name/v1` | name key | K_prof | — | — | 32 |
| `bp/sk/v2` | sk's key, §3.5 | ECDH X | SHA-256(ticket) | pid (16) | 32 |
| `bp/ph/v1` | ph's key, §3.5 | ECDH X | SHA-256(ticket) | pid (16) | 32 |
| `bp/person-envelope/v2` | a root's envelope, §7.5 | ECDH X (e, pub_new) ‖ ECDH X (giver, pub_new) | the pairing's transcript hash, §7.5 | — | 32 |
| `bp/relseal/v1` | a release key's wrap, §6.8 | ECDH X | SHA-256(rel) | rel (16) | 32 |

Labels that are not HKDF infos:

| Label | Construction |
|---|---|
| `bp/w/v1` | AAD of W: `info("bp/w/v1", kid, be32(kg), br)` |
| `bp/wt/v1` | AAD of W_t: `info("bp/wt/v1", SHA-256(token), br)`, `br` the sender's branch |
| `bp/pg/v1` | AAD of a database page: `info("bp/pg/v1", file salt, place (1), be64(index))` (§4.3) |
| `bp/bl/v1` | AAD of an immutable file's chunk: `info("bp/bl/v1", file salt, be64(chunk), last (1))` (§4.6) |
| `bp/jar/v1`, `bp/wk/v1`, `bp/px/v1`, `bp/hs/v1` | AAD of a file encrypted once: `info(label, file salt, br)` (§4.8) |
| `bp/af/v1` | AAD of an app file's record (§4.12) |
| `bp/place/v1` | an immutable file's place: `SHA-256(info("bp/place/v1") ‖ path)` (§4.6) |
| `bp/tag-journal/v1` | a tag journal's MAC (§4.5) |
| `bp/pair-commit/v1`, `bp/pair-code/v1` | the pairing of a new Mac (§7.5) |
| `bp/device-salt-name/v1` | the name of a device-id salt file (§4.13) |

### 3.3 Wraps

```
W   = nonce (12, random) ‖ AES-256-GCM(K,   nonce, D, AAD = info("bp/w/v1", kid, be32(kg), br))         60 bytes
W_t = nonce (12, random) ‖ AES-256-GCM(K_t, nonce, D, AAD = info("bp/wt/v1", SHA-256(token), br))       60 bytes
```

W binds D to its key record, its generation and its branch: a W moved to another record, generation or branch does
not open. K encrypts exactly once (one D per (kid, kg, br) birth), and K_t encrypts once (a transfer token is used for
one transfer), so a random nonce under them cannot repeat.

### 3.4 Store keys and file keys

`store key[kind] = HKDF(D, salt = br, info(label))`:

| Kind | Label | Size | Used for |
|---|---|---|---|
| `db` | `bp/store/db/v1` | 32 | database pages, through a file key |
| `walhdr` | `bp/store/walhdr/v1` | 64 | WAL headers and frame headers (XTS), through a file key |
| `blob` | `bp/store/blob/v1` | 32 | immutable files, through a file key |
| `opfs` | `bp/store/opfs/v1` | 64 | OPFS sectors (XTS), through a file key |
| `jar` | `bp/store/jar/v1` | 32 | `Cookies.bpjar`, directly |
| `manifest_enc` | `bp/store/manifest/enc/v1` | 32 | the passport's sealed part, directly |
| `manifest_mac` | `bp/store/manifest/mac/v1` | 32 | the manifest's root (HMAC), directly |
| `header_mac` | `bp/store/header/mac/v1` | 32 | the common header's MAC and the tag journal's MAC, directly |
| `webcrypto` | `bp/store/webcrypto/v1` | 32 | `WebCryptoMasterKey.bpk`, directly |
| `proxy` | `bp/store/proxy/v1` | 32 | `proxy.bpx`, directly |
| `digest` | `bp/store/digest/v1` | 32 | not used |
| `hsts` | `bp/store/hsts/v1` | 32 | `HSTS.bphs`, directly |

`file key = HKDF(store key, salt = file salt, info("bp/file/v1"))`, as long as the store key: one key per file, from
the 16 random bytes of the file's salt in its header (§4.2).

### 3.5 sk and ph: fields sealed to a profile process

A ticket (§6.2) travels with **sk**, the server's key material for the profile process. The window host gives the
profile process **ph**, the person halves. Both are sealed to the profile process's **agreement key**, a P-256 key the
process makes in the Secure Enclave and names in its open proof as `kx`; the server repeats `kx` in the signed ticket.

```
field  = version (1) ‖ E (65, the sender's one-time P-256 public key) ‖ AES-256-GCM(key, 0^12, records, AAD = SHA-256(ticket))
key    = HKDF(X, salt = SHA-256(ticket), info(label, pid))
X      = ECDH(e, kx) = ECDH(kx_private, E)
records = (type (1) ‖ be16(length) ‖ value)*
```

`ticket` is the ASCII text of the compact JWS it travels with, so the field cannot be moved to another ticket.

| Field | Version | Label | Types | Order |
|---|---|---|---|---|
| sk | 2 | `bp/sk/v2` | 1 to 7, each at most once | any |
| ph | 1 | `bp/ph/v1` | 1 to 4, each at most once | strictly increasing |

sk records:

| Type | Name | Value |
|---|---|---|
| 0x01 | S | the record's server half |
| 0x02 | W | the record's wrap; absent while the store is unborn (§5.4) |
| 0x03 | S next | the next generation's server half, for a rewrap that changes the generation |
| 0x04 | S_t | a transfer's half: in the sender's rewrap, and in the recipient's fork |
| 0x05 | W_t | the transfer's wrap, in the recipient's fork |
| 0x06 | S source | a copy's source record's server half (fork of a restored copy, §5.11) |
| 0x07 | W source | a copy's source record's wrap |

ph records:

| Type | Name | Value |
|---|---|---|
| 0x01 | P_k | the person half for the ticket's (kid, kg) |
| 0x02 | P_k next | for (kid, kg + 1): only in a rewrap ticket's ph |
| 0x03 | P_k source | for the ticket's `src` (kid, kg): only in a fork ticket's ph |
| 0x04 | T | a transfer secret: only in a rewrap or fork ticket's ph |

A truncated record, an unknown, repeated or (for ph) misplaced type is refused: the process acts only on what it fully
reads. The window host takes `pid`, `kid`, `kg`, `kx`, `pur` and `src` for ph from a ticket whose server signature it
verified, never from the controller, so P_k goes only to a key the server saw in a proof it checked.

### 3.6 Nonces

| Nonce | Bytes | Used under |
|---|---|---|
| Session nonce | `be32(ssn) ‖ be16(lane) ‖ be48(counter)` | every key a store's processes encrypt with repeatedly: database pages, the passport, the files encrypted once |
| Chunk nonce | `0^4 ‖ be64(n)` | an immutable file's chunk n under its own file key (§4.6); an app file's record n under its own file key (§4.12) |
| Random | 12 random bytes | W, W_t |
| Zero | `0^12` | sk, ph, a root's envelope, a release key's wrap (§3.7) |

The XTS data unit number of a sector is `n` little-endian in the 16-byte tweak (IEEE 1619).

The session nonce's rules (§5.3): `ssn` is given by the server to each accepted open; `lane` names the process (0 the
profile process, 1 and above each launch of its network process, in order, never reused under one `ssn`); `counter`
starts at 1, takes each value once, never wraps, and ends at 2^48 − 1, after which the process encrypts nothing more.
The counter is per process, not per key: one counter for every key the process encrypts with.

### 3.7 Zero nonces and single-use keys

Four constructions use AES-256-GCM with a nonce of 12 zero bytes: sk, ph (§3.5), a root's envelope (§7.5) and a
release key's wrap (§6.8). Each is safe for one reason that holds by construction: **its key encrypts exactly once**.
The key is derived by HKDF from an ECDH secret with a sender key pair made new for that one encryption (`E`), so no two
encryptions share a key and GCM's requirement that a (key, nonce) pair never repeat holds without a nonce.

This is the shape of HPKE's base mode (RFC 9180): an ephemeral KEM key, a key schedule from the shared secret and a
context, one AEAD encryption. The differences: the context here is the HKDF salt and info (the ticket's hash and the
profile id for sk and ph; the pairing's transcript hash for an envelope) rather than HPKE's labeled extraction;
the AAD repeats that context; and each field is one message, so HPKE's sequence-number nonce is never needed.

Chunk nonces (§3.6) rely on the same rule at file scale: an immutable file's key comes from a fresh random 16-byte
salt and the file is written once, start to end, never rewritten in place.

## 4. File formats

### 4.1 The folder

| Path from the profile folder | Format | Kind code | Writer |
|---|---|---|---|
| `store.bpstate` | BPST1, §4.9 | — | profile process |
| `store.bppass` | BPPS1 with a BPMF1 inside, §4.10–4.11 | 8 | profile process |
| `store.lock` | empty; `flock` held by the profile process for its life | — | profile process |
| any SQLite database (`*.sqlite3`, `*.db`, `LocalStorage/…`, …) | BPDB1, §4.3 | 1 | the process that opens it |
| `<database>-wal` | the database's WAL, §4.3 | — | as above |
| `<database>-shm` | SQLite's shared-memory index, page numbers only | — | as above |
| `<database>.bpt` | BPTT1, §4.4 | 2 | as above |
| `<database>.bpt-new`, `<database>.bpt-held` | BPTJ1, BPTH1, §4.5 | — | as above |
| HTTP cache bodies and records, Cache Storage, service-worker scripts, IndexedDB blobs, salts, origin files | BPBL1, §4.6 | 3 | network or profile process |
| `Origins/<top>/<frame>/FileSystem/…` | BPOF1, §4.7 | 4 | network process (header), web process (sectors) |
| `Cookies.bpjar` | BPCJ1, §4.8 | 5 | network process |
| `WebCryptoMasterKey.bpk` | BPWK1, §4.8 | 6 | profile process |
| `proxy.bpx` | BPPX1, §4.8 | 7 | profile process |
| `HSTS.bphs` | BPHS1, §4.8 | 10 | network process |
| `*.bpaf` | BPAF1, §4.12 | 9 | the app (no current writer) |
| `bp-staging/p-*/` | a process's staging folder, §5.10 | — | each writing process |
| `bpvfs-<pid>.json` | SQLite counters of a test probe; readable | — | probe only |
| `<path>.bpstale` | a damaged file set aside at the person's choice, §5.8 | — | profile process |

A **protected file** is one the passport names: a database (BPDB1) and the four files encrypted once (BPCJ1, BPWK1,
BPPX1, BPHS1). Immutable files (BPBL1) and OPFS files (BPOF1) are not named by a passport (§5.12).

### 4.2 The common header

BPDB1, BPTT1, BPBL1, BPOF1, BPCJ1, BPWK1, BPPX1 and BPHS1 start with one 4096-byte header:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic |
| 8 | 4 | version, 1 |
| 12 | 4 | kind code (§4.1) |
| 16 | 16 | salt: 16 random bytes, new for each file |
| 32 | 16 | br, the store's branch |
| 48 | 12 | birth: a session nonce (§3.6) the writer spent for this file |
| 60 | 8 | zero |
| 68 | 16 | BPOF1: the length cell (§4.7); every other kind: zero |
| 84 | 570 | zero |
| 654 | 32 | BPBL1: the place cell (§4.6); every other kind: zero |
| 686 | 3378 | zero |
| 4064 | 32 | MAC = HMAC-SHA256(store key `header_mac`, bytes 0–4063 with bytes 68–83 taken as zeros) |

A reader refuses a header whose magic and kind disagree, whose version is not 1, whose reserved bytes are not zero,
whose MAC does not verify, or whose branch is not the store's. The MAC authenticates the kind, salt, branch, birth and
place; the OPFS length cell is outside it (§4.7). The birth orders files against a cut (§5.7): a file born after the
last passport's thresholds is new, and must be authentic and newer, never an older file put back.

### 4.3 BPDB1: databases and the SQLite VFS

Every SQLite database in a sealed store is opened through the VFS `bpvfs`, which the layer makes the process's
default VFS: a file outside every sealed store passes to the system VFS untouched; a file inside one never falls back,
and an open that cannot seal fails.

**The main file** is the common header, then SQLite's pages where an unsealed file has them: page n (1-based) at
offset `4096 + 4096 (n − 1)`. The page size is 4096 and SQLite reserves 32 bytes at the end of each page
(`SQLITE_FCNTL_RESERVE_BYTES`); a first page that says another page size or reserve is refused on write.

```
sealed page (4096) = ciphertext (4064) ‖ nonce (12) ‖ tag (16) ‖ 0^4
ciphertext ‖ tag   = AES-256-GCM(file key, nonce, plain[0..4063], AAD = info("bp/pg/v1", salt, place, be64(index)))
file key           = HKDF(store key db, salt, info("bp/file/v1"))
```

| | place | index |
|---|---|---|
| main file | 0 | the page number |
| WAL | 1 | the byte offset of the page's frame |

The nonce is a session nonce of the writing process. A new database is made with its header and its first page in one
synced write: an empty table b-tree with 4096-byte pages, 32 reserved bytes and WAL as its journal mode (file format
2), so WebKit and the system's own code find the layout the cipher needs. The page that holds SQLite's lock bytes
(offset 1 GiB, page 262145) is never written or read by SQLite and stays a hole of zeros. Reads past the end are zeros;
a page cut short is an authentication failure. Memory-mapped I/O is off. A rollback journal is never opened: only WAL
is used, and temporary files stay in memory.

**The WAL** (`<database>-wal`) has no header of its own; its keys come from the main file's salt.

```
WAL header (32)          = AES-256-XTS(walKey, data unit 0, plain header)
frame header (24) at o   = XTS(walKey, unit o,     bytes 0–15), then XTS(walKey, unit o + 8, bytes 8–23) of the result
frame page (4096) at o+24 = a sealed page, place 1, index o
walKey                    = HKDF(store key walhdr, salt, info("bp/file/v1"))      64 bytes
frame offset o            = 32 + i (24 + 4096) for frame i
```

The WAL header and frame headers are confidential, not authenticated: SQLite's own salts and checksums in them decide
where the log ends, and a header that does not decrypt to a valid one ends the log as a torn write does. Each frame's
page is authenticated. The manifest (§4.10) records the WAL header's two salts, the number of frames written since that
header, and a **frame chain**:

```
chain_0     = 0^32
chain_{i+1} = SHA-256(chain_i ‖ be64(offset of frame i) ‖ last 32 bytes of frame i's sealed page)
```

so a cut names the exact frames on disk.

### 4.4 BPTT1: tag tables

`<database>.bpt` is the common header (kind 2, its own salt) followed by the database's **entries**: entry n − 1 is the
last 32 bytes (nonce ‖ tag ‖ 0^4) of page n as written, the lock-byte page's entry zeros, the entries padded with
zeros to a whole number of 4096-byte blocks (128 entries each).

```
table root = SHA-256( SHA-256(block_0) ‖ SHA-256(block_1) ‖ … )        32 zero bytes for no entries
```

The manifest names a database's content by its page count and its table root: reading 1/128 of a database's size
describes it, and since GCM tags cover the pages, an older authentic page under the current table does not match.

### 4.5 BPTJ1 and BPTH1: tag journals

A table on disk is always the last durable passport's. Changes go first to a journal, `<database>.bpt-new`, written
whole under a temporary name, synced, renamed and its folder synced:

```
journal = "BPTJ1" 0 0 0 ‖ be64(table length in entries) ‖ (be64(block number) ‖ block (4096))* ‖ MAC (32)
MAC     = HMAC-SHA256(store key header_mac, info("bp/tag-journal/v1") ‖ relative path ‖ 0x00 ‖ bytes before the MAC)
```

`relative path` is the database's path from the store's root. A **held cut**, `<database>.bpt-held`, has the same
layout with magic `BPTH1`: the blocks as a cut described them, written before the cut is given, so a crash between a
durable passport and the table's taking it still leaves on disk what the passport describes.

A journal or held cut is read only when its MAC holds, its length is whole blocks and not above SQLite's largest page
count, and every block it names lies within that length, all checked before any number of it sizes or places
anything. The table takes a journal's blocks only once a passport that carries the cut describing them is durable
(§5.7). An open that finds a journal, a held cut, or a table that does not span the main file's pages, takes the
entries from the database's own pages and leaves the table as written; a journal no durable passport covers is never
read.

### 4.6 BPBL1: immutable files

HTTP cache bodies and records, Cache Storage, service-worker scripts and registrations' scripts, IndexedDB blobs,
device-id salts, origin files and every other whole file WebKit writes. A file is written once, as a stream, under a
temporary name, synced and renamed; it is never mapped from disk.

```
file   = common header (kind 3) ‖ chunk_0 ‖ chunk_1 ‖ … ‖ chunk_last
chunk_n = AES-256-GCM(file key, nonce = 0^4 ‖ be64(n), plain_n, AAD = info("bp/bl/v1", salt, be64(n), last))
file key = HKDF(store key blob, salt, info("bp/file/v1"))
```

Every chunk but the last holds 65536 plaintext bytes; the last holds 1 to 65536, and 0 only as chunk 0 of an empty
file. `last` is 1 for the last chunk and 0 otherwise, so a file cut at a chunk boundary does not open: a reader decrypts
the last chunk with its flag before it gives any byte. The content length follows from the file size. A reader
decrypts only the chunks a range covers.

**The place cell** (header bytes 654–685) is `SHA-256(info("bp/place/v1") ‖ path)`, `path` the file's path from the
store's root under its final name ('/'-separated, no empty, `.` or `..` component), or 32 zero bytes for "no place"
(an IndexedDB blob, written in a staging folder before WebKit names it). The header MAC covers it. A reader that
requires the place (a service-worker script) refuses a zero cell or another place.

### 4.7 BPOF1: OPFS files

```
file     = common header (kind 4, length cell) ‖ sector_0 ‖ sector_1 ‖ …
sector_n = AES-256-XTS(file key, data unit n, plain sector n (4096))
cell     = AES-256-XTS(file key, data unit 2^64 − 1, be64(length) ‖ 0^8)
file key = HKDF(store key opfs, salt, info("bp/file/v1"))          64 bytes
```

The network process makes the header and hands the web process a descriptor with that file's key only; the web process
reads and writes sectors itself. A length whose sectors the file does not hold, or a cell whose last 8 bytes do not
decrypt to zeros, does not read. A shrink stores the shorter length first and then zeroes the rest of the last sector.

OPFS is confidential, not authenticated: XTS gives no integrity and no freshness, and the length cell is outside the
header MAC. What binds a file: its key comes from the salt and branch in an authenticated header, and each sector's
tweak is its position, so a sector moved within a file, or to another file, decrypts to noise. What is not detected: a
sector replaced by an older version of itself, or changed to random noise. This is accepted because OPFS gives a site
no stronger guarantee itself, and an attacker with the disk but no key controls nothing of the plaintext. OPFS files
are not named by a passport.

### 4.8 Files encrypted once: BPCJ1, BPWK1, BPPX1, BPHS1

```
file = common header ‖ nonce (12) ‖ AES-256-GCM(store key[kind], nonce, plain, AAD = info(label, salt, br))
nonce = the header's birth
```

| File | Magic | Kind | Store key | Label | Plaintext |
|---|---|---|---|---|---|
| `Cookies.bpjar` | BPCJ1 | 5 | `jar` | `bp/jar/v1` | a binary property list: an array of the properties of every cookie that outlives the session |
| `WebCryptoMasterKey.bpk` | BPWK1 | 6 | `webcrypto` | `bp/wk/v1` | WebKit's 32-byte WebCrypto master key |
| `proxy.bpx` | BPPX1 | 7 | `proxy` | `bp/px/v1` | the profile's proxy description, as the app writes it |
| `HSTS.bphs` | BPHS1 | 10 | `hsts` | `bp/hs/v1` | a binary property list: an array of `{host, includeSubDomains, expiry, modified}`, times in seconds since 1970 |

The nonce is the session nonce spent for the header's birth: one encryption under one counter value. A reader refuses a
body whose nonce is not the header's birth. Each write makes a new file with a new salt in the process's staging
folder, syncs it and renames it over its path (§5.10).

### 4.9 BPST1: store.bpstate

The profile process's local record of the store's state. It is not authenticated: everything a proof names from it is
checked against the server's record and the authenticated passport.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `BPST1` |
| 8 | 4 | version, 1 |
| 12 | 16 | br, zeros before a birth |
| 28 | 16 | cur, the token the server last took from this folder (§5.2) |
| 44 | 16 | next, the token this folder proposes in its next open |
| 60 | 32 | root of the last passport the profile process wrote durably |
| 92 | 8 | rseq of that passport |
| 100 | 8 | hrev |
| 108 | 1 | dirty (0 or 1) |
| 109 | 1 | operation: 0 none, 1 birth |
| 110 | 16 | op: zero with no operation |
| 126 | 2 | length of the operation's bytes |
| 128 | 0 or 60 | a birth's W |

A decoder refuses any other operation, a birth whose bytes are not 60, and any byte after the end. A file that does
not decode is written again from zero, and the server's record decides.

### 4.10 BPMF1: the manifest

The manifest is carried only inside the passport's sealed part. Its root is
`HMAC-SHA256(store key manifest_mac, manifest bytes)`.

| Size | Field |
|---|---|
| 8 | magic `BPMF1` |
| 4 | version, 1 |
| 8 | rseq |
| 32 | prev, the previous passport's root |
| 4 | ssn of the session that wrote it |
| 4 | wg, the write generation (§5.9) |
| 12 | hw: the network lanes' threshold, a session nonce with lane ≥ 1, or zeros |
| 8 | hw0: lane 0's threshold, the counter of lane 0's own cut |
| 16 | cur |
| 8 | hrev |
| 1 | dirty |
| 4 | count of records |
| … | records, in strictly increasing salt order |

A record:

| Size | Field |
|---|---|
| 16 | the file's salt |
| 4 | kind code |
| 12 | birth |
| 2 | path length, 1 to 1024 |
| n | path from the store's root ('/'-separated, no empty, `.` or `..` component, no NUL) |
| database: 8 | page count |
| database: 32 | table root |
| database: 1 | wal (0 or 1) |
| database with wal: 4, 4, 8, 32 | WAL salt 1, WAL salt 2, frames, frame chain |
| file encrypted once: 12, 16 | the body's nonce and tag |

Any other kind is refused. Two records of one salt, an hw with `ssn` set and lane 0, or any trailing byte are refused.
`hrev` and `dirty` describe a published head for a future sync; the app sets neither and every manifest carries 0
and 0.

### 4.11 BPPS1: the passport

`store.bppass`, written by the profile process.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `BPPS1` |
| 8 | 4 | format, 1 |
| 12 | 4 | min_reader: the least store format that may read it, 1 |
| 16 | 16 | br |
| 32 | 16 | kid |
| 48 | 4 | kg |
| 52 | 60 | W |
| 112 | 4 | length of the rest |
| 116 | 12 | nonce: a lane-0 session nonce |
| 128 | n | AES-256-GCM(store key manifest_enc, nonce, content, AAD = SHA-256(bytes 0–115)) ‖ tag |

```
content = be16(count) ‖ (be64(rseq) ‖ root (32))* ‖ manifest
```

The pending roots are in strictly increasing rseq. A reader reads `min_reader` before it decrypts anything and refuses
a passport whose min_reader is above the format it reads (`formatRead`, 1).

### 4.12 BPAF1: app files

Files the app keeps in a sealed profile's folder under a key from the person's root rather than from D, so the app can
read them while the profile is closed. The format is defined and pinned by the vectors; no component of the current
app writes one.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `BPAF1` |
| 8 | 4 | version, 1 |
| 12 | 4 | kind code, 9 |
| 16 | 16 | salt |
| 32 | 16 | pid |
| 48 | 8 | key_check of the root its key comes from |
| 56 | 8 | zero |

Records follow the 64-byte header:

```
record_n = be32(length of ciphertext ‖ tag) ‖ AES-256-GCM(file key, 0^4 ‖ be64(n), plain, AAD)
AAD      = info("bp/af/v1", header (64), be64(n), be16(len(name)), name)
file key = HKDF(K_prof, salt, info("bp/file/v1"))
```

`name` is the record's logical name, 1 to 65535 printable ASCII bytes; a plaintext holds at most 1 MiB. The header has
no MAC: every record's AAD carries all of it. A file whose plain name would be a site's is named
`hex(first 16 bytes of HMAC-SHA256(name key, site)) ‖ ".bpaf"`.

### 4.13 Names and empty marks

- **Device-id salts.** WebKit names `DeviceSalts/1/<salt>` and `MediaKeysHashSalts/1/<salt>` by the salt itself. In a
  sealed store the file's name is the first 24 bytes of `SHA-256("bp/device-salt-name/v1" ‖ salt as UTF-8)` in hex
  (48 characters, as long as WebKit's salt names, no separator after the label), and the salt is inside the file
  (BPBL1). A file found under WebKit's own name is read once and written again under the one-way name.
- **Marks.** `Origins/<top>/<frame>/persisted` and `Origins/lastTimeBasedEvictionTimestamp` are empty BPBL1 files.
- **Media keys.** AVFoundation's media key sessions stay outside the profile folder, in a folder of their own per open:
  they belong to the Mac's FairPlay identity and do not travel.

## 5. Store state protocol

### 5.1 The server's record

The server keeps one record per profile id:

| Field | Meaning |
|---|---|
| state | `unborn` (no W yet), `prepared` (W kept, no root committed), `active` (a root committed) |
| br | the branch of the record's W |
| tok | the token the server last took from a folder (§5.2) |
| root, rseq | the last root a session committed, and its sequence number |
| clean | whether the last session that activated the store closed cleanly |
| ssn | the last session number given |
| wg | the write generation: which session may write |
| W | the wrap of D for the record's (kid, kg, br) |
| restore | a pending restore's target (br, root, rseq), or none |
| session | the latest session: purpose, its process key's hash, the Mac's label, its end, closed, activated, wg, its launch mark `pi` |

The rules are pure functions in `server/sealproto` (`DecideOpen`, `DecideCommit`, `Reset`, `DecideRestore`,
`DecideSource`); the vectors pin their decisions (§12).

### 5.2 Tokens

A folder holds two tokens in store.bpstate: `cur`, the token the server last took from it, and `next`, 16 random
bytes it makes and writes durably before it proposes them. An open proof names both as `st.tok` and `st.next`. The
server accepts an active store's open only when its `tok` equals the proof's `tok` or `next` (the latter: the folder's
previous open reached the server but its answer did not come back), and then takes the proof's `next` as its new
`tok`. On the answer the folder moves `next` into `cur` and clears `next`.

So of two copies of one folder, the first to open moves the server's token on and the other is refused as
`PROFILE_STORAGE_STALE`: one line of history continues, never two.

### 5.3 Sessions, lanes and nonce uniqueness

Each open the server accepts for a purpose that opens the store takes a session number `ssn` from a range the server
reserves, strictly above the record's last; a reset keeps `ssn`, so a number never comes back for a record. A restored
copy of the server's database cannot hand a number out again, because the rules never count it from the record (the
reserved range is the server's own).

Within one `ssn`:

- the profile process encrypts on lane 0;
- each launch of the network process asks for a lane in its challenge (§6.7); the profile process gives lanes 1, 2, 3,
  … in order, never one twice, and gives a new launch a lane only once the kernel reports every earlier launch gone;
  past the last lane it answers no more launches;
- a fork (§5.11) writes under its own `ssn` on lane 0 and lane 1, with no network process.

Every encryption under a session nonce takes the process's next counter value. A (key, nonce) pair therefore never
repeats: the `ssn` is new per open, the lane is one process's per `ssn`, and the counter takes each value once per
lane. This holds across crashes, restored folders and copies, because none of them can bring back an `ssn`. The
profile process does not take this on the server's word alone: it refuses a store whose last passport was written under
its `ssn` or a later one by another process (`NotTheServers`, before any write).

### 5.4 Birth

A record the server keeps `unborn` gives the open a ticket whose sk carries S alone. The profile process:

1. makes D (32 random bytes) and br (16 random bytes) and W under K = HKDF(S ‖ P_k), nonce random;
2. writes the birth (operation 1, its W, under br) into store.bpstate durably;
3. sends W in its renew proof as `w`, with `st.br`;
4. starts the store only with the ticket that answers that renew (`prepared`, `wv` true); then store.bpstate drops the
   birth and the store's first files follow.

Until step 4 the folder holds `store.lock` and `store.bpstate` only. A birth is made once however often its process
dies before the server confirms it: given a kept birth, the next try opens that W with the same S and gives the same D
and br. A kept W that does not open (a reset gave the record a new S) is replaced by a new birth; nothing was written
under it. An sk that carries a W for an unborn record is refused. While a birth is kept, the open proof's `st` names
only `next`.

The server keeps the first W a renew sends for an unborn record (`prepared`) and refuses another W for the same
generation (`PROFILE_WRAP_CONFLICT`).

### 5.5 Open

`DecideOpen`, in order:

1. `pre` and unknown purposes are refused (`PROFILE_PURPOSE_UNSUPPORTED`). `pi` must be a 28-byte launch mark and
   `dp`, when present, one too.
2. **One writer.** A live session of another process (another key) is replaced only on proof that its process is
   dead: the proof's `dp` equals the live session's launch mark, from the same Mac, with the store's lock held (`lk`).
   The lock alone proves nothing, since a copied folder has a lock of its own. Otherwise the open is refused:
   `PROFILE_STILL_OPEN` with the other ticket's end for `open`, `PROFILE_IN_USE` for other purposes; a proof from the
   same Mac also gets the live session's launch mark, which its process checks with the kernel before it comes back
   with `dp`.
3. **The store's state**, for a purpose that opens the store:
   - unborn: the proof names no state;
   - prepared: the proof's branch, if any, is the record's;
   - active with a restore target: the proof names exactly the target's branch, root and rseq; the target becomes the
     committed root and is consumed;
   - active: the record's `tok` is the proof's `tok` or `next`; after a clean close the proof names exactly the
     committed root and rseq; after an unclean one it does not go back (no smaller rseq, nor the same rseq with another
     root).
4. The open takes the reserved `ssn` (above the record's) and `wg + 1`, and the proof's `next` as `tok`. It leaves
   `clean` as it is: only activation (§5.6) marks the record unclean, so an open that never activated is checked
   exactly again.

A launch mark is `boot session id (16) ‖ be32(pid) ‖ be64(start time in microseconds)`. The profile process signs `dp`
only when the kernel says plainly that the named launch is dead (a mark of another boot, no such process, or that pid
with another start time); when the kernel's answer is unclear it sends no `dp`, and the old session ends with its
ticket.

### 5.6 Renew and close

`DecideCommit`, in order:

1. The session is the record's latest, by the same key, not closed, not ended, and holds the current `wg`; otherwise
   `PROFILE_SESSION_ENDED`.
2. A renew carrying `w`: an unborn record with a 16-byte branch becomes `prepared` with that W and branch; a repeat of
   the record's own W and branch is taken; anything else is `PROFILE_WRAP_CONFLICT`.
3. Otherwise, for a store not unborn: the proof's branch must be the record's (`PROFILE_STORAGE_STALE`); a proof that
   names a root must not go back (`PROFILE_STORAGE_STALE`) and is committed; the record becomes `active`. The
   session's first renew that commits a root is its **activation**: the record becomes unclean until a close.
4. A close ends the session; for an active store `clean` becomes true unless the proof carries `uc`.
5. A renew of a purpose that renews moves the session's end.

The answer's ticket carries `wv`: whether the server holds W.

**No passport before activation.** After a clean close the server holds root N clean until the next session's first
renew that names a root. A passport written before then, followed by a crash, would leave the disk ahead of the clean
N and the next open would be refused. So the profile process writes no passport while its last ticket says `clean`;
the app renews right after the store is configured, and the answer (clean false) lets the first passport through.

**A proof names only what store.bpstate holds durably.** A passport whose state was not written leaves proofs on the
last durable root, and no further passport is composed until that state is written: the root a proof names is never
ahead of what a crash leaves on disk, and the passport on disk is at most one ahead of it, naming it among its pending
roots.

### 5.7 The cut and the passport

**Protected writes.** Every write of a protected file holds the process's cut lock shared from before it takes its
nonce until its bytes are written and its description noted: a database page in the main file or the WAL, a database's
first header and page, a file encrypted once. A change that takes no nonce (a truncation of a main file or a WAL, a new
WAL header, a WAL's removal) holds the lock the same way and is refused under it once the lane is spent, so no file
changes between its description and the end of a final cut. A **cut** takes the lock alone, reads the lane's last counter (`hw`),
describes every protected file the process wrote or opened, syncs each open database's main file and WAL, journals its
tag table and holds the blocks as described (`.bpt-held`), then lets writes go. A database's WAL is read when its main
file opens, before a cut can describe it: SQLite opens the WAL itself only at its first read, and a cut between the two
would name no frames for a WAL that has them.

**The cut's bytes** (network process to profile process):

```
"BPCT1" 0 0 0 ‖ flag (1: hw present) ‖ hw (12, zeros without it) ‖ be32(length) ‖ manifest ‖ be32(removed) ‖ (be16(len) ‖ path)*
```

The manifest's fixed fields are zeros and its records are the cut's. A network lane's cut always carries `hw`:
`(ssn, lane, 0)` before its first nonce.

**Composing a passport** (profile process): the manifest kept from the last durable passport, with the network cut's
records and removals, then lane 0's own cut; a record whose file is gone from disk is dropped; rseq one above the kept
one, `prev` its root, `hw` the network cut's, `hw0` lane 0's. Pending roots: the kept pending roots and the kept root,
less those older than the rseq the last ticket names as committed.

The network cut is taken only from the lane this process gave the network process that answered, and only when, against
the kept records with lane 0's own cut over them:

- its `hw` is of this session and that lane, and not below the kept `hw` of the same session and lane;
- every path is relative and under the root;
- it never replaces or removes a record born on lane 0, names no salt twice and none another path holds;
- a file it continues (same path and salt) keeps its birth; a file the kept manifest does not name was born, as a
  network nonce compared as 12 unsigned bytes, after the kept `hw` and not after the cut's.

Anything else, and no passport is composed. A removal is noted when WebKit asks to delete a database (WebCore's
`SQLiteFileSystem::deleteDatabaseFile`, through which an extension's storage goes too) and decided by the disk at each
cut: a path still on disk keeps its record. The profile process that clears a closed profile's data notes each database
of the extensions' storage the same way before it removes it.

**Final cut.** A final cut spends the lane after it: the process takes no nonce and makes no header again. At the close
the profile process asks the network process for its final cut, writes the session's last passport with it, holding
the cut lock until lane 0 is spent after the passport's own nonce, and only then sends its close proof without `uc`.
Once its lane is spent a process refuses WebKit's removal, renaming away or truncation of any file of the store, so the
last passport never names a file that is gone.

**Tag tables follow the durable passport.** The profile process's own tables take their held blocks when it keeps the
passport it wrote; the network process's take theirs when the profile process sends `StoreCutDurable` with the SHA-256
of the cut's bytes (§6.7).

### 5.8 Opening against the passport

Before any file is judged, the profile process loads `store.bppass` bound to the ticket's signed `st`:

- the passport is of the ticket's branch;
- with no committed root: any passport, or none;
- after a clean close, or towards a restore target: exactly the committed root and rseq;
- after a crash: the committed root, or a later passport that names it among its pending roots.

Anything else (an older genuine passport put back, a copy of the folder, a passport missing while a root is committed)
refuses the whole store with `PROFILE_STORAGE_STALE`. A passport whose min_reader is above the reader's format answers
`ENGINE_TOO_OLD_FOR_PROFILE`.

**The store's check** then compares the protected files on disk with the manifest:

- **Exact**, after a clean close or towards a restore target: every named file is there as named. A database is
  described from disk with nothing written: every page's last 32 bytes are its entry in the table, the table is no
  longer than its pages' blocks, and the header's salt and birth, the page count and the WAL's salts, frame count and
  frame chain are the record's. A file encrypted once has its record's nonce and tag. No other file starting with a
  protected magic lies beside them unless born in this session.
- **Crash**, otherwise, and at every network process's start of the store: a file with a protected magic must have a
  genuine header of this branch; a named database's table (or held cut) is its record's root, and every page that
  differs from its table authenticates and is newer than the manifest (a network nonce above `hw` and below this
  launch's `(ssn, lane, 0)`; a lane-0 nonce whose `(ssn, counter)` is above `(manifest ssn, hw0)` and not above this
  process's own); a database or file encrypted once the manifest does not name must have a newer birth and authenticate.
  What passes becomes this process's (its record noted; a database's entries held beside its table until a later
  passport is durable).

A file of the person's or the app's (§9) is never judged by its bytes: a download that starts with a protected magic is
the person's file. An entry that is neither a regular file nor a folder (a symbolic link, FIFO, device or socket) is
damage; readers open with `O_NOFOLLOW`. A folder that cannot be read is damage. A store that does not pass is refused in that process: its
lane is spent, its cuts give nothing, and no passport names what it would have written.

When the person chooses to open without the damaged data, each damaged path is renamed `<name>.bpstale` with a
database's companions, its record noted removed, and the check runs again.

### 5.9 The write right

The server moves a store's write generation `wg` to another session only once this session's ticket ended by the
server's clock or its process is proven dead (§5.5). Each process that writes the store holds the **right** of its
ticket: the ticket's `wg` and its end on `mach_continuous_time`, counted by the profile process from its proof's
signing (earlier than the server's) and given to the network process with the ticket, bound by the challenge's MAC
(§6.7). A renewal of the same generation moves the end; another generation, an end not in the future, or a right that
ended already, ends it. An ended right never comes back and spends the process's lane.

The right ends by its end passing (the process checks its own clock on every nonce, so a sleep, a lost network, an app
that never renews or a stalled thread change nothing), by a final refusal (a renew refused with
`PROFILE_SESSION_ENDED`, `PROFILE_STORAGE_STALE` or `PROFILE_WRAP_CONFLICT`: the profile process ends its right, then
the network process's with `EndWriteRight`, and closes unclean), by the session ending in the network process, or by
the profile process's connection closing. The app may hide a refusal; it cannot lengthen the right, which only a ticket
signed by the server gives.

After the right ends nothing of the store changes on disk: no page, WAL header, truncation, delete, blob, OPFS sector,
file encrypted once, tag table or passport.

### 5.10 Durable steps and crashes

Every file of the store is written whole under a temporary name and renamed, or (database pages, WAL frames, OPFS
sectors) written in place under the rules above. A file encrypted once and a staged IndexedDB blob are written in the
process's own staging folder, `bp-staging/p-*`, held by that process's `flock`, synced and renamed into place. A killed
write leaves its bytes only in a dead process's folder, which the next start of the store sweeps and which no check
judges. Each process removes its own folder at its last cut.

Once a rename is done the record is noted whether or not the folder's sync then succeeds; a folder whose sync failed is
the next cut's to sync first, and the cut fails while it does not, so no passport names a file whose name the disk may
not keep.

| Crash between | Next open |
|---|---|
| a birth's state write and the renew that carries W | opens the kept W with the same S: the same D and br |
| the renew carrying W and its answer | the record is prepared with that W; the open takes it |
| a clean close's last passport and the close proof | the server holds the session unclean: crash rules from the last committed root, which the passport names among its pending roots |
| any two writes of a session | crash rules: what the last passport names, plus files newer than its cut that authenticate |
| a cut and its passport becoming durable | the table on disk is the last durable passport's; the newer blocks are only in the journal, which is not read |
| a durable passport and a table's taking it | the held cut (`.bpt-held`) makes the table that passport's root |
| a fork's or adopt's two renames | finished by the next stage check (§5.11) |

### 5.11 Rewrap, fork, copy, adopt, reset and restore

All of these run in a profile process with no window, which starts no network process.

**rewrap** derives D from sk's S and W with ph's P_k under the ticket's branch, then makes the wrap sk names a target
for: with sk's next S (0x03), W of (kid, kg + 1) under ph's next P_k (0x02); otherwise with S_t (0x04), W_t under
K_t = HKDF(S_t ‖ T) with ph's T (0x04) and the transfer token's SHA-256. The wrap goes in the next renew proof as `w`.
The server takes it for a begun generation change first, else for the profile's pending transfer, else refuses
(`RewrapTarget`, `RewrapWrap`).

**fork of a transfer.** The sender's D from sk's S_t and W_t, ph's T, the token's hash and the received store's
branch; the new D' from sk's W when the record is prepared, else from a birth kept in `<dir>.fork/store.bpstate`, else
new. The source is read through an APFS clone (`<dir>.fork-read`) by a reader that takes no nonce; it must first pass
the exact check against its own passport, so a transfer carries a store its sender closed cleanly. Every file is
written again under D' in `<dir>.fork`: BPDB1 through SQLite's backup into bpvfs, BPBL1 and BPOF1 streamed into new
files, BPCJ1, BPWK1, BPPX1 and BPHS1 read and written once, each protected file on the side (lane 0 or lane 1) its
source record was born on, but the databases WebKit's UI process keeps (`EnhancedSecurity/EnhancedSecuritySites.db`,
`IsolatedSites/IsolatedSites.db` and the extensions' storage) always on lane 0; the person's and the app's files (§9)
are copied as they are whatever their names or bytes, and so are other regular files. Left out: `store.lock`, `store.bpstate`,
`store.bppass`, BPTT1, BPPS1, BPAF1, `bp-staging`, WAL, shared memory and journal files, tag tables and temporaries. A
symbolic link, special file or a path component that is empty, `.` or `..` anywhere refuses the fork. The new store's
first passport is written, final; the work folder must pass the exact check against it; then `<dir>` becomes
`<dir>.fork-old` and `<dir>.fork` becomes `<dir>`, and the parent is synced. Activation removes the old and read
folders. With the ticket's `src.st`, the source passport must also be the state the server committed for the source,
by the rule of §5.8.

**fork of a copy of an own profile** (a backup restored under a new id): the source's D from sk's source S (0x06) and
W (0x07) and ph's source P_k (0x03) for the ticket's `src` (kid, kg), under the copied folder's branch; the target as
above.

**adopt** writes a profile from before sealing (WebKit's open format) again as a sealed store, under an open ticket of
a record born as any new one (§5.4) whose ticket carries `adopt`. The open folder is never written: it is read through
`<dir>.adopt-read`, the store is written in `<dir>.adopt`, every written file is read back and compared with its source
(a database by `integrity_check`, `user_version`, each table's row count and, for a rowid table, the SHA-256 of its
rows in rowid order), and the store takes the folder's name only after its passport is on disk and it passes the exact
check. What a file becomes:

| Source | Becomes |
|---|---|
| a file of an origin's `FileSystem` folder | BPOF1 |
| every file of a `CacheStorage` folder, of a `ServiceWorkers` folder but its registrations' database, IndexedDB `<digits>.blob` | BPBL1 at its final place |
| `Downloads` and the app's own files (§9) | copied as they are, whatever their names or bytes |
| a file with SQLite's header, whatever its name | BPDB1 (`VACUUM INTO` a 4096-byte, 32-reserved layout, then SQLite's backup into bpvfs), WebKit's IDBKEY collation on every connection; on lane 0 for the databases WebKit's UI process keeps (its two lists of sites, the extensions' storage), else on the network lane |
| any other file of `Extensions/Storage` | copied as it is: WebKit keeps it in the clear in a sealed store too |
| `cookie.db` | `Cookies.bpjar`, through CFNetwork's own reader |
| `WebCryptoMasterKey` | `WebCryptoMasterKey.bpk` |
| `NetworkCache`, `MediaCache`, `HSTS`, WAL, shared memory, journal, `cookie.db_tmp_*`, links, special files | left out |
| any other file | BPBL1 |

A sealed store's own file by name outside a page's places refuses the job.

**reset** gives the id an empty store: unborn, with branch, token, root, W and restore target gone, unclean; `ssn` is
kept and `wg` moves on. **restore** names the snapshot the next open must bring: an active record's own branch and a
root; it moves `wg` on too.

### 5.12 Guarantees and their limits

What holds, for an attacker with the disk (and, for the last two, also the server's data):

- **G1, exact reopen.** After a clean close, the next open anywhere takes exactly the committed passport, and every
  protected file is as it names.
- **G2, crash reopen.** After a crash, the next open takes the committed root or a successor that names it, and every
  protected file that differs from it is authentic and was written after it.
- **No rollback.** An older genuine passport, an older copy of the folder, or a second copy opened after the first are
  refused (§5.2, §5.8).
- **One writer.** Two processes never write one store under one write generation (§5.9).
- **No nonce reuse** under any session key (§5.3).
- **No forgery.** Without D nothing authenticates; with the server's data and not P, D is not derivable (§3.1).

Limits:

- Immutable files (BPBL1), OPFS files and IndexedDB blobs are not named by a passport: one lost, or put back as an
  older genuine copy of the same place, is not detected by the checks. A BPBL1 file is bound to its place only where its
  place cell is required (service-worker scripts).
- OPFS sectors are not authenticated (§4.7).
- A database's pages do not bind its path: a database moved to a place the manifest does not name passes the crash
  check if all its pages are newer than the cut.
- The network process holds D: lanes separate two writers' nonces and say whose cut describes a file; they are not a
  wall between the processes.
- The app can stop renewing or hide a refusal; the delay is bounded by the ticket's life (§6.2).

## 6. Tickets and proofs

### 6.1 The proof

A profile process signs every request about its profile with a P-256 key it makes in the Secure Enclave (a release
signs no proof on a Mac without one). The proof is a compact JWS:

```
header = {"alg": "ES256", "typ": "bp-proof", "key": base64url(the key's 65-byte point)}
proof  = JWS                       (a development build)
proof  = JWS "~" base64url(att)    (a release)
att    = HMAC-SHA256(K_rel, ASCII of the whole JWS, signature included)
```

A proof is at most 4096 bytes. Its claims:

| Claim | In | Value |
|---|---|---|
| `act` | all | `open`, `renew` or `close` |
| `pid` | all | the profile id |
| `seq` | all | the proof's counter in this process, from 1 up |
| `ch` | open | the server's one-time challenge |
| `dev` | open, renew | the Mac's label: base64url SHA-256 of `"bp-device-v2:" ‖ hardware UUID ‖ LF ‖ serial number ‖ LF ‖ model` |
| `rel` | all, in a release | the id of the app release, 16 bytes (§6.8) |
| `kx` | open | the agreement key (§3.5), 65 bytes |
| `pur` | open | `open`, `maint`, `rewrap` or `fork` (an adopt opens as `open`) |
| `lk` | open | true: the process holds `store.lock` |
| `pi` | open | this launch's mark (§5.5) |
| `dp` | open, when replacing a dead session | the dead session's launch mark |
| `st` | open, renew, close | `{br, tok, next, root, rseq}` from store.bpstate (§4.9); only `next` while a birth is kept and in a fork's or an adopt's work folder |
| `w` | renew | a W or W_t the process made (§5.4, §5.11) |
| `uc` | close | true when the close could not write its last passport durably |

The server's parser also reads `op`, `up` and `upf` (shapes checked); the app sends none of them. An open proof must
carry `pur`, `kx`, `st.next` and `pi`; only an open carries `pi` and `dp`; only a close carries `uc`.

### 6.2 The ticket

The server answers a proof with:

```
{"ticket": compact JWS, "expires_at": time, "renew_after_seconds": n, "sk": base64url(sk)}
header = {"alg": "ES256", "typ": "JWT", "kid": the server's key id}
```

| Claim | Value |
|---|---|
| `iss` | `api.stealthpilot.app` |
| `aud` | `browserpilot-profile` |
| `sub` | the account that opens |
| `pid` | the profile id, lowercase |
| `jti` | random, per ticket |
| `iat`, `exp` | Unix seconds; open tickets live 15 minutes and renew, other purposes 5 minutes |
| `cnf` | base64url SHA-256 of the proof key's 65-byte point: the ticket is bound to that process |
| `seq` | the proof's `seq` it answers |
| `pur` | the purpose |
| `kid`, `kg` | the key record, base64url and integer |
| `kx` | the agreement key the proof named |
| `ssn`, `wg` | the session number and write generation (§5.3, §5.9) |
| `st` | `{state, br, root, rseq, clean, restore?}`, binary values base64url |
| `wv` | whether the server holds W |
| `src` | fork only: `{pid, kid, kg}` of a copy's source, with `st` of the source's record when present |
| `own`, `rts` | the profile's owner and the opener's rights, for an opener who is not the owner; absent for the owner |
| `adopt` | the open may adopt the folder (§5.11) |
| `fmt` | the least store format the profile may open with |
| `crit` | claims the ticket must not be taken without (§6.6) |

`sk` sits beside the signed ticket, not inside it: it is for the profile process only, while the ticket travels on to
the network process.

### 6.3 Purposes

| Purpose | Takes a seat | Network | Renews | Life | Opens the store |
|---|---|---|---|---|---|
| `open` | yes | yes | yes | 15 min | yes |
| `maint` | no | no | yes | 5 min | yes: list and remove site data of a closed profile |
| `fork` | no | no | yes | 5 min | yes: writes a new store (§5.11) |
| `rewrap` | no | no | no | 5 min | no: makes a wrap |
| `pre` | — | — | — | — | reserved: the open rules refuse it |

Only a ticket whose purpose is `open` lets a session reach the network (§10.3).

### 6.4 Acts

A profile process's requests, in order: a **challenge** (asked early, beside the process's start), an **open** proof
carrying it, then **renew** proofs while the profile stays open, the first right after the store is configured, and a
**close** proof when it ends. A process that crashed sends no close; its session ends with its ticket.

### 6.5 What the server checks

Beyond the account, plan and package rules, which are the server's own: the proof's signature by the key in its
header; the challenge, once; for a sealed proof its release seal against the registered K_rel of `rel` (§6.8); the
fields' shapes (`ParseProofFields`); the state rules (§5.5, §5.6). A seal's status is `current` for the two newest
registered releases and for development seals of listed accounts, `revoked`, `retired` once a release fell out of the
newest two, or `unknown`.

State-changing requests that are not proofs carry an operation id `op` (§8.1). The server keeps an operation 30 days:
the same kind with the same request hash answers the stored result again; anything else reusing the id is
`OP_MISMATCH`. The request hash is `SHA-256(kind ‖ 0x00 ‖ body)` over the body exactly as it came.

### 6.6 What the engine checks

The network process takes a sealed session only with a ticket that verifies and an answer to its challenge (§6.7).
The ticket must be ES256 under a key the seal holds for its `kid` (§6.8), with `iss` and `aud` as above, a `pid` that
names a component of the store's folder path, a `cnf`, a life (`exp − iat`) above 0 and at most 3600 seconds, a known
purpose, and a `wg` that is a u32. Before any claim is acted on, in the network process and in the profile process:

- `crit`, if present, is an array of claim names each of which this engine knows (`iss`, `aud`, `sub`, `pid`, `jti`,
  `iat`, `exp`, `cnf`, `seq`, `pur`, `kid`, `kg`, `kx`, `ssn`, `wg`, `st`, `wv`, `src`, `src.st`, `own`, `rts`,
  `adopt`, `fmt`, `crit`); anything else refuses the ticket;
- `fmt`, if present, is a whole number (not a boolean); above the format the engine reads it answers
  `ENGINE_TOO_OLD_FOR_PROFILE`.

`own` and `sub`: no `own` is the owner's ticket; `own` and `sub` both non-empty strings make an owner's (equal) or a
member's (different) session; anything else refuses the ticket. A renewal that names another role ends the session. A
member's session refuses a server certificate chain that does not end at a root of the system's own trust store, or
that any trust setting of the Mac's user or admin affects, so a member cannot read the session's traffic through an
interception proxy of their own.

### 6.7 The handshake and the control messages

The layer's IPC is two messages that carry `(kind, version, payload)`; only the core's codec reads the payload.

| Message | Direction |
|---|---|
| `NetworkProcess::BPControl` | profile process → network process, asynchronous |
| `NetworkProcessProxy::BPNetworkControl` | network process → profile process, synchronous |

| Kind | Direction | Payload | Reply |
|---|---|---|---|
| 1 `UpdateTicket` | to network | be64(end) ‖ the ticket's UTF-8 | none |
| 2 `StoreCut` | to network | final (1) | the cut (§5.7), empty without a store |
| 3 `StoreCutDurable` | to network | the cut's SHA-256 (32) | none |
| 4 `Challenge` | to profile | nonce (32) | the answer, below |
| 5 `TrafficCounts` | to network | empty | generation (16) ‖ be16(count ≤ 72) ‖ (be32(hour) ‖ be64(received) ‖ be64(sent))* |
| 6 `LocalAttempts` | to profile | be16(1–512) ‖ (be64(page) ‖ be16(port) ‖ be32(count ≥ 1) ‖ len (1–255) ‖ host)* | none |
| 7 `EndWriteRight` | to network | empty | empty, after the right ended |

Every kind is version 1. A kind the core does not know, another version, the other direction, or a payload that does
not decode whole is refused: the network process ends the session the message names. A kind's number is never used
again.

**The challenge.** The network process sends 32 random bytes; the profile process answers for the launch at the other
end of that IPC connection (WebKit gives it the connection's audit token):

```
answer = be16(lane) ‖ mac (32) ‖ blocks (1) ‖ [store key (52)] ‖ [front (72)] ‖ [home (8)]
mac    = bp_seal_answer(nonce, SHA-256(ticket), be64(end), be32(network pid), be16(lane))
store key = D (32) ‖ br (16) ‖ be32(ssn)
blocks: bit 1 store key, bit 2 front, bit 4 home (home only with front)
```

Lane 0 is no answer. The network process recomputes the MAC with its own pid and accepts the answer only when it
matches, and for a renewal only on the same lane. The key bytes travel only on the network process's own connection to
the launch the profile process checked; the network process starts the store with them and wipes them. The front and
home blocks carry the relay's ports and credentials and the profile's home address (§10.3); they never ride in a
process launch, which other processes of the Mac can read.

### 6.8 The seal interface and the public stub

`seal/Seal.h` is every call the layer makes into the seal. A release uses four:

| Call | Does |
|---|---|
| `bp_seal_check()` | whether every storage session is sealed whatever its client asks: true in a release, false in the stub, so tests can compare sealed and plain sessions |
| `bp_seal_answer(nonce, ticketHash, deadline, pid, lane, mac)` | HMAC-SHA256 with the handshake key over the 78-byte message `nonce (32) ‖ ticketHash (32) ‖ be64(deadline) ‖ be32(pid) ‖ be16(lane)` |
| `bp_seal_attest(jws, length, mac)` | HMAC-SHA256 with the release key K_rel over the whole JWS |
| `bp_seal_ticket_key(kid, length, point)` | the server's ticket key named `kid` (65-byte P-256 point), false for a key the seal does not hold |

Three more serve test builds only and do nothing in a release: `bp_seal_trace` (a record of every session-nonce
encryption: 8 bytes of the key's SHA-256 and the nonce), `bp_seal_count` (plain bytes read of an HTTP cache body) and
`bp_seal_scan` (a search of the process's own memory for keys or plaintext).

The stub, `seal/SealStub.cpp`: `bp_seal_check` is false, `bp_seal_answer` and `bp_seal_attest` are HMAC-SHA256 with an
empty key, and `bp_seal_ticket_key` holds only the test server's key, so a public build verifies no ticket the
production server signed and opens no profile of its.

A release's K_rel leaves the build machine only sealed to the server's registration key, with the construction of sk:
`0x01 ‖ E (65) ‖ AES-256-GCM(HKDF(X, salt SHA-256(rel), info("bp/relseal/v1", rel)), 0^12, K_rel, AAD = rel)`, where
`rel` is the release's id, which the seal names and the server checks in every request; a wrap opens only for the id
of its own key. Both sides show the first 8 bytes of `SHA-256(K_rel)` to confirm they hold the same key.

## 7. Person key

Implemented in `key/WMPersonKey.m`; the byte constructions are pinned by the vectors (§12).

### 7.1 The root and the Keychain

P is 32 random bytes the window host makes for an account, the first time, or when the person chooses to start with a
new key (which leaves every earlier record where it is). It is kept in the data protection Keychain as a generic
password:

| Item | Service | Account | Synchronizable | Accessible |
|---|---|---|---|---|
| the root | `app.stealthpilot.browser.profile-key` | `<account id>.<hex(key_check)>.<n>` | yes | after first unlock |
| this Mac's agreement key (P-256, X9.63 private) | `app.stealthpilot.browser.profile-key.device` | `agreement` | no | after first unlock, this device only |

A rewrite adds a record with the next `n`, reads it back, and only then removes earlier records of the same mark. The
server holds only `key_check` (8 bytes, from which P cannot be derived) and which Mac or spare key confirmed it.

### 7.2 Derivations

`key_check`, the proxy salt and P_k are derived as in §3.2. P leaves the window host only as the spare key: the commands
it answers return key_check, the proxy salt, ph, an envelope, or the spare key, each time a person opens the spare key
sheet to write it down. Only the app's own page asks for it, on that person's press; no agent or script command
reaches it.

### 7.3 Delivering P_k

For a ticket whose server signature it verified, the window host seals ph (§3.5) to the ticket's `kx` with a new
one-time P-256 key: record 0x01 always; 0x02 only for a rewrap that changes the generation; 0x03 only for a fork that
names `src`; 0x04 only for a rewrap or fork that carries a transfer secret. For a sender's transfer it makes T itself
(32 random bytes) and returns T once to the app, for the package's envelope (§7.6).

### 7.4 The spare key

```
spare = Crockford base32 of (P ‖ first 3 bytes of SHA-256(P)), 56 symbols in groups of four joined by "-"
```

Parsing ignores dashes and white space, takes any case, reads O as 0 and I or L as 1, and refuses a wrong checksum. A
spare key typed on a Mac is taken only when its key_check is the account's.

### 7.5 A new Mac

Both Macs show a six-digit code the person compares (numeric comparison, as in Bluetooth SSP and ZRTP). Each Mac uses
its agreement key `pub` (65 bytes) and a fresh 32-byte nonce. The server carries the messages and cannot try keys,
because the new Mac commits before it sees the giver's:

1. New Mac → giver: `C = SHA-256(info("bp/pair-commit/v1", pub_new, nonce_new))`.
2. Giver → new Mac: `pub_giver`, `nonce_giver` (after keeping C).
3. New Mac → giver: `pub_new`, `nonce_new`. The giver refuses them unless they hash to C.
4. Both show `code = be32(first 4 bytes of SHA-256(info("bp/pair-code/v1", pub_new, pub_giver, nonce_new, nonce_giver))) mod 10^6`,
   six digits with leading zeros.
5. Only after the person confirms that the codes match on the giver, the giver sends the root's envelope; only after
   the person confirms on the new Mac, the new Mac opens it:

```
envelope = 0x02 ‖ E (65, one-time) ‖ AES-256-GCM(key, 0^12, P, AAD = th) ‖ tag                 114 bytes
th       = SHA-256(info("bp/person-envelope/v2", 0x02, E, pub_new, pub_giver, nonce_new, nonce_giver))
key      = HKDF(ECDH(e, pub_new) ‖ ECDH(giver, pub_new), salt = th, info("bp/person-envelope/v2"))
```

`giver` is the giving Mac's own private agreement key, the one whose `pub_giver` the code covers. The new Mac derives
the same key from its own private key, `E` and the `pub_giver` it used for the code, and opens the envelope only when
the tag verifies. The server carries every public input but holds no private key of either Mac, so it cannot make an
envelope the new Mac opens; one that does not open is refused with the reason `otherMac`, one of another version or
length with `unreadable`. The new Mac then keeps the root only when its key_check is the one the server holds for the
account (`otherKey` otherwise), a second check that the root is the one the account's profiles were made under. The
envelope travels through the server in a slot named by the receiving Mac's id, taken once; the giver makes one
envelope per pairing.

### 7.6 Profile packages for another person

A `.wmprofile` package sent to another person carries its keys in a signed JSON envelope, in the recipient-key mode.
The Go package `key/envelope` is the code the app seals and opens it with:

- A random 32-byte content key encrypts the package. For each recipient Mac (1 to 64, each named by
  `kid = hex(first 8 bytes of SHA-256(encPublic))`): an X25519 one-time key, a wrap key
  `HKDF-SHA256(X25519 secret, salt = SHA-256(fixed header), info = "wm-secure-transfer-wrap-v1")`, and the content key
  under AES-256-GCM with a random nonce. The salt binds an entry to the package's fixed header.
- For sealed profiles, a `transfers` block: the JSON list `[{index, token, secret}]` (the transfer token and T, 32
  bytes each, base64url; `secret` null for a profile never opened) under AES-256-GCM with a random nonce and the key
  `HKDF-SHA256(content key, salt = SHA-256(fixed header), info = "wm-secure-transfer-transfers-v1")`. The server knows
  the token; it never sees T.
- The sender signs `fixed header ‖ JSON of {v, suite, packageId, createdAt, sender, recipients, transfers?}` (fields
  rebuilt in that order) with Ed25519. A reader checks the shape, then the signature (refusing small-order points),
  then finds its own entry; nothing unsigned is used.
- A sender's identity is `SHA-256(suite ‖ encPublic ‖ sigPublic)`; its first 10 bytes, in groups of four hex digits,
  are the fingerprint a person may compare.

The recipient's fork (§5.11) then takes T from ph and S_t and W_t from sk.

## 8. What leaves the Mac

### 8.1 Requests of the store's protocol

Every request goes to the server's API at `api.stealthpilot.app` over HTTPS with the account's bearer token. Paths are
relative to the API; `{id}` is the profile id.

| Request | Body | Answer |
|---|---|---|
| `POST /api/v1/me/profiles/{id}/challenge` | none | `{challenge}` |
| `POST /api/v1/me/profiles/{id}/ticket` | `{proof, device_id}` | `{ticket, expires_at, renew_after_seconds, sk?}` (§6.2) |
| `POST /api/v1/me/profiles/{id}/close` | `{proof}` | — |
| `GET /api/v2/me/profiles` | none | every live id with `key_id`, state, when minted and last opened, the Mac of its last session, a pending move |
| `POST /api/v2/me/profiles` | `{op, count (1–100), purpose (create, import, restore_copy, transfer), source?, key_check, device_id?}` | `{profiles: [{id, key_id}]}` |
| `DELETE /api/v2/me/profiles/{id}` | `{op, unless_accepted?}` | — |
| `POST /api/v2/me/profiles/{id}/storage/reset` | `{op}` | — |
| `POST /api/v2/me/profiles/{id}/storage/restore` | `{op, br, root, rseq}` | — |
| `POST /api/v2/me/profiles/{id}/transfer` | `{op, devices (1–10 Mac ids), identity_hash (64 hex), move, ttl_days? (1–30)}` | `{token, expires_at, unborn}` |
| `POST /api/v2/me/profiles/{id}/transfer/cancel` | `{op}` | — |
| `GET /api/v2/me/person-key` | none | `{key_check, confirmed_by}` |
| `PUT /api/v2/me/person-key` | `{key_check}` | as above |
| `POST /api/v2/me/person-key/replace` | `{op, key_check}` | as above |
| `POST /api/v2/me/person-key/confirm` | `{key_check, by}` | as above |
| `PUT /api/v2/me/person-key/envelopes/{device_id}` | `{envelope, from_device}` | — |
| `POST /api/v2/me/person-key/envelopes/{device_id}/take` | none | `{envelope, created_by_device}` |

Field notes:

- `op`: 16 random bytes, base64url, made once per operation and kept until its answer, so a repeat has no extra effect
  (§6.5).
- `device_id` and `from_device`: this Mac's id in the directory of Mac keys.
- `source`: for `restore_copy`, a live id of the account; for `transfer`, the transfer token.
- `key_check`: base64url of the 8-byte mark. `by`: this Mac's id when it read the same root from its own Keychain, or
  `spare`.
- `envelope` (person key): the 114-byte envelope of §7.5, or one of the pairing's messages (§7.5); the server never
  opens it.
- `br`, `root`, `rseq`: a snapshot's state from its passport's open part and manifest.
- `identity_hash`: the sender's identity hash (§7.6).

The server also has a route to begin a generation change, `POST /api/v2/me/profiles/{id}/keys/rekey` with `{op}`;
the app does not call it today.

### 8.2 What our server sees to keep profiles encrypted

| What | Why |
|---|---|
| Account, email, plan, balance | Sign-in and payment |
| Profile ids and key-record ids (random), how many, when each was created and deleted | The limit on profiles |
| When each profile opens and closes, whether it closed cleanly, for which operation; a label of the Mac (SHA-256 of its hardware UUID, serial number and model, unsalted), the request's address and its country | Profiles open at once, active Macs |
| The identity of the process that opened a profile (boot session, process id, start time) and, when it replaces a dead one, of the dead one | One writer at a time |
| Our half of each key, the wrapped data key, store state tokens, counters and random numbers | Refusing a request, one writer at a time, only the latest state. None of it opens anything without your half |
| An 8-byte mark of your key, from which the key cannot be derived, and whether a spare key was saved | So a new Mac knows whether it holds the same key |
| Envelopes that carry your half to your own Macs (ciphertext) | Handing it to the Mac you chose |
| Operation ids and request hashes | Repeating a request has no extra effect |
| Profile events: kind, id, who, Mac label, time | The profile's history for its owner, and limits |
| For a transfer by file: the receiving Macs' ids, a hash of the sender's identity, the transfer half and its wrap for the receiver | Handing a key only to the Macs named |
| For a copy of a profile: which profile and key record it was copied from | Giving the copy its own key |
| Pairing messages between your Macs: public keys and ciphertext | Carrying your half to a new Mac |
| For someone other than the owner: the profile's owner and the opener's rights | Who may open |
| A log of key events: key-record id, generation, kind, account, profile id, time | So restoring a database never brings back a deleted key |
| The release id of the app in every request | Checking that the request comes from our app |
| The Mac keys in our directory, with labels: Mac family, chip, macOS and Safari versions | Finding a recipient's Macs for a transfer |

"Counters and random numbers" are, by name: `ssn`, `wg`, `rseq`, `seq`, `jti`, launch marks (`pi`, `dp`), the
agreement key `kx` and the proof key, the branch `br`, the tokens `tok` and `next`, and passport roots.

### 8.3 What our server never sees

Your half of the key, in any readable form (P, P_k, T); the data key D and every key derived from it; cookies,
sessions, site data and cache; passwords, cards and addresses saved in a profile; profile names, notes, tags and
statuses; your proxies' addresses, logins and passwords; the names of the store's files, and how many sites a profile
has, and which; history, tabs, bookmarks and window snapshots; `.wmprofile` files and backups.

## 9. Readable files

What stays readable in a profile folder on purpose. This list is the one `tools/bp-store-inspect` holds; any other
file that does not start with a store magic (§4.1), and is not SQLite's `-wal` or `-shm` beside a BPDB1 database, is a
finding. The layer itself takes no file of these folders, and none of these files, as the store's
(`core/OpenNames.h`): a page given one, such as a download the person uploads, gets its bytes as they are; adopt and
a fork copy them as they are, and the store's check passes them whatever their first bytes. The one exception is the
extensions' storage, `Extensions/Storage/`: WebKit keeps an extension's storage, registered scripts and rules there in
SQLite databases, which are the store's (BPDB1, written by the profile process on lane 0, removed only with the
layer told, §5.7); WebKit's other files there, such as an extension's state, stay readable.

| Entry | Matched | What it is |
|---|---|---|
| `Downloads/` | folder prefix | the person's downloaded files |
| `Extensions/` | folder prefix | the profile's browser extensions; in `Extensions/Storage/` only what is not a database |
| `Favicons/` | folder prefix | site icons shown on tabs and bookmarks |
| `ContentRuleLists/` | folder prefix | WebKit's compiled content rule lists of the app |
| `DownloadThumbnails/` | folder prefix | thumbnails of downloaded files |
| `environment.json` | file at the top | the profile's environment passport |
| `sites.json` | file at the top | the list of sites the profile visited |
| `visits.jsonl` | file at the top | the profile's history |
| `ban-review.json`, `ban-review.json.damaged` | file at the top | the app's log of the profile's sessions and events that bear on a ban |
| `Bookmarks.plist` | file at the top | bookmarks |
| `PageZoom.plist` | file at the top | per-site zoom |
| `TabSearchUsage.plist` | file at the top | tab search usage |
| `Preview.json` | file at the top | the profile card's picture |
| `Sleep.json` | file at the top | a sleeping profile's tabs until it wakes |
| `local-network.json` | file at the top | the log of pages' refused local-network attempts |
| `webrtc-journal.json` | file at the top | the log of the profile's WebRTC |
| `manifest.json` | file at the top | the profile's record in the app |
| `secrets.json` | file at the top | an imported profile's saved secrets, encrypted by the app, until the import takes them |
| `store.lock` | file at the top | the store's lock, empty |
| `.DS_Store` | file at the top | Finder's |
| `bp-staging/.bpfolders` | file | the staging folders' bookkeeping |
| `bpvfs-<digits>.json`, `bpvfs-<digits>.json.tmp` | name at any depth | a test probe's SQLite counters |
| `.bplock` | name at any depth | a staging folder's lock, empty |

These show which services have an account in the profile; they do not let anyone into one. The inspector also flags a
file of the store's format that holds 32 printable bytes in a row. It checks the shape of a folder, not the
cryptography: telling ciphertext from random bytes takes the key.

## 10. The WebKit layer

### 10.1 Supported WebKit versions

| Safari | WebKit source | Patch |
|---|---|---|
| 27.0 | tag `WebKit-7625.1.29.11.27` | `hooks-27.0.patch` |
| 27.2 | tag `WebKit-7625.2.8.11.9` | `hooks-27.2.patch` |
| 27.3 | commit `2c78fb2b073dfc40602c0080f4707063b543b8d0` | `hooks.patch` |

The layer's own files (`files/`, `core/`, `seal/`) are one set for every version. The patches are applied after the
app's other engine patches, which are not published; a few context lines show where the two meet.

### 10.2 The hooks

The hooks are the only change to WebKit's own files. They hand work to the layer's adapters (`files/`), which call the
core only through `core/include/bp/BPSealedABI.h`. They:

- **Storage.** Route every SQLite database of a sealed store through bpvfs; IndexedDB blobs through staged immutable
  files named before their records commit; the HTTP cache, Cache Storage, service-worker scripts, salts and origin
  files through immutable files read into memory, never mapped; OPFS through sealed sectors in the network and web
  processes; cookies into an in-memory store with the `Cookies.bpjar` snapshot; HSTS into CFNetwork's in-memory store
  with the `HSTS.bphs` snapshot; device-id salts under one-way names (§4.13).
- **Removal.** Ask the core before WebKit removes, renames away or truncates a file of the store, and refuse it once
  the process's lane is spent (§5.7); tell it when WebKit removes a database, an extension's storage included; stop
  Intelligent Tracking Prevention from deleting first-party site data.
- **Request bodies.** A file of the store in a request body (a Blob or File read back from IndexedDB, an OPFS file's
  File) is sent as its content, read through the layer when the body's blobs are resolved, never as its bytes on disk.
- **Sessions.** Carry the layer's fields in WebKit's session and data store parameters; add the two control messages
  (§6.7); admit a sealed session only through the ticket gate; end a held write right before a network process that
  outlives its profile process flushes anything.
- **The size WebKit counts** for a file of the store is what it would take without the layer.

Where the older WebKits differ the hooks are moved, not changed: C strings are read as `CString` where 27.3 has
`UTF8CString`; `prefetchDNS` exists for the UI process only with `USE(SOUP)`, so it has no gate on Cocoa; the gate
before `NetworkTransportSession::create` is the one place a WebTransport session is made; `FileSystemStorageHandle`
releases a refused sealed open's lock itself where 27.3 has a scope guard; WebRTC's address check is
`isEmptyRTCAddress` where 27.3 has `isInvalidRTCAddress`; a Private Access Token retry asks the gate again on every
version.

### 10.3 Network confinement

The same layer confines a profile's network process to its proxy (the "exit"). It holds and derives no key; it is
published because it lives in the same process and reads the same session. In outline:

- **The gate.** Every entry of the network process that opens a connection or sends a name out (HTTP loads,
  downloads and their resumption, WebSocket, WebTransport, DNS prefetch, WebRTC sockets and lookups, mDNS
  registration, Private Click Measurement, preconnect) asks the ticket gate first: only a live session whose ticket's
  purpose is `open` reaches the network. An ended sealed session never does.
- **The route.** A session's route is direct, through the exit, or broken (an exit named that WebKit could not put on);
  a broken route reaches nothing. What dials outside the session's NSURLSession runs only on a direct route.
- **The lock.** A network process of a profile behind an exit is launched with a sandbox that denies every outbound
  connection, datagram and the system resolver except TCP to the relay's loopback ports and UDP to one; it confirms the
  lock with a UDP connect the kernel must refuse before any route through the exit exists.
- **The front.** WebRTC's UDP and TCP and its name lookups go through the relay's SOCKS5 front (RFC 1928, RFC 1929),
  whose ports and credentials reach the network process only in the challenge's answer (front block: `"BPF1"`, ports,
  username and password in fixed fields, 72 bytes).
- **The home network.** Behind an exit WebRTC is shown one private home network address, derived per profile and exit
  and carried as the home block (`"BPH1"` and the address), and never this Mac's addresses. No WebRTC packet goes to
  this Mac or a local network; such attempts are reported to the profile process (`LocalAttempts`).
- **TLS trust.** Behind an exit trustd's own fetching is turned off on each server trust before evaluation; a missing
  issuer is fetched through the session's exits instead (at most 256 KiB, 15 s), so no certificate fetch leaves from the
  Mac's own address. A trust whose fetching cannot be turned off is refused.
- **Traffic.** The network process counts the application bytes each session carried per hour (`TrafficCounts`).

Not covered: a Private Access Token is fetched by the system over the Mac's own network, as in Safari.

## 11. Versioning

### 11.1 layer.json

```json
{ "name": "sealed", "version": "<layer version>", "requires": "<least layer the app takes>",
  "format": { "write": 1, "read": [1] }, "hs": 1,
  "networkLock": true, "networkFront": true, "trafficCounter": true, "recipes": ["27.0", "27.2", "27.3"] }
```

- **The layer version** (semver) names the content of `files/`, `core/`, `seal/` and the patch. A version is released
  with one content only: a changed layer takes a new version.
- **`requires`** is the least layer the app takes: an engine whose record names an older layer is refused. It is never
  older than any part in §11.5.
- **`format`**: the store format the layer writes, and the formats it reads.

### 11.2 Store format

The store format is 1. It is named three ways: each file's header version (§4.2) and each state file's version; the
passport's `format` and `min_reader` (§4.11), checked before anything is decrypted; and a ticket's `fmt` (§6.6), with
which the server keeps a profile from opening in an engine that reads only older formats. A new format adds a reader
first and raises `min_reader` only when an older reader must not read.

A ticket names a claim in `crit` when an engine that would ignore it must not take the ticket; a later layer adds the
names it reads.

### 11.3 ABI

`BP_SEALED_ABI` in `core/include/bp/BPSealedABI.h` (26 today) is the version of the C interface between WebKit and the
core library. The interface is frozen: a function's signature never changes, a new need is a new function at the end
and the next ABI. A WebKit built against another ABI is refused at packing and at run time (`bp_sealed_abi_accept`),
and the app and the engines move together.

### 11.4 How a release names its layer

The engine build stamps a JSON record into the WebKit binary's `__TEXT,__bp_layer` section, which the binary's code
signature covers, and writes the same record beside it as `LAYER_MANIFEST.json` (unsigned):

```
{ name, version, format, hs, networkLock?, networkFront?, trafficCounter?, recipe,
  hooks: {file, sha256}, files: {path: sha256}, core: sha256, abi }
```

`files` holds the SHA-256 of every file under `files/` (by its path there), `core/` and `seal/` (prefixed). `core` is
`SHA-256` over the core's files in path order, each as `path ‖ "\n" ‖ decimal length ‖ "\n" ‖ bytes`. The app reads the
record from the binary, never from the JSON file.

`tools/layer-manifest <recipe> [file]` computes `hooks`, `files` and `core` from a checkout (the patch is
`hooks-<recipe>.patch`, or `hooks.patch` when there is none) and compares them with an engine's binary or
`LAYER_MANIFEST.json`, naming each file that differs. It compares source: WebKit is not built reproducibly bit for bit.

### 11.5 Least layer of each part

| Part | Least layer |
|---|---|
| The keyed store's handshake | 0.8.0 |
| The cut and the passport's rhythm | 0.9.0 |
| The network lock | 0.10.0 |
| HSTS in memory | 0.11.0 |
| The relay front | 0.12.0 |
| Tag tables following the durable passport | 0.13.0 |
| The home network | 0.14.0 |
| The frozen control messages | 0.15.0 |
| rewrap and fork | 0.17.0 |
| The store's check | 0.18.0 |
| The traffic counter | 0.19.0 |
| The attempts log | 0.20.0 |
| TLS trust behind an exit | 0.22.0 |
| Birth of a store | 0.23.0 |
| The open's passport bound to the ticket | 0.24.0 |
| The write right | 0.25.0 |
| adopt | 0.27.0 |
| A non-owner opener's trust | 0.28.0 |
| `crit` and `fmt` | 0.28.0 |
| Device-id salts and marks sealed | 0.28.0 |
| No removal after the last cut | 0.29.0 |

## 12. Test vectors

`tests/vectors/v1.json` (`"format": "bp-seal-vectors/v1"`) is one file for every implementation, generated from fixed
test inputs (counting byte patterns); no value in it is a real key. It has two arrays:

- **`crypto`**: `{name, kind, in, out}`, bytes in hex. Kinds: `key_check`, `person_half`, `wrap_key`,
  `transfer_wrap_key`, `store_key` (every kind of §3.4), `file_key`, `card_key`, `sync_manifest_key`, `proxy_fp_salt`,
  `session_nonce`, `chunk_nonce`, `wrap`, `wrap_transfer`, `sk`, `ph`, `att`, `db_page`, `blob_chunk`, `blob_length`,
  `blob_file`, `opfs_sector`, `opfs_length_cell`, `wal_header`, `wal_frame_header`, `wal_frame_chain`, `header`,
  `place`, `place_check`, `single`, `tag_table_root`, `manifest_root`, `passport_sealed`, `request_hash`, `app_key`,
  `profile_app_key`, `app_name_key`, `app_file_name`, `app_file`, `pair_commit`, `pair_code`. Each includes the
  refusals: a wrong size, a wrong key, a changed byte.
- **`rules`**: `{name, rule, in, out}`. Rules: `passport` (loading bound to the server's state), `open`, `commit`,
  `reset`, `restore`, `source` (§5), `manifest`, `manifest_decode`, `state_file`, `state_file_decode`, `newer` (§4.9,
  §4.10, §5.8), `seals`, `op` (§6.5), `rewrap_target`, `rewrap_wrap` (§5.11), `policy` (§6.3), `proof_split`,
  `proof_fields`, `ticket_check` (§6), `sk_records`, `ph_records` (§3.5), `release_seal_wrap` (§6.8).

How each implementation runs them:

| Implementation | Runs | How |
|---|---|---|
| C++ core | every `crypto` vector but the pairing's (`pair_commit`, `pair_code`), and the rules of the state file, the manifest and the passport (`state_file`, `state_file_decode`, `manifest`, `manifest_decode`, `newer`, `passport`) | `make test` (`build/tests/vectors-test tests/vectors/v1.json`) |
| Go, `server/sealproto` | every vector but the AES-XTS ones (`opfs_sector`, `opfs_length_cell`, `wal_header`, `wal_frame_header`), a mode Go's standard library does not have | `cd server/sealproto && go test ./...` (reads `testdata/v1.json`, a link to the file) |
| The app, in Go | the `state_file` rule: it reads the branch, the root and the sequence from the bytes of each vector | the app's own suite |

A single changed byte in any implementation makes it disagree with the file.

The envelope of §7.6 has its own file, `key/envelope/testdata/vectors.json` (`"format": "envelope-vectors/v1"`), which
`cd key/envelope && go test ./...` runs whole. The format's first implementation, in JavaScript, made it from test keys:

- `open`: an envelope, the Mac that opens it, and what it learns or the code it is refused with;
- `seal`: an input and the random bytes drawn, and the envelope they give, byte for byte;
- `refusals`: inputs that are refused before anything is sealed;
- `identity`: public keys with their identity hash and fingerprint;
- `weak`: points with the verdict of each weak-key check;
- `utf8`: byte strings and the UTF-16 code units they decode to.
