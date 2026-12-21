# BrowserPilot sealed store

[![test](https://github.com/stealthpilotapp/browserpilot-sealed-store/actions/workflows/test.yml/badge.svg)](https://github.com/stealthpilotapp/browserpilot-sealed-store/actions/workflows/test.yml)

Encrypted profile storage of [BrowserPilot](https://stealthpilot.app), the antidetect browser for Mac by StealthPilot: it keeps a profile's cookies, logins and site storage out of reach — ours included.

The data that websites keep in your profiles — cookies, logins, site storage — is encrypted with a key made of two halves. One half is kept in your Mac's Keychain and, with iCloud Keychain on, synced by it, end-to-end encrypted, to your other devices; it never leaves them in readable form. Our server holds the other half and gives it only to a request that our app's seal signs, for an operation it allows. From everything we hold — our whole database, its backups and every file in our storage — this data cannot be decrypted, by us or by anyone who takes it from us.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/two-halves-dark.svg">
  <img alt="Two halves of one key: your half on your Macs, our half on our server; the data opens only in our app on your Mac" src="docs/two-halves-light.svg" width="608">
</picture>

This repository is the code that keeps that promise: the format of the encrypted store, the layer that reads and writes it inside WebKit, the code that makes and holds your half of the key, and the rules our server applies to a request about a profile. Every test here runs on its own, with no server, no account and nothing of ours.

## Where the claim stops

The claim is exact, so it comes with everything it rests on and everything it does not say.

- **We build the app.** The claim holds for the code published here and for an app that really contains it. You can compare a release with a tag of this repository, as [Check a release](#check-a-release) shows, though not byte for byte.
- **An open profile is decrypted inside the app.** A browser has to read what it shows, so while a profile is open you trust the build you run and its updates: a changed build could read what is open in it. A change to the code that encrypts appears here with the release that carries it. Browser extensions in a profile see its pages, as they do in Safari.
- **Only the profile's own processes (its profile, web and network processes) read the data** — on a Mac with System Integrity Protection on, not in a virtual machine. Without them, other software on that Mac can read a process's memory.
- **A new Mac shows a code.** When your half goes to another Mac through our directory of Mac keys, both Macs show the same short code and you confirm it on each. The new Mac then takes your half only from the Mac whose code you confirmed: the half is sealed with that Mac's own key, which never leaves it, so a compromised server can neither read it nor slip in a key of its own.
- **Our server gives its half only for the operation a request names** — opening, tidying, copying or transferring a profile, or changing how its key is wrapped (`SPEC.md` §8). It can refuse any of them; that is how plan limits and deletion work.
- **Deleted means gone from us.** Once a profile is deleted the server never gives out its half again, and that half leaves our backups within 35 days — a rule of how we run our backups, which this code cannot show.
- **A copied profile folder is not a way in by itself.** Sessions, cookies, tokens and site keys in it are encrypted. Your downloads and extensions stay readable, and so do the app's records of what the profile did — history, visited pages, the list of sites, tabs, bookmarks, icons and the profile's settings. They show which services have an account in the profile, and the history and visited pages may hold links with a one-time sign-in or reset code: protect a copied folder as you would browser history. Saved passwords, cards and addresses are kept apart, encrypted with a key in your Mac's Keychain. The app's records about all profiles together (profile names, request journal, logs) stay on your Mac in the clear and never reach us.
- **Not audited yet.** No outside firm has reviewed this code; when one does, its report goes here.
- **Lose your half, lose the data.** With the Keychain entry (and its iCloud Keychain copies), the spare key and every Mac that held it gone, nobody can open those profiles, and we cannot help.
- **A transfer to another person is as safe as the recipient's key.** The key of the recipient's Mac comes from our directory; people can compare its fingerprint, and a key our directory swapped would not be noticed unless they do.
- **The person who opens a profile sees everything the site shows.** The claim is about us and about third parties, not about them.
- **Taking apart our app's machine code, or reading memory on your own Mac, yields the keys of your own profiles** — not anyone else's.

## What our server sees to keep profiles encrypted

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

`SPEC.md` §8 lists every request of the store's protocol, with every field.

**Never reaches us:** your half of the key, in any readable form; the data key; cookies, sessions, site data and cache; passwords, cards and addresses saved in a profile; profile names, notes, tags and statuses; your proxies' addresses, logins and passwords; the names of the store's files, and how many sites a profile has, and which; history, tabs, bookmarks and window snapshots; `.wmprofile` files and backups.

## Check it yourself

macOS with the Xcode command line tools is all the store needs; the Go packages and tools need Go 1.24 or later.

```sh
make test     # the core library and every test, each in its own folder under build/data
```

The format's vectors in `tests/vectors/v1.json` are one file for two implementations: the C++ core runs them here, and the server's Go package runs them in `server/sealproto`. Each runs the parts it implements, and between them every vector is run (`SPEC.md` §12 says which by which); one changed byte fails the run. The app's own code, in Go, leaves the store to the core; its suite checks one thing against these vectors, that it reads a store's state file as they write it. The rest of the suite here covers the store: files sealed from their first byte, the header that names a file's place, a crash between any two durable steps, a copied folder, a fork, the write right, the cookie jar and HSTS snapshots, and a ticket's claims. None of it needs a key we hold.

```sh
(cd server/sealproto && go test ./...)
```

The envelope that carries a profile package's keys to another person's Macs (`SPEC.md` §7.6) is the Go package `key/envelope`, the same code the app seals and opens it with, and it needs only Go's standard library. Its vectors, in `key/envelope/testdata/vectors.json`, hold envelopes that are valid, damaged and forged, made by the format's first implementation, and the verdict on each:

```sh
(cd key/envelope && go test ./...)
```

### See it happen

```sh
make demo
printf 'hello from a sealed store\n' > /tmp/note.txt
./build/bp-seal-demo seal /tmp/store /tmp/note.txt 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
./build/bp-seal-demo open /tmp/store /tmp/store/note.txt.sealed 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
./build/bp-seal-demo open /tmp/store /tmp/store/note.txt.sealed ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
```

The sealed file starts with `BPBL1`, the format's version and the file's kind, then the file's random salt and the header fields (branch, birth, place, header MAC), padded to 4096 bytes; the ciphertext follows. The same key reads the file back; any other key is refused. The key is an argument only because this program exists to show the format: in the app it is born from your half and the server's, exists only while a profile is open, and is never written anywhere.

### Inspect a profile folder

```sh
cd tools/bp-store-inspect && go build
./bp-store-inspect <a copy of a profile folder>
```

Without any key it names every file: a file of the store, by the five bytes each one starts with (and SQLite's write-ahead log beside a database of the store, which shares its encrypted pages), a file on the short list of what stays readable on purpose (`SPEC.md`), or a finding. It exits non-zero on a finding, and on a file of the store that holds 32 readable bytes in a row. It checks the shape of a folder, not the cryptography: telling ciphertext from random bytes takes the key.

### Check a release

Every shipped layer version has its tag, `v<version>`. Every engine the app installs records which layer it was built with: the SHA-256 of each file of this layer, of the patch for its WebKit version, and of the core as a whole. The record is stamped into the engine's WebKit binary, which its code signature covers, and copied beside it as `LAYER_MANIFEST.json`. Check out the tag of the record's version, then compare:

```sh
git checkout v<version>
cd tools/layer-manifest
go run . <WebKit version, e.g. 27.3> "$HOME/Library/Application Support/app.stealthpilot.browser/engines/<WebKit version>/WebKit.framework/Versions/A/WebKit"
```

The tool first prints the version recorded in the engine and the version of your checkout, and says so if they differ. Then it prints `the engine holds this code` or names each file that differs. It compares everything except `seal/`: the checkout holds the public stub, while a release links the closed seal. It compares source: WebKit itself is not built reproducibly bit for bit.

Also check that the engine is signed and unmodified:

```sh
codesign --verify --deep --strict "$HOME/Library/Application Support/app.stealthpilot.browser/engines/<WebKit version>/WebKit.framework"
```

## What is here, and what is not

| Path | What |
|---|---|
| `core/` | The store: file format, encryption, the virtual file system SQLite writes through, store state, snapshots, network rules |
| `files/`, `hooks*.patch` | What the layer adds to WebKit, and the patch that calls it, one per supported WebKit version |
| `seal/` | The seal's interface and the public stub |
| `key/` | Your half of the key: how the app makes it, keeps it in the Keychain, derives from it and wraps it for a new Mac |
| `key/envelope/` | The envelope of a profile package sent to another person: how the app seals the package's keys for the recipient's Macs, signs them and opens them, and the fingerprint people compare |
| `server/sealproto/` | The rules our server applies to proofs, tickets, wrapped keys and store state; pure functions, no database or network |
| `tests/` | The suite and the format's vectors |
| `tools/` | `bp-store-inspect`, `layer-manifest`, `bp-seal-demo` |
| `SPEC.md` | The format and the protocol in full, with every field that leaves your Mac |

This is not a browser you can build: the layer goes into a WebKit tree, and the app around it is ours. The patches are made against these WebKit sources, with our other engine patches applied first; those are not published, so a few context lines of the hooks show where the two meet:

| Safari | WebKit source | Patch |
|---|---|---|
| 27.0 | tag `WebKit-7625.1.29.11.27` | `hooks-27.0.patch` |
| 27.2 | tag `WebKit-7625.2.8.11.9` | `hooks-27.2.patch` |
| 27.3 | commit `2c78fb2b073dfc40602c0080f4707063b543b8d0` | `hooks.patch` |

The published layer also keeps a profile's network traffic, WebRTC included, on its proxy, and counts the traffic. It is published because it lives in the same process and reads the same session; none of it holds or derives a key.

One piece stays closed: the seal, the small module that proves to our server that a request comes from our own app and not from a script. It protects plan limits, not data. It holds no key to your data and could not open a profile if it leaked; published, it would let a person take the data key of their own profiles out of the app, and the limits would stop meaning anything, while everyone's data stayed exactly as sealed. The public build links the stub in `seal/`: it encrypts, reads and passes every test, and works with a test server, never with ours.

## Reporting a problem

[SECURITY.md](SECURITY.md).

## Licence

BSD 2-Clause, see [LICENSE](LICENSE). The files the layer adds inside WebKit's tree carry the same licence; WebKit's own files keep theirs. StealthPilot is our brand and BrowserPilot our product; the licence gives no rights to these names, so a fork is welcome under another name.
