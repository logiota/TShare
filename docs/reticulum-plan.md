# Plan: Reticulum in tshare

**Status: built, except an RNode on USB and routing for others (phase 5). microReticulum's own four interop programs pass against it (`make mrns`).**

What exists, in five files under `-tags norns`:

| File | What's in it |
|---|---|
| `rns_wire.go` | the formats: crypto (Token, HKDF, identities), packets, announces, IFAC, HDLC, MsgPack, LXMF messages and stamps, Resource adverts |
| `rns_node.go` | the stack: interfaces (UDP, TCP, rnsd's shared instance), paths and path requests, proofs, Links with requests and Resources |
| `rns.go` | the part that reads as tshare: `tshare r …` (or `tshare rns …`), the listener, LXMF delivery, alerts, send-a-link, remote control, the NomadNet page |
| `rns_trust.go` | trust swapped in person: `tshare r trust`, `--r-trust`, the addresses you trust and their names |
| `rns_sys*.go` | one socket option, per OS |

Every item under "What it does" below is built, including small files (7) and the swap in person (8), which was added after the plan. How it's tested is under "How it's proven", marked with what ran.

Goal: an optional module, `rns.go`, that puts tshare on a [Reticulum](https://reticulum.network) network, wire-compatible with [microReticulum](https://github.com/attermann/microReticulum), so tshare can exchange text with Reticulum devices and use the mesh for a few things it is good at. Standard library only, like the rest of tshare.

## What "parity with microReticulum" means

microReticulum is the C++ port of Reticulum for microcontrollers. Parity is measured against its 0.5.0 release (June 2026), feature by feature. Its own roadmap is the checklist:

| microReticulum has | tshare `rns.go` |
|---|---|
| Identity, Destination, Packet | yes |
| Announces, sent and validated | yes |
| Encryption to a destination (X25519, HKDF, AES-256-CBC, HMAC) | yes |
| Packet proofs | yes |
| Transport: path requests and replies, as an endpoint | yes |
| Links: establish, keepalive, teardown, identify | yes |
| Requests and responses over a Link | yes |
| Resources (larger transfers over a Link) | yes, receive and send |
| Interface access codes (IFAC) | yes |
| UDP interface | yes: it is what microReticulum's own interop tests use |
| Acting as a transport node (routing for others) | later. tshare is an endpoint first. |

Two things microReticulum does **not** have, so parity doesn't need them:

- **Ratchets** (forward secrecy for single packets). *Built differently from planned:* tshare encrypts to a peer's ratchet key when the peer announces one, because an LXMF peer can be set to refuse anything else (the interop test runs the reference that way). It doesn't rotate ratchets of its own, as microReticulum doesn't: a stolen tshare identity key could decrypt single-packet messages to it captured earlier. Links are unaffected, since each has its own keys.
- **Channel and Buffer.**

**Text.** microReticulum is a network stack; it has no messaging of its own. Text on Reticulum is LXMF, and microReticulum devices get it from firmware built on top, such as [pyxis](https://github.com/torlando-tech/pyxis) for the T-Deck. So "text comms compatible with microReticulum" means: LXMF messages that pyxis, Sideband, NomadNet and MeshChat can read and answer.

## Why this fits in the standard library

Everything Reticulum needs is in Go's standard library or small enough to write:

| Need | From |
|---|---|
| X25519 key exchange | `crypto/ecdh` |
| Ed25519 signatures | `crypto/ed25519` |
| SHA-256, SHA-512, HMAC | `crypto/sha256`, `crypto/sha512`, `crypto/hmac` |
| AES-256-CBC | `crypto/aes`, `crypto/cipher`, plus PKCS7 padding (10 lines) |
| HKDF | `crypto/hkdf` needs Go 1.24; tshare is on 1.22, so it's written over HMAC (15 lines) |
| MsgPack (LXMF's encoding) | a small codec for the handful of types LXMF uses, about 200 lines |
| bzip2 | Resources may arrive compressed: `compress/bzip2` reads it. The standard library can't write bzip2, so tshare sends Resources uncompressed, which the protocol allows. |

## The wire format, as checked

These are checked against microReticulum's source (`Type.h`, `Packet.cpp`, `Destination.cpp`, `Identity.cpp`, `Link.cpp`) and the reference LXMF (`LXMessage.py`), not written from memory. Phase 0 pins every one of them with test vectors before any code depends on it.

- **Sizes.** MTU 500 bytes. Addresses are 16 bytes (a truncated SHA-256). A public key is 64 bytes (X25519 then Ed25519), a signature 64. Name hash and random hash are 10 bytes each.
- **Packet.** One flags byte, `header type << 6 | context flag << 5 | transport type << 4 | destination type << 2 | packet type`, then a hop count, one or two addresses, a context byte, and the data.
- **Announce.** `public key + name hash + random hash + signature + app data`. The signature covers `destination hash + public key + name hash + random hash + app data`. The random hash is 5 random bytes then 5 bytes of time.
- **To one destination.** A fresh X25519 key per packet; the shared secret goes through HKDF (salt: the recipient's identity hash) into a 64-byte key; the packet carries `ephemeral public key + IV + ciphertext + HMAC`, 48 bytes of overhead on top of the key.
- **Link.** The request carries `X25519 key + Ed25519 key + 3 signalling bytes` (the MTU in 21 bits, the cipher mode in 3). The proof answers `signature + X25519 key + signalling`. Keepalive every 360 seconds.
- **LXMF message.** `destination (16) + source (16) + signature (64) + msgpack([timestamp, title, content, fields])`. The message id is the SHA-256 of destination, source and that packed payload; the signature covers those plus the id. A short message travels as one encrypted packet, with the destination left out because the packet already names it; a longer one goes over a Link.

## What it does

Text first, then the features that make the mesh worth having in a file-sharing tool.

1. **An address.** `tshare rns` creates an identity (kept in `~/.tshare/rns/`, readable only by you), shows the address, and announces it.
2. **Text.** `tshare rns send <address> "message"` and `tshare rns listen`. Incoming messages become desktop notifications and a pane in `tshare tui` (the last three, read from `~/.tshare/rns/messages.jsonl`).
3. **Alerts over the mesh.** `--r-notify <address>` (first built as `--notify-rns`) sends what tshare already notifies about (a file arrived, someone opened the link, an invalid attempt, a download failed) to your handheld. Off-grid, this is the only way those alerts can reach you.
4. **Send a link as a message.** `tshare --r-send <address> report.pdf` (first built as `--rns-to`) starts the share and messages the link, and the password if there is one.
5. **Remote control, off by default.** Addresses you list in `tshare rns listen --control` (or `--rns-control`) can text `ls`, `stop <id>` and `extend <id> 1d`, and get the answer back. It calls the same start, list, change and stop code the GUI and MCP server use, with the same exact-id rule.
6. **A page for the mesh.** A NomadNet page listing your shares by name and link, for people browsing from a Reticulum client. microReticulum ships a NomadNet example to test against.
7. **Small files over a Link** (stretch). `tshare rns put <address> file`, received into an inbox folder, using Resources. Sized for LoRa: kilobytes, not movies.
8. **Trust, swapped in person** (added later). `tshare r trust` shows your address as a QR code, an `lxma://address:key` link, and a six-digit code. Whoever sends that code back as a message is trusted from then on, and so are you to them when they use `tshare r trust <address> <code>`. Addresses are self-certifying (the address is a hash of the key in the QR code) and the message is encrypted to you and signed by them, so the code is the only thing that has to travel by eye. A trusted address has a name that works wherever an address does, and may read the page under `--page-allow trusted`; remote control still has to be given (`--control`). The offer has a limit (uses, time, or both; `1x,10m` by default) and closes after five wrong codes. `--r-trust <limit>` on a share makes the same offer and sends the link to whoever takes it. The flags and the limit match the passkey module's (`--k-trust`), by design: see `trust.go`.

**What it is not:** a way to open a tshare link in a browser. No browser speaks Reticulum. Links stay on Tailscale; Reticulum carries messages about them and small things beside them.

## Where it connects

- **UDP**, first. It is what microReticulum's interop tests use, and it works on any LAN.
- **TCP client**, second: a connection to any Reticulum node (`rnsd`), which is how tshare reaches LoRa without owning a radio. Frames are HDLC-delimited.
- **rnsd's shared instance**, the default when `rnsd` is running: whatever radios and nodes it has, tshare reaches. Without it, UDP port 4242 on the LAN.
- **RNode over serial**, later (not built): a LoRa radio plugged into the Mac. Needs serial-port setup through system calls, which is possible without dependencies on macOS and Linux. Until then, `rnsd` with an RNode interface does the job.

## How it sits in the code

- **One optional module**, `rns.go`, registered from `init()` like the GUI or Ollama, left out with `-tags norns`. An estimate of its size was 2,500 to 3,000 lines; it came to about 4,500, so the formats went to `rns_wire.go` and the stack to `rns_node.go`, under the same tag, and `rns.go` stays the part that reads as tshare: commands, alerts, remote control.
- **One new hook in the engine:** notifications fan out to registered sinks, so alerts can go to LXMF as well as the desktop. Everything else the module needs exists: the command registry, and share control in `main.go`.
- **Its own state**, under `~/.tshare/rns/`: the identity, known destinations and paths.

## Safety

- **Messages are input from strangers.** Every parser (packets, announces, MsgPack, LXMF) is fuzzed and must never crash or allocate without bound. Text is stripped of terminal control characters before it is printed.
- **Remote control is off unless you list who may use it**, by address. Anyone else's commands are ignored, not answered.
- **The identity key never leaves the machine** and is created with owner-only permissions.
- **Airtime is rationed.** LoRa is slow and often legally duty-cycle limited. Alerts are coalesced and rate limited, with a hard cap per hour.
- **A stamp may be demanded.** LXMF lets a recipient require proof of work from senders. tshare honours a peer's announced cost when sending, and can require one itself.

## How it's proven

This is where "complete parity" stops being a claim. It builds on the test suite tshare now has (`make check`).

1. **Vectors from the reference.** *Done.* `testdata/rns/gen_vectors.py` (test tooling only, never shipped) uses the Python reference (RNS 0.9.6, LXMF 0.7.1) to produce HKDF and Token outputs, identities, announces, encrypted packets (with and without a ratchet), a Link handshake, IFAC, LXMF messages and stamps, MsgPack, a Resource advert and HDLC frames, in `testdata/rns/vectors.json`. Go unit tests reproduce them byte for byte and decode them back; `make vectors` remakes the file, identically. Every parser is fuzzed.
2. **microReticulum's own interop tests, pointed at tshare.** *Done: all four pass*, `make mrns`. Its repository (`test_interop/`) has four native programs, each with a UDP port pair on 127.0.0.1: a 256-byte packet each way (14253 → 14252), a Link opened twice and closed once from each end (14255 → 14254), `/echo` asked for 200 bytes over a Link (14257 → 14256), and a 1024-byte Resource (14243 → 14242). Their usual peer is a script on the Python reference. `rns_mrns_test.go` (build tag `mrns`) is tshare in that script's place: it announces under `microreticulum_interop.<scenario>`, does what the script does, checks what arrives, and takes the program's exit code (0 is its pass) as the other half. Run against microReticulum at `5dd9af9` (19 commits after 0.5.1; this plan was written against 0.5.0), five times and once under `-race`:
   - *packet*: the program heard tshare's announce and sent its 256 bytes; tshare proved them and sent 256 back, which the program matched; the program's proof of tshare's packet validated too.
   - *link*: both links came up; the one the program closed ended as `INITIATOR_CLOSED` on both ends, the one tshare closed as `DESTINATION_CLOSED` on both.
   - *request*: `/echo` got its 200 bytes back unchanged.
   - *resource*: tshare took the 1024 bytes whole, and the program accepted tshare's proof (`COMPLETE`).

   **How the programs must be built**, which `make mrns-build MRNS_SRC=<a clone>` does (`testdata/rns/mrns_build.sh`). A plain CMake build of microReticulum at that commit gives programs that can't be tested, for two reasons that have nothing to do with tshare:
   - Its CMake gives the test's addresses to each program's `main.cpp` only. Its UDP interface is a library of its own and keeps its defaults, so all four programs bind `0.0.0.0:4242` and send to `255.255.255.255`: every announce goes to the whole local network. (Its PlatformIO builds pass the addresses to everything.) `make mrns-build` passes them as compiler flags, and the test refuses a program that still has the broadcast address in it. *This was found the hard way:* the first two runs here used such a build, and for about a minute a throwaway identity's announces went out on the LAN on port 4242.
   - The programs switch transport off, and microReticulum only opens its file-backed tables when transport is on. With persistence compiled in (the default, from its `Type.h`), a program then can't remember any announce, from anyone (`remember: failed to store identity`). `make mrns-build` compiles it with the tables in memory (`RNS_PERSIST_*=0`), which leaves everything on the wire as it is.

   The build fetches seven libraries (ArduinoJson 7.4.2, MsgPack 0.4.2, ArxContainer 0.7.0, ArxTypeTraits 0.3.2, DebugLog 0.8.4, and `Crypto` and `microStore` at their `master`: `984dc89` and `d5282e6` here). The programs keep an identity and a cache in the directory they are started in, so the test starts each in a directory of its own.
3. **Against the reference.** *Done:* `make interop`, both directions over loopback UDP. Go to Python: a packet and its proof, a Link, requests answered in a packet and as a Resource (100 KB), Resources sent both ways, identify, teardown, and LXMF opportunistic, direct and with a file to a reference router that enforces stamps and ratchets. Python to Go: the same, plus a bzip2-compressed Resource, `/whoami` after identify, and LXMF all three ways with tshare enforcing a stamp. It uses the reference's `LXMRouter`, which is what `lxmd` runs.
4. **End to end.** *Done:* two tshare installs in the e2e harness, over UDP on loopback: a message, a file into the inbox, remote `ls` and `stop` of a real share, a share messaging its link and password, a download alert, and `rns peers` after both stop. In memory, two nodes also run the stack over a medium that drops 8% of packets.
5. **By hand, once:** a message to and from pyxis on a T-Deck, and to Sideband on a phone. *Not done: needs the devices.*

## Order of work

| Phase | Delivers | Done when |
|---|---|---|
| 0 | Test vectors; the crypto and MsgPack helpers | vectors reproduce byte for byte |
| 1 | Identity, packets, announces, UDP; `tshare rns` shows an address | microReticulum's packet test passes both ways |
| 2 | Paths and proofs; single-packet LXMF; `send` and `listen` | a message reaches `lxmd` and one comes back |
| 3 | Links, requests; LXMF over a Link; alerts and send-a-link | microReticulum's link and request tests pass |
| 4 | Resources; TCP interface; remote control; the mesh page | the resource test passes; all four are green |
| 5 | RNode serial; small-file transfer; transport node | by demand: small files are built; the other two are not |

Phases 0 to 4 are built. Their "done when" column names microReticulum's tests: its packet, link and request programs pass, and so does its Resource program (see "How it's proven", 2). It has no test of LXMF; the reference stands in for that.

## Open questions, as settled

- **Peers that insist on ratchets.** LXMF can be set to refuse messages that aren't encrypted to a ratchet, so tshare encrypts to one whenever it's announced. The interop test runs the reference with that setting on.
- **One file or two.** Four, under one tag (the table at the top).
- **Which link to the radio first.** `rnsd`'s shared instance, then TCP: both reach an RNode through `rnsd` today. A direct RNode on USB is still to do.
- **The ecosystem.** Pinned to RNS 0.9.6 and LXMF 0.7.1 for the vectors and interop. microReticulum's programs were run at `5dd9af9` (past 0.5.1), a version that tests itself against Python RNS 1.2.9; they are not part of `make check`, since they need a clone and a C++ build.
