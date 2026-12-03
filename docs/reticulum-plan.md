# Plan: Reticulum in tshare

**Status: a plan. Nothing in it is built yet.**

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

- **Ratchets** (forward secrecy for single packets). tshare will read announces that carry one, as microReticulum does, and not use it. The cost is the same as on a microReticulum device: a stolen identity key can decrypt single-packet messages captured earlier. Links are unaffected, since each has its own keys.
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
| HKDF | `crypto/hkdf` needs Go 1.24; tshare is on 1.22, so either raise that or write it over HMAC (15 lines) |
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
2. **Text.** `tshare rns send <address> "message"` and `tshare rns listen`. Incoming messages become desktop notifications and a pane in `tshare tui`.
3. **Alerts over the mesh.** `--notify-rns <address>` sends what tshare already notifies about (a file arrived, someone opened the link, an invalid attempt, a download failed) to your handheld. Off-grid, this is the only way those alerts can reach you.
4. **Send a link as a message.** `tshare --rns-to <address> report.pdf` starts the share and messages the link, and the password if there is one.
5. **Remote control, off by default.** Addresses you list in `--rns-control` can text `ls`, `stop <id>` and `extend <id> 1d`, and get the answer back. It calls the same start, list, change and stop code the GUI and MCP server use, with the same exact-id rule.
6. **A page for the mesh.** A NomadNet page listing your shares by name and link, for people browsing from a Reticulum client. microReticulum ships a NomadNet example to test against.
7. **Small files over a Link** (stretch). `tshare rns put <address> file`, received into an inbox folder, using Resources. Sized for LoRa: kilobytes, not movies.

**What it is not:** a way to open a tshare link in a browser. No browser speaks Reticulum. Links stay on Tailscale; Reticulum carries messages about them and small things beside them.

## Where it connects

- **UDP**, first. It is what microReticulum's interop tests use, and it works on any LAN.
- **TCP client**, second: a connection to any Reticulum node (`rnsd`), which is how tshare reaches LoRa without owning a radio. Frames are HDLC-delimited.
- **RNode over serial**, later: a LoRa radio plugged into the Mac. Needs serial-port setup through system calls, which is possible without dependencies on macOS and Linux.

## How it sits in the code

- **One optional module**, `rns.go`, registered from `init()` like the GUI or Ollama, left out with `-tags norns`. An estimate of its size is 2,500 to 3,000 lines: twice tshare's largest file. If it passes about 1,500, the protocol itself (packets, links, resources) moves to `rns_wire.go` under the same tag, and `rns.go` stays the part that reads as tshare: commands, alerts, remote control.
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

1. **Vectors from the reference.** A script (test tooling only, never shipped) uses the Python reference to produce identities, announces, encrypted packets, a Link handshake and LXMF messages, saved as files in `testdata/rns/`. Go unit tests must reproduce them byte for byte and decode them back.
2. **microReticulum's own interop tests, pointed at tshare.** Its repository builds four native test programs that talk over UDP: packets both ways, a Link's whole life, a request and response, and a Resource transfer. Upstream runs them against the Python reference. `make interop` builds them with CMake and runs the same four against tshare. **Parity is done when all four pass in both directions.**
3. **LXMF against the reference.** Messages both ways with `lxmd`, single-packet and over a Link.
4. **End to end.** Two tshare instances in the existing e2e harness, over UDP on loopback: a message round trip, an alert delivered, a remote `stop`.
5. **By hand, once:** a message to and from pyxis on a T-Deck, and to Sideband on a phone.

## Order of work

| Phase | Delivers | Done when |
|---|---|---|
| 0 | Test vectors; the crypto and MsgPack helpers | vectors reproduce byte for byte |
| 1 | Identity, packets, announces, UDP; `tshare rns` shows an address | microReticulum's packet test passes both ways |
| 2 | Paths and proofs; single-packet LXMF; `send` and `listen` | a message reaches `lxmd` and one comes back |
| 3 | Links, requests; LXMF over a Link; alerts and send-a-link | microReticulum's link and request tests pass |
| 4 | Resources; TCP interface; remote control; the mesh page | the resource test passes; all four are green |
| 5 | RNode serial; small-file transfer; transport node | by demand |

Phases 0 to 2 are the first useful release: tshare can text and be texted.

## Open questions

- **Peers that insist on ratchets.** LXMF turns ratchets on by default but, as far as I can tell, doesn't refuse messages without them unless told to. If a common client does refuse, phase 2 has to grow ratchets, which goes beyond microReticulum. Phase 0 settles this with a test.
- **One file or two.** You asked for a separate `.go`; the size estimate above suggests two under one tag. Your call.
- **Which link to the radio first:** TCP to an existing node (planned second), or an RNode on USB if you have one on the desk.
- **The ecosystem.** Reticulum's founder has stepped back and implementations differ in maturity. Pinning to microReticulum 0.5.0 and to vectors, not to "latest", keeps tshare's target fixed.
