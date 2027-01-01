//go:build unix && !norns

package main

// Reticulum's and LXMF's byte formats: the cryptography, identities,
// MsgPack, packets, announces, interface access codes, HDLC framing, LXMF
// messages and stamps, and Resource advertisements. Pure functions over bytes,
// no network and no state — the live stack comes after them, and rns.go is the
// part that reads as tshare.
//
// Every format here is the reference implementation's (Python RNS 0.9 and
// LXMF 0.7), which microReticulum also follows. testdata/rns holds vectors
// produced by the reference, and rns_test.go reproduces them byte for byte.

import (
	"bytes"
	"compress/bzip2"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// sizes and codes

const (
	rnsMTU          = 500
	rnsHashLen      = 16 // a truncated SHA-256: addresses, identity hashes
	rnsNameHashLen  = 10
	rnsKeyLen       = 64 // X25519 public key then Ed25519 public key
	rnsSigLen       = 64
	rnsHeaderMin    = 19
	rnsHeaderMax    = 35
	rnsIFACMin      = 1
	rnsTokenOH      = 48                                                    // IV + HMAC
	rnsMDU          = rnsMTU - rnsHeaderMax - rnsIFACMin                    // 464
	rnsLinkMDU      = (rnsMTU-rnsIFACMin-rnsHeaderMin-rnsTokenOH)/16*16 - 1 // 431
	rnsEncryptedMDU = (rnsMDU-rnsTokenOH-rnsKeyLen/2)/16*16 - 1             // 383
)

// packet types
const (
	ptData     = 0
	ptAnnounce = 1
	ptLinkReq  = 2
	ptProof    = 3
)

// destination types
const (
	dtSingle = 0
	dtGroup  = 1
	dtPlain  = 2
	dtLink   = 3
)

// packet contexts
const (
	ctxNone        = 0x00
	ctxResource    = 0x01
	ctxResourceAdv = 0x02
	ctxResourceReq = 0x03
	ctxResourceHMU = 0x04
	ctxResourcePrf = 0x05
	ctxResourceICL = 0x06
	ctxResourceRCL = 0x07
	ctxCacheReq    = 0x08
	ctxRequest     = 0x09
	ctxResponse    = 0x0A
	ctxPathResp    = 0x0B
	ctxCommand     = 0x0C
	ctxCmdStatus   = 0x0D
	ctxChannel     = 0x0E
	ctxKeepalive   = 0xFA
	ctxLinkIdent   = 0xFB
	ctxLinkClose   = 0xFC
	ctxLinkProof   = 0xFD
	ctxLRRTT       = 0xFE
	ctxLRProof     = 0xFF
)

// ---------------------------------------------------------------------------
// hashing and key derivation

func fullHash(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func truncHash(parts ...[]byte) []byte { return fullHash(parts...)[:rnsHashLen] }

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// hkdf is RFC 5869 over SHA-256, as Reticulum uses it: an empty salt is 32
// zero bytes, and context is the "info".
func hkdf(length int, ikm, salt, context []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, 32)
	}
	prk := hmacSHA256(salt, ikm)
	out := make([]byte, 0, length+32)
	var block []byte
	for i := 1; len(out) < length; i++ {
		m := hmac.New(sha256.New, prk)
		m.Write(block)
		m.Write(context)
		m.Write([]byte{byte(i)})
		block = m.Sum(nil)
		out = append(out, block...)
	}
	return out[:length]
}

// ---------------------------------------------------------------------------
// Token: Reticulum's authenticated encryption. AES-CBC with PKCS7 padding and
// an HMAC-SHA256 over IV and ciphertext. A 64-byte key is AES-256 (the first
// half signs, the second encrypts); a 32-byte one is AES-128.

type rnsToken struct{ signKey, encKey []byte }

func newToken(key []byte) (*rnsToken, error) {
	switch len(key) {
	case 64:
		return &rnsToken{key[:32], key[32:]}, nil
	case 32:
		return &rnsToken{key[:16], key[16:]}, nil
	}
	return nil, fmt.Errorf("token key must be 32 or 64 bytes, not %d", len(key))
}

func (t *rnsToken) encrypt(plain []byte) []byte {
	iv := make([]byte, 16)
	rand.Read(iv)
	return t.encryptIV(plain, iv)
}

func (t *rnsToken) encryptIV(plain, iv []byte) []byte {
	block, _ := aes.NewCipher(t.encKey)
	pad := 16 - len(plain)%16
	buf := make([]byte, len(plain)+pad)
	copy(buf, plain)
	for i := len(plain); i < len(buf); i++ {
		buf[i] = byte(pad)
	}
	out := make([]byte, 16, 16+len(buf)+32)
	copy(out, iv)
	ct := make([]byte, len(buf))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, buf)
	out = append(out, ct...)
	return append(out, hmacSHA256(t.signKey, out)...)
}

var errBadToken = errors.New("token doesn't verify")

func (t *rnsToken) decrypt(tok []byte) ([]byte, error) {
	if len(tok) < 16+16+32 || (len(tok)-48)%16 != 0 {
		return nil, errBadToken
	}
	body, mac := tok[:len(tok)-32], tok[len(tok)-32:]
	if !hmac.Equal(mac, hmacSHA256(t.signKey, body)) {
		return nil, errBadToken
	}
	block, _ := aes.NewCipher(t.encKey)
	pt := make([]byte, len(body)-16)
	cipher.NewCBCDecrypter(block, body[:16]).CryptBlocks(pt, body[16:])
	pad := int(pt[len(pt)-1])
	if pad < 1 || pad > 16 {
		return nil, errBadToken
	}
	return pt[:len(pt)-pad], nil
}

// ---------------------------------------------------------------------------
// identities

// rnsIdentity is a Reticulum identity: an X25519 key for encryption and an
// Ed25519 key for signatures. Its private form is the 64 bytes the reference
// writes to an identity file (X25519 private key, then Ed25519 seed), so an
// identity file moves between tshare and the Python tools.
type rnsIdentity struct {
	xPriv  *ecdh.PrivateKey // nil for someone else's identity
	edPriv ed25519.PrivateKey
	xPub   []byte
	edPub  ed25519.PublicKey
	hash   []byte
}

func newIdentity() *rnsIdentity {
	b := make([]byte, 64)
	rand.Read(b)
	id, _ := identityFromPrivate(b)
	return id
}

func identityFromPrivate(b []byte) (*rnsIdentity, error) {
	if len(b) != 64 {
		return nil, errors.New("an identity's private key is 64 bytes")
	}
	x, err := ecdh.X25519().NewPrivateKey(b[:32])
	if err != nil {
		return nil, err
	}
	ed := ed25519.NewKeyFromSeed(b[32:])
	id := &rnsIdentity{xPriv: x, edPriv: ed, xPub: x.PublicKey().Bytes(), edPub: ed.Public().(ed25519.PublicKey)}
	id.hash = truncHash(id.pub())
	return id, nil
}

func identityFromPublic(pub []byte) (*rnsIdentity, error) {
	if len(pub) != rnsKeyLen {
		return nil, errors.New("a public key is 64 bytes")
	}
	if _, err := ecdh.X25519().NewPublicKey(pub[:32]); err != nil {
		return nil, err
	}
	id := &rnsIdentity{xPub: bytes.Clone(pub[:32]), edPub: ed25519.PublicKey(bytes.Clone(pub[32:]))}
	id.hash = truncHash(pub)
	return id, nil
}

func (id *rnsIdentity) pub() []byte { return append(bytes.Clone(id.xPub), id.edPub...) }

func (id *rnsIdentity) private() []byte {
	return append(bytes.Clone(id.xPriv.Bytes()), id.edPriv.Seed()...)
}

func (id *rnsIdentity) sign(msg []byte) []byte { return ed25519.Sign(id.edPriv, msg) }

func (id *rnsIdentity) verify(sig, msg []byte) bool {
	return len(sig) == rnsSigLen && ed25519.Verify(id.edPub, msg, sig)
}

// encrypt seals plain for this identity: a fresh X25519 key per message, the
// shared secret through HKDF (salt: the identity hash) into a token key. With a
// ratchet (a key the destination announced), that is the key used instead.
func (id *rnsIdentity) encrypt(plain, ratchet []byte) ([]byte, error) {
	eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
	return id.encryptWith(plain, ratchet, eph, nil)
}

func (id *rnsIdentity) encryptWith(plain, ratchet []byte, eph *ecdh.PrivateKey, iv []byte) ([]byte, error) {
	target := id.xPub
	if len(ratchet) == 32 {
		target = ratchet
	}
	pk, err := ecdh.X25519().NewPublicKey(target)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(pk)
	if err != nil {
		return nil, err
	}
	tok, _ := newToken(hkdf(64, shared, id.hash, nil))
	var ct []byte
	if iv == nil {
		ct = tok.encrypt(plain)
	} else {
		ct = tok.encryptIV(plain, iv)
	}
	return append(eph.PublicKey().Bytes(), ct...), nil
}

func (id *rnsIdentity) decrypt(ct []byte) ([]byte, error) {
	if id.xPriv == nil || len(ct) <= 32+rnsTokenOH {
		return nil, errBadToken
	}
	peer, err := ecdh.X25519().NewPublicKey(ct[:32])
	if err != nil {
		return nil, errBadToken
	}
	shared, err := id.xPriv.ECDH(peer)
	if err != nil {
		return nil, errBadToken
	}
	key := hkdf(64, shared, id.hash, nil)
	tok, _ := newToken(key)
	if pt, err := tok.decrypt(ct[32:]); err == nil {
		return pt, nil
	}
	// what the reference still accepts from before AES-256: a 32-byte key
	tok, _ = newToken(key[:32])
	return tok.decrypt(ct[32:])
}

// ---------------------------------------------------------------------------
// destinations

func nameHash(name string) []byte { return fullHash([]byte(name))[:rnsNameHashLen] }

// destHash is a destination's address: its name hash and, for anything but a
// plain destination, the identity hash, hashed together.
func destHash(name string, id *rnsIdentity) []byte {
	if id == nil {
		return truncHash(nameHash(name))
	}
	return truncHash(nameHash(name), id.hash)
}

func hexAddr(b []byte) string { return hex.EncodeToString(b) }

// parseAddr reads an address as people write them: 32 hex digits, optionally
// in <angle brackets> or with colons or spaces, as the reference prints them.
func parseAddr(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "<>/")
	s = strings.NewReplacer(":", "", " ", "", "-", "").Replace(s)
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != rnsHashLen {
		return nil, fmt.Errorf("%q isn't a Reticulum address (32 hex digits)", s)
	}
	return b, nil
}

// ---------------------------------------------------------------------------
// packets

type rnsPacket struct {
	headerType  byte // 0: one address; 1: transport id then address
	contextFlag byte
	transport   byte // 0 broadcast, 1 transport
	destType    byte
	ptype       byte
	hops        byte
	transportID []byte
	dest        []byte
	context     byte
	data        []byte
	raw         []byte
}

func (p *rnsPacket) flags() byte {
	return p.headerType<<6 | p.contextFlag<<5 | p.transport<<4 | p.destType<<2 | p.ptype
}

func (p *rnsPacket) pack() []byte {
	b := make([]byte, 0, rnsHeaderMax+len(p.data))
	b = append(b, p.flags(), p.hops)
	if p.headerType == 1 {
		b = append(b, p.transportID...)
	}
	b = append(b, p.dest...)
	b = append(b, p.context)
	b = append(b, p.data...)
	p.raw = b
	return b
}

var errShortPacket = errors.New("packet too short")

func parsePacket(raw []byte) (*rnsPacket, error) {
	if len(raw) < rnsHeaderMin {
		return nil, errShortPacket
	}
	f := raw[0]
	p := &rnsPacket{
		headerType: (f >> 6) & 1, contextFlag: (f >> 5) & 1, transport: (f >> 4) & 1,
		destType: (f >> 2) & 3, ptype: f & 3, hops: raw[1], raw: raw,
	}
	at := 2
	if p.headerType == 1 {
		if len(raw) < rnsHeaderMax {
			return nil, errShortPacket
		}
		p.transportID = raw[2:18]
		at = 18
	}
	p.dest = raw[at : at+16]
	p.context = raw[at+16]
	p.data = raw[at+17:]
	return p, nil
}

// hashable is what a packet's hash covers: what doesn't change as it travels
// (not the hop count, the header type or a transport id).
func (p *rnsPacket) hashable() []byte {
	raw := p.raw
	if raw == nil {
		raw = p.pack()
	}
	rest := raw[2:]
	if p.headerType == 1 {
		rest = raw[18:]
	}
	return append([]byte{raw[0] & 0x0F}, rest...)
}

func (p *rnsPacket) hash() []byte { return fullHash(p.hashable()) }

// viaTransport rewrites a packet to go through a transport node: a second
// header naming the next hop, as the reference does when the destination is
// more than one hop away (or behind the shared instance it's a client of).
func viaTransport(raw, nextHop []byte) []byte {
	out := make([]byte, 0, len(raw)+16)
	out = append(out, 1<<6|1<<4|raw[0]&0x0F, raw[1])
	out = append(out, nextHop...)
	return append(out, raw[2:]...)
}

// ---------------------------------------------------------------------------
// announces

type rnsAnnounce struct {
	dest     []byte
	identity *rnsIdentity
	nameHash []byte
	random   []byte
	ratchet  []byte
	appData  []byte
	emitted  int64 // seconds, from the random hash
}

// announceData builds an announce's body: public key, name hash, random hash
// (5 random bytes then 5 of time), any ratchet, the signature, and app data.
func announceData(id *rnsIdentity, name string, appData, random []byte) []byte {
	if random == nil {
		random = make([]byte, 10)
		rand.Read(random[:5])
		t := uint64(time.Now().Unix())
		for i := 0; i < 5; i++ {
			random[9-i] = byte(t >> (8 * i))
		}
	}
	dest, nh := destHash(name, id), nameHash(name)
	signed := concat(dest, id.pub(), nh, random, appData)
	return concat(id.pub(), nh, random, id.sign(signed), appData)
}

func concat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

var errBadAnnounce = errors.New("announce doesn't verify")

// parseAnnounce checks an announce's signature and that its address follows
// from its key and name, and returns what it carries.
func parseAnnounce(p *rnsPacket) (*rnsAnnounce, error) {
	d := p.data
	ratchetLen := 0
	if p.contextFlag == 1 {
		ratchetLen = 32
	}
	min := rnsKeyLen + rnsNameHashLen + 10 + ratchetLen + rnsSigLen
	if p.ptype != ptAnnounce || len(d) < min {
		return nil, errBadAnnounce
	}
	id, err := identityFromPublic(d[:rnsKeyLen])
	if err != nil {
		return nil, errBadAnnounce
	}
	a := &rnsAnnounce{dest: p.dest, identity: id}
	at := rnsKeyLen
	a.nameHash, at = d[at:at+rnsNameHashLen], at+rnsNameHashLen
	a.random, at = d[at:at+10], at+10
	a.ratchet, at = d[at:at+ratchetLen], at+ratchetLen
	sig := d[at : at+rnsSigLen]
	a.appData = d[at+rnsSigLen:]
	if !id.verify(sig, concat(p.dest, d[:rnsKeyLen], a.nameHash, a.random, a.ratchet, a.appData)) {
		return nil, errBadAnnounce
	}
	if !bytes.Equal(p.dest, truncHash(a.nameHash, id.hash)) {
		return nil, errBadAnnounce
	}
	for _, b := range a.random[5:10] {
		a.emitted = a.emitted<<8 | int64(b)
	}
	if len(a.ratchet) == 0 {
		a.ratchet = nil
	}
	return a, nil
}

// ---------------------------------------------------------------------------
// links: the three signalling bytes carry the MTU (21 bits) and the cipher
// mode (3 bits).

const (
	linkModeAES128 = 0
	linkModeAES256 = 1
)

func linkSignalling(mtu int, mode byte) []byte {
	v := uint32(mtu&0x1FFFFF) | uint32((mode<<5)&0xE0)<<16
	return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
}

func parseSignalling(b []byte) (mtu int, mode byte) {
	return int(b[0]&0x1F)<<16 | int(b[1])<<8 | int(b[2]), (b[0] & 0xE0) >> 5
}

// ---------------------------------------------------------------------------
// interface access codes: a network name and passphrase that every packet on
// an interface must prove knowledge of, and that hides its header.

var ifacSalt, _ = hex.DecodeString("adf54d882c9a9b80771eb4995d702d4a3e733391b2a0f53f416d9f907e55cff8")

type rnsIFAC struct {
	size int
	key  []byte
	id   *rnsIdentity
}

func newIFAC(netname, passphrase string, size int) *rnsIFAC {
	if netname == "" && passphrase == "" {
		return nil
	}
	if size <= 0 {
		size = 16
	}
	var origin []byte
	if netname != "" {
		origin = append(origin, fullHash([]byte(netname))...)
	}
	if passphrase != "" {
		origin = append(origin, fullHash([]byte(passphrase))...)
	}
	key := hkdf(64, fullHash(origin), ifacSalt, nil)
	id, _ := identityFromPrivate(key)
	return &rnsIFAC{size: size, key: key, id: id}
}

func (f *rnsIFAC) wrap(raw []byte) []byte {
	code := f.id.sign(raw)
	code = code[len(code)-f.size:]
	out := make([]byte, 0, len(raw)+f.size)
	out = append(out, raw[0]|0x80, raw[1])
	out = append(out, code...)
	out = append(out, raw[2:]...)
	mask := hkdf(len(out), code, f.key, nil)
	for i := range out {
		switch {
		case i == 0:
			out[i] = (out[i] ^ mask[i]) | 0x80
		case i == 1 || i > f.size+1:
			out[i] ^= mask[i]
		}
	}
	return out
}

func (f *rnsIFAC) unwrap(in []byte) ([]byte, bool) {
	if len(in) <= 2+f.size || in[0]&0x80 == 0 {
		return nil, false
	}
	code := in[2 : 2+f.size]
	mask := hkdf(len(in), code, f.key, nil)
	raw := make([]byte, 0, len(in)-f.size)
	raw = append(raw, (in[0]^mask[0])&0x7F, in[1]^mask[1])
	for i := 2 + f.size; i < len(in); i++ {
		raw = append(raw, in[i]^mask[i])
	}
	want := f.id.sign(raw)
	return raw, subtle.ConstantTimeCompare(want[len(want)-f.size:], code) == 1
}

// ---------------------------------------------------------------------------
// HDLC framing, for stream interfaces (TCP, the shared instance)

const (
	hdlcFlag = 0x7E
	hdlcEsc  = 0x7D
	hdlcMask = 0x20
)

func hdlcFrame(data []byte) []byte {
	out := make([]byte, 0, len(data)+8)
	out = append(out, hdlcFlag)
	for _, b := range data {
		if b == hdlcFlag || b == hdlcEsc {
			out = append(out, hdlcEsc, b^hdlcMask)
		} else {
			out = append(out, b)
		}
	}
	return append(out, hdlcFlag)
}

// hdlcReader splits a byte stream into frames, dropping any longer than max.
type hdlcReader struct {
	buf     []byte
	inFrame bool
	esc     bool
	tooLong bool
	max     int
}

func (h *hdlcReader) feed(in []byte, frame func([]byte)) {
	for _, b := range in {
		switch {
		case b == hdlcFlag:
			if h.inFrame && len(h.buf) > 0 && !h.tooLong {
				frame(bytes.Clone(h.buf))
			}
			h.buf, h.inFrame, h.esc, h.tooLong = h.buf[:0], true, false, false
		case !h.inFrame:
		case b == hdlcEsc:
			h.esc = true
		default:
			if h.esc {
				b ^= hdlcMask
				h.esc = false
			}
			if len(h.buf) >= h.max {
				h.tooLong = true
				continue
			}
			h.buf = append(h.buf, b)
		}
	}
}

// ---------------------------------------------------------------------------
// MsgPack: the subset LXMF and Reticulum use. Maps keep their order, so what
// is packed is exactly what the reference packs. Decoding is bounded: no
// length is trusted beyond the bytes actually present, and nesting is capped.

type mpPair struct{ K, V any }
type mpMap []mpPair
type mpExt struct {
	Type int8
	Data []byte
}

func (m mpMap) get(key any) (any, bool) {
	for _, p := range m {
		if mpEqualKey(p.K, key) {
			return p.V, true
		}
	}
	return nil, false
}

func mpEqualKey(a, b any) bool {
	ai, aok := mpInt(a)
	bi, bok := mpInt(b)
	if aok && bok {
		return ai == bi
	}
	as, aok := a.(string)
	bs, bok := b.(string)
	return aok && bok && as == bs
}

func mpInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case uint64:
		if x <= math.MaxInt64 {
			return int64(x), true
		}
	case uint8:
		return int64(x), true
	}
	return 0, false
}

func mpBytes(v any) []byte {
	switch x := v.(type) {
	case []byte:
		return x
	case string:
		return []byte(x)
	}
	return nil
}

func mpFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	}
	if i, ok := mpInt(v); ok {
		return float64(i), true
	}
	return 0, false
}

func mpPack(v any) []byte { return mpAppend(nil, v) }

func mpAppend(b []byte, v any) []byte {
	switch x := v.(type) {
	case nil:
		return append(b, 0xc0)
	case bool:
		if x {
			return append(b, 0xc3)
		}
		return append(b, 0xc2)
	case int:
		return mpAppendInt(b, int64(x))
	case int64:
		return mpAppendInt(b, x)
	case uint8:
		return mpAppendInt(b, int64(x))
	case uint64:
		if x > math.MaxInt64 {
			b = append(b, 0xcf)
			return binary.BigEndian.AppendUint64(b, x)
		}
		return mpAppendInt(b, int64(x))
	case float64:
		b = append(b, 0xcb)
		return binary.BigEndian.AppendUint64(b, math.Float64bits(x))
	case float32:
		b = append(b, 0xca)
		return binary.BigEndian.AppendUint32(b, math.Float32bits(x))
	case string:
		n := len(x)
		switch {
		case n < 32:
			b = append(b, 0xa0|byte(n))
		case n < 256:
			b = append(b, 0xd9, byte(n))
		case n < 65536:
			b = append(b, 0xda, byte(n>>8), byte(n))
		default:
			b = append(b, 0xdb)
			b = binary.BigEndian.AppendUint32(b, uint32(n))
		}
		return append(b, x...)
	case []byte:
		n := len(x)
		switch {
		case n < 256:
			b = append(b, 0xc4, byte(n))
		case n < 65536:
			b = append(b, 0xc5, byte(n>>8), byte(n))
		default:
			b = append(b, 0xc6)
			b = binary.BigEndian.AppendUint32(b, uint32(n))
		}
		return append(b, x...)
	case []any:
		b = mpAppendLen(b, len(x), 0x90, 0xdc, 0xdd)
		for _, e := range x {
			b = mpAppend(b, e)
		}
		return b
	case mpMap:
		b = mpAppendLen(b, len(x), 0x80, 0xde, 0xdf)
		for _, p := range x {
			b = mpAppend(b, p.K)
			b = mpAppend(b, p.V)
		}
		return b
	case mpExt:
		n := len(x.Data)
		switch n {
		case 1, 2, 4, 8, 16:
			code := map[int]byte{1: 0xd4, 2: 0xd5, 4: 0xd6, 8: 0xd7, 16: 0xd8}[n]
			b = append(b, code, byte(x.Type))
		default:
			switch {
			case n < 256:
				b = append(b, 0xc7, byte(n), byte(x.Type))
			case n < 65536:
				b = append(b, 0xc8, byte(n>>8), byte(n), byte(x.Type))
			default:
				b = append(b, 0xc9)
				b = binary.BigEndian.AppendUint32(b, uint32(n))
				b = append(b, byte(x.Type))
			}
		}
		return append(b, x.Data...)
	}
	panic(fmt.Sprintf("mpPack: can't pack %T", v))
}

func mpAppendLen(b []byte, n int, fix, c16, c32 byte) []byte {
	switch {
	case n < 16:
		return append(b, fix|byte(n))
	case n < 65536:
		return append(b, c16, byte(n>>8), byte(n))
	}
	b = append(b, c32)
	return binary.BigEndian.AppendUint32(b, uint32(n))
}

func mpAppendInt(b []byte, i int64) []byte {
	if i >= 0 {
		switch {
		case i < 128:
			return append(b, byte(i))
		case i < 256:
			return append(b, 0xcc, byte(i))
		case i < 65536:
			return append(b, 0xcd, byte(i>>8), byte(i))
		case i < 1<<32:
			b = append(b, 0xce)
			return binary.BigEndian.AppendUint32(b, uint32(i))
		}
		b = append(b, 0xcf)
		return binary.BigEndian.AppendUint64(b, uint64(i))
	}
	switch {
	case i >= -32:
		return append(b, byte(i))
	case i >= -128:
		return append(b, 0xd0, byte(i))
	case i >= -32768:
		return append(b, 0xd1, byte(i>>8), byte(i))
	case i >= -1<<31:
		b = append(b, 0xd2)
		return binary.BigEndian.AppendUint32(b, uint32(i))
	}
	b = append(b, 0xd3)
	return binary.BigEndian.AppendUint64(b, uint64(i))
}

var errMsgPack = errors.New("malformed msgpack")

const mpMaxDepth = 32

type mpDecoder struct {
	b   []byte
	at  int
	err error
}

// mpUnpack decodes one value and insists nothing follows it.
func mpUnpack(b []byte) (any, error) {
	d := &mpDecoder{b: b}
	v := d.value(0)
	if d.err == nil && d.at != len(b) {
		d.err = errMsgPack
	}
	return v, d.err
}

func (d *mpDecoder) take(n int) []byte {
	if d.err != nil || n < 0 || n > len(d.b)-d.at {
		d.err = errMsgPack
		return nil
	}
	s := d.b[d.at : d.at+n]
	d.at += n
	return s
}

func (d *mpDecoder) uint(n int) uint64 {
	s := d.take(n)
	var v uint64
	for _, c := range s {
		v = v<<8 | uint64(c)
	}
	return v
}

func (d *mpDecoder) value(depth int) any {
	if depth > mpMaxDepth {
		d.err = errMsgPack
	}
	s := d.take(1)
	if d.err != nil {
		return nil
	}
	c := s[0]
	switch {
	case c <= 0x7f:
		return int64(c)
	case c >= 0xe0:
		return int64(int8(c))
	case c&0xe0 == 0xa0:
		return string(d.take(int(c & 0x1f)))
	case c&0xf0 == 0x90:
		return d.array(int(c&0x0f), depth)
	case c&0xf0 == 0x80:
		return d.mapOf(int(c&0x0f), depth)
	}
	switch c {
	case 0xc0:
		return nil
	case 0xc2:
		return false
	case 0xc3:
		return true
	case 0xc4, 0xc5, 0xc6:
		n := d.uint(1 << (c - 0xc4))
		return bytes.Clone(d.take(int(min(n, uint64(len(d.b))+1))))
	case 0xc7, 0xc8, 0xc9:
		n := d.uint(1 << (c - 0xc7))
		t := d.take(1)
		data := d.take(int(min(n, uint64(len(d.b))+1)))
		if d.err != nil {
			return nil
		}
		return mpExt{int8(t[0]), bytes.Clone(data)}
	case 0xca:
		return math.Float32frombits(uint32(d.uint(4)))
	case 0xcb:
		return math.Float64frombits(d.uint(8))
	case 0xcc, 0xcd, 0xce, 0xcf:
		v := d.uint(1 << (c - 0xcc))
		if v <= math.MaxInt64 {
			return int64(v)
		}
		return v
	case 0xd0:
		return int64(int8(d.uint(1)))
	case 0xd1:
		return int64(int16(d.uint(2)))
	case 0xd2:
		return int64(int32(d.uint(4)))
	case 0xd3:
		return int64(d.uint(8))
	case 0xd4, 0xd5, 0xd6, 0xd7, 0xd8:
		t := d.take(1)
		data := d.take(1 << (c - 0xd4))
		if d.err != nil {
			return nil
		}
		return mpExt{int8(t[0]), bytes.Clone(data)}
	case 0xd9, 0xda, 0xdb:
		n := d.uint(1 << (c - 0xd9))
		return string(d.take(int(min(n, uint64(len(d.b))+1))))
	case 0xdc, 0xdd:
		return d.array(int(min(d.uint(2<<(c-0xdc)), uint64(len(d.b))+1)), depth)
	case 0xde, 0xdf:
		return d.mapOf(int(min(d.uint(2<<(c-0xde)), uint64(len(d.b))+1)), depth)
	}
	d.err = errMsgPack
	return nil
}

func (d *mpDecoder) array(n, depth int) any {
	if n > len(d.b)-d.at { // every element takes at least a byte
		d.err = errMsgPack
		return nil
	}
	out := make([]any, 0, n)
	for i := 0; i < n && d.err == nil; i++ {
		out = append(out, d.value(depth+1))
	}
	return out
}

func (d *mpDecoder) mapOf(n, depth int) any {
	if 2*n > len(d.b)-d.at {
		d.err = errMsgPack
		return nil
	}
	out := make(mpMap, 0, n)
	for i := 0; i < n && d.err == nil; i++ {
		k := d.value(depth + 1)
		out = append(out, mpPair{k, d.value(depth + 1)})
	}
	return out
}

// mpArrayElems returns the raw encoding of each element of a top-level array,
// so a payload can be re-hashed exactly as its sender packed it.
func mpArrayElems(b []byte) ([][]byte, error) {
	d := &mpDecoder{b: b}
	s := d.take(1)
	if d.err != nil {
		return nil, d.err
	}
	var n int
	switch c := s[0]; {
	case c&0xf0 == 0x90:
		n = int(c & 0x0f)
	case c == 0xdc:
		n = int(d.uint(2))
	case c == 0xdd:
		n = int(min(d.uint(4), uint64(len(b))))
	default:
		return nil, errMsgPack
	}
	if n > len(b) {
		return nil, errMsgPack
	}
	elems := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		start := d.at
		d.value(1)
		if d.err != nil {
			return nil, d.err
		}
		elems = append(elems, b[start:d.at])
	}
	if d.at != len(b) {
		return nil, errMsgPack
	}
	return elems, nil
}

// ---------------------------------------------------------------------------
// LXMF messages

const (
	lxmfFieldFileAttachments = 0x05
	lxmfDeliveryName         = "lxmf.delivery"
)

type lxMessage struct {
	dest, source []byte
	signature    []byte
	timestamp    float64
	title        []byte
	content      []byte
	fields       mpMap
	stamp        []byte
	id           []byte // the message hash
	signed       []byte // what the signature covers
}

// lxmfPack builds a message as the reference does: destination, source,
// signature, then msgpack([timestamp, title, content, fields]) with the stamp
// appended when there is one. The id covers the payload without the stamp.
func lxmfPack(dest []byte, src *rnsIdentity, ts float64, title, content []byte, fields mpMap, stampCost int) (packed, id []byte) {
	if fields == nil {
		fields = mpMap{}
	}
	payload := []any{ts, title, content, fields}
	srcHash := destHash(lxmfDeliveryName, src)
	hashed := concat(dest, srcHash, mpPack(payload))
	id = fullHash(hashed)
	if stampCost > 0 {
		payload = append(payload, lxmfStamp(id, stampCost))
	}
	sig := src.sign(concat(hashed, id))
	return concat(dest, srcHash, sig, mpPack(payload)), id
}

// lxmfUnpack parses a message. Checking the signature needs the sender's
// identity, which comes from its announce: see (*lxMessage).verify.
func lxmfUnpack(b []byte) (*lxMessage, error) {
	if len(b) < 2*rnsHashLen+rnsSigLen+1 {
		return nil, errors.New("LXMF message too short")
	}
	m := &lxMessage{dest: b[:16], source: b[16:32], signature: b[32:96]}
	payload := b[96:]
	elems, err := mpArrayElems(payload)
	if err != nil || len(elems) < 4 {
		return nil, errors.New("LXMF payload isn't a message")
	}
	hashedPayload := payload
	if len(elems) > 4 {
		hashedPayload = mpAppendLen(nil, 4, 0x90, 0xdc, 0xdd)
		for _, e := range elems[:4] {
			hashedPayload = append(hashedPayload, e...)
		}
		if s, err := mpUnpack(elems[4]); err == nil {
			m.stamp = mpBytes(s)
		}
	}
	vals := make([]any, 4)
	for i := range vals {
		if vals[i], err = mpUnpack(elems[i]); err != nil {
			return nil, err
		}
	}
	var ok bool
	if m.timestamp, ok = mpFloat(vals[0]); !ok {
		return nil, errors.New("LXMF timestamp isn't a number")
	}
	m.title, m.content = mpBytes(vals[1]), mpBytes(vals[2])
	switch f := vals[3].(type) {
	case mpMap:
		m.fields = f
	case nil:
	default:
		return nil, errors.New("LXMF fields aren't a map")
	}
	hashed := concat(m.dest, m.source, hashedPayload)
	m.id = fullHash(hashed)
	m.signed = concat(hashed, m.id)
	return m, nil
}

func (m *lxMessage) verify(src *rnsIdentity) bool {
	return src != nil && bytes.Equal(destHash(lxmfDeliveryName, src), m.source) && src.verify(m.signature, m.signed)
}

// lxmfAppData is what an LXMF delivery destination announces: its display
// name and the stamp cost it asks of senders.
func lxmfAppData(name string, stampCost int) []byte {
	var n, cost any
	if name != "" {
		n = []byte(name)
	}
	if stampCost > 0 && stampCost < 255 {
		cost = stampCost
	}
	return mpPack([]any{n, cost})
}

func lxmfParseAppData(b []byte) (name string, stampCost int) {
	if len(b) == 0 {
		return "", 0
	}
	if (b[0] >= 0x90 && b[0] <= 0x9f) || b[0] == 0xdc {
		v, err := mpUnpack(b)
		if err != nil {
			return "", 0
		}
		arr, _ := v.([]any)
		if len(arr) > 0 {
			name = string(mpBytes(arr[0]))
		}
		if len(arr) > 1 {
			c, _ := mpInt(arr[1])
			stampCost = int(c)
		}
		return cleanText(name, 64), stampCost
	}
	return cleanText(string(b), 64), 0 // the format before LXMF 0.5
}

// ---------------------------------------------------------------------------
// stamps: proof of work a recipient may demand, so sending to it costs
// something. The work block is 3,000 rounds of HKDF expanded from the message
// id; a stamp is valid when SHA-256(work block + stamp) has cost leading zeros.

const stampRounds = 3000

func stampWorkblock(id []byte) []byte {
	wb := make([]byte, 0, stampRounds*256)
	for n := 0; n < stampRounds; n++ {
		wb = append(wb, hkdf(256, id, fullHash(id, mpPack(n)), nil)...)
	}
	return wb
}

func stampValue(workblock, stamp []byte) int {
	h := fullHash(workblock, stamp)
	v := 0
	for _, b := range h {
		if b == 0 {
			v += 8
			continue
		}
		for b&0x80 == 0 {
			v++
			b <<= 1
		}
		break
	}
	return v
}

// stampValid is the reference's test: the hash, as a number, is at most
// 2^(256-cost).
func stampValid(workblock, stamp []byte, cost int) bool {
	if cost <= 0 {
		return true
	}
	if cost > 255 {
		return false
	}
	h := new(big.Int).SetBytes(fullHash(workblock, stamp))
	return h.Cmp(new(big.Int).Lsh(big.NewInt(1), uint(256-cost))) <= 0
}

// lxmfStamp finds a stamp worth cost, on every core. The work block is a
// whole number of SHA-256 blocks, so its hash state is computed once and each
// try hashes only the stamp.
func lxmfStamp(id []byte, cost int) []byte {
	if cost > 32 {
		cost = 32 // beyond this no sender would ever finish; the reference caps lower
	}
	wb := stampWorkblock(id)
	h := sha256.New()
	h.Write(wb)
	state, _ := h.(encoding.BinaryMarshaler).MarshalBinary()
	var found atomic.Pointer[[]byte]
	var wg sync.WaitGroup
	for w := 0; w < runtime.NumCPU(); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			stamp := make([]byte, 32)
			var sum [32]byte
			for found.Load() == nil {
				rand.Read(stamp)
				h := sha256.New()
				h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state)
				h.Write(stamp)
				h.Sum(sum[:0])
				if leadingZeros(sum[:]) >= cost {
					s := bytes.Clone(stamp)
					found.CompareAndSwap(nil, &s)
				}
			}
		}()
	}
	wg.Wait()
	return *found.Load()
}

func leadingZeros(h []byte) int {
	n := 0
	for _, b := range h {
		if b == 0 {
			n += 8
			continue
		}
		for b&0x80 == 0 {
			n++
			b <<= 1
		}
		break
	}
	return n
}

// ---------------------------------------------------------------------------
// Resource advertisements

const (
	resMapHashLen  = 4
	resHashmapMax  = (rnsLinkMDU - 134) / resMapHashLen // 74 map hashes per advertisement
	resRandomLen   = 4
	resSDU         = rnsMTU - rnsHeaderMax - rnsIFACMin // 464 bytes per part
	resWindowMax   = 75
	resCollisionGu = 2*resWindowMax + resHashmapMax
)

type resourceAdv struct {
	t, d, n     int64 // transfer size, data size, parts
	h, r, o     []byte
	i, l        int64 // segment index, total segments
	q           []byte
	f           int64
	m           []byte
	encrypted   bool
	compressed  bool
	split       bool
	isRequest   bool
	isResponse  bool
	hasMetadata bool
}

func (a *resourceAdv) pack() []byte {
	var q any
	if a.q != nil {
		q = a.q
	}
	return mpPack(mpMap{
		{"t", a.t}, {"d", a.d}, {"n", a.n}, {"h", a.h}, {"r", a.r}, {"o", a.o},
		{"i", a.i}, {"l", a.l}, {"q", q}, {"f", a.f}, {"m", a.m},
	})
}

func parseResourceAdv(b []byte) (*resourceAdv, error) {
	v, err := mpUnpack(b)
	if err != nil {
		return nil, err
	}
	m, ok := v.(mpMap)
	if !ok {
		return nil, errors.New("advertisement isn't a map")
	}
	a := &resourceAdv{}
	ints := map[string]*int64{"t": &a.t, "d": &a.d, "n": &a.n, "i": &a.i, "l": &a.l, "f": &a.f}
	for k, p := range ints {
		x, _ := m.get(k)
		if *p, ok = mpInt(x); !ok {
			return nil, fmt.Errorf("advertisement has no %q", k)
		}
	}
	for k, p := range map[string]*[]byte{"h": &a.h, "r": &a.r, "o": &a.o, "m": &a.m, "q": &a.q} {
		x, _ := m.get(k)
		*p = mpBytes(x)
	}
	if len(a.h) != 32 || len(a.r) != resRandomLen || len(a.m)%resMapHashLen != 0 || a.n < 1 || a.t < 1 {
		return nil, errors.New("advertisement is malformed")
	}
	a.encrypted, a.compressed, a.split = a.f&1 != 0, a.f&2 != 0, a.f&4 != 0
	a.isRequest, a.isResponse, a.hasMetadata = a.f&8 != 0 && a.q != nil, a.f&16 != 0 && a.q != nil, a.f&32 != 0
	return a, nil
}

// ---------------------------------------------------------------------------
// The live Reticulum stack, as an endpoint: interfaces (UDP, TCP, the shared
// instance of a local rnsd), announces and paths, path requests, packet
// proofs, Links (establishment, keepalive, identify, teardown), requests and
// responses over a Link, and Resources for anything bigger than a packet.
// It routes nothing for others: tshare is an endpoint, like microReticulum's
// examples.

const (
	pathRequestName = "rnstransport.path.request"
	linkPerHop      = 6 * time.Second
	resourceMax     = 1<<20 - 1 // one Resource segment; tshare sends nothing bigger
)

// rnsNode is one Reticulum endpoint.
type rnsNode struct {
	mu         sync.Mutex
	ifaces     []*rnsIface
	dests      map[string]*rnsDest
	known      map[string]*rnsKnown
	paths      map[string]*rnsPath
	receipts   map[string]*rnsReceipt
	links      map[string]*rnsLink
	seen       *hashSeen
	prTags     *hashSeen
	changed    chan struct{} // closed and replaced whenever an announce arrives
	logf       func(format string, args ...any)
	onAnnounce []func(a *rnsAnnounce, hops int)
	done       chan struct{}
	stopOnce   sync.Once
	pathReq    []byte
}

type rnsKnown struct {
	identity *rnsIdentity
	appData  []byte
	ratchet  []byte
	nameHash []byte
	heard    time.Time
	emitted  int64
}

type rnsPath struct {
	nextHop []byte // a transport node's id, or nil for a neighbour
	hops    int
	iface   *rnsIface
}

// rnsDest is one of our own destinations.
type rnsDest struct {
	name        string
	hash        []byte
	identity    *rnsIdentity
	appData     func() []byte
	onPacket    func(data []byte, p *rnsPacket, ifc *rnsIface) // a single packet to it, decrypted
	proveAll    bool
	acceptLinks bool
	onLink      func(l *rnsLink) // a link to it is up
	handlers    map[string]*rnsHandler
}

// rnsHandler answers requests over a link at one path.
type rnsHandler struct {
	path    string
	allow   func(remote *rnsIdentity) bool // nil: anyone
	respond func(path string, data any, requestID []byte, l *rnsLink) any
}

func (d *rnsDest) handle(path string, allow func(*rnsIdentity) bool, respond func(string, any, []byte, *rnsLink) any) {
	if d.handlers == nil {
		d.handlers = map[string]*rnsHandler{}
	}
	d.handlers[string(truncHash([]byte(path)))] = &rnsHandler{path, allow, respond}
}

func newNode(logf func(string, ...any)) *rnsNode {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &rnsNode{
		dests: map[string]*rnsDest{}, known: map[string]*rnsKnown{}, paths: map[string]*rnsPath{},
		receipts: map[string]*rnsReceipt{}, links: map[string]*rnsLink{},
		seen: newHashSeen(100000), prTags: newHashSeen(10000), changed: make(chan struct{}),
		logf: logf, done: make(chan struct{}), pathReq: destHash(pathRequestName, nil),
	}
}

func (n *rnsNode) close() {
	n.stopOnce.Do(func() {
		n.mu.Lock()
		links := make([]*rnsLink, 0, len(n.links))
		for _, l := range n.links {
			links = append(links, l)
		}
		n.mu.Unlock()
		for _, l := range links {
			l.teardown()
		}
		time.Sleep(50 * time.Millisecond) // let the teardowns leave
		close(n.done)
		n.mu.Lock()
		for _, i := range n.ifaces {
			i.shut()
		}
		n.mu.Unlock()
	})
}

// hashSeen remembers recent hashes in two generations, so memory is bounded.
type hashSeen struct {
	mu        sync.Mutex
	cur, prev map[string]struct{}
	max       int
}

func newHashSeen(max int) *hashSeen {
	return &hashSeen{cur: map[string]struct{}{}, prev: map[string]struct{}{}, max: max}
}

func (h *hashSeen) has(k []byte) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, a := h.cur[string(k)]
	_, b := h.prev[string(k)]
	return a || b
}

func (h *hashSeen) add(k []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.cur) >= h.max/2 {
		h.prev, h.cur = h.cur, map[string]struct{}{}
	}
	h.cur[string(k)] = struct{}{}
}

// ---------------------------------------------------------------------------
// interfaces

type rnsIface struct {
	name   string
	ifac   *rnsIFAC
	shared bool // the shared instance of a local rnsd: everything from it is for us
	out    chan []byte
	write  func([]byte) error
	closer io.Closer
	node   *rnsNode
	once   sync.Once
	gone   chan struct{}
}

func (n *rnsNode) attach(i *rnsIface) {
	i.node, i.out, i.gone = n, make(chan []byte, 512), make(chan struct{})
	n.mu.Lock()
	n.ifaces = append(n.ifaces, i)
	n.mu.Unlock()
	go func() {
		for {
			select {
			case raw := <-i.out:
				if err := i.write(raw); err != nil {
					n.logf("rns: %s: %v", i.name, err)
				}
			case <-i.gone:
				return
			}
		}
	}()
}

func (i *rnsIface) shut() {
	i.once.Do(func() {
		close(i.gone)
		if i.closer != nil {
			i.closer.Close()
		}
	})
}

func (n *rnsNode) interfaces() []*rnsIface {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]*rnsIface(nil), n.ifaces...)
}

func (n *rnsNode) transmit(i *rnsIface, raw []byte) {
	if i == nil {
		for _, j := range n.interfaces() {
			n.transmit(j, raw)
		}
		return
	}
	if i.ifac != nil {
		raw = i.ifac.wrap(raw)
	}
	select {
	case i.out <- raw:
	default: // a stalled link drops packets rather than block the node
	}
}

// soReusePort is SO_REUSEPORT. The syscall package froze before Linux had it in
// its tables for most architectures, where it is 15, except on MIPS. macOS and
// the BSDs all have it as 0x200.
var soReusePort = func() int {
	if runtime.GOOS == "linux" && !strings.HasPrefix(runtime.GOARCH, "mips") {
		return 15
	}
	return 0x200
}()

func reuseControl(broadcast bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var serr error
		c.Control(func(fd uintptr) {
			syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1)
			if broadcast {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
			}
		})
		return serr
	}
}

// addUDP listens on one address and sends to another, as the reference's
// UDPInterface does: typically a port on every address, sent to the broadcast
// address, so every node on the LAN hears it.
func (n *rnsNode) addUDP(listen, forward string, ifac *rnsIFAC) (*rnsIface, error) {
	fw, err := net.ResolveUDPAddr("udp4", forward)
	if err != nil {
		return nil, fmt.Errorf("udp: %v", err)
	}
	lc := net.ListenConfig{Control: reuseControl(true)}
	pc, err := lc.ListenPacket(context.Background(), "udp4", listen)
	if err != nil {
		return nil, fmt.Errorf("udp: %v", err)
	}
	i := &rnsIface{name: "udp " + listen + " → " + forward, ifac: ifac, closer: pc}
	i.write = func(raw []byte) error { _, err := pc.WriteTo(raw, fw); return err }
	n.attach(i)
	go func() {
		buf := make([]byte, 2048)
		for {
			k, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			n.inbound(bytes.Clone(buf[:k]), i)
		}
	}()
	return i, nil
}

// addStream connects to a node over a byte stream with HDLC framing: TCP to
// an rnsd TCP server, or a local rnsd's shared instance. It reconnects when the
// connection drops, until the node closes.
func (n *rnsNode) addStream(name string, dial func() (net.Conn, error), shared bool, ifac *rnsIFAC) (*rnsIface, error) {
	conn, err := dial()
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	cur := conn
	i := &rnsIface{name: name, ifac: ifac, shared: shared}
	i.closer = closerFunc(func() error { mu.Lock(); defer mu.Unlock(); return cur.Close() })
	i.write = func(raw []byte) error {
		mu.Lock()
		c := cur
		mu.Unlock()
		c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_, err := c.Write(hdlcFrame(raw))
		return err
	}
	n.attach(i)
	go func() {
		c := conn
		for {
			r := &hdlcReader{max: 1 << 16}
			buf := make([]byte, 4096)
			for {
				k, err := c.Read(buf)
				if k > 0 {
					r.feed(buf[:k], func(f []byte) {
						if len(f) > rnsHeaderMin {
							n.inbound(f, i)
						}
					})
				}
				if err != nil {
					break
				}
			}
			for backoff := time.Second; ; backoff = min(backoff*2, 30*time.Second) {
				select {
				case <-i.gone:
					return
				case <-time.After(backoff):
				}
				if nc, err := dial(); err == nil {
					mu.Lock()
					cur, c = nc, nc
					mu.Unlock()
					n.logf("rns: %s: reconnected", name)
					n.reannounce(i)
					break
				}
			}
		}
	}()
	return i, nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

func (n *rnsNode) addTCP(addr string, ifac *rnsIFAC) (*rnsIface, error) {
	dial := func() (net.Conn, error) {
		c, err := net.DialTimeout("tcp", addr, 10*time.Second)
		if err == nil {
			c.(*net.TCPConn).SetNoDelay(true)
			c.(*net.TCPConn).SetKeepAlive(true)
		}
		return c, err
	}
	return n.addStream("tcp "+addr, dial, false, ifac)
}

// sharedInstanceAddr is where a local rnsd's shared instance listens by
// default: TCP 37428 on macOS, the abstract socket "rns/default" on Linux.
func sharedInstanceAddr() (network, addr string) {
	if v := os.Getenv("TSHARE_RNS_SHARED"); v != "" {
		if strings.HasPrefix(v, "unix:") {
			return "unix", strings.TrimPrefix(v, "unix:")
		}
		return "tcp", v
	}
	if runtime.GOOS == "linux" {
		return "unix", "@rns/default"
	}
	return "tcp", "127.0.0.1:37428"
}

func (n *rnsNode) addShared() (*rnsIface, error) {
	network, addr := sharedInstanceAddr()
	dial := func() (net.Conn, error) { return net.DialTimeout(network, addr, 2*time.Second) }
	return n.addStream("rnsd shared instance ("+addr+")", dial, true, nil)
}

// ---------------------------------------------------------------------------
// our destinations and announces

func (n *rnsNode) register(d *rnsDest) {
	d.hash = destHash(d.name, d.identity)
	n.mu.Lock()
	n.dests[string(d.hash)] = d
	n.mu.Unlock()
}

func (n *rnsNode) announce(d *rnsDest, i *rnsIface, pathResponse bool) {
	var app []byte
	if d.appData != nil {
		app = d.appData()
	}
	p := &rnsPacket{destType: dtSingle, ptype: ptAnnounce, dest: d.hash, data: announceData(d.identity, d.name, app, nil)}
	if pathResponse {
		p.context = ctxPathResp
	}
	n.transmit(i, p.pack())
}

func (n *rnsNode) announceAll() {
	n.mu.Lock()
	ds := make([]*rnsDest, 0, len(n.dests))
	for _, d := range n.dests {
		ds = append(ds, d)
	}
	n.mu.Unlock()
	for _, d := range ds {
		n.announce(d, nil, false)
	}
}

func (n *rnsNode) reannounce(i *rnsIface) {
	n.mu.Lock()
	ds := make([]*rnsDest, 0, len(n.dests))
	for _, d := range n.dests {
		ds = append(ds, d)
	}
	n.mu.Unlock()
	for _, d := range ds {
		n.announce(d, i, false)
	}
}

// ---------------------------------------------------------------------------
// what we know of others

func (n *rnsNode) recall(dest []byte) *rnsKnown {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.known[string(dest)]
}

func (n *rnsNode) remember(dest []byte, k *rnsKnown) {
	n.mu.Lock()
	n.known[string(dest)] = k
	n.mu.Unlock()
}

func (n *rnsNode) hops(dest []byte) (int, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p, ok := n.paths[string(dest)]
	if !ok {
		return 0, false
	}
	return p.hops, true
}

// requestPath asks the network for a destination's announce.
func (n *rnsNode) requestPath(dest []byte) {
	tag := make([]byte, 16)
	rand.Read(tag)
	p := &rnsPacket{destType: dtPlain, ptype: ptData, dest: n.pathReq, data: concat(dest, tag)}
	n.transmit(nil, p.pack())
}

// waitFor polls cond each time an announce arrives, until it holds, ctx ends
// or the node closes.
func (n *rnsNode) waitFor(ctx context.Context, cond func() bool) bool {
	for {
		n.mu.Lock()
		ch := n.changed
		n.mu.Unlock()
		if cond() {
			return true
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return cond()
		case <-n.done:
			return false
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// findPath makes sure a destination's identity is known and there is a way
// to it, asking the network when there isn't.
func (n *rnsNode) findPath(ctx context.Context, dest []byte) (*rnsKnown, error) {
	have := func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		_, k := n.known[string(dest)]
		_, p := n.paths[string(dest)]
		return k && p
	}
	if !have() {
		go func() {
			for t := time.Second; ctx.Err() == nil && !have(); t *= 2 {
				n.requestPath(dest)
				select {
				case <-ctx.Done():
				case <-time.After(t):
				}
			}
		}()
		if !n.waitFor(ctx, have) {
			return nil, fmt.Errorf("no path to %s: it hasn't announced, and nothing answered a path request", hexAddr(dest))
		}
	}
	return n.recall(dest), nil
}

// ---------------------------------------------------------------------------
// sending

// route sends a packet to a destination: through the transport node on its
// path when it's further than a neighbour, or out of every interface when no
// path is known.
func (n *rnsNode) route(dest, raw []byte) {
	n.mu.Lock()
	p := n.paths[string(dest)]
	n.mu.Unlock()
	if p == nil {
		n.seen.add(fullHash(hashableOf(raw)))
		n.transmit(nil, raw)
		return
	}
	n.seen.add(fullHash(hashableOf(raw)))
	if p.nextHop != nil && (p.hops > 1 || p.iface.shared) {
		raw = viaTransport(raw, p.nextHop)
	}
	n.transmit(p.iface, raw)
}

func hashableOf(raw []byte) []byte {
	if raw[0]&0x40 != 0 {
		return append([]byte{raw[0] & 0x0F}, raw[18:]...)
	}
	return append([]byte{raw[0] & 0x0F}, raw[2:]...)
}

// rnsReceipt waits for the proof that a packet arrived.
type rnsReceipt struct {
	hash     []byte
	identity *rnsIdentity      // who proves a single packet
	linkKey  ed25519.PublicKey // who proves a link packet
	done     chan struct{}
	once     sync.Once
	sentAt   time.Time
	rtt      time.Duration
}

func (n *rnsNode) newReceipt(hash []byte, id *rnsIdentity, key ed25519.PublicKey) *rnsReceipt {
	r := &rnsReceipt{hash: hash, identity: id, linkKey: key, done: make(chan struct{}), sentAt: time.Now()}
	n.mu.Lock()
	n.receipts[string(hash[:rnsHashLen])] = r
	n.mu.Unlock()
	return r
}

// wait reports whether the proof came within d.
func (r *rnsReceipt) wait(ctx context.Context) bool {
	select {
	case <-r.done:
		return true
	case <-ctx.Done():
		return false
	}
}

func (r *rnsReceipt) delivered() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

func (r *rnsReceipt) validate(data []byte) bool {
	var sig []byte
	switch len(data) {
	case 96:
		if !bytes.Equal(data[:32], r.hash) {
			return false
		}
		sig = data[32:]
	case 64:
		sig = data
	default:
		return false
	}
	if r.linkKey != nil {
		return ed25519.Verify(r.linkKey, r.hash, sig)
	}
	return r.identity != nil && r.identity.verify(sig, r.hash)
}

// sendSingle encrypts data to a known destination in one packet and returns
// the receipt its proof will complete.
func (n *rnsNode) sendSingle(dest, data []byte) (*rnsReceipt, error) {
	k := n.recall(dest)
	if k == nil {
		return nil, errors.New("unknown destination: no announce heard from it")
	}
	if len(data) > rnsEncryptedMDU {
		return nil, fmt.Errorf("%d bytes don't fit in one packet (%d)", len(data), rnsEncryptedMDU)
	}
	ct, err := k.identity.encrypt(data, k.ratchet)
	if err != nil {
		return nil, err
	}
	p := &rnsPacket{destType: dtSingle, ptype: ptData, dest: dest, data: ct}
	p.pack()
	r := n.newReceipt(p.hash(), k.identity, nil)
	n.route(dest, p.raw)
	return r, nil
}

// proveSingle answers a packet to one of our destinations with an implicit
// proof (a signature of its hash), as the reference does by default.
func (n *rnsNode) proveSingle(p *rnsPacket, id *rnsIdentity, i *rnsIface) {
	h := p.hash()
	proof := &rnsPacket{destType: dtSingle, ptype: ptProof, dest: h[:rnsHashLen], data: id.sign(h)}
	n.transmit(i, proof.pack())
}

// ---------------------------------------------------------------------------
// receiving

func (n *rnsNode) inbound(raw []byte, i *rnsIface) {
	defer func() {
		if r := recover(); r != nil { // a stranger's packet must never take the node down
			n.logf("rns: dropped a packet that broke a handler: %v", r)
		}
	}()
	if len(raw) <= 2 {
		return
	}
	if i.ifac != nil {
		var ok bool
		if raw, ok = i.ifac.unwrap(raw); !ok {
			return
		}
	} else if raw[0]&0x80 != 0 {
		return
	}
	p, err := parsePacket(raw)
	if err != nil {
		return
	}
	if !i.shared {
		p.hops++
	}
	if !n.accept(p, i) {
		return
	}
	switch p.ptype {
	case ptAnnounce:
		n.gotAnnounce(p, i)
	case ptLinkReq:
		n.mu.Lock()
		d := n.dests[string(p.dest)]
		n.mu.Unlock()
		if d != nil && d.acceptLinks && p.destType == dtSingle {
			n.acceptLink(d, p, i)
		}
	case ptData:
		n.gotData(p, i)
	case ptProof:
		n.gotProof(p, i)
	}
}

// accept is the reference's packet filter for an endpoint, and remembers the
// packet so a copy arriving another way is dropped.
func (n *rnsNode) accept(p *rnsPacket, i *rnsIface) bool {
	if !i.shared && p.headerType == 1 && p.ptype != ptAnnounce {
		return false // addressed to a transport node, and we're none
	}
	switch p.context {
	case ctxKeepalive, ctxResourceReq, ctxResourcePrf, ctxResource, ctxCacheReq, ctxChannel:
		return true
	}
	if p.destType == dtPlain || p.destType == dtGroup {
		return p.ptype != ptAnnounce && (p.hops <= 1 || i.shared)
	}
	h := p.hash()
	if n.seen.has(h) {
		return p.ptype == ptAnnounce && p.destType == dtSingle
	}
	if !(p.ptype == ptProof && p.context == ctxLRProof) {
		n.seen.add(h)
	}
	return true
}

func (n *rnsNode) gotAnnounce(p *rnsPacket, i *rnsIface) {
	if p.destType != dtSingle {
		return
	}
	n.mu.Lock()
	_, ours := n.dests[string(p.dest)]
	n.mu.Unlock()
	if ours {
		return
	}
	a, err := parseAnnounce(p)
	if err != nil {
		return
	}
	n.mu.Lock()
	old := n.known[string(p.dest)]
	if old != nil && !bytes.Equal(old.identity.pub(), a.identity.pub()) {
		n.mu.Unlock()
		n.logf("rns: ignored an announce for %s with a different key than before", hexAddr(p.dest))
		return
	}
	k := &rnsKnown{identity: a.identity, appData: bytes.Clone(a.appData), nameHash: bytes.Clone(a.nameHash), heard: time.Now(), emitted: a.emitted}
	if a.ratchet != nil {
		k.ratchet = bytes.Clone(a.ratchet)
	} else if old != nil {
		k.ratchet = old.ratchet
	}
	n.known[string(p.dest)] = k
	var next []byte
	if p.headerType == 1 {
		next = bytes.Clone(p.transportID)
	}
	cur := n.paths[string(p.dest)]
	if cur == nil || int(p.hops) <= cur.hops || old == nil || a.emitted > old.emitted {
		n.paths[string(p.dest)] = &rnsPath{nextHop: next, hops: int(p.hops), iface: i}
	}
	close(n.changed)
	n.changed = make(chan struct{})
	handlers := append(([]func(*rnsAnnounce, int))(nil), n.onAnnounce...)
	n.mu.Unlock()
	for _, h := range handlers {
		h(a, int(p.hops))
	}
}

func (n *rnsNode) gotData(p *rnsPacket, i *rnsIface) {
	switch p.destType {
	case dtLink:
		n.mu.Lock()
		l := n.links[string(p.dest)]
		n.mu.Unlock()
		if l != nil && l.iface == i {
			l.receive(p)
		}
	case dtPlain:
		if bytes.Equal(p.dest, n.pathReq) {
			n.gotPathRequest(p.data, i)
		}
	case dtSingle:
		n.mu.Lock()
		d := n.dests[string(p.dest)]
		n.mu.Unlock()
		if d == nil {
			return
		}
		plain, err := d.identity.decrypt(p.data)
		if err != nil {
			return
		}
		if d.proveAll {
			n.proveSingle(p, d.identity, i)
		}
		if d.onPacket != nil {
			d.onPacket(plain, p, i)
		}
	}
}

// gotPathRequest answers a path request for one of ours by announcing it on
// the interface the request came in on.
func (n *rnsNode) gotPathRequest(data []byte, i *rnsIface) {
	if len(data) <= rnsHashLen {
		return // the reference ignores requests without a tag too
	}
	dest := data[:rnsHashLen]
	tag := data[rnsHashLen:]
	if len(data) > 2*rnsHashLen {
		tag = data[2*rnsHashLen:]
	}
	if len(tag) > rnsHashLen {
		tag = tag[:rnsHashLen]
	}
	unique := concat(dest, tag)
	if n.prTags.has(unique) {
		return
	}
	n.prTags.add(unique)
	n.mu.Lock()
	d := n.dests[string(dest)]
	n.mu.Unlock()
	if d != nil {
		n.announce(d, i, true)
	}
}

func (n *rnsNode) gotProof(p *rnsPacket, i *rnsIface) {
	if p.context == ctxLRProof {
		n.mu.Lock()
		l := n.links[string(p.dest)]
		n.mu.Unlock()
		if l != nil && l.initiator {
			l.gotProof(p, i)
		}
		return
	}
	if p.context == ctxResourcePrf {
		n.mu.Lock()
		l := n.links[string(p.dest)]
		n.mu.Unlock()
		if l != nil {
			l.receive(p)
		}
		return
	}
	key := p.dest
	if len(p.data) == 96 {
		key = p.data[:rnsHashLen]
	}
	n.mu.Lock()
	r := n.receipts[string(key)]
	n.mu.Unlock()
	if r != nil && r.validate(p.data) {
		n.mu.Lock()
		delete(n.receipts, string(key))
		n.mu.Unlock()
		r.once.Do(func() { r.rtt = time.Since(r.sentAt); close(r.done) })
	}
}

// ---------------------------------------------------------------------------
// links

const (
	linkPending = iota
	linkHandshake
	linkActive
	linkClosed
)

// why a link closed, as the reference numbers them
const (
	closeTimeout     = 0x01
	closeInitiator   = 0x02
	closeDestination = 0x03
)

type rnsLink struct {
	node      *rnsNode
	mu        sync.Mutex
	id        []byte
	initiator bool
	dest      *rnsDest     // when the link is to one of ours
	peer      []byte       // when we opened it: the destination's address
	peerID    *rnsIdentity // the destination's identity (ours to them), or who identified (theirs to us)
	prv       *ecdh.PrivateKey
	sigPriv   ed25519.PrivateKey
	sigPub    ed25519.PublicKey
	peerPub   []byte
	peerSig   ed25519.PublicKey
	tok       *rnsToken
	mode      byte
	mtu, mdu  int
	iface     *rnsIface
	status    int
	reason    int
	hops      int
	started   time.Time
	rtt       time.Duration
	lastIn    time.Time
	lastOut   time.Time
	lastKA    time.Time
	up        chan struct{}
	down      chan struct{}
	onPacket  func(data []byte, l *rnsLink)
	onClosed  func(l *rnsLink)
	acceptRes func(a *resourceAdv) bool // resources that aren't requests or responses
	onRes     func(data, metadata []byte, l *rnsLink)
	requests  map[string]*rnsRequest
	inRes     map[string]*inResource
	outRes    map[string]*outResource
}

func (n *rnsNode) newLink() *rnsLink {
	prv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	return &rnsLink{
		node: n, prv: prv, mode: linkModeAES256, mtu: rnsMTU, mdu: rnsLinkMDU,
		up: make(chan struct{}), down: make(chan struct{}), started: time.Now(), lastIn: time.Now(),
		requests: map[string]*rnsRequest{}, inRes: map[string]*inResource{}, outRes: map[string]*outResource{},
	}
}

// openLink establishes a link to a destination whose announce we have.
func (n *rnsNode) openLink(ctx context.Context, dest []byte) (*rnsLink, error) {
	k, err := n.findPath(ctx, dest)
	if err != nil {
		return nil, err
	}
	l := n.newLink()
	l.initiator, l.peer, l.peerID = true, bytes.Clone(dest), k.identity
	_, l.sigPriv, _ = ed25519.GenerateKey(rand.Reader)
	l.sigPub = l.sigPriv.Public().(ed25519.PublicKey)
	l.peerSig = k.identity.edPub
	req := concat(l.prv.PublicKey().Bytes(), l.sigPub, linkSignalling(rnsMTU, l.mode))
	p := &rnsPacket{destType: dtSingle, ptype: ptLinkReq, dest: dest, data: req}
	p.pack()
	h := p.hashable()
	l.id = truncHash(h[:len(h)-3])
	l.hops, _ = n.hops(dest)
	n.mu.Lock()
	n.links[string(l.id)] = l
	n.mu.Unlock()
	go l.watch()
	n.route(dest, p.raw)
	select {
	case <-l.up:
		return l, nil
	case <-l.down:
		return nil, fmt.Errorf("the link to %s didn't come up", hexAddr(dest))
	case <-ctx.Done():
		l.close(closeTimeout, false)
		return nil, fmt.Errorf("the link to %s didn't come up in time", hexAddr(dest))
	}
}

func (l *rnsLink) establishTimeout() time.Duration {
	return linkPerHop*time.Duration(max(1, l.hops)) + 10*time.Second
}

// acceptLink answers a link request to one of our destinations.
func (n *rnsNode) acceptLink(d *rnsDest, p *rnsPacket, i *rnsIface) {
	data := p.data
	if len(data) != rnsKeyLen && len(data) != rnsKeyLen+3 {
		return
	}
	l := n.newLink()
	l.dest, l.iface, l.hops = d, i, int(p.hops)
	h := p.hashable()
	if len(data) > rnsKeyLen {
		h = h[:len(h)-(len(data)-rnsKeyLen)]
		mtu, mode := parseSignalling(data[rnsKeyLen:])
		if mode != linkModeAES128 && mode != linkModeAES256 {
			return
		}
		l.mode = mode
		if mtu > 0 && mtu < rnsMTU { // a bigger one is clamped to ours, as a hop would
			l.mtu = mtu
		}
	}
	l.id = truncHash(h)
	l.peerPub = bytes.Clone(data[:32])
	l.peerSig = ed25519.PublicKey(bytes.Clone(data[32:64]))
	l.sigPriv, l.sigPub = d.identity.edPriv, d.identity.edPub
	if err := l.handshake(); err != nil {
		return
	}
	l.updateMDU()
	n.mu.Lock()
	if _, dup := n.links[string(l.id)]; dup {
		n.mu.Unlock()
		return
	}
	n.links[string(l.id)] = l
	n.mu.Unlock()
	sig := concat(l.id, l.prv.PublicKey().Bytes(), l.sigPub, linkSignalling(l.mtu, l.mode))
	proof := &rnsPacket{destType: dtLink, ptype: ptProof, context: ctxLRProof, dest: l.id,
		data: concat(ed25519.Sign(l.sigPriv, sig), l.prv.PublicKey().Bytes(), linkSignalling(l.mtu, l.mode))}
	l.started = time.Now()
	n.transmit(i, proof.pack())
	l.lastOut = time.Now()
	go l.watch()
}

func (l *rnsLink) handshake() error {
	pk, err := ecdh.X25519().NewPublicKey(l.peerPub)
	if err != nil {
		return err
	}
	shared, err := l.prv.ECDH(pk)
	if err != nil {
		return err
	}
	size := 64
	if l.mode == linkModeAES128 {
		size = 32
	}
	l.tok, err = newToken(hkdf(size, shared, l.id, nil))
	l.status = linkHandshake
	return err
}

func (l *rnsLink) updateMDU() {
	l.mdu = (l.mtu-rnsIFACMin-rnsHeaderMin-rnsTokenOH)/16*16 - 1
}

// gotProof completes a link we opened: the destination signed our link id
// and its half of the key exchange.
func (l *rnsLink) gotProof(p *rnsPacket, i *rnsIface) {
	l.mu.Lock()
	if l.status != linkPending {
		l.mu.Unlock()
		return
	}
	d := p.data
	var signalling []byte
	mtu := rnsMTU
	switch len(d) {
	case 99:
		signalling = d[96:99]
		var mode byte
		mtu, mode = parseSignalling(signalling)
		if mode != l.mode {
			l.mu.Unlock()
			return
		}
	case 96:
	default:
		l.mu.Unlock()
		return
	}
	l.peerPub = bytes.Clone(d[64:96])
	if !ed25519.Verify(l.peerSig, concat(l.id, l.peerPub, l.peerSig, signalling), d[:64]) {
		l.mu.Unlock()
		return
	}
	if l.handshake() != nil {
		l.mu.Unlock()
		return
	}
	l.mtu = min(mtu, rnsMTU)
	l.updateMDU()
	l.rtt = time.Since(l.started)
	l.iface, l.status, l.lastIn = i, linkActive, time.Now()
	l.mu.Unlock()
	l.send(ctxLRRTT, mpPack(l.rtt.Seconds()))
	close(l.up)
}

// send encrypts and sends data on the link and returns the packet.
func (l *rnsLink) send(ctx byte, plain []byte) *rnsPacket {
	data := plain
	switch ctx {
	case ctxKeepalive, ctxResource, ctxCacheReq:
	default:
		data = l.tok.encrypt(plain)
	}
	p := &rnsPacket{destType: dtLink, ptype: ptData, dest: l.id, context: ctx, data: data}
	p.pack()
	l.node.seen.add(p.hash())
	l.node.transmit(l.iface, p.raw)
	l.mu.Lock()
	l.lastOut = time.Now()
	l.mu.Unlock()
	return p
}

// sendPacket sends data on the link and returns the receipt for its proof.
func (l *rnsLink) sendPacket(data []byte) (*rnsReceipt, error) {
	if len(data) > l.mdu {
		return nil, fmt.Errorf("%d bytes don't fit in one link packet (%d)", len(data), l.mdu)
	}
	p := l.send(ctxNone, data)
	return l.node.newReceipt(p.hash(), nil, l.peerSig), nil
}

func (l *rnsLink) prove(p *rnsPacket) {
	h := p.hash()
	proof := &rnsPacket{destType: dtLink, ptype: ptProof, dest: l.id, data: concat(h, ed25519.Sign(l.sigPriv, h))}
	l.node.transmit(l.iface, proof.pack())
}

// identify tells the destination who we are, over the encrypted link.
func (l *rnsLink) identify(id *rnsIdentity) {
	l.send(ctxLinkIdent, concat(id.pub(), id.sign(concat(l.id, id.pub()))))
}

func (l *rnsLink) remote() *rnsIdentity {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.peerID
}

func (l *rnsLink) active() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.status == linkActive
}

// teardown closes the link and tells the other end.
func (l *rnsLink) teardown() {
	reason := closeDestination
	if l.initiator {
		reason = closeInitiator
	}
	l.close(reason, true)
}

func (l *rnsLink) close(reason int, tell bool) {
	l.mu.Lock()
	if l.status == linkClosed {
		l.mu.Unlock()
		return
	}
	was := l.status
	l.status, l.reason = linkClosed, reason
	reqs := l.requests
	l.requests = map[string]*rnsRequest{}
	l.mu.Unlock()
	if tell && was != linkPending && l.tok != nil {
		l.send(ctxLinkClose, l.id)
	}
	l.node.mu.Lock()
	delete(l.node.links, string(l.id))
	l.node.mu.Unlock()
	for _, r := range reqs {
		r.finish(nil, errors.New("the link closed"))
	}
	close(l.down)
	if l.onClosed != nil {
		go l.onClosed(l)
	}
}

// watch keeps a link alive and closes it when the other end goes quiet.
func (l *rnsLink) watch() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-l.down:
			return
		case <-l.node.done:
			return
		case <-t.C:
		}
		l.mu.Lock()
		status, started, lastIn, lastKA, rtt := l.status, l.started, l.lastIn, l.lastKA, l.rtt
		l.mu.Unlock()
		switch status {
		case linkPending, linkHandshake:
			if time.Since(started) > l.establishTimeout() {
				l.close(closeTimeout, false)
				return
			}
		case linkActive:
			keepalive := min(max(time.Duration(float64(rtt)*360/1.75), 5*time.Second), 360*time.Second)
			if l.initiator && time.Since(lastIn) >= keepalive && time.Since(lastKA) >= keepalive {
				l.mu.Lock()
				l.lastKA = time.Now()
				l.mu.Unlock()
				l.send(ctxKeepalive, []byte{0xFF})
			}
			if time.Since(lastIn) > 2*keepalive+rtt*4+5*time.Second {
				l.close(closeTimeout, true)
				return
			}
		}
	}
}

func (l *rnsLink) decrypt(b []byte) ([]byte, bool) {
	pt, err := l.tok.decrypt(b)
	return pt, err == nil
}

func (l *rnsLink) encrypt(b []byte) []byte { return l.tok.encrypt(b) }

func (l *rnsLink) receive(p *rnsPacket) {
	l.mu.Lock()
	if l.status == linkClosed || l.tok == nil {
		l.mu.Unlock()
		return
	}
	l.lastIn = time.Now()
	status := l.status
	l.mu.Unlock()
	if p.ptype == ptProof {
		if p.context == ctxResourcePrf && len(p.data) == 64 {
			l.mu.Lock()
			r := l.outRes[string(p.data[:32])]
			l.mu.Unlock()
			if r != nil {
				r.gotProof(p.data[32:])
			}
		}
		return
	}
	switch p.context {
	case ctxNone:
		if pt, ok := l.decrypt(p.data); ok {
			if l.dest != nil && l.dest.proveAll {
				l.prove(p)
			}
			if l.onPacket != nil {
				l.onPacket(pt, l)
			}
		}
	case ctxLRRTT:
		if !l.initiator && status == linkHandshake {
			if pt, ok := l.decrypt(p.data); ok {
				v, _ := mpUnpack(pt)
				rtt, _ := mpFloat(v)
				l.mu.Lock()
				if l.status != linkHandshake {
					l.mu.Unlock()
					return
				}
				l.rtt = max(time.Since(l.started), time.Duration(min(rtt, 600)*float64(time.Second)))
				l.status = linkActive
				l.mu.Unlock()
				close(l.up)
				if l.dest != nil && l.dest.onLink != nil {
					l.dest.onLink(l)
				}
			}
		}
	case ctxLinkIdent:
		if pt, ok := l.decrypt(p.data); ok && !l.initiator && len(pt) == rnsKeyLen+rnsSigLen {
			if id, err := identityFromPublic(pt[:rnsKeyLen]); err == nil && id.verify(pt[rnsKeyLen:], concat(l.id, pt[:rnsKeyLen])) {
				l.mu.Lock()
				l.peerID = id
				l.mu.Unlock()
			}
		}
	case ctxLinkClose:
		if pt, ok := l.decrypt(p.data); ok && bytes.Equal(pt, l.id) {
			reason := closeInitiator
			if l.initiator {
				reason = closeDestination
			}
			l.close(reason, false)
		}
	case ctxKeepalive:
		if !l.initiator && len(p.data) == 1 && p.data[0] == 0xFF {
			l.send(ctxKeepalive, []byte{0xFE})
		}
	case ctxRequest:
		if pt, ok := l.decrypt(p.data); ok {
			l.gotRequest(p.hash()[:rnsHashLen], pt)
		}
	case ctxResponse:
		if pt, ok := l.decrypt(p.data); ok {
			v, err := mpUnpack(pt)
			arr, _ := v.([]any)
			if err == nil && len(arr) == 2 {
				l.gotResponse(mpBytes(arr[0]), arr[1])
			}
		}
	case ctxResourceAdv:
		if pt, ok := l.decrypt(p.data); ok {
			l.gotAdvertisement(pt)
		}
	case ctxResourceReq:
		if pt, ok := l.decrypt(p.data); ok && len(pt) >= 1+32 {
			h := pt[1:33]
			if pt[0] == 0xFF {
				if len(pt) < 1+resMapHashLen+32 {
					return
				}
				h = pt[1+resMapHashLen : 1+resMapHashLen+32]
			}
			l.mu.Lock()
			r := l.outRes[string(h)]
			l.mu.Unlock()
			if r != nil {
				r.gotRequest(pt)
			}
		}
	case ctxResourceHMU:
		if pt, ok := l.decrypt(p.data); ok && len(pt) > 32 {
			l.mu.Lock()
			r := l.inRes[string(pt[:32])]
			l.mu.Unlock()
			if r != nil {
				r.gotHashmapUpdate(pt[32:])
			}
		}
	case ctxResourceICL, ctxResourceRCL:
		if pt, ok := l.decrypt(p.data); ok && len(pt) >= 32 {
			l.mu.Lock()
			in, out := l.inRes[string(pt[:32])], l.outRes[string(pt[:32])]
			l.mu.Unlock()
			if in != nil && p.context == ctxResourceICL {
				in.fail()
			}
			if out != nil && p.context == ctxResourceRCL {
				out.finish(false)
			}
		}
	case ctxResource:
		l.mu.Lock()
		var rs []*inResource
		for _, r := range l.inRes {
			rs = append(rs, r)
		}
		l.mu.Unlock()
		for _, r := range rs {
			r.gotPart(p.data)
		}
	}
}

// ---------------------------------------------------------------------------
// requests and responses

type rnsRequest struct {
	once sync.Once
	done chan struct{}
	resp any
	err  error
}

func (r *rnsRequest) finish(resp any, err error) {
	r.once.Do(func() { r.resp, r.err = resp, err; close(r.done) })
}

// request asks the destination at the other end for path, with data, and
// waits for the answer: in one packet if it fits, as a Resource if not.
func (l *rnsLink) request(ctx context.Context, path string, data any) (any, error) {
	packed := mpPack([]any{float64(time.Now().UnixNano()) / 1e9, truncHash([]byte(path)), data})
	req := &rnsRequest{done: make(chan struct{})}
	var id []byte
	if len(packed) <= l.mdu {
		p := &rnsPacket{destType: dtLink, ptype: ptData, dest: l.id, context: ctxRequest, data: l.encrypt(packed)}
		p.pack()
		id = p.hash()[:rnsHashLen]
		l.mu.Lock()
		l.requests[string(id)] = req
		l.mu.Unlock()
		l.node.seen.add(p.hash())
		l.node.transmit(l.iface, p.raw)
	} else {
		id = truncHash(packed)
		l.mu.Lock()
		l.requests[string(id)] = req
		l.mu.Unlock()
		r, err := l.newOutResource(packed, id, false)
		if err != nil {
			return nil, err
		}
		go func() {
			if !r.wait(ctx) {
				req.finish(nil, errors.New("the request didn't get through"))
			}
		}()
	}
	select {
	case <-req.done:
		return req.resp, req.err
	case <-ctx.Done():
		l.mu.Lock()
		delete(l.requests, string(id))
		l.mu.Unlock()
		return nil, errors.New("no response in time")
	}
}

func (l *rnsLink) gotResponse(id []byte, resp any) {
	l.mu.Lock()
	r := l.requests[string(id)]
	delete(l.requests, string(id))
	l.mu.Unlock()
	if r != nil {
		r.finish(resp, nil)
	}
}

func (l *rnsLink) gotRequest(id, packed []byte) {
	if l.dest == nil || !l.active() {
		return
	}
	v, err := mpUnpack(packed)
	arr, _ := v.([]any)
	if err != nil || len(arr) != 3 {
		return
	}
	h := l.dest.handlers[string(mpBytes(arr[1]))]
	if h == nil || (h.allow != nil && !h.allow(l.remote())) {
		return
	}
	resp := h.respond(h.path, arr[2], id, l)
	if resp == nil {
		return
	}
	out := mpPack([]any{id, resp})
	if len(out) <= l.mdu {
		l.send(ctxResponse, out)
		return
	}
	if _, err := l.newOutResource(out, id, true); err != nil {
		l.node.logf("rns: response too big: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Resources: data bigger than a packet, sent as parts the receiver asks for,
// encrypted once as a whole, and proven at the end.

type outResource struct {
	link    *rnsLink
	mu      sync.Mutex
	adv     *resourceAdv
	hashmap []byte
	parts   [][]byte
	proof   []byte
	minCons int
	lastReq time.Time
	asked   bool
	done    chan struct{}
	once    sync.Once
	ok      bool
}

func (l *rnsLink) newOutResource(data, requestID []byte, isResponse bool) (*outResource, error) {
	if len(data) > resourceMax {
		return nil, fmt.Errorf("%d bytes is more than one Resource segment (%d)", len(data), resourceMax)
	}
	prefix := make([]byte, resRandomLen)
	rand.Read(prefix)
	enc := l.encrypt(concat(prefix, data))
	sdu := l.mtu - rnsHeaderMax - rnsIFACMin
	r := &outResource{link: l, done: make(chan struct{})}
	for {
		random := make([]byte, resRandomLen)
		rand.Read(random)
		r.parts, r.hashmap = nil, nil
		seen := map[string]bool{}
		collision := false
		for at := 0; at < len(enc); at += sdu {
			part := enc[at:min(at+sdu, len(enc))]
			mh := fullHash(part, random)[:resMapHashLen]
			if seen[string(mh)] {
				collision = true
				break
			}
			seen[string(mh)] = true
			r.parts = append(r.parts, part)
			r.hashmap = append(r.hashmap, mh...)
		}
		if collision {
			continue
		}
		h := fullHash(data, random)
		r.proof = fullHash(data, h)
		r.adv = &resourceAdv{t: int64(len(enc)), d: int64(len(data)), n: int64(len(r.parts)), h: h, r: random, o: h, i: 1, l: 1, q: requestID}
		r.adv.f = 1
		if requestID != nil {
			if isResponse {
				r.adv.f |= 1 << 4
			} else {
				r.adv.f |= 1 << 3
			}
		}
		break
	}
	l.mu.Lock()
	l.outRes[string(r.adv.h)] = r
	l.mu.Unlock()
	go r.run()
	return r, nil
}

func (r *outResource) advertise() {
	a := *r.adv
	a.m = r.hashmap[:min(len(r.hashmap), resHashmapMax*resMapHashLen)]
	r.link.send(ctxResourceAdv, a.pack())
}

// run advertises the resource, again if nobody asks for it, and gives up when
// the receiver goes quiet.
func (r *outResource) run() {
	timeout := r.link.rtt*6 + time.Second
	r.advertise()
	r.mu.Lock()
	r.lastReq = time.Now()
	r.mu.Unlock()
	advRetries := 4
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-r.link.down:
			r.finish(false)
			return
		case <-t.C:
		}
		r.mu.Lock()
		quiet := time.Since(r.lastReq)
		started := r.asked
		r.mu.Unlock()
		if quiet > timeout {
			if !started && advRetries > 0 {
				advRetries--
				r.advertise()
				r.mu.Lock()
				r.lastReq = time.Now()
				r.mu.Unlock()
				continue
			}
			if quiet > max(4*timeout, 45*time.Second) {
				r.finish(false)
				return
			}
		}
	}
}

func (r *outResource) gotRequest(req []byte) {
	r.mu.Lock()
	r.lastReq, r.asked = time.Now(), true
	wantMore := req[0] == 0xFF
	pad := 1
	if wantMore {
		pad += resMapHashLen
	}
	if len(req) < pad+32 {
		r.mu.Unlock()
		return
	}
	hashes := req[pad+32:]
	want := map[string]bool{}
	for i := 0; i+resMapHashLen <= len(hashes); i += resMapHashLen {
		want[string(hashes[i:i+resMapHashLen])] = true
	}
	end := min(len(r.parts), r.minCons+resCollisionGu)
	var send [][]byte
	for i := r.minCons; i < end; i++ {
		if want[string(r.hashmap[i*resMapHashLen:(i+1)*resMapHashLen])] {
			send = append(send, r.parts[i])
		}
	}
	var hmu []byte
	if wantMore {
		last := req[1 : 1+resMapHashLen]
		idx := r.minCons
		for i := r.minCons; i < end; i++ {
			idx++
			if bytes.Equal(r.hashmap[i*resMapHashLen:(i+1)*resMapHashLen], last) {
				break
			}
		}
		r.minCons = max(idx-1-resWindowMax, 0)
		if idx%resHashmapMax != 0 {
			r.mu.Unlock()
			r.cancel()
			return
		}
		seg := idx / resHashmapMax
		from, to := seg*resHashmapMax, min((seg+1)*resHashmapMax, len(r.parts))
		hmu = concat(r.adv.h, mpPack([]any{seg, r.hashmap[from*resMapHashLen : to*resMapHashLen]}))
	}
	r.mu.Unlock()
	for _, part := range send {
		r.link.send(ctxResource, part)
	}
	if hmu != nil {
		r.link.send(ctxResourceHMU, hmu)
	}
}

func (r *outResource) gotProof(proof []byte) {
	if bytes.Equal(proof, r.proof) {
		r.finish(true)
	}
}

func (r *outResource) cancel() {
	r.link.send(ctxResourceICL, r.adv.h)
	r.finish(false)
}

func (r *outResource) finish(ok bool) {
	r.once.Do(func() {
		r.ok = ok
		r.link.mu.Lock()
		delete(r.link.outRes, string(r.adv.h))
		r.link.mu.Unlock()
		close(r.done)
	})
}

func (r *outResource) wait(ctx context.Context) bool {
	select {
	case <-r.done:
		return r.ok
	case <-ctx.Done():
		return false
	}
}

// sendResource sends data over the link and waits for the receiver's proof.
func (l *rnsLink) sendResource(ctx context.Context, data []byte) error {
	r, err := l.newOutResource(data, nil, false)
	if err != nil {
		return err
	}
	if !r.wait(ctx) {
		return errors.New("the transfer didn't complete")
	}
	return nil
}

type inResource struct {
	link       *rnsLink
	mu         sync.Mutex
	adv        *resourceAdv
	parts      [][]byte
	hashmap    [][]byte
	height     int
	cons       int // index of the last part with every part before it received
	received   int
	outstand   int
	window     int
	waitingHMU bool
	lastReq    []byte
	lastAct    time.Time
	firstPart  time.Time
	bytesIn    int
	retries    int
	finished   bool
	done       func(data, metadata []byte, ok bool)
}

func (l *rnsLink) gotAdvertisement(b []byte) {
	a, err := parseResourceAdv(b)
	if err != nil {
		return
	}
	reject := func() { l.send(ctxResourceRCL, a.h) }
	if a.l != 1 || a.i != 1 || a.d > resourceMax || a.t > resourceMax+64 || !a.encrypted || len(a.m) == 0 {
		reject()
		return
	}
	sdu := int64(l.mtu - rnsHeaderMax - rnsIFACMin)
	if a.n != (a.t+sdu-1)/sdu {
		reject()
		return
	}
	var done func(data, metadata []byte, ok bool)
	switch {
	case a.isRequest:
		if l.dest == nil {
			reject()
			return
		}
		done = func(data, _ []byte, ok bool) {
			if ok {
				l.gotRequest(truncHash(data), data)
			}
		}
	case a.isResponse:
		l.mu.Lock()
		req := l.requests[string(a.q)]
		l.mu.Unlock()
		if req == nil {
			reject()
			return
		}
		done = func(data, _ []byte, ok bool) {
			if !ok {
				req.finish(nil, errors.New("the response didn't arrive whole"))
				return
			}
			v, err := mpUnpack(data)
			arr, _ := v.([]any)
			if err != nil || len(arr) != 2 {
				req.finish(nil, errors.New("the response was malformed"))
				return
			}
			l.gotResponse(mpBytes(arr[0]), arr[1])
		}
	default:
		if l.acceptRes == nil || !l.acceptRes(a) {
			reject()
			return
		}
		done = func(data, metadata []byte, ok bool) {
			if ok && l.onRes != nil {
				l.onRes(data, metadata, l)
			}
		}
	}
	r := &inResource{link: l, adv: a, parts: make([][]byte, a.n), hashmap: make([][]byte, a.n), cons: -1, window: 4, done: done, lastAct: time.Now()}
	l.mu.Lock()
	if _, dup := l.inRes[string(a.h)]; dup {
		l.mu.Unlock()
		return
	}
	l.inRes[string(a.h)] = r
	l.mu.Unlock()
	r.mu.Lock()
	r.updateHashmap(0, a.m)
	r.mu.Unlock()
	r.requestNext()
	go r.watch()
}

func (r *inResource) updateHashmap(seg int, hm []byte) {
	for i := 0; i+resMapHashLen <= len(hm); i += resMapHashLen {
		idx := seg*resHashmapMax + i/resMapHashLen
		if idx >= len(r.hashmap) {
			break
		}
		if r.hashmap[idx] == nil {
			r.height++
		}
		r.hashmap[idx] = bytes.Clone(hm[i : i+resMapHashLen])
	}
	r.waitingHMU = false
}

func (r *inResource) gotHashmapUpdate(b []byte) {
	v, err := mpUnpack(b)
	arr, _ := v.([]any)
	if err != nil || len(arr) != 2 {
		return
	}
	seg, ok := mpInt(arr[0])
	if !ok || seg < 0 || seg > int64(len(r.hashmap)/resHashmapMax+1) {
		return
	}
	r.mu.Lock()
	r.lastAct, r.retries = time.Now(), 0
	r.updateHashmap(int(seg), mpBytes(arr[1]))
	r.mu.Unlock()
	r.requestNext()
}

// requestNext asks for the next window of parts, and for more of the hashmap
// when it runs out of known part hashes.
func (r *inResource) requestNext() {
	r.mu.Lock()
	if r.finished || r.waitingHMU {
		r.mu.Unlock()
		return
	}
	r.outstand = 0
	exhausted := false
	var want []byte
	count := 0
	for pn := r.cons + 1; pn < len(r.parts); pn++ {
		if r.parts[pn] == nil {
			if r.hashmap[pn] != nil {
				want = append(want, r.hashmap[pn]...)
				r.outstand++
				count++
			} else {
				exhausted = true
			}
		}
		if count >= r.window || exhausted {
			break
		}
	}
	req := []byte{0x00}
	if exhausted {
		req = append([]byte{0xFF}, r.hashmap[r.height-1]...)
		r.waitingHMU = true
	}
	req = concat(req, r.adv.h, want)
	r.lastReq = req
	r.lastAct = time.Now()
	r.mu.Unlock()
	r.link.send(ctxResourceReq, req)
}

func (r *inResource) gotPart(data []byte) {
	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		return
	}
	mh := fullHash(data, r.adv.r)[:resMapHashLen]
	start := max(r.cons, 0)
	end := min(len(r.parts), start+resWindowMax+r.window)
	got := false
	for i := start; i < end; i++ {
		if r.hashmap[i] != nil && bytes.Equal(r.hashmap[i], mh) && r.parts[i] == nil {
			r.parts[i] = bytes.Clone(data)
			r.received++
			r.outstand--
			got = true
			for r.cons+1 < len(r.parts) && r.parts[r.cons+1] != nil {
				r.cons++
			}
			break
		}
	}
	if !got {
		r.mu.Unlock()
		return
	}
	r.lastAct, r.retries = time.Now(), 0
	if r.firstPart.IsZero() {
		r.firstPart = r.lastAct
	}
	r.bytesIn += len(data)
	complete := r.received == len(r.parts)
	more := !complete && r.outstand <= 0
	if more && r.window < 10 {
		r.window++
	}
	r.mu.Unlock()
	switch {
	case complete:
		r.assemble()
	case more:
		r.requestNext()
	}
}

func (r *inResource) assemble() {
	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		return
	}
	r.finished = true
	stream := bytes.Join(r.parts, nil)
	r.mu.Unlock()
	r.link.mu.Lock()
	delete(r.link.inRes, string(r.adv.h))
	r.link.mu.Unlock()
	plain, ok := r.link.decrypt(stream)
	if !ok || len(plain) < resRandomLen {
		r.done(nil, nil, false)
		return
	}
	data := plain[resRandomLen:]
	if r.adv.compressed {
		dec, err := io.ReadAll(io.LimitReader(bzip2.NewReader(bytes.NewReader(data)), r.adv.d+1))
		if err != nil || int64(len(dec)) != r.adv.d {
			r.done(nil, nil, false)
			return
		}
		data = dec
	}
	h := fullHash(data, r.adv.r)
	if !bytes.Equal(h, r.adv.h) {
		r.done(nil, nil, false)
		return
	}
	r.link.node.transmit(r.link.iface, (&rnsPacket{destType: dtLink, ptype: ptProof, context: ctxResourcePrf, dest: r.link.id, data: concat(h, fullHash(data, h))}).pack())
	var meta []byte
	payload := data
	if r.adv.hasMetadata {
		if len(data) < 3 {
			r.done(nil, nil, false)
			return
		}
		size := int(data[0])<<16 | int(data[1])<<8 | int(data[2])
		if 3+size > len(data) {
			r.done(nil, nil, false)
			return
		}
		meta, payload = data[3:3+size], data[3+size:]
	}
	r.done(payload, meta, true)
}

func (r *inResource) fail() {
	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		return
	}
	r.finished = true
	r.mu.Unlock()
	r.link.mu.Lock()
	delete(r.link.inRes, string(r.adv.h))
	r.link.mu.Unlock()
	r.done(nil, nil, false)
}

// partTimeout is how long the outstanding parts should take at the rate
// seen so far (before any arrive: three parts at the link's round trip),
// four times over, plus grace that grows with each retry, as the reference
// reckons it.
func (r *inResource) partTimeout() time.Duration {
	sdu := float64(r.link.mtu - rnsHeaderMax - rnsIFACMin)
	var rate float64 // bytes a second
	if el := r.lastAct.Sub(r.firstPart).Seconds(); r.bytesIn > 0 && el > 0.05 {
		rate = float64(r.bytesIn) / el
	} else {
		rate = 3 * sdu / max(r.link.rtt.Seconds(), 0.01)
	}
	tof := float64(max(r.outstand, 1)) * sdu / rate
	d := time.Duration((4*tof + 0.25 + 0.5*float64(r.retries)) * float64(time.Second))
	return min(max(d, 500*time.Millisecond), 2*time.Minute)
}

// watch asks again when parts stop arriving, and gives up after 16 tries.
func (r *inResource) watch() {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-r.link.down:
			r.fail()
			return
		case <-t.C:
		}
		r.mu.Lock()
		if r.finished {
			r.mu.Unlock()
			return
		}
		stalled := time.Since(r.lastAct) > r.partTimeout()
		var again []byte
		if stalled {
			r.retries++
			r.lastAct = time.Now()
			if r.window > 2 {
				r.window--
			}
			again = r.lastReq
		}
		give := r.retries > 16
		r.mu.Unlock()
		if give {
			r.fail()
			return
		}
		if again != nil {
			r.link.send(ctxResourceReq, again)
		}
	}
}

// ---------------------------------------------------------------------------
// interface specs, as tshare's flags and config spell them

// parseUDPSpec reads "4242" (every address, broadcast), "host:port" (listen
// and send there) or "listenhost:port>sendhost:port".
func parseUDPSpec(s string) (listen, forward string, err error) {
	if l, f, ok := strings.Cut(s, ">"); ok {
		return l, f, nil
	}
	if p, err := strconv.Atoi(s); err == nil && p > 0 && p < 65536 {
		return fmt.Sprintf("0.0.0.0:%d", p), fmt.Sprintf("255.255.255.255:%d", p), nil
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s, s, nil
	}
	return "", "", fmt.Errorf("--udp %q: give a port, host:port, or listen:port>send:port", s)
}
