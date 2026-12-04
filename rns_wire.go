//go:build unix && !norns

package main

// Reticulum's and LXMF's byte formats: the cryptography, identities,
// MsgPack, packets, announces, interface access codes, HDLC framing, LXMF
// messages and stamps, and Resource advertisements. Pure functions over bytes,
// no network and no state — rns_node.go is the live stack, rns.go the part
// that reads as tshare.
//
// Every format here is the reference implementation's (Python RNS 0.9 and
// LXMF 0.7), which microReticulum also follows. testdata/rns holds vectors
// produced by the reference, and rns_test.go reproduces them byte for byte.

import (
	"bytes"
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
	"math"
	"math/big"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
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
// text from strangers

// cleanText makes text from the network safe to print: no terminal control
// sequences, no invalid UTF-8, and no more than max runes (0: no limit).
// Newlines and tabs stay.
func cleanText(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.ToValidUTF8(s, "�") {
		if r == '\n' || r == '\t' {
		} else if unicode.IsControl(r) || r == utf8.RuneError || (r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			continue
		}
		if max > 0 && n >= max {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
