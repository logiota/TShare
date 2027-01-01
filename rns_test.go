//go:build unix && !norns

package main

// Reticulum's formats against vectors from the Python reference
// (testdata/rns/gen_vectors.py), byte for byte, and fuzzing for every parser
// that reads what strangers send.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"net"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type rnsVectors struct {
	HKDF []struct {
		IKM, Salt, Out string
		Length         int
	}
	Token    []struct{ Key, IV, Plain, Token string }
	Identity struct {
		Private, Public, Hash, Sig string
		LXMFDelivery               string `json:"lxmf_delivery"`
		NomadnetNode               string `json:"nomadnet_node"`
		PathRequest                string `json:"path_request"`
		NameHash                   string `json:"name_hash"`
	}
	Encrypt struct {
		Ephemeral, IV, Plain, Ciphertext string
		RatchetPublic                    string `json:"ratchet_public"`
		RatchetCiphertext                string `json:"ratchet_ciphertext"`
		RandomCiphertext                 string `json:"random_ciphertext"`
	}
	Announce []struct {
		Private, Name, Raw string
		AppData            *string `json:"app_data"`
	}
	Packet struct{ Raw, Hash, Truncated string }
	Link   struct {
		InitiatorX    string `json:"initiator_x"`
		InitiatorEd   string `json:"initiator_ed"`
		ResponderX    string `json:"responder_x"`
		DestPrivate   string `json:"destination_private"`
		Signalling    string
		Signalling128 string `json:"signalling_aes128_8000"`
		RequestRaw    string `json:"request_raw"`
		LinkID        string `json:"link_id"`
		ProofData     string `json:"proof_data"`
		DerivedKey    string `json:"derived_key"`
		RTTPacked     string `json:"rtt_packed"`
	}
	IFAC struct {
		NetworkName string `json:"network_name"`
		Passphrase  string
		Size        int
		Key         string
		Raw         string
		Wrapped     string
	}
	LXMF struct {
		SourcePrivate string `json:"source_private"`
		Dest          string
		Timestamp     float64
		Title         string
		Content       string
		Packed        string
		ID            string
	}
	LXMFStamped struct {
		Packed, ID string
		Cost       int
	} `json:"lxmf_stamped"`
	Stamp struct {
		ID              string
		WorkblockSHA256 string `json:"workblock_sha256"`
		WorkblockLen    int    `json:"workblock_len"`
		Stamp           string
		Value           int
	}
	MsgPack     []string
	ResourceAdv struct {
		Packed string
		Flags  int64
	} `json:"resource_adv"`
	HDLC struct{ In, Framed string }
}

func loadVectors(t *testing.T) *rnsVectors {
	t.Helper()
	b, err := os.ReadFile("testdata/rns/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v rnsVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func sameHex(t *testing.T, what string, got []byte, want string) {
	t.Helper()
	if hex.EncodeToString(got) != want {
		t.Errorf("%s:\n got %x\nwant %s", what, got, want)
	}
}

func TestRNSVectorsCrypto(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.HKDF {
		var salt []byte
		if c.Salt != "" {
			salt = unhex(t, c.Salt)
		}
		sameHex(t, "hkdf", hkdf(c.Length, unhex(t, c.IKM), salt, nil), c.Out)
	}
	for _, c := range v.Token {
		tok, err := newToken(unhex(t, c.Key))
		if err != nil {
			t.Fatal(err)
		}
		sameHex(t, "token", tok.encryptIV(unhex(t, c.Plain), unhex(t, c.IV)), c.Token)
		pt, err := tok.decrypt(unhex(t, c.Token))
		if err != nil || !bytes.Equal(pt, unhex(t, c.Plain)) {
			t.Errorf("token decrypt: %v %x", err, pt)
		}
		bad := unhex(t, c.Token)
		bad[20] ^= 1
		if _, err := tok.decrypt(bad); err == nil {
			t.Error("a tampered token decrypted")
		}
	}
}

func TestRNSVectorsIdentity(t *testing.T) {
	v := loadVectors(t)
	id, err := identityFromPrivate(unhex(t, v.Identity.Private))
	if err != nil {
		t.Fatal(err)
	}
	sameHex(t, "public key", id.pub(), v.Identity.Public)
	sameHex(t, "identity hash", id.hash, v.Identity.Hash)
	sameHex(t, "private round trip", id.private(), v.Identity.Private)
	sameHex(t, "lxmf.delivery", destHash("lxmf.delivery", id), v.Identity.LXMFDelivery)
	sameHex(t, "nomadnetwork.node", destHash("nomadnetwork.node", id), v.Identity.NomadnetNode)
	sameHex(t, "path request", destHash(pathRequestName, nil), v.Identity.PathRequest)
	sameHex(t, "name hash", nameHash("lxmf.delivery"), v.Identity.NameHash)
	sameHex(t, "signature", id.sign([]byte("sign me")), v.Identity.Sig)
	pub, _ := identityFromPublic(id.pub())
	if !pub.verify(unhex(t, v.Identity.Sig), []byte("sign me")) || pub.verify(unhex(t, v.Identity.Sig), []byte("sign me!")) {
		t.Error("signature verification is wrong")
	}

	e := v.Encrypt
	eph, _ := ecdh.X25519().NewPrivateKey(unhex(t, e.Ephemeral))
	ct, err := id.encryptWith(unhex(t, e.Plain), nil, eph, unhex(t, e.IV))
	if err != nil {
		t.Fatal(err)
	}
	sameHex(t, "encrypt to identity", ct, e.Ciphertext)
	ct, _ = id.encryptWith(unhex(t, e.Plain), unhex(t, e.RatchetPublic), eph, unhex(t, e.IV))
	sameHex(t, "encrypt to ratchet", ct, e.RatchetCiphertext)
	for _, c := range []string{e.Ciphertext, e.RandomCiphertext} {
		pt, err := id.decrypt(unhex(t, c))
		if err != nil || !bytes.Equal(pt, unhex(t, e.Plain)) {
			t.Errorf("decrypt reference ciphertext: %v", err)
		}
	}
}

func TestRNSVectorsPackets(t *testing.T) {
	v := loadVectors(t)
	for _, a := range v.Announce {
		id, _ := identityFromPrivate(unhex(t, a.Private))
		raw := unhex(t, a.Raw)
		p, err := parsePacket(raw)
		if err != nil {
			t.Fatal(err)
		}
		var app []byte
		if a.AppData != nil {
			app = unhex(t, *a.AppData)
		}
		// same random hash and time as the reference used
		mine := &rnsPacket{destType: dtSingle, ptype: ptAnnounce, dest: destHash(a.Name, id), data: announceData(id, a.Name, app, p.data[74:84])}
		sameHex(t, "announce "+a.Name, mine.pack(), a.Raw)
		got, err := parseAnnounce(p)
		if err != nil {
			t.Fatalf("parse reference announce: %v", err)
		}
		if !bytes.Equal(got.identity.pub(), id.pub()) || !bytes.Equal(got.appData, app) || got.emitted != 1767225600 {
			t.Errorf("announce fields: %+v", got)
		}
		bad := bytes.Clone(raw)
		bad[len(bad)-1] ^= 1
		if bp, _ := parsePacket(bad); bp != nil {
			if _, err := parseAnnounce(bp); err == nil {
				t.Error("a tampered announce verified")
			}
		}
	}
	p, err := parsePacket(unhex(t, v.Packet.Raw))
	if err != nil {
		t.Fatal(err)
	}
	sameHex(t, "packet hash", p.hash(), v.Packet.Hash)
	sameHex(t, "repack", (&rnsPacket{destType: p.destType, ptype: p.ptype, dest: p.dest, data: p.data}).pack(), v.Packet.Raw)
	// the same packet through a transport node keeps its hash
	via, _ := parsePacket(viaTransport(unhex(t, v.Packet.Raw), bytes.Repeat([]byte{7}, 16)))
	sameHex(t, "hash via transport", via.hash(), v.Packet.Hash)
	if via.headerType != 1 || via.transport != 1 || !bytes.Equal(via.dest, p.dest) {
		t.Errorf("header 2 packet parsed wrong: %+v", via)
	}

	f := v.IFAC
	ifac := newIFAC(f.NetworkName, f.Passphrase, f.Size)
	sameHex(t, "ifac key", ifac.key, f.Key)
	sameHex(t, "ifac wrap", ifac.wrap(unhex(t, f.Raw)), f.Wrapped)
	raw, ok := ifac.unwrap(unhex(t, f.Wrapped))
	if !ok || !bytes.Equal(raw, unhex(t, f.Raw)) {
		t.Errorf("ifac unwrap: %v %x", ok, raw)
	}
	if _, ok := newIFAC(f.NetworkName, "wrong", f.Size).unwrap(unhex(t, f.Wrapped)); ok {
		t.Error("the wrong passphrase unwrapped")
	}

	sameHex(t, "hdlc", hdlcFrame(unhex(t, v.HDLC.In)), v.HDLC.Framed)
	var frames [][]byte
	r := &hdlcReader{max: 1000}
	framed := unhex(t, v.HDLC.Framed)
	for _, b := range append(framed, framed...) { // byte by byte, twice
		r.feed([]byte{b}, func(f []byte) { frames = append(frames, f) })
	}
	if len(frames) != 2 || !bytes.Equal(frames[0], unhex(t, v.HDLC.In)) {
		t.Errorf("hdlc read back %x", frames)
	}
}

func TestRNSVectorsLink(t *testing.T) {
	v := loadVectors(t).Link
	sameHex(t, "signalling", linkSignalling(500, linkModeAES256), v.Signalling)
	sameHex(t, "signalling aes128", linkSignalling(8000, linkModeAES128), v.Signalling128)
	if mtu, mode := parseSignalling(unhex(t, v.Signalling128)); mtu != 8000 || mode != linkModeAES128 {
		t.Errorf("parse signalling: %d %d", mtu, mode)
	}
	sameHex(t, "rtt", mpPack(0.25), v.RTTPacked)

	// the destination's side, fed the reference's link request
	dest, _ := identityFromPrivate(unhex(t, v.DestPrivate))
	n := newNode(nil)
	d := &rnsDest{name: "tshare.test", identity: dest, acceptLinks: true}
	n.register(d)
	sentCh := make(chan []byte, 8)
	i := &rnsIface{name: "test", write: func(b []byte) error { sentCh <- b; return nil }}
	n.attach(i)
	defer n.close()
	req, _ := parsePacket(unhex(t, v.RequestRaw))
	l := n.newLink()
	l.prv, _ = ecdh.X25519().NewPrivateKey(unhex(t, v.ResponderX))
	// acceptLink makes its own key; check the pieces it computes instead
	h := req.hashable()
	sameHex(t, "link id", truncHash(h[:len(h)-3]), v.LinkID)
	l.id, l.peerPub = truncHash(h[:len(h)-3]), req.data[:32]
	if err := l.handshake(); err != nil {
		t.Fatal(err)
	}
	sameHex(t, "derived key", append(bytes.Clone(l.tok.signKey), l.tok.encKey...), v.DerivedKey)
	sig := ed25519.Sign(dest.edPriv, concat(l.id, l.prv.PublicKey().Bytes(), dest.edPub, linkSignalling(500, linkModeAES256)))
	sameHex(t, "link proof", concat(sig, l.prv.PublicKey().Bytes(), linkSignalling(500, linkModeAES256)), v.ProofData)

	// and acceptLink itself answers with a proof the initiator can check
	n.inbound(unhex(t, v.RequestRaw), i)
	var sent []byte
	select {
	case sent = <-sentCh:
	case <-time.After(2 * time.Second):
		t.Fatal("no link proof sent")
	}
	pp, _ := parsePacket(sent)
	if pp.ptype != ptProof || pp.context != ctxLRProof || hex.EncodeToString(pp.dest) != v.LinkID || len(pp.data) != 99 {
		t.Fatalf("proof packet: %+v", pp)
	}
	initEd := ed25519.NewKeyFromSeed(unhex(t, v.InitiatorEd))
	_ = initEd
	if !ed25519.Verify(dest.edPub, concat(pp.dest, pp.data[64:96], dest.edPub, pp.data[96:]), pp.data[:64]) {
		t.Error("acceptLink's proof doesn't verify")
	}
}

func TestRNSVectorsLXMF(t *testing.T) {
	v := loadVectors(t)
	src, _ := identityFromPrivate(unhex(t, v.LXMF.SourcePrivate))
	packed, id := lxmfPack(unhex(t, v.LXMF.Dest), src, v.LXMF.Timestamp, []byte(v.LXMF.Title), []byte(v.LXMF.Content), nil, 0)
	sameHex(t, "lxmf packed", packed, v.LXMF.Packed)
	sameHex(t, "lxmf id", id, v.LXMF.ID)
	m, err := lxmfUnpack(unhex(t, v.LXMF.Packed))
	if err != nil || !m.verify(src) || string(m.content) != v.LXMF.Content || string(m.title) != v.LXMF.Title || m.timestamp != v.LXMF.Timestamp {
		t.Fatalf("unpack reference message: %v %+v", err, m)
	}

	m, err = lxmfUnpack(unhex(t, v.LXMFStamped.Packed))
	if err != nil || !m.verify(src) {
		t.Fatalf("unpack stamped message: %v", err)
	}
	sameHex(t, "stamped id", m.id, v.LXMFStamped.ID)
	att, _ := m.fields.get(int64(lxmfFieldFileAttachments))
	list, _ := att.([]any)
	if len(list) != 1 || !reflect.DeepEqual(list[0], []any{"a.txt", []byte("attached bytes")}) {
		t.Errorf("attachments: %#v", att)
	}
	wb := stampWorkblock(m.id)
	if !stampValid(wb, m.stamp, v.LXMFStamped.Cost) || stampValue(wb, m.stamp) < v.LXMFStamped.Cost {
		t.Errorf("the reference's stamp doesn't validate: value %d", stampValue(wb, m.stamp))
	}

	s := v.Stamp
	wb = stampWorkblock(unhex(t, s.ID))
	sum := sha256.Sum256(wb)
	if len(wb) != s.WorkblockLen {
		t.Errorf("workblock is %d bytes, want %d", len(wb), s.WorkblockLen)
	}
	sameHex(t, "workblock", sum[:], s.WorkblockSHA256)
	if got := stampValue(wb, unhex(t, s.Stamp)); got != s.Value {
		t.Errorf("stamp value %d, want %d", got, s.Value)
	}

	// our stamps pass the reference's test
	stamp := lxmfStamp(unhex(t, s.ID), 8)
	if !stampValid(wb, stamp, 8) {
		t.Error("lxmfStamp made an invalid stamp")
	}
	packed, id = lxmfPack(unhex(t, v.LXMF.Dest), src, 1, []byte("t"), []byte("c"), mpMap{{int64(1), []byte("x")}}, 4)
	m, err = lxmfUnpack(packed)
	if err != nil || !m.verify(src) || !bytes.Equal(m.id, id) || !stampValid(stampWorkblock(id), m.stamp, 4) {
		t.Errorf("our stamped message: %v", err)
	}
}

func TestRNSVectorsMsgPackAndResources(t *testing.T) {
	v := loadVectors(t)
	values := []any{nil, true, false, 0, 127, 128, 255, 256, 65535, 65536, int64(1) << 32, -1, -32, -33, -128, -129, -40000, 1.5, -0.25,
		"", "short", string(bytes.Repeat([]byte("x"), 40)), "é", []byte{}, []byte{0, 1}, bytes.Repeat([]byte("y"), 300),
		[]any{}, []any{1, []any{2, 3}}, mpMap{{"t", 1}, {"m", []byte("ab")}}, mpMap{{5, []any{[]any{"n", []byte("d")}}}}}
	r := make([]any, 20)
	for i := range r {
		r[i] = i
	}
	values = append(values, r)
	if len(values) != len(v.MsgPack) {
		t.Fatalf("%d values for %d vectors", len(values), len(v.MsgPack))
	}
	for i, val := range values {
		sameHex(t, "msgpack", mpPack(val), v.MsgPack[i])
		back, err := mpUnpack(unhex(t, v.MsgPack[i]))
		if err != nil {
			t.Errorf("unpack %s: %v", v.MsgPack[i], err)
			continue
		}
		sameHex(t, "msgpack round trip", mpPack(back), v.MsgPack[i])
	}

	a, err := parseResourceAdv(unhex(t, v.ResourceAdv.Packed))
	if err != nil {
		t.Fatal(err)
	}
	if a.f != v.ResourceAdv.Flags || !a.isResponse || a.isRequest || !a.encrypted || a.n != 3 || a.t != 1000 || a.d != 990 {
		t.Errorf("advertisement: %+v", a)
	}
	sameHex(t, "advertisement repack", a.pack(), v.ResourceAdv.Packed)
}

func TestRNSCleanText(t *testing.T) {
	for in, want := range map[string]string{
		"hi\x1b[31mred\x07":    "hi[31mred",
		"line1\nline2\ttab":    "line1\nline2\ttab",
		"bad\xffutf8":          "badutf8",
		"rtl\u202eevil\u2066x": "rtlevilx",
		"abcdef":               "abcdef",
	} {
		if got := cleanText(in, 0); got != want {
			t.Errorf("cleanText(%q) = %q, want %q", in, got, want)
		}
	}
	if got := cleanText("abcdef", 3); got != "abc…" {
		t.Errorf("cleanText cap: %q", got)
	}
}

func TestRNSAddresses(t *testing.T) {
	want := "0123456789abcdef0123456789abcdef"
	for _, s := range []string{want, "<" + want + ">", "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef", " " + want + "\n"} {
		b, err := parseAddr(s)
		if err != nil || hex.EncodeToString(b) != want {
			t.Errorf("parseAddr(%q) = %x, %v", s, b, err)
		}
	}
	for _, s := range []string{"", "xyz", want[:30], want + "00"} {
		if _, err := parseAddr(s); err == nil {
			t.Errorf("parseAddr(%q) accepted", s)
		}
	}
}

// ---------------------------------------------------------------------------
// fuzzing: nothing a stranger sends may crash a parser or make it allocate
// out of proportion to what it was sent.

func FuzzRNSPacket(f *testing.F) {
	v := loadVectorsF(f)
	f.Add(mustHex(v.Packet.Raw))
	f.Add(mustHex(v.Announce[0].Raw))
	f.Add(mustHex(v.Link.RequestRaw))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := parsePacket(raw)
		if err != nil {
			return
		}
		p.hash()
		parseAnnounce(p)
		n := newNode(nil)
		i := &rnsIface{name: "fuzz", write: func([]byte) error { return nil }}
		n.attach(i)
		n.inbound(raw, i)
		n.close()
	})
}

func FuzzRNSMsgPack(f *testing.F) {
	v := loadVectorsF(f)
	for _, m := range v.MsgPack {
		f.Add(mustHex(m))
	}
	f.Add([]byte{0xdd, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0xc6, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := mpUnpack(b)
		if err == nil {
			mpPack(v)
		}
		mpArrayElems(b)
		parseResourceAdv(b)
	})
}

func FuzzRNSLXMF(f *testing.F) {
	v := loadVectorsF(f)
	f.Add(mustHex(v.LXMF.Packed))
	f.Add(mustHex(v.LXMFStamped.Packed))
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, err := lxmfUnpack(b); err == nil {
			cleanText(string(m.content), 0)
		}
		lxmfParseAppData(b)
	})
}

func FuzzRNSHDLC(f *testing.F) {
	f.Add([]byte{0x7e, 1, 2, 0x7d, 0x5e, 0x7e})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := &hdlcReader{max: 600}
		r.feed(b, func(fr []byte) {
			if len(fr) > 600 {
				t.Fatalf("frame of %d bytes past the limit", len(fr))
			}
		})
	})
}

func loadVectorsF(f *testing.F) *rnsVectors {
	b, err := os.ReadFile("testdata/rns/vectors.json")
	if err != nil {
		f.Fatal(err)
	}
	var v rnsVectors
	json.Unmarshal(b, &v)
	return &v
}

func mustHex(s string) []byte { b, _ := hex.DecodeString(s); return b }

// ---------------------------------------------------------------------------
// The live stack, two nodes talking: announces and path requests, packet
// proofs, links (with identify, requests and teardown), Resources big enough
// to need more hashmap, LXMF every way it travels, stamps, interface access
// codes, and a lossy medium.

// pipeNodes joins two nodes with an in-order, in-memory medium that drops
// the given fraction of packets.
func pipeNodes(t *testing.T, a, b *rnsNode, loss float64) (*rnsIface, *rnsIface) {
	t.Helper()
	var ia, ib *rnsIface
	var mu sync.Mutex
	rng := mrand.New(mrand.NewSource(1))
	lose := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return rng.Float64() < loss
	}
	link := func(to *rnsNode, toIface **rnsIface) func([]byte) error {
		ch := make(chan []byte, 1024)
		go func() {
			for raw := range ch {
				to.inbound(raw, *toIface)
			}
		}()
		return func(raw []byte) error {
			if !lose() {
				ch <- bytes.Clone(raw)
			}
			return nil
		}
	}
	ia = &rnsIface{name: "pipe a"}
	ib = &rnsIface{name: "pipe b"}
	ia.write = link(b, &ib)
	ib.write = link(a, &ia)
	a.attach(ia)
	b.attach(ib)
	return ia, ib
}

type testPeer struct {
	node *rnsNode
	id   *rnsIdentity
	dest *rnsDest
	got  chan []byte
}

func newPeer(t *testing.T, name string) *testPeer {
	t.Helper()
	p := &testPeer{node: newNode(nil), id: newIdentity(), got: make(chan []byte, 16)}
	p.dest = &rnsDest{name: "tshare.test." + name, identity: p.id, proveAll: true, acceptLinks: true,
		onPacket: func(data []byte, _ *rnsPacket, _ *rnsIface) { p.got <- data }}
	p.node.register(p.dest)
	t.Cleanup(p.node.close)
	return p
}

func ctxT(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func TestRNSNodeAnnouncePathAndProof(t *testing.T) {
	t.Parallel()
	a, b := newPeer(t, "a"), newPeer(t, "b")
	pipeNodes(t, a.node, b.node, 0)

	// b never announced: a asks for a path and b answers it
	k, err := a.node.findPath(ctxT(t, 10*time.Second), b.dest.hash)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.identity.pub(), b.id.pub()) {
		t.Fatal("learned the wrong identity")
	}
	if h, _ := a.node.hops(b.dest.hash); h != 1 {
		t.Errorf("a neighbour is %d hops away", h)
	}

	rc, err := a.node.sendSingle(b.dest.hash, []byte("hello b"))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-b.got:
		if string(got) != "hello b" {
			t.Fatalf("b got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("b got nothing")
	}
	if !rc.wait(ctxT(t, 5*time.Second)) {
		t.Fatal("no proof of delivery")
	}

	// a packet too big for one packet is refused, not truncated
	if _, err := a.node.sendSingle(b.dest.hash, make([]byte, rnsEncryptedMDU+1)); err == nil {
		t.Error("an oversized packet was sent")
	}
}

func TestRNSNodeLinks(t *testing.T) {
	t.Parallel()
	a, b := newPeer(t, "a"), newPeer(t, "b")
	pipeNodes(t, a.node, b.node, 0)
	b.node.announce(b.dest, nil, false)

	var serverLink *rnsLink
	up := make(chan struct{}, 1)
	b.dest.onLink = func(l *rnsLink) {
		serverLink = l
		l.onPacket = func(data []byte, l *rnsLink) { b.got <- data }
		l.acceptRes = func(*resourceAdv) bool { return true }
		l.onRes = func(data, _ []byte, _ *rnsLink) { b.got <- data }
		up <- struct{}{}
	}
	big := make([]byte, 150_000) // more parts than one hashmap holds
	rand.Read(big)
	b.dest.handle("/echo", nil, func(path string, data any, id []byte, l *rnsLink) any { return data })
	b.dest.handle("/big", nil, func(string, any, []byte, *rnsLink) any { return big })
	b.dest.handle("/who", func(id *rnsIdentity) bool { return id != nil && bytes.Equal(id.hash, a.id.hash) },
		func(string, any, []byte, *rnsLink) any { return "you are a" })

	l, err := a.node.openLink(ctxT(t, 10*time.Second), b.dest.hash)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-up:
	case <-time.After(5 * time.Second):
		t.Fatal("the destination never saw the link come up")
	}
	if !bytes.Equal(l.id, serverLink.id) || l.mdu != rnsLinkMDU {
		t.Fatalf("link ids or MDU differ: %x %x %d", l.id, serverLink.id, l.mdu)
	}

	rc, _ := l.sendPacket([]byte("over the link"))
	if got := <-b.got; string(got) != "over the link" {
		t.Fatalf("got %q", got)
	}
	if !rc.wait(ctxT(t, 5*time.Second)) {
		t.Error("link packet not proven")
	}

	resp, err := l.request(ctxT(t, 10*time.Second), "/echo", []byte("ping"))
	if err != nil || !bytes.Equal(mpBytes(resp), []byte("ping")) {
		t.Fatalf("small request: %v %v", resp, err)
	}
	// a request bigger than a packet goes as a Resource, and so does its echo
	payload := bytes.Repeat([]byte("q"), 3000)
	resp, err = l.request(ctxT(t, 20*time.Second), "/echo", payload)
	if err != nil || !bytes.Equal(mpBytes(resp), payload) {
		t.Fatalf("big request: %v", err)
	}
	resp, err = l.request(ctxT(t, 30*time.Second), "/big", nil)
	if err != nil || !bytes.Equal(mpBytes(resp), big) {
		t.Fatalf("big response: %v (%d bytes)", err, len(mpBytes(resp)))
	}
	// unidentified: refused (no answer); identified: answered
	if _, err := l.request(ctxT(t, 2*time.Second), "/who", nil); err == nil {
		t.Error("an unidentified peer was answered")
	}
	l.identify(a.id)
	time.Sleep(100 * time.Millisecond)
	if resp, err := l.request(ctxT(t, 5*time.Second), "/who", nil); err != nil || resp != "you are a" {
		t.Errorf("identified request: %v %v", resp, err)
	}

	if err := l.sendResource(ctxT(t, 30*time.Second), big); err != nil {
		t.Fatal(err)
	}
	if got := <-b.got; !bytes.Equal(got, big) {
		t.Fatal("the resource arrived different")
	}

	l.teardown()
	select {
	case <-serverLink.down:
		if serverLink.reason != closeInitiator {
			t.Errorf("destination saw reason %d", serverLink.reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the destination didn't see the teardown")
	}
}

// The NomadNet page, as a NomadNet browser fetches it: a link, then a
// request — answered only for an address on --page-allow.
func TestRNSPage(t *testing.T) {
	t.Parallel()
	a, b := newPeer(t, "a"), newPeer(t, "b")
	pipeNodes(t, a.node, b.node, 0)
	s := &rnsSession{cfg: &rnsConfig{name: "Bob's `page`"}, id: b.id, node: b.node}
	if err := s.servePage([]string{hexAddr(a.id.hash)}); err != nil {
		t.Fatal(err)
	}
	l, err := a.node.openLink(ctxT(t, 10*time.Second), destHash("nomadnetwork.node", b.id))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.request(ctxT(t, 1500*time.Millisecond), "/page/index.mu", nil); err == nil {
		t.Error("a page with --page-allow answered someone unidentified")
	}
	l.identify(a.id)
	time.Sleep(100 * time.Millisecond)
	resp, err := l.request(ctxT(t, 5*time.Second), "/page/index.mu", nil)
	page := string(mpBytes(resp))
	if err != nil || !strings.HasPrefix(page, ">Bob's 'page'\n") || !strings.Contains(page, "Nothing is shared right now.") {
		t.Errorf("page: %v\n%s", err, page)
	}
}

func TestRNSNodeLossyResource(t *testing.T) {
	t.Parallel()
	a, b := newPeer(t, "a"), newPeer(t, "b")
	pipeNodes(t, a.node, b.node, 0.08)
	got := make(chan []byte, 1)
	b.dest.onLink = func(l *rnsLink) {
		l.acceptRes = func(*resourceAdv) bool { return true }
		l.onRes = func(data, _ []byte, _ *rnsLink) { got <- data }
	}
	data := make([]byte, 40_000) // more parts than one hashmap holds
	rand.Read(data)
	var l *rnsLink
	var err error
	for try := 0; try < 5; try++ { // the link request itself may be lost
		b.node.announce(b.dest, nil, false)
		if l, err = a.node.openLink(ctxT(t, 4*time.Second), b.dest.hash); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	go l.sendResource(ctxT(t, 60*time.Second), data)
	select {
	case d := <-got:
		if !bytes.Equal(d, data) {
			t.Fatal("corrupted")
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the resource never completed over a lossy medium")
	}
}

func TestRNSLXMF(t *testing.T) {
	t.Parallel()
	na, nb := newNode(nil), newNode(nil)
	defer na.close()
	defer nb.close()
	pipeNodes(t, na, nb, 0)
	ida, idb := newIdentity(), newIdentity()
	ra := newLXMF(na, ida, "Alice", 0, false, true)
	rb := newLXMF(nb, idb, "Bob", 8, true, true)
	type msg struct {
		m        *lxMessage
		verified bool
		method   string
	}
	inbox := make(chan msg, 8)
	rb.onMessage = func(m *lxMessage, v bool, method string) { inbox <- msg{m, v, method} }
	ra.announce()
	rb.announce()
	time.Sleep(200 * time.Millisecond)
	if na.nameOf(rb.dest.hash) != "Bob" || nb.nameOf(ra.dest.hash) != "Alice" {
		t.Fatalf("names: %q %q", na.nameOf(rb.dest.hash), nb.nameOf(ra.dest.hash))
	}

	cases := []struct {
		name, content, method string
		fields                mpMap
	}{
		{"short", "hi Bob", "opportunistic", nil},
		{"one link packet", string(bytes.Repeat([]byte("m"), 265)), "direct", nil},
		{"a resource", "with a file", "direct, as a resource", mpMap{{int64(lxmfFieldFileAttachments), []any{[]any{"notes.txt", bytes.Repeat([]byte("n"), 5000)}}}}},
	}
	for _, c := range cases {
		method, err := ra.send(ctxT(t, 30*time.Second), rb.dest.hash, "t", c.content, c.fields)
		if err != nil || method != c.method {
			t.Fatalf("%s: sent %q, %v (want %q)", c.name, method, err, c.method)
		}
		select {
		case m := <-inbox:
			if string(m.m.content) != c.content || !m.verified {
				t.Errorf("%s: got %q verified=%v", c.name, m.m.content, m.verified)
			}
			// Bob asked for a stamp of 8: Alice made one
			if !stampValid(stampWorkblock(m.m.id), m.m.stamp, 8) {
				t.Errorf("%s: no valid stamp", c.name)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: never arrived", c.name)
		}
	}

	// Bob enforces stamps: a message without one is dropped, and not proven
	packed, _ := lxmfPack(rb.dest.hash, ida, 1, nil, []byte("no stamp"), nil, 0)
	rc, _ := na.sendSingle(rb.dest.hash, packed[16:])
	select {
	case m := <-inbox:
		t.Errorf("an unstamped message was delivered: %q", m.m.content)
	case <-time.After(time.Second):
	}
	_ = rc
	// and the same message delivered twice shows once
	packed, _ = lxmfPack(ra.dest.hash, idb, 2, nil, []byte("once"), nil, 0)
	inboxA := make(chan string, 4)
	ra.onMessage = func(m *lxMessage, _ bool, _ string) { inboxA <- string(m.content) }
	nb.sendSingle(ra.dest.hash, packed[16:])
	nb.sendSingle(ra.dest.hash, packed[16:])
	<-inboxA
	select {
	case m := <-inboxA:
		t.Errorf("a duplicate was delivered: %q", m)
	case <-time.After(500 * time.Millisecond):
	}
}

// A short-lived node (send, put, alerts) proves nothing it doesn't keep.
func TestRNSOutboundOnlyNodeProvesNothing(t *testing.T) {
	t.Parallel()
	na, nb := newNode(nil), newNode(nil)
	defer na.close()
	defer nb.close()
	pipeNodes(t, na, nb, 0)
	ra := newLXMF(na, newIdentity(), "sender", 0, false, true)
	rb := newLXMF(nb, newIdentity(), "short-lived", 0, false, false)
	rb.announce()
	if _, err := ra.send(ctxT(t, 1500*time.Millisecond), rb.dest.hash, "", "anyone there?", nil); err == nil {
		t.Error("a node that keeps nothing confirmed delivery")
	}
}

func TestRNSUDPAndIFAC(t *testing.T) {
	t.Parallel()
	free := func() int {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	pa, pb := free(), free()
	spec := func(l, f int) (string, string) {
		return fmt.Sprintf("127.0.0.1:%d", l), fmt.Sprintf("127.0.0.1:%d", f)
	}
	// loopback answers in milliseconds: a second is long enough to call silence a no
	run := func(ifacA, ifacB *rnsIFAC, wait time.Duration) bool {
		a, b := newPeer(t, "a"), newPeer(t, "b")
		l, f := spec(pa, pb)
		if _, err := a.node.addUDP(l, f, ifacA); err != nil {
			t.Fatal(err)
		}
		l, f = spec(pb, pa)
		if _, err := b.node.addUDP(l, f, ifacB); err != nil {
			t.Fatal(err)
		}
		_, err := a.node.findPath(ctxT(t, wait), b.dest.hash)
		a.node.close()
		b.node.close()
		return err == nil
	}
	if !run(nil, nil, 5*time.Second) {
		t.Fatal("plain UDP didn't work")
	}
	if !run(newIFAC("net", "pw", 16), newIFAC("net", "pw", 16), 5*time.Second) {
		t.Fatal("UDP with matching access codes didn't work")
	}
	if run(newIFAC("net", "pw", 16), newIFAC("net", "other", 16), time.Second) {
		t.Fatal("different passphrases talked")
	}
	if run(nil, newIFAC("net", "pw", 16), time.Second) {
		t.Fatal("an interface with an access code accepted packets without one")
	}
}

func TestRNSAlerterRations(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	a := newAlerter("00", "share")
	a.send = func(r nodeReq) (string, error) {
		mu.Lock()
		sent = append(sent, r.Text)
		mu.Unlock()
		return "test", nil
	}
	a.add("tshare", "first")
	time.Sleep(100 * time.Millisecond)
	a.add("tshare", "second")
	a.add("tshare — invalid access attempt", "GET /x")
	mu.Lock()
	if len(sent) != 1 || sent[0] != "first" {
		t.Fatalf("the first alert should go at once, alone: %q", sent)
	}
	mu.Unlock()
	a.mu.Lock()
	a.timer.Stop()
	a.timer = nil
	a.mu.Unlock()
	a.flush()
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 2 || sent[1] != "second\ntshare — invalid access attempt: GET /x" {
		t.Fatalf("later alerts should be gathered into one: %q", sent)
	}
	a.sent = make([]time.Time, alertPerHour)
	for i := range a.sent {
		a.sent[i] = time.Now()
	}
	a.queue = []string{"over the cap"}
	a.flush()
	if len(sent) != 2 {
		t.Error("sent past the hourly cap")
	}
	a.timer.Stop()
}

// An offer stands, a stranger tries, the person who saw the code sends it:
// only that one is trusted, by name, from then on.
func TestRNSTrustSwap(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	na, nb, nc := newNode(nil), newNode(nil), newNode(nil)
	for _, n := range []*rnsNode{na, nb, nc} {
		t.Cleanup(n.close)
	}
	pipeNodes(t, na, nb, 0)
	pipeNodes(t, na, nc, 0)
	ida, idb, idc := newIdentity(), newIdentity(), newIdentity()
	sa := &rnsSession{cfg: &rnsConfig{name: "Alice", noNotify: true}, id: ida, node: na}
	sa.lx = newLXMF(na, ida, "Alice", 0, false, true)
	ctl := &rnsControl{s: sa, allowed: map[string]bool{}, last: map[string]time.Time{}}
	sa.lx.onMessage = func(m *lxMessage, v bool, method string) { sa.received(m, v, method, ctl) }
	rb, rc := newLXMF(nb, idb, "Bob", 0, false, true), newLXMF(nc, idc, "Mallory", 0, false, true)
	replies := make(chan string, 4)
	rb.onMessage = func(m *lxMessage, _ bool, _ string) { replies <- string(m.content) }
	sa.lx.announce()
	rb.announce()
	rc.announce()
	time.Sleep(200 * time.Millisecond)
	addrA, addrB, addrC := sa.lx.dest.hash, rb.dest.hash, rc.dest.hash
	send := func(r *lxmfRouter, text string) {
		t.Helper()
		if _, err := r.send(ctxT(t, 20*time.Second), addrA, "", text, nil); err != nil {
			t.Fatalf("send %q: %v", text, err)
		}
	}
	// a message is confirmed to its sender as it arrives, a moment before it
	// has been acted on: give a yes time to happen, and a no time not to
	trusted := func(addr []byte) (trustRec, bool) {
		r, ok := loadTrusted()[hexAddr(addr)]
		return r, ok
	}
	settle := func(cond func() bool) bool {
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if cond() {
				return true
			}
		}
		return false
	}
	isTrusted := func(addr []byte) bool { return settle(func() bool { _, ok := trusted(addr); return ok }) }
	notTrusted := func(addr []byte) bool {
		time.Sleep(300 * time.Millisecond)
		_, ok := trusted(addr)
		return !ok
	}

	sw, err := sa.openSwap("1x", "", false)
	if err != nil || len(sw.code) != 6 {
		t.Fatalf("openSwap: %v %q", err, sw.code)
	}
	send(rc, "hello, who is this?") // not a try at the code
	send(rc, "000000"[:5]+string('0'+(sw.code[5]-'0'+1)%10))
	if !notTrusted(addrC) || !sw.offer.open() {
		t.Fatal("a wrong code must not be trusted, and one try doesn't close the offer")
	}
	send(rb, sw.code[:3]+" "+sw.code[3:]) // as the card prints it
	if !isTrusted(addrB) {
		t.Fatal("Bob sent the code and should be trusted")
	}
	if rec, _ := trusted(addrB); rec.Name != "bob" || rec.Public == "" || rec.Control {
		t.Fatalf("Bob should be trusted by the name he announced, without control: %+v", rec)
	}
	if evs, open, why := sw.state(0); len(evs) != 1 || evs[0].Name != "bob" || open || why != "it has been used" {
		t.Errorf("the offer after its one use: %+v open=%v %q", evs, open, why)
	}
	select {
	case r := <-replies:
		if !strings.Contains(r, "Alice trusts this address now") {
			t.Errorf("reply %q", r)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Bob never heard he was trusted")
	}
	send(rc, sw.code) // too late, and never shown to Mallory anyway
	if !notTrusted(addrC) {
		t.Fatal("a used offer must not trust anyone else")
	}
	if r, ok := sa.trustedRec(addrB); !ok || r.Name != "bob" {
		t.Error("the listener should know Bob as trusted at once")
	}

	// six digits are not for guessing: five wrong codes close an offer
	sw, _ = sa.openSwap("5x,10m", "", false)
	for i := 0; i < 5; i++ {
		send(rc, "1111"+string('0'+byte(i))+string('0'+(sw.code[5]-'0'+1)%10))
	}
	if !settle(func() bool { _, open, _ := sw.state(0); return !open }) {
		t.Fatal("five wrong codes should close the offer")
	}
	if _, _, why := sw.state(0); why != "too many wrong codes" {
		t.Errorf("closed because %q", why)
	}
	send(rc, sw.code)
	if !notTrusted(addrC) {
		t.Fatal("a closed offer must not trust")
	}

	// names: who a flag or a command means
	if a, err := rnsWho("Bob"); err != nil || a != hexAddr(addrB) {
		t.Errorf("rnsWho(Bob) = %q, %v", a, err)
	}
	if a, err := rnsWho(hexAddr(addrC)); err != nil || a != hexAddr(addrC) {
		t.Errorf("an address is an address: %q %v", a, err)
	}
	if _, err := rnsWho("mallory"); err == nil {
		t.Error("an untrusted name should not resolve")
	}
	// a second Bob is bob-2; a name can't pass for an address
	if r, _ := trustAddress(addrC, nil, "bob", "", true); r.Name != "bob-2" || !r.Control {
		t.Errorf("second bob: %+v", r)
	}
	if r, _ := trustAddress(addrA, nil, hexAddr(addrB), "", false); r.Name != "peer-"+hexAddr(addrA)[:6] {
		t.Errorf("a name that is an address: %+v", r)
	}

	// the QR code's link: the address and the key it is the hash of
	uri := lxmaURI(idb)
	if a, pub, err := parseContact(uri); err != nil || hexAddr(a) != hexAddr(addrB) || len(pub) != 64 {
		t.Errorf("parseContact(%q) = %x %d %v", uri, a, len(pub), err)
	}
	if _, _, err := parseContact("lxma://" + hexAddr(addrB) + ":" + strings.TrimPrefix(lxmaURI(idc), "lxma://"+hexAddr(addrC)+":")); err == nil {
		t.Error("a key that isn't the address's should be refused")
	}
	if a, pub, err := parseContact("<" + hexAddr(addrB) + ">"); err != nil || pub != nil || hexAddr(a) != hexAddr(addrB) {
		t.Errorf("a bare address: %x %v %v", a, pub, err)
	}
	// a trusted key is known to a node that never heard it announce
	fresh := newNode(nil)
	defer fresh.close()
	pinTrusted(fresh)
	if k := fresh.recall(addrB); k == nil || hexAddr(destHash(lxmfDeliveryName, k.identity)) != hexAddr(addrB) {
		t.Error("pinTrusted should give a new node Bob's key")
	}
	if err := rnsUntrust("bob"); err != nil {
		t.Fatal(err)
	}
	if _, ok := trusted(addrB); ok {
		t.Error("untrust should forget Bob")
	}
	if rnsUntrust("bob") == nil {
		t.Error("untrusting nobody should say so")
	}
}
