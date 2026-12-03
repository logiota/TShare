//go:build unix && !norns

package main

// Reticulum's formats against vectors from the Python reference
// (testdata/rns/gen_vectors.py), byte for byte, and fuzzing for every parser
// that reads what strangers send.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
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
