# Test tooling, never shipped: produces vectors.json from the Python reference
# implementation of Reticulum (RNS) and LXMF, which rns_test.go must reproduce
# byte for byte. Keys, IVs, times and random hashes are fixed, and whatever the
# reference would draw at random comes from a seeded stream instead, so the
# same reference gives the same file (`make vectors`).
#
#   python3 -I testdata/rns/gen_vectors.py > testdata/rns/vectors.json
#
# Runs Reticulum in a throwaway directory, which is also its HOME, with no
# interfaces: it sends nothing, reads no configuration of yours, and removes
# the directory when it's done.

import atexit, json, os, shutil, sys, tempfile, time, hashlib

cfg = tempfile.mkdtemp(prefix="tshare-rns-vectors-")
atexit.register(shutil.rmtree, cfg, True)
os.environ["HOME"] = cfg

import RNS
import RNS.vendor.umsgpack as umsgpack
from RNS.Cryptography import X25519PrivateKey, Ed25519PrivateKey
from RNS.Cryptography.Token import Token
import LXMF

def h(b): return b.hex() if b is not None else None
def seed(tag, n): return hashlib.sha256(tag.encode()).digest()[:n] if n <= 32 else (hashlib.sha256(tag.encode()).digest()+hashlib.sha256((tag+"2").encode()).digest())[:n]

with open(os.path.join(cfg, "config"), "w") as f:
    f.write("[reticulum]\n  enable_transport = No\n  share_instance = No\n  panic_on_interface_error = No\n[logging]\n  loglevel = 0\n[interfaces]\n")
RNS.Reticulum(configdir=cfg, loglevel=0)

# from here on, "random" is a fixed stream: ephemeral keys, IVs, stamp guesses
_drawn = [0]
def seeded_urandom(n):
    out = b""
    while len(out) < n:
        _drawn[0] += 1
        out += hashlib.sha256(b"tshare vectors %d" % _drawn[0]).digest()
    return out[:n]
os.urandom = seeded_urandom
X25519PrivateKey.generate = classmethod(lambda cls: cls.from_private_bytes(os.urandom(32)))

out = {}

# --- HKDF and Token
ikm, salt = seed("ikm", 32), seed("salt", 16)
out["hkdf"] = [
    {"ikm": h(ikm), "salt": h(salt), "length": 64, "out": h(RNS.Cryptography.hkdf(length=64, derive_from=ikm, salt=salt, context=None))},
    {"ikm": h(ikm), "salt": None, "length": 100, "out": h(RNS.Cryptography.hkdf(length=100, derive_from=ikm, salt=None, context=None))},
]

real_urandom = os.urandom
def fixed_urandom(value):
    def f(n): return value[:n]
    return f

def token_with_iv(key, iv, pt):
    os.urandom = fixed_urandom(iv)
    try: return Token(key).encrypt(pt)
    finally: os.urandom = real_urandom

out["token"] = []
for klen in (64, 32):
    key, iv, pt = seed("tokkey%d" % klen, klen), seed("iv", 16), b"tshare over Reticulum, sixteen+ bytes"
    out["token"].append({"key": h(key), "iv": h(iv), "plain": h(pt), "token": h(token_with_iv(key, iv, pt))})

# --- identities and destinations
prv_a, prv_b = seed("identity-a", 64), seed("identity-b", 64)
A, B = RNS.Identity.from_bytes(prv_a), RNS.Identity.from_bytes(prv_b)
out["identity"] = {
    "private": h(prv_a), "public": h(A.get_public_key()), "hash": h(A.hash),
    "lxmf_delivery": h(RNS.Destination.hash(A, "lxmf", "delivery")),
    "nomadnet_node": h(RNS.Destination.hash(A, "nomadnetwork", "node")),
    "path_request": h(RNS.Destination.hash(None, "rnstransport", "path", "request")),
    "name_hash": h(RNS.Identity.full_hash("lxmf.delivery".encode())[:10]),
    "sig": h(A.sign(b"sign me")),
}

# --- encryption to an identity, with a fixed ephemeral key and IV
eph = seed("ephemeral", 32)
def encrypt_fixed(identity, pt, ratchet=None):
    gen = X25519PrivateKey.generate
    X25519PrivateKey.generate = classmethod(lambda cls: X25519PrivateKey.from_private_bytes(eph))
    os.urandom = fixed_urandom(seed("iv2", 16))
    try: return identity.encrypt(pt, ratchet=ratchet)
    finally:
        X25519PrivateKey.generate = gen
        os.urandom = real_urandom
pt = b"a secret for identity A"
ratchet_prv = seed("ratchet", 32)
ratchet_pub = X25519PrivateKey.from_private_bytes(ratchet_prv).public_key().public_bytes()
out["encrypt"] = {
    "ephemeral": h(eph), "iv": h(seed("iv2", 16)), "plain": h(pt),
    "ciphertext": h(encrypt_fixed(A, pt)),
    "ratchet_public": h(ratchet_pub), "ratchet_ciphertext": h(encrypt_fixed(A, pt, ratchet_pub)),
    "random_ciphertext": h(A.encrypt(pt)),  # decrypts with A's key; Go checks only that
}

# --- announces, with fixed random hash and time
dmod = sys.modules["RNS.Destination"]
def fixed_announce(identity, app_data, *aspects):
    d = RNS.Destination(identity, RNS.Destination.IN, RNS.Destination.SINGLE, *aspects)
    grh, tt = RNS.Identity.get_random_hash, dmod.time.time
    RNS.Identity.get_random_hash = staticmethod(lambda: seed("random", 16))
    dmod.time.time = lambda: 1767225600.25
    try:
        p = d.announce(app_data=app_data, send=False)
        p.pack()
        return p.raw
    finally:
        RNS.Identity.get_random_hash = staticmethod(grh) if not isinstance(grh, staticmethod) else grh
        dmod.time.time = tt
lx_app = umsgpack.packb([b"tshare test", None])
out["announce"] = [
    {"private": h(prv_a), "name": "lxmf.delivery", "app_data": h(lx_app), "raw": h(fixed_announce(A, lx_app, "lxmf", "delivery"))},
    {"private": h(prv_b), "name": "tshare.test", "app_data": None, "raw": h(fixed_announce(B, None, "tshare", "test"))},
]

# --- a data packet and its hash; the same packet via a transport node
dB = RNS.Destination(B, RNS.Destination.OUT, RNS.Destination.SINGLE, "tshare", "test")
pkt = RNS.Packet(dB, b"\x00" * 10, create_receipt=False)
pkt.pack()
out["packet"] = {"raw": h(pkt.raw), "hash": h(pkt.get_hash()), "truncated": h(pkt.getTruncatedHash())}

# --- links: request, link id, proof and derived key, with fixed keys
link_x, link_ed = seed("link-x", 32), seed("link-ed", 32)
x = X25519PrivateKey.from_private_bytes(link_x)
ed = Ed25519PrivateKey.from_private_bytes(link_ed)
signalling = RNS.Link.signalling_bytes(500, RNS.Link.MODE_AES256_CBC)
lr_data = x.public_key().public_bytes() + ed.public_key().public_bytes() + signalling
lr = RNS.Packet(dB, lr_data, packet_type=RNS.Packet.LINKREQUEST, create_receipt=False)
lr.pack()
link_id = RNS.Link.link_id_from_lr_packet(lr)
resp_x = X25519PrivateKey.from_private_bytes(seed("link-resp-x", 32))
signed = link_id + resp_x.public_key().public_bytes() + B.get_public_key()[32:] + signalling
proof_data = B.sign(signed) + resp_x.public_key().public_bytes() + signalling
shared = resp_x.exchange(x.public_key())
derived = RNS.Cryptography.hkdf(length=64, derive_from=shared, salt=link_id, context=None)
out["link"] = {
    "initiator_x": h(link_x), "initiator_ed": h(link_ed), "responder_x": h(seed("link-resp-x", 32)),
    "destination_private": h(prv_b), "signalling": h(signalling),
    "signalling_aes128_8000": h(RNS.Link.signalling_bytes(8000, RNS.Link.MODE_AES128_CBC)),
    "request_raw": h(lr.raw), "link_id": h(link_id), "proof_data": h(proof_data), "derived_key": h(derived),
    "rtt_packed": h(umsgpack.packb(0.25)),
}

# --- interface access codes
class Iface: pass
ifac_origin = RNS.Identity.full_hash(b"testnet") + RNS.Identity.full_hash(b"secret phrase")
ifac_key = RNS.Cryptography.hkdf(length=64, derive_from=RNS.Identity.full_hash(ifac_origin), salt=RNS.Reticulum.IFAC_SALT, context=None)
ifac_id = RNS.Identity.from_bytes(ifac_key)
raw = pkt.raw
ifac_size = 16
ifac = ifac_id.sign(raw)[-ifac_size:]
mask = RNS.Cryptography.hkdf(length=len(raw)+ifac_size, derive_from=ifac, salt=ifac_key, context=None)
new_raw = bytes([raw[0] | 0x80, raw[1]]) + ifac + raw[2:]
masked = b""
for i, byte in enumerate(new_raw):
    if i == 0: masked += bytes([byte ^ mask[i] | 0x80])
    elif i == 1 or i > ifac_size+1: masked += bytes([byte ^ mask[i]])
    else: masked += bytes([byte])
out["ifac"] = {"network_name": "testnet", "passphrase": "secret phrase", "size": ifac_size, "key": h(ifac_key), "raw": h(raw), "wrapped": h(masked)}

# --- LXMF
dest_a = RNS.Destination(A, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")
src_b = RNS.Destination(B, RNS.Destination.IN, RNS.Destination.SINGLE, "lxmf", "delivery")
m = LXMF.LXMessage(dest_a, src_b, "Hello from the reference", "A title", desired_method=LXMF.LXMessage.DIRECT)
m.timestamp = 1767225600.5
m.pack()
out["lxmf"] = {"source_private": h(prv_b), "dest": h(dest_a.hash), "timestamp": 1767225600.5,
               "title": "A title", "content": "Hello from the reference", "packed": h(m.packed), "id": h(m.hash)}
# a message with fields and a stamp, for unpacking and stamp checks
m2 = LXMF.LXMessage(dest_a, src_b, "with a stamp", "", fields={LXMF.FIELD_FILE_ATTACHMENTS: [["a.txt", b"attached bytes"]]}, desired_method=LXMF.LXMessage.DIRECT, stamp_cost=6)
m2.defer_stamp = False
m2.timestamp = 1767225601.5
m2.pack()
assert m2.stamp is not None
out["lxmf_stamped"] = {"packed": h(m2.packed), "id": h(m2.hash), "cost": 6}
wb = LXMF.LXStamper.stamp_workblock(m.hash)
fixed_stamp = seed("stamp", 32)
out["stamp"] = {"id": h(m.hash), "workblock_sha256": h(hashlib.sha256(wb).digest()), "workblock_len": len(wb),
                "stamp": h(fixed_stamp), "value": LXMF.LXStamper.stamp_value(wb, fixed_stamp)}

# --- MsgPack
values = [None, True, False, 0, 127, 128, 255, 256, 65535, 65536, 2**32, -1, -32, -33, -128, -129, -40000, 1.5, -0.25,
          "", "short", "x"*40, "é", b"", b"\x00\x01", b"y"*300, [], [1, [2, 3]], {"t": 1, "m": b"ab"}, {5: [["n", b"d"]]}, list(range(20))]
out["msgpack"] = [h(umsgpack.packb(v)) for v in values]

# --- a Resource advertisement
class R: pass
r = R()
r.size, r.total_size, r.parts = 1000, 990, [None]*3
r.hash, r.random_hash, r.original_hash = seed("res-hash", 32), seed("res-rand", 4), seed("res-hash", 32)
r.hashmap = seed("hashmap", 12)
r.compressed, r.encrypted, r.split, r.has_metadata = False, True, False, False
r.segment_index, r.total_segments, r.request_id, r.is_response = 1, 1, seed("req", 16), True
adv = RNS.ResourceAdvertisement(r)
out["resource_adv"] = {"packed": h(adv.pack()), "flags": adv.f}

# --- HDLC
from RNS.Interfaces.TCPInterface import HDLC
frame_in = bytes([1, 0x7e, 2, 0x7d, 3, 0x7d, 0x5e])
out["hdlc"] = {"in": h(frame_in), "framed": h(bytes([HDLC.FLAG]) + HDLC.escape(frame_in) + bytes([HDLC.FLAG]))}

print(json.dumps(out, indent=1))
