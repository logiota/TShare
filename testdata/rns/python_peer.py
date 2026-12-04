# Test tooling, never shipped: the Python reference implementation of
# Reticulum and LXMF as the other end of rns_interop_test.go. It runs in a
# throwaway config directory, on a loopback UDP port pair, with no shared
# instance and no transport, and prints one JSON object per line for the Go
# side to read.
#
#   python3 -I python_peer.py serve  <configdir> <listen-port> <send-port>
#   python3 -I python_peer.py client <configdir> <listen-port> <send-port> <go-dest> <go-lxmf>

import hashlib, json, os, sys, threading, time

import RNS
import LXMF

APP = "tshare_interop"
role, cfg, lport, fport = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])

def emit(**kw):
    print(json.dumps(kw), flush=True)

os.makedirs(cfg, exist_ok=True)
with open(os.path.join(cfg, "config"), "w") as f:
    f.write(f"""[reticulum]
  enable_transport = No
  share_instance = No
  panic_on_interface_error = Yes
[logging]
  loglevel = 2
[interfaces]
  [[Loopback UDP]]
    type = UDPInterface
    enabled = Yes
    listen_ip = 127.0.0.1
    listen_port = {lport}
    forward_ip = 127.0.0.1
    forward_port = {fport}
""")
RNS.Reticulum(configdir=cfg, loglevel=2)
identity = RNS.Identity()
pattern = lambda n: bytes(i & 0xff for i in range(n))
big = pattern(100_000)

# serving, it also insists on ratchets: a single-packet message must be
# encrypted to the key it announced, not to its long-term identity key
router = LXMF.LXMRouter(identity=identity, storagepath=os.path.join(cfg, "lxmf"), enforce_stamps=True, enforce_ratchets=(role == "serve"))
lxdest = router.register_delivery_identity(identity, display_name="python peer", stamp_cost=6)
def got_message(m):
    att = m.fields.get(LXMF.FIELD_FILE_ATTACHMENTS) if m.fields else None
    emit(event="lxmf", title=m.title_as_string(), content=m.content_as_string(), verified=m.signature_validated,
         stamp_valid=bool(getattr(m, "stamp_valid", False)), method=m.method,
         attachments=[[a[0], hashlib.sha256(a[1]).hexdigest()] for a in att] if att else [])
router.register_delivery_callback(got_message)

if role == "serve":
    dest = RNS.Destination(identity, RNS.Destination.IN, RNS.Destination.SINGLE, APP, "peer")
    dest.set_proof_strategy(RNS.Destination.PROVE_ALL)
    dest.set_packet_callback(lambda data, packet: emit(event="packet", data=data.hex()))
    def link_up(link):
        emit(event="link", link_id=link.link_id.hex())
        link.set_resource_strategy(RNS.Link.ACCEPT_ALL)
        link.set_resource_concluded_callback(lambda r: emit(event="resource", ok=r.status == RNS.Resource.COMPLETE,
            sha256=hashlib.sha256(r.data.read()).hexdigest() if r.status == RNS.Resource.COMPLETE else None))
        link.set_packet_callback(lambda data, packet: emit(event="link_packet", data=data.hex()))
        link.set_remote_identified_callback(lambda l, ident: emit(event="identified", identity=ident.hash.hex()))
        link.set_link_closed_callback(lambda l: emit(event="link_closed", reason=l.teardown_reason))
    dest.set_link_established_callback(link_up)
    dest.register_request_handler("/echo", lambda path, data, rid, lid, rident, at: data, allow=RNS.Destination.ALLOW_ALL)
    dest.register_request_handler("/big", lambda path, data, rid, lid, rident, at: big, allow=RNS.Destination.ALLOW_ALL)
    emit(event="ready", dest=dest.hash.hex(), lxmf=lxdest.hash.hex(), identity=identity.hash.hex())
    def announcer():
        while True:
            dest.announce()
            router.announce(lxdest.hash)
            time.sleep(2)
    threading.Thread(target=announcer, daemon=True).start()
    # messages the Go side asks for: one line on stdin each, "send <lxmf-addr> <method> <text>"
    for line in sys.stdin:
        parts = line.strip().split(" ", 3)
        if len(parts) == 4 and parts[0] == "send":
            to = bytes.fromhex(parts[1])
            t0 = time.time()
            while not RNS.Transport.has_path(to) and time.time()-t0 < 15:
                RNS.Transport.request_path(to); time.sleep(0.5)
            to_id = RNS.Identity.recall(to)
            out = RNS.Destination(to_id, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")
            method = {"opportunistic": LXMF.LXMessage.OPPORTUNISTIC, "direct": LXMF.LXMessage.DIRECT}[parts[2]]
            fields = {}
            text = parts[3]
            if text.startswith("FILE:"):
                fields = {LXMF.FIELD_FILE_ATTACHMENTS: [["from-python.bin", pattern(20_000)]]}
            m = LXMF.LXMessage(out, lxdest, text, "from python", fields=fields, desired_method=method)
            router.handle_outbound(m)
            t0 = time.time()
            while m.state not in (LXMF.LXMessage.DELIVERED, LXMF.LXMessage.FAILED) and time.time()-t0 < 60:
                time.sleep(0.1)
            emit(event="sent", state=m.state, method=m.method, representation=m.representation)

elif role == "client":
    go_dest, go_lxmf = bytes.fromhex(sys.argv[5]), bytes.fromhex(sys.argv[6])
    emit(event="ready", lxmf=lxdest.hash.hex())
    def wait_path(h):
        t0 = time.time()
        while not RNS.Transport.has_path(h):
            if time.time()-t0 > 20: emit(event="fail", why="no path to " + h.hex()); sys.exit(1)
            RNS.Transport.request_path(h); time.sleep(0.5)
    router.announce(lxdest.hash)
    wait_path(go_dest)
    out = RNS.Destination(RNS.Identity.recall(go_dest), RNS.Destination.OUT, RNS.Destination.SINGLE, APP, "peer")

    # a single packet, and its proof
    receipt = RNS.Packet(out, pattern(200)).send()
    t0 = time.time()
    while receipt.status == RNS.PacketReceipt.SENT and time.time()-t0 < 10: time.sleep(0.05)
    emit(event="packet_proof", delivered=receipt.status == RNS.PacketReceipt.DELIVERED)

    # a link: requests both sizes, a resource, identify, teardown
    established = threading.Event()
    link = RNS.Link(out, established_callback=lambda l: established.set())
    if not established.wait(15): emit(event="fail", why="link"); sys.exit(1)
    emit(event="link", link_id=link.link_id.hex())
    def request(path, data, timeout=30):
        done, box = threading.Event(), {}
        link.request(path, data, response_callback=lambda r: (box.update(r=r.response), done.set()),
                     failed_callback=lambda r: done.set(), timeout=timeout)
        done.wait(timeout+5)
        return box.get("r")
    r = request("/echo", b"small")
    emit(event="echo_small", ok=r == b"small")
    r = request("/echo", pattern(5000))
    emit(event="echo_big", ok=r == pattern(5000))
    r = request("/big", None)
    emit(event="big_response", ok=r is not None and hashlib.sha256(r).hexdigest() == hashlib.sha256(big).hexdigest(), size=len(r) if r else 0)
    done = threading.Event(); box = {}
    RNS.Resource(pattern(50_000), link, callback=lambda res: (box.update(ok=res.status == RNS.Resource.COMPLETE), done.set()), auto_compress=False)
    done.wait(60)
    emit(event="resource_sent", ok=box.get("ok", False))
    done = threading.Event(); box = {}
    RNS.Resource(b"compress me " * 4000, link, callback=lambda res: (box.update(ok=res.status == RNS.Resource.COMPLETE), done.set()), auto_compress=True)
    done.wait(60)
    emit(event="compressed_resource_sent", ok=box.get("ok", False))
    link.identify(identity)
    time.sleep(0.5)
    r = request("/whoami", None)
    emit(event="whoami", identity=r.hex() if isinstance(r, bytes) else None)
    link.teardown()
    time.sleep(0.5)

    # LXMF both ways of delivery, and one with a file
    wait_path(go_lxmf)
    to = RNS.Destination(RNS.Identity.recall(go_lxmf), RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")
    for method, text, fields in [(LXMF.LXMessage.OPPORTUNISTIC, "opportunistic hello", {}),
                                 (LXMF.LXMessage.DIRECT, "direct hello", {}),
                                 (LXMF.LXMessage.DIRECT, "direct with a file", {LXMF.FIELD_FILE_ATTACHMENTS: [["from-python.bin", pattern(20_000)]]})]:
        m = LXMF.LXMessage(to, lxdest, text, "from python", fields=fields, desired_method=method)
        router.handle_outbound(m)
        t0 = time.time()
        while m.state not in (LXMF.LXMessage.DELIVERED, LXMF.LXMessage.FAILED) and time.time()-t0 < 60:
            time.sleep(0.1)
        emit(event="lxmf_sent", text=text, state=m.state, delivered=m.state == LXMF.LXMessage.DELIVERED)
    emit(event="done")
    time.sleep(1)
