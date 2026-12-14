"""Tests für den Alby-Widget.

NIP-44 wird gegen die offiziellen Testvektoren geprüft (tests/data/nip44.vectors.json,
aus github.com/paulmillr/nip44), BOLT11 gegen die Beispiele aus der Spezifikation.
Der Interop-Test spricht mit Albys eigener NWC-Implementierung (@getalby/sdk) über ein
echtes WebSocket-Relay; er braucht Node und `npm ci --prefix tests/nwc-interop`.
"""

import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "alby_widget", HERE.parent / "image-alby-widget" / "alby_widget.py"
)
lc = importlib.util.module_from_spec(SPEC)
sys.modules["alby_widget"] = lc
SPEC.loader.exec_module(lc)

VECTORS_SHA256 = "269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040"


def load_vectors() -> dict:
    raw = (HERE / "data" / "nip44.vectors.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == VECTORS_SHA256, "Testvektoren verändert"
    return json.loads(raw)["v2"]


V = load_vectors()


# --------------------------------------------------------------------------
# Hilfen: BOLT11-Rechnungen für Tests bauen (ohne gültige Signatur)
# --------------------------------------------------------------------------

def _to_words(data: bytes) -> list[int]:
    acc = bits = 0
    out = []
    for b in data:
        acc, bits = (acc << 8) | b, bits + 8
        while bits >= 5:
            bits -= 5
            out.append((acc >> bits) & 31)
    if bits:
        out.append((acc << (5 - bits)) & 31)
    return out


def make_invoice(amount_msat: int, payment_hash: bytes, description_hash: bytes, prefix: str = "bc") -> str:
    assert amount_msat % 100 == 0
    hrp = f"ln{prefix}{amount_msat // 100}n"
    ts = 1_765_000_000
    words = [(ts >> (5 * i)) & 31 for i in reversed(range(7))]
    for tag, data in ((1, payment_hash), (23, description_hash)):
        w = _to_words(data)
        words += [tag, len(w) // 32, len(w) % 32] + w
    words += [0] * 104
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    poly = lc._bech32_polymod(expanded + words + [0] * 6) ^ 1
    words += [(poly >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(lc.BECH32[w] for w in words)


META = json.dumps([["text/plain", "Zahlung an alice"], ["text/identifier", "alice@example.org"]])
PAYMENT_HASH = hashlib.sha256(b"preimage").digest()
KNOWN_INVOICE = make_invoice(1000, PAYMENT_HASH, hashlib.sha256(META.encode()).digest())


# --------------------------------------------------------------------------
# NIP-44
# --------------------------------------------------------------------------

class Nip44Test(unittest.TestCase):
    def test_conversation_keys(self):
        for t in V["valid"]["get_conversation_key"]:
            ck = lc.nip44_conversation_key(bytes.fromhex(t["sec1"]), bytes.fromhex(t["pub2"]))
            self.assertEqual(ck.hex(), t["conversation_key"])

    def test_invalid_conversation_keys(self):
        for t in V["invalid"]["get_conversation_key"]:
            with self.assertRaises(ValueError, msg=t["note"]):
                lc.nip44_conversation_key(bytes.fromhex(t["sec1"]), bytes.fromhex(t["pub2"]))

    def test_message_keys(self):
        ck = bytes.fromhex(V["valid"]["get_message_keys"]["conversation_key"])
        for t in V["valid"]["get_message_keys"]["keys"]:
            chacha_key, chacha_nonce, hmac_key = lc.nip44_message_keys(ck, bytes.fromhex(t["nonce"]))
            self.assertEqual((chacha_key.hex(), chacha_nonce.hex(), hmac_key.hex()),
                             (t["chacha_key"], t["chacha_nonce"], t["hmac_key"]))

    def test_padded_len(self):
        for n, expected in V["valid"]["calc_padded_len"]:
            self.assertEqual(lc.nip44_padded_len(n), expected, n)

    def test_encrypt_decrypt(self):
        for t in V["valid"]["encrypt_decrypt"]:
            sec1, sec2 = bytes.fromhex(t["sec1"]), bytes.fromhex(t["sec2"])
            ck = lc.nip44_conversation_key(sec1, lc.xonly_pubkey(sec2))
            self.assertEqual(ck.hex(), t["conversation_key"])
            # Beide Seiten kommen auf denselben Schlüssel.
            self.assertEqual(lc.nip44_conversation_key(sec2, lc.xonly_pubkey(sec1)), ck)
            payload = lc.nip44_encrypt(t["plaintext"], ck, bytes.fromhex(t["nonce"]))
            self.assertEqual(payload, t["payload"])
            self.assertEqual(lc.nip44_decrypt(payload, ck), t["plaintext"])

    def test_long_messages(self):
        for t in V["valid"]["encrypt_decrypt_long_msg"]:
            plaintext = t["pattern"] * t["repeat"]
            self.assertEqual(hashlib.sha256(plaintext.encode()).hexdigest(), t["plaintext_sha256"])
            ck = bytes.fromhex(t["conversation_key"])
            payload = lc.nip44_encrypt(plaintext, ck, bytes.fromhex(t["nonce"]))
            self.assertEqual(hashlib.sha256(payload.encode()).hexdigest(), t["payload_sha256"])
            self.assertEqual(lc.nip44_decrypt(payload, ck), plaintext)

    def test_invalid_lengths(self):
        ck = bytes(32)
        for n in V["invalid"]["encrypt_msg_lengths"]:
            if n == 0 or n > 65535:
                with self.assertRaises(ValueError):
                    lc.nip44_encrypt("a" * n, ck)

    def test_invalid_payloads(self):
        for t in V["invalid"]["decrypt"]:
            with self.assertRaises(ValueError, msg=t["note"]):
                lc.nip44_decrypt(t["payload"], bytes.fromhex(t["conversation_key"]))


class EventTest(unittest.TestCase):
    def test_sign_and_verify(self):
        secret = lc.new_secret()
        ev = lc.make_event(secret, 23194, "inhalt mit ümläut\nund \"zeichen\"", [["p", "ab" * 32]])
        self.assertEqual(ev["pubkey"], lc.xonly_pubkey(secret).hex())
        self.assertTrue(lc.verify_event(ev))
        for key, value in (("content", "anders"), ("kind", 1), ("tags", []), ("pubkey", "00" * 32)):
            self.assertFalse(lc.verify_event({**ev, key: value}), key)
        self.assertFalse(lc.verify_event({**ev, "sig": "00" * 64}))
        self.assertFalse(lc.verify_event({"id": "x"}))


# --------------------------------------------------------------------------
# BOLT11
# --------------------------------------------------------------------------

COFFEE = ("lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzq"
          "fqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8nhedh8w27kyk"
          "e0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh")
HASHED = ("lnbc20m1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqf"
          "qqqsyqcyq5rqwzqfqypqhp58yjmdan79s6qqdhdzgynm4zwqd5d7xmw5fk98klysy043l2ahrqs9qrsgq7ea976txfraylvgzuxs8kgcw23ez"
          "lrszfnh8r6qtfpr6cxga50aj6txm9rxrydzd06dfeawfk6swupvz4erwnyutnjq7x39ymw6j38gp7ynn44")
CAKE = ("One piece of chocolate cake, one icecream cone, one pickle, one slice of swiss cheese, one slice of salami, "
        "one lollypop, one piece of cherry pie, one sausage, one cupcake, and one slice of watermelon")


class Bolt11Test(unittest.TestCase):
    def test_spec_examples(self):
        inv = lc.bolt11_decode(COFFEE)
        self.assertEqual(inv["network"], "bc")
        self.assertEqual(inv["amount_msat"], 250_000_000)
        self.assertEqual(inv["timestamp"], 1496314658)
        self.assertEqual(inv["payment_hash"], "0001020304050607080900010203040506070809000102030405060708090102")
        self.assertEqual(inv["description"], "1 cup coffee")
        self.assertEqual(inv["expiry"], 60)

        inv = lc.bolt11_decode(HASHED)
        self.assertEqual(inv["amount_msat"], 2_000_000_000)
        self.assertEqual(inv["description_hash"], hashlib.sha256(CAKE.encode()).hexdigest())
        self.assertEqual(lc.bolt11_decode("lightning:" + HASHED.upper())["amount_msat"], 2_000_000_000)

    def test_invalid(self):
        bad = [
            HASHED[:-1] + ("q" if HASHED[-1] != "q" else "p"),   # Prüfsumme
            HASHED[:10] + HASHED[10:].upper(),                  # gemischte Schreibweise
            HASHED.replace("lnbc20m", "lnbc20x", 1),            # Multiplikator
            "lnbc2500000001p1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpusp5"
            "zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs9qrsgq0lzc236j96a95uv0m3umg28gclm5lqxtqqwk32uuk4k6673k6n5"
            "kfvx3d2h8s295fad45fdhmusm8sjudfhlf6dcsxmfvkeywmjdkxcp99202x",  # Bruchteil eines msat
            "pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfq",       # kein Trenner
            "lnbc1abc",                                           # zu kurz
        ]
        for s in bad:
            with self.assertRaises(ValueError, msg=s[:20]):
                lc.bolt11_decode(s)

    def test_test_helper_roundtrip(self):
        inv = lc.bolt11_decode(KNOWN_INVOICE)
        self.assertEqual(inv["amount_msat"], 1000)
        self.assertEqual(inv["payment_hash"], PAYMENT_HASH.hex())
        self.assertEqual(inv["description_hash"], hashlib.sha256(META.encode()).hexdigest())


# --------------------------------------------------------------------------
# NWC-Code, Adressen, WebSocket-Frames
# --------------------------------------------------------------------------

WALLET = lc.xonly_pubkey(bytes(31) + b"\x07").hex()
SECRET = (bytes(31) + b"\x09").hex()


class ParseTest(unittest.TestCase):
    def test_nwc_uri(self):
        uri = (f"nostr+walletconnect://{WALLET}?relay=wss%3A%2F%2Frelay.getalby.com%2Fv1&relay=wss://zwei.example"
               f"&secret={SECRET}&lud16=Alice%40getalby.com")
        conn = lc.parse_nwc_uri("  " + uri + "\n")
        self.assertEqual(conn.wallet_pubkey, WALLET)
        self.assertEqual(conn.relays, ["wss://relay.getalby.com/v1", "wss://zwei.example"])
        self.assertEqual(conn.secret, SECRET)
        self.assertEqual(conn.lud16, "alice@getalby.com")

    def test_nwc_uri_errors(self):
        good = f"nostr+walletconnect://{WALLET}?relay=wss://r.example&secret={SECRET}"
        for uri in (good.replace("nostr+walletconnect", "https"),
                    good.replace(WALLET, "abc"),
                    good.replace(WALLET, "ff" * 32),              # kein Punkt auf der Kurve
                    good.replace("relay=wss://r.example&", ""),
                    good.replace("relay=wss://", "relay=https://"),
                    good.replace(SECRET, ""),
                    good.replace(SECRET, "00" * 32)):
            with self.assertRaises(ValueError, msg=uri):
                lc.parse_nwc_uri(uri)

    def test_addresses(self):
        for a in ("alice@getalby.com", "zap@bitcoinlighthouse.de", "a.b-c_d+e@sub.example.org", "x@127.0.0.1:8080"):
            self.assertTrue(lc.valid_address(a), a)
        for a in ("", "alice", "@getalby.com", "alice@", "Alice@getalby.com", "a b@x.de", "a@x.de/pfad", "a@x.de?q"):
            self.assertFalse(lc.valid_address(a), a)
        self.assertEqual(lc.lnurlp_url("alice@getalby.com"), "https://getalby.com/.well-known/lnurlp/alice")


class HandshakeTest(unittest.TestCase):
    def test_websocket_sends_browser_user_agent(self):
        srv = socket.create_server(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        seen = {}

        def accept():
            conn, _ = srv.accept()
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(4096)
            seen["request"] = data.decode()
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            conn.close()

        t = threading.Thread(target=accept)
        t.start()
        with self.assertRaises(lc.WsError):
            lc.WebSocket(f"ws://127.0.0.1:{port}/v1", timeout=5)
        t.join(5)
        srv.close()
        self.assertIn(f"User-Agent: {lc.USER_AGENT}\r\n", seen["request"])
        self.assertNotIn("Alby-Widget", seen["request"])


class FrameTest(unittest.TestCase):
    """Frames direkt auf einem Socket-Paar: Ping, Fragmente, Maskierung, Close."""

    def setUp(self):
        self.a, self.b = socket.socketpair()
        self.ws = object.__new__(lc.WebSocket)
        self.ws.sock, self.ws.buf = self.a, b""

    def tearDown(self):
        self.a.close()
        self.b.close()

    @staticmethod
    def frame(opcode: int, payload: bytes, fin: bool = True, mask: bytes = b"") -> bytes:
        head = bytes([(0x80 if fin else 0) | opcode])
        n = len(payload)
        m = 0x80 if mask else 0
        if n < 126:
            head += bytes([m | n])
        elif n < 65536:
            head += bytes([m | 126]) + n.to_bytes(2, "big")
        else:
            head += bytes([m | 127]) + n.to_bytes(8, "big")
        return head + mask + (lc.WebSocket._mask(payload, mask) if mask else payload)

    def read_client_frame(self) -> tuple[int, bytes]:
        data = self.b.recv(65536)
        opcode, n = data[0] & 0x0F, data[1] & 0x7F
        self.assertTrue(data[1] & 0x80, "Client-Frames müssen maskiert sein")
        mask, payload = data[2:6], data[6:6 + n]
        return opcode, lc.WebSocket._mask(payload, mask)

    def test_ping_fragments_and_mask(self):
        text = "[\"EVENT\",\"x\",{\"ä\":1}]".encode()
        self.b.sendall(self.frame(0x9, b"ping!") + self.frame(0x1, text[:5], fin=False)
                       + self.frame(0x0, text[5:], mask=b"\x01\x02\x03\x04"))
        self.assertEqual(self.ws.recv_text(time.monotonic() + 2), text.decode())
        self.assertEqual(self.read_client_frame(), (0xA, b"ping!"))

    def test_long_frames(self):
        for n in (125, 126, 70000):
            payload = ("x" * n).encode()
            self.b.sendall(self.frame(0x1, payload))
            self.assertEqual(len(self.ws.recv_text(time.monotonic() + 2)), n)

    def test_send_text_is_masked(self):
        self.ws.send_text("hallo")
        self.assertEqual(self.read_client_frame(), (0x1, b"hallo"))

    def test_timeout_and_close(self):
        with self.assertRaises(TimeoutError):
            self.ws.recv_text(time.monotonic() + 0.2)
        self.b.sendall(self.frame(0x8, b"\x03\xe8"))
        with self.assertRaises(lc.WsError):
            self.ws.recv_text(time.monotonic() + 2)

    def test_too_large(self):
        self.b.sendall(bytes([0x81, 127]) + (lc.MAX_WS_MESSAGE + 1).to_bytes(8, "big"))
        with self.assertRaises(lc.WsError):
            self.ws.recv_text(time.monotonic() + 2)


# --------------------------------------------------------------------------
# Alby Hub (/api/info)
# --------------------------------------------------------------------------

INFO = {"version": "v1.24.10", "backendType": "LDK", "setupCompleted": True, "running": True,
        "startupState": "", "startupError": "", "nodeAlias": "Leuchtturm", "network": "bitcoin",
        "albyAccountConnected": True, "albyUserIdentifier": "u1",
        "autoUnlockPasswordSupported": True, "autoUnlockPasswordEnabled": False,
        "relays": [{"url": "wss://relay.getalby.com/v1", "online": True}]}


class HubTest(unittest.TestCase):
    def test_running(self):
        r = lc.hub_result(INFO)
        self.assertEqual((r.state, r.short, r.icon), (lc.OK, "läuft", "✅"))
        self.assertIn(("Backend", "LDK (eingebaut)"), r.details)

    def test_locked(self):
        r = lc.hub_result({**INFO, "running": False})
        self.assertEqual((r.state, r.short, r.icon), (lc.FAIL, "gesperrt", "🔒"))
        self.assertIn("automatische Entsperren", r.message)
        r = lc.hub_result({**INFO, "running": False, "autoUnlockPasswordEnabled": True})
        self.assertNotIn("automatische Entsperren", r.message)

    def test_starting_error_setup_relays(self):
        self.assertEqual(lc.hub_result({**INFO, "running": False, "startupState": "Launching Node"}).state, lc.WAIT)
        r = lc.hub_result({**INFO, "running": False, "startupError": "alby account is not authenticated"})
        self.assertEqual((r.state, r.short), (lc.FAIL, "Startfehler"))
        self.assertEqual(lc.hub_result({**INFO, "setupCompleted": False, "running": False}).short, "Setup")
        offline = [{"url": "wss://relay.getalby.com/v1", "online": False}]
        self.assertEqual(lc.hub_result({**INFO, "relays": offline}).state, lc.FAIL)
        two = offline + [{"url": "wss://zwei.example", "online": True}]
        self.assertEqual(lc.hub_result({**INFO, "relays": two}).state, lc.WARN)

    def test_check_hub(self):
        def down(url, **kw):
            raise lc.FetchError("Adresse nicht gefunden (DNS)")

        def broken(url, **kw):
            raise lc.FetchError("HTTP 500: Failed to get alby user identifier")

        self.assertEqual(lc.check_hub("http://albyhub_server_1:8080", fetch=down).short, "aus")
        self.assertEqual(lc.check_hub("http://albyhub_server_1:8080", fetch=broken).short, "Fehler")
        seen = []
        r = lc.check_hub("http://hub:8080/", fetch=lambda url, **kw: seen.append(url) or INFO)
        self.assertEqual((r.state, seen), (lc.OK, ["http://hub:8080/api/info"]))
        self.assertEqual(lc.check_hub("").state, lc.OFF)


# --------------------------------------------------------------------------
# LNURL (LUD-06, LUD-21) gegen einen kleinen HTTP-Server
# --------------------------------------------------------------------------

class LnurlServer:
    def __init__(self):
        self.mode = set()
        self.calls = []
        self.agents = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, data):
                body = json.dumps(data).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parts = urllib.parse.urlsplit(self.path)
                q = urllib.parse.parse_qs(parts.query)
                outer.calls.append(parts.path)
                outer.agents.append(self.headers.get("User-Agent", ""))
                base = f"http://127.0.0.1:{outer.port}"
                m = outer.mode
                if parts.path == "/.well-known/lnurlp/alice":
                    if "pay_error" in m:
                        return self._json(404, {"status": "ERROR", "reason": "Unbekannter Nutzer"})
                    return self._json(200, {"tag": "payRequest", "callback": base + "/cb/alice?x=1",
                                            "minSendable": 1000, "maxSendable": 10 ** 11, "metadata": META,
                                            "commentAllowed": 0})
                if parts.path == "/cb/alice":
                    amount = int(q["amount"][0])
                    if "cb_error" in m:
                        return self._json(200, {"status": "ERROR", "reason": "Wallet nicht erreichbar"})
                    meta = META + " " if "bad_hash" in m else META
                    amt = amount + 1000 if "bad_amount" in m else amount
                    pr = KNOWN_INVOICE if (amt, meta) == (1000, META) else make_invoice(
                        amt, PAYMENT_HASH, hashlib.sha256(meta.encode()).digest())
                    out = {"pr": pr, "routes": []}
                    if "no_verify" not in m:
                        out["verify"] = base + "/verify/" + PAYMENT_HASH.hex()
                    return self._json(200, out)
                if parts.path.startswith("/verify/"):
                    if "verify_error" in m:
                        return self._json(200, {"status": "ERROR", "reason": "Not found"})
                    return self._json(200, {"status": "OK", "settled": "settled" in m, "preimage": None,
                                            "pr": KNOWN_INVOICE})
                self._json(404, {"status": "ERROR", "reason": "nicht gefunden"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.address = f"alice@127.0.0.1:{self.port}"

    def check(self, lookup=None):
        return lc.check_lnurl(self.address, fetch=lc.fetch_json, lookup=lookup, https_only=False)

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class LnurlTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = LnurlServer()

    @classmethod
    def tearDownClass(cls):
        cls.srv.close()

    def setUp(self):
        self.srv.mode = set()
        self.srv.calls = []
        self.srv.agents = []

    def test_all_good_from_this_hub(self):
        seen = []
        lud06, lud21 = self.srv.check(lookup=lambda pr: (seen.append(pr), (True, ""))[1])
        self.assertEqual((lud06.state, lud06.short), (lc.OK, "OK"))
        self.assertIn(("Herkunft", "dieser Hub"), lud06.details)
        self.assertEqual((lud21.state, lud21.short), (lc.OK, "OK"))
        self.assertEqual(seen, [KNOWN_INVOICE])
        self.assertEqual(self.srv.calls, ["/.well-known/lnurlp/alice", "/cb/alice", "/verify/" + PAYMENT_HASH.hex()])

    def test_foreign_and_unknown_origin(self):
        lud06, _ = self.srv.check(lookup=lambda pr: (False, ""))
        self.assertEqual((lud06.state, lud06.short), (lc.WARN, "fremd"))
        lud06, _ = self.srv.check(lookup=None)
        self.assertEqual(lud06.state, lc.OK)
        self.assertIn("NWC ist nicht eingerichtet", lud06.message)

    def test_lud06_failures(self):
        for mode, short in (("pay_error", "Fehler"), ("cb_error", "Fehler"), ("bad_amount", "Betrag"),
                            ("bad_hash", "Hash")):
            self.srv.mode = {mode}
            lud06, lud21 = self.srv.check(lookup=lambda pr: (True, ""))
            self.assertEqual((lud06.state, lud06.short), (lc.FAIL, short), mode)
            self.assertEqual(lud21.state, lc.OFF, mode)
        self.srv.mode = {"pay_error"}
        self.assertIn("Unbekannter Nutzer", self.srv.check()[0].message)

    def test_lud21_failures(self):
        for mode, state, short in (("no_verify", lc.FAIL, "fehlt"), ("verify_error", lc.FAIL, "Fehler"),
                                   ("settled", lc.WARN, "seltsam")):
            self.srv.mode = {mode}
            lud06, lud21 = self.srv.check(lookup=lambda pr: (True, ""))
            self.assertEqual(lud06.state, lc.OK, mode)
            self.assertEqual((lud21.state, lud21.short), (state, short), mode)

    def test_no_address_and_unreachable(self):
        lud06, lud21 = lc.check_lnurl("")
        self.assertEqual((lud06.state, lud21.state), (lc.OFF, lc.OFF))
        free = socket.socket()
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
        free.close()
        lud06, _ = lc.check_lnurl(f"bob@127.0.0.1:{port}", https_only=False)
        self.assertEqual(lud06.state, lc.FAIL)
        self.assertIn("Verbindung abgelehnt", lud06.message)

    def test_no_identifying_user_agent(self):
        self.srv.check(lookup=lambda pr: (True, ""))
        self.assertEqual(len(self.srv.agents), 3)
        for agent in self.srv.agents:
            self.assertEqual(agent, lc.USER_AGENT)
            self.assertNotIn("alby", agent.lower())
            self.assertNotIn("python", agent.lower())

    def test_https_only(self):
        with self.assertRaises(lc.FetchError):
            lc.fetch_json(f"http://127.0.0.1:{self.srv.port}/.well-known/lnurlp/alice")
        handler = lc._Redirects(https_only=True)
        with self.assertRaises(lc.FetchError):
            handler.redirect_request(None, None, 302, "Found", {}, "http://evil.example/")


# --------------------------------------------------------------------------
# Überwachung, Widget, Oberfläche
# --------------------------------------------------------------------------

class FakeClock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


def make_monitor(store, clock=None, hub=None, nwc=None, lnurl=None):
    return lc.Monitor(
        store, "http://hub", {"hub": 30, "nwc": 300, "lnurl": 1800},
        hub_check=hub or (lambda url: lc.Result(lc.OK, "läuft", "ok")),
        nwc_check=nwc or (lambda client: lc.Result(lc.OK, "0,4 s", "ok")),
        lnurl_check=lnurl or (lambda address, lookup: (lc.Result(lc.OK, "OK", "ok"), lc.Result(lc.OK, "OK", "ok"))),
        clock=clock or FakeClock())


class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = lc.Store(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_widget_shape(self):
        m = make_monitor(self.store)
        w = m.widget()
        self.assertEqual(w["type"], "four-stats")
        self.assertEqual([i["title"] for i in w["items"]], ["Alby Hub", "NWC", "LUD-06", "LUD-21"])
        self.assertTrue(all(i["text"].startswith("⏳") for i in w["items"]))
        m.run_due()
        self.assertEqual([i["text"] for i in m.widget()["items"]], ["✅ läuft", "✅ 0,4 s", "✅ OK", "✅ OK"])
        self.assertEqual(w["refresh"], "30s")

    def test_schedule_events_and_recovery(self):
        clock = FakeClock()
        hub = [lc.Result(lc.FAIL, "gesperrt", "gesperrt", emoji="🔒")]
        calls = {"nwc": 0, "lnurl": 0}

        def nwc(client):
            calls["nwc"] += 1
            return lc.Result(lc.OK, f"{calls['nwc']},0 s", "ok")

        def lnurl(address, lookup):
            calls["lnurl"] += 1
            return lc.Result(lc.OK, "OK", "ok"), lc.Result(lc.OK, "OK", "ok")

        m = make_monitor(self.store, clock, hub=lambda url: hub[0], nwc=nwc, lnurl=lnurl)
        m.run_due()
        self.assertEqual(calls, {"nwc": 1, "lnurl": 1})
        self.assertEqual(m.widget()["items"][0]["text"], "🔒 gesperrt")
        clock.t += 31
        m.run_due()                      # nur der Hub ist fällig
        self.assertEqual(calls, {"nwc": 1, "lnurl": 1})
        hub[0] = lc.Result(lc.OK, "läuft", "Alby Hub ist entsperrt.")
        clock.t += 31
        m.run_due()                      # Hub wieder da: NWC und LNURL sofort nachziehen
        self.assertEqual(calls, {"nwc": 2, "lnurl": 2})
        texts = [e["text"] for e in m.events]
        self.assertIn("Alby Hub: Alby Hub ist entsperrt.", texts)
        # Antwortzeit allein ist kein Ereignis
        self.assertFalse(any(t.startswith("NWC") for t in texts))

    def test_retry_sooner_after_failure(self):
        clock = FakeClock()
        self.store.update(wallet_pubkey=WALLET, relays=["wss://r.example"])
        m = make_monitor(self.store, clock, nwc=lambda c: lc.Result(lc.FAIL, "Timeout", "x"),
                         lnurl=lambda a, lookup: (lc.Result(lc.FAIL, "Fehler", "x"), lc.Result(lc.OFF, "–", "x")))
        self.store.update(address="alice@getalby.com")
        m.run_due()
        self.assertEqual(m.due["nwc"], clock.t + 60)
        self.assertEqual(m.due["lnurl"], clock.t + 300)

    def test_crash_in_check_is_contained(self):
        def boom(url):
            raise RuntimeError("kaputt")

        m = make_monitor(self.store, hub=boom)
        m.run_due()
        self.assertEqual(m.results["hub"].state, lc.FAIL)
        self.assertEqual(m.results["nwc"].state, lc.OK)

    def test_store_permissions_and_rotation(self):
        path = pathlib.Path(self.tmp) / "config.json"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        first = self.store.client_pubkey()
        again = lc.Store(self.tmp)
        self.assertEqual(again.client_pubkey(), first)
        self.assertIsNone(again.connection())

    def test_unwritable_store(self):
        # Leerer, schreibgeschützter Ordner: Die App muss einen Schlüssel anlegen, kann ihn
        # nicht speichern, läuft aber mit dem Schlüssel im Speicher weiter.
        ro = os.path.join(self.tmp, "nur-lesen")
        os.mkdir(ro, 0o500)
        try:
            if os.access(ro, os.W_OK):
                self.skipTest("läuft als root, Rechte greifen nicht")
            store = lc.Store(ro)
            self.assertIn("nicht speichern", store.error)
            self.assertTrue(lc.HEX64.match(store.get("client_secret")))
            self.assertTrue(lc.HEX64.match(store.client_pubkey()))
        finally:
            os.chmod(ro, 0o700)


class WebTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = lc.Store(self.tmp)
        self.monitor = make_monitor(self.store)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), lc.make_handler(lc.App(self.store, self.monitor, 59000)))
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        shutil.rmtree(self.tmp)

    def get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=5) as r:
            return r.status, r.read().decode()

    def post(self, path, data, ctype="application/json", site=None):
        req = urllib.request.Request(self.base + path, data=json.dumps(data).encode(), method="POST",
                                     headers={"Content-Type": ctype, **({"Sec-Fetch-Site": site} if site else {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_page_and_widget(self):
        status, html = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn("Mit Alby Hub verbinden", html)
        status, body = self.get("/widgets/status")
        self.assertEqual(json.loads(body)["type"], "four-stats")
        st = json.loads(self.get("/api/status")[1])
        self.assertFalse(st["setup"]["connected"])
        self.assertEqual(st["setup"]["methods"], "get_info lookup_invoice")
        self.assertEqual(st["setup"]["hub_port"], 59000)
        self.assertTrue(lc.HEX64.match(st["setup"]["client_pubkey"]))

    def test_csrf(self):
        self.assertEqual(self.post("/api/check", {}, ctype="text/plain")[0], 403)
        self.assertEqual(self.post("/api/check", {}, site="cross-site")[0], 403)
        self.assertEqual(self.post("/api/check", {}, site="same-site")[0], 403)
        self.assertEqual(self.post("/api/check", {}, site="same-origin")[0], 202)

    def test_address(self):
        self.assertEqual(self.post("/api/address", {"address": "kein adresse"})[0], 400)
        self.assertEqual(self.post("/api/address", {"address": "lightning:Alice@GetAlby.com"})[0], 200)
        self.assertEqual(self.store.get("address"), "alice@getalby.com")
        self.assertEqual(self.post("/api/address", {"address": ""})[0], 200)
        self.assertEqual(self.store.get("address"), "")

    def test_connect_from_alby_hub(self):
        code, _ = self.post("/api/connect", {"wallet_pubkey": WALLET, "relays": ["wss://relay.getalby.com/v1"],
                                             "lud16": "alice@getalby.com"})
        self.assertEqual(code, 200)
        conn = self.store.connection()
        self.assertEqual((conn.wallet_pubkey, conn.relays), (WALLET, ["wss://relay.getalby.com/v1"]))
        self.assertEqual(self.store.get("address"), "alice@getalby.com")   # aus lud16 übernommen
        secret_before = self.store.get("client_secret")
        self.assertEqual(self.post("/api/disconnect", {})[0], 200)
        self.assertIsNone(self.store.connection())
        self.assertNotEqual(self.store.get("client_secret"), secret_before)  # alter Schlüssel wertlos
        self.assertEqual(self.store.get("address"), "alice@getalby.com")    # Adresse bleibt

    def test_connect_rejects_garbage(self):
        for data in ({"wallet_pubkey": "ab", "relays": ["wss://r.example"]},
                     {"wallet_pubkey": "ff" * 32, "relays": ["wss://r.example"]},
                     {"wallet_pubkey": WALLET, "relays": []},
                     {"wallet_pubkey": WALLET, "relays": ["javascript:alert(1)"]},
                     {"wallet_pubkey": WALLET, "relays": "wss://r.example"}):
            self.assertEqual(self.post("/api/connect", data)[0], 400, data)

    def test_connection_string(self):
        uri = f"nostr+walletconnect://{WALLET}?relay=wss://r.example&secret={SECRET}&lud16=bob@example.org"
        self.assertEqual(self.post("/api/connection-string", {"uri": uri})[0], 200)
        self.assertEqual(self.store.get("client_secret"), SECRET)
        self.assertEqual(self.store.get("address"), "bob@example.org")
        code, body = self.post("/api/connection-string", {"uri": "quatsch"})
        self.assertEqual(code, 400)
        self.assertIn("nostr+walletconnect", body["error"])
        st = json.loads(self.get("/api/status")[1])
        self.assertNotIn(SECRET, json.dumps(st))  # das Geheimnis geht nie an den Browser


# --------------------------------------------------------------------------
# Interop: Albys NWC-Wallet-Service über ein echtes WebSocket-Relay
# --------------------------------------------------------------------------

INTEROP_DIR = HERE / "nwc-interop"
HAVE_INTEROP = shutil.which("node") and (INTEROP_DIR / "node_modules" / "@getalby" / "sdk").exists()
# In der GitHub-Action gesetzt: Dort darf der Test nicht still übersprungen werden.
FORCE_INTEROP = os.environ.get("ALBY_WIDGET_INTEROP") == "1"


@unittest.skipUnless(HAVE_INTEROP or FORCE_INTEROP,
                     "Node oder tests/nwc-interop/node_modules fehlt (npm ci --prefix tests/nwc-interop)")
class InteropTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.secret = lc.new_secret()
        cls.proc = subprocess.Popen(
            ["node", str(INTEROP_DIR / "wallet-service.mjs"), lc.xonly_pubkey(cls.secret).hex(), KNOWN_INVOICE],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = cls.proc.stdout.readline()
        if not line:
            raise RuntimeError("Gegenstelle startet nicht: " + cls.proc.stderr.read())
        info = json.loads(line)
        cls.relay, cls.wallet = info["relay"], info["wallet_pubkey"]
        cls.conn = lc.NwcConnection(cls.wallet, [cls.relay], cls.secret.hex())

    @classmethod
    def tearDownClass(cls):
        cls.proc.stdin.close()
        try:
            cls.proc.wait(5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
        cls.proc.stdout.close()
        cls.proc.stderr.close()

    def test_get_info(self):
        result, meta = lc.NwcClient(self.conn, timeout=10).request("get_info")
        self.assertEqual(result["alias"], "Interop-Hub")
        self.assertEqual(meta["relay"], self.relay)
        r = lc.check_nwc(lc.NwcClient(self.conn, timeout=10))
        self.assertEqual(r.state, lc.OK, r.message)
        self.assertIn(("Rechte", "get_info, lookup_invoice"), r.details)

    def test_lookup_invoice(self):
        client = lc.NwcClient(self.conn, timeout=10)
        result, _ = client.request("lookup_invoice", {"invoice": KNOWN_INVOICE})
        self.assertEqual(result["state"], "pending")
        with self.assertRaises(lc.NwcError) as ctx:
            client.request("lookup_invoice", {"invoice": "lnbc1fremd"})
        self.assertEqual(ctx.exception.code, "NOT_FOUND")

    def test_full_check_with_lnurl(self):
        tmp = tempfile.mkdtemp()
        srv = LnurlServer()
        try:
            store = lc.Store(tmp)
            store.update(client_secret=self.secret.hex(), wallet_pubkey=self.wallet, relays=[self.relay],
                         address=srv.address)
            m = lc.Monitor(store, "", {"hub": 30, "nwc": 300, "lnurl": 1800}, nwc_timeout=10,
                           lnurl_check=lambda a, lookup: lc.check_lnurl(a, lookup=lookup, https_only=False))
            m.run_due()
            texts = {k: (r.state, r.short) for k, r in m.results.items()}
            self.assertEqual(texts["nwc"][0], lc.OK)
            self.assertEqual(texts["lud06"], (lc.OK, "OK"))
            self.assertIn(("Herkunft", "dieser Hub"), m.results["lud06"].details)
            self.assertEqual(texts["lud21"], (lc.OK, "OK"))
            self.assertEqual(texts["hub"][0], lc.OFF)
        finally:
            srv.close()
            shutil.rmtree(tmp)

    def test_unknown_wallet_times_out(self):
        other = lc.NwcConnection(lc.xonly_pubkey(lc.new_secret()).hex(), [self.relay], self.secret.hex())
        start = time.monotonic()
        r = lc.check_nwc(lc.NwcClient(other, timeout=2))
        self.assertEqual((r.state, r.short), (lc.FAIL, "Timeout"))
        self.assertLess(time.monotonic() - start, 6)

    def test_wrong_secret_is_ignored(self):
        # Der Wallet-Service kennt nur den eigenen Client. Fremde Anfragen bleiben unbeantwortet.
        stranger = lc.NwcConnection(self.wallet, [self.relay], lc.new_secret().hex())
        with self.assertRaises(lc.NwcUnreachable):
            lc.NwcClient(stranger, timeout=2).request("get_info")


if __name__ == "__main__":
    unittest.main()
