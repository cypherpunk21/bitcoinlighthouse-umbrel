"""Tests für den Quanten-Check.

Die Adressen stammen aus der bekannten Test-Wallet „abandon … about“ (BIP84/86/44),
die Blockchain spielt ein kleiner Electrum-Server im Test nach.
"""

import hashlib
import importlib.util
import json
import pathlib
import socketserver
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

SPEC = importlib.util.spec_from_file_location(
    "quanten_check", pathlib.Path(__file__).resolve().parent.parent / "image-quanten-check" / "quanten_check.py"
)
qc = importlib.util.module_from_spec(SPEC)
sys.modules["quanten_check"] = qc
SPEC.loader.exec_module(qc)

from embit import bip32, bip39, script  # noqa: E402
from embit.descriptor import Descriptor  # noqa: E402
from embit.networks import NETWORKS  # noqa: E402
from embit.transaction import Transaction, TransactionInput, TransactionOutput  # noqa: E402

ROOT = bip32.HDKey.from_seed(bip39.mnemonic_to_seed("abandon " * 11 + "about"))
ZPUB = ROOT.derive("m/84h/0h/0h").to_public().to_base58(version=NETWORKS["main"]["zpub"])
XPUB84 = ROOT.derive("m/84h/0h/0h").to_public().to_base58()
XPUB86 = ROOT.derive("m/86h/0h/0h").to_public().to_base58()
XPUB44 = ROOT.derive("m/44h/0h/0h").to_public().to_base58()
XPRV = ROOT.derive("m/84h/0h/0h").to_base58()


def addr(desc: str, branch: int, index: int) -> str:
    return Descriptor.from_string(desc).derive(index, branch_index=branch).address(NETWORKS["main"])


FOREIGN = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"  # fremde Adresse


class FakeChain:
    """Hält Transaktionen und beantwortet Electrum-Anfragen daraus."""

    def __init__(self):
        self.txs: list[Transaction] = []
        self.counter = 0

    def pay(self, outputs: list[tuple[str, int]], spend: list[tuple[str, int]] = ()) -> str:
        self.counter += 1
        vin = [TransactionInput(bytes.fromhex(t), v) for t, v in spend]
        if not vin:  # Geld „von außen“
            vin = [TransactionInput(hashlib.sha256(str(self.counter).encode()).digest(), 0)]
        vout = [TransactionOutput(value, script.address_to_scriptpubkey(a)) for a, value in outputs]
        tx = Transaction(vin=vin, vout=vout)
        self.txs.append(tx)
        return tx.txid().hex()

    def _outputs(self):
        for tx in self.txs:
            txid = tx.txid().hex()
            for n, out in enumerate(tx.vout):
                yield txid, n, out

    def _spent(self):
        return {(i.txid.hex(), i.vout) for tx in self.txs for i in tx.vin}

    def handle(self, method: str, params: list):
        if method == "server.version":
            return ["FakeElectrum 1.0", "1.4"]
        if method == "blockchain.transaction.get":
            for tx in self.txs:
                if tx.txid().hex() == params[0]:
                    return tx.serialize().hex()
            raise KeyError("unbekannte Transaktion")
        sh = params[0]
        mine = {(t, n) for t, n, o in self._outputs() if qc.scripthash(o.script_pubkey.data) == sh}
        if method == "blockchain.scripthash.get_history":
            hist = []
            for tx in self.txs:
                txid = tx.txid().hex()
                if any((txid, n) in mine for n in range(len(tx.vout))) or \
                        any((i.txid.hex(), i.vout) in mine for i in tx.vin):
                    hist.append({"tx_hash": txid, "height": 100})
            return hist
        if method == "blockchain.scripthash.listunspent":
            spent = self._spent()
            return [{"tx_hash": t, "tx_pos": n, "height": 100, "value": o.value}
                    for t, n, o in self._outputs() if (t, n) in mine and (t, n) not in spent]
        raise KeyError(method)


class FakeElectrumServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, chain: FakeChain):
        self.chain = chain
        self.calls = 0

        class H(socketserver.StreamRequestHandler):
            def handle(h):
                for line in h.rfile:
                    req = json.loads(line)
                    self.calls += 1
                    try:
                        resp = {"id": req["id"], "result": chain.handle(req["method"], req["params"])}
                    except KeyError as exc:
                        resp = {"id": req["id"], "error": {"message": str(exc)}}
                    h.wfile.write(json.dumps(resp).encode() + b"\n")

        super().__init__(("127.0.0.1", 0), H)


def start_server(chain: FakeChain) -> FakeElectrumServer:
    srv = FakeElectrumServer(chain)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def build_chain() -> FakeChain:
    c = FakeChain()
    w84 = f"wpkh({ZPUB}/<0;1>/*)"
    # 0/0 bekommt 100k, gibt 30k aus und bekommt 60k Wechselgeld auf dieselbe Adresse zurück.
    t1 = c.pay([(addr(w84, 0, 0), 100_000), (addr(w84, 0, 1), 50_000)])
    c.pay([(FOREIGN, 39_000), (addr(w84, 0, 0), 60_000)], spend=[(t1, 0)])
    # Wechselgeld-Adresse 1/0 bekommt etwas und bleibt unberührt.
    c.pay([(addr(w84, 1, 0), 10_000)])
    # Weit hinter der Lücke von 20: wird nur mit größerer Lücke gefunden.
    c.pay([(addr(w84, 0, 45), 7_000)])
    # Taproot-Wallet: 0/0 bekommt 20k.
    c.pay([(addr(f"tr({XPUB86}/<0;1>/*)", 0, 0), 20_000)])
    # Legacy 0/3 aus demselben Schlüssel wie bc1q 0/3: empfangen und komplett ausgegeben.
    t5 = c.pay([(addr(f"pkh({XPUB84}/<0;1>/*)", 0, 3), 5_000)])
    c.pay([(FOREIGN, 4_000)], spend=[(t5, 0)])
    c.pay([(addr(w84, 0, 3), 8_000)])
    return c


class ParseTests(unittest.TestCase):
    def test_known_test_vectors(self):
        self.assertEqual(addr(f"wpkh({ZPUB}/<0;1>/*)", 0, 0), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
        self.assertEqual(addr(f"tr({XPUB86}/<0;1>/*)", 0, 0),
                         "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")
        self.assertEqual(addr(f"pkh({XPUB44}/<0;1>/*)", 0, 0), "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA")

    def test_bare_keys(self):
        z = qc.parse_line(ZPUB)
        self.assertEqual(len(z.descriptors), 1)
        self.assertFalse(z.guessed_types)
        x = qc.parse_line(f"  '{XPUB84}'  ")
        self.assertEqual(len(x.descriptors), 4)
        self.assertTrue(x.guessed_types)
        self.assertNotIn(XPUB84, x.label)

    def test_descriptor_from_sparrow_with_checksum_and_single_branch(self):
        s = qc.parse_line(f"wpkh([73c5da0a/84'/0'/0']{XPUB84}/0/*)#abcd1234")
        self.assertEqual(s.descriptors[0].num_branches, 2)
        self.assertNotIn(XPUB84, s.label)
        self.assertIn("73c5da0a", s.label)

    def test_rejects_private_and_testnet_and_garbage(self):
        for bad in (XPRV, "tpubD6NzVbkrYhZ4X" + "a" * 94, "hallo welt", "abandon abandon about",
                    "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"):
            with self.assertRaises(qc.InputError, msg=bad):
                qc.parse_line(bad)
        with self.assertRaises(qc.InputError):
            qc.parse_line(f"wpkh({XPRV}/0/*)")

    def test_parse_input_collects_errors_per_line(self):
        sources, errors = qc.parse_input(f"# Kommentar\n{ZPUB}\n\nquatsch\n{FOREIGN}\n")
        self.assertEqual(len(sources), 2)
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].startswith("Zeile 4"))


class CheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = start_server(build_chain())
        cls.finder = qc.ServerFinder([("127.0.0.1", cls.srv.server_address[1], False)])

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def rows(self, result, i=0):
        return {r["address"]: r for r in result["sources"][i]["rows"]}

    def test_zpub_classification(self):
        w84 = f"wpkh({ZPUB}/<0;1>/*)"
        res = qc.run_check(ZPUB, self.finder)
        rows = self.rows(res)
        self.assertEqual(rows[addr(w84, 0, 0)]["status"], "offen")
        self.assertEqual(rows[addr(w84, 0, 0)]["balance_sat"], 60_000)
        self.assertEqual(rows[addr(w84, 0, 1)]["status"], "verborgen")
        self.assertEqual(rows[addr(w84, 1, 0)]["status"], "verborgen")
        self.assertEqual(rows[addr(w84, 0, 3)]["status"], "verborgen")  # zpub allein kennt pkh nicht
        self.assertNotIn(addr(w84, 0, 45), rows)  # hinter der Lücke
        self.assertEqual(res["totals"], {"offen": 60_000, "taproot": 0, "verborgen": 68_000})
        self.assertEqual(list(rows)[0], addr(w84, 0, 0))  # Rote zuerst

    def test_bigger_gap_finds_far_address(self):
        res = qc.run_check(ZPUB, self.finder, gap=30)
        self.assertIn(addr(f"wpkh({ZPUB}/<0;1>/*)", 0, 45), self.rows(res))

    def test_bare_xpub_scans_all_types_and_spots_shared_key(self):
        res = qc.run_check(XPUB84, self.finder)
        rows = self.rows(res)
        shared = rows[addr(f"wpkh({ZPUB}/<0;1>/*)", 0, 3)]
        self.assertEqual(shared["status"], "offen")
        self.assertIn("anderen Adresse", shared["reason"])
        self.assertEqual(res["sources"][0]["empty_used"], 1)  # das leere Legacy 0/3
        self.assertIn("Legacy", res["sources"][0]["note"])

    def test_taproot_is_orange(self):
        res = qc.run_check(f"tr([73c5da0a/86h/0h/0h]{XPUB86}/<0;1>/*)", self.finder)
        (row,) = res["sources"][0]["rows"]
        self.assertEqual(row["status"], "taproot")
        self.assertEqual(res["totals"]["taproot"], 20_000)

    def test_single_addresses_and_errors_together(self):
        w84 = f"wpkh({ZPUB}/<0;1>/*)"
        res = qc.run_check(f"{addr(w84, 0, 0)}\n{FOREIGN}\nkaputt\n{addr(w84, 0, 9)}", self.finder)
        self.assertEqual(res["sources"][0]["rows"][0]["status"], "offen")
        self.assertEqual(res["sources"][1]["rows"][0]["status"], "verborgen")  # nur empfangen
        self.assertEqual(res["sources"][2]["note"], "Diese Adresse wurde noch nie benutzt.")
        self.assertTrue(any("Zeile 3" in w for w in res["warnings"]))

    def test_unknown_wallet_says_nothing_found(self):
        other = bip32.HDKey.from_seed(b"\x01" * 32).derive("m/84h/0h/0h").to_public().to_base58(
            version=NETWORKS["main"]["zpub"])
        res = qc.run_check(other, self.finder)
        self.assertIn("Keine Transaktionen", res["sources"][0]["note"])

    def test_empty_input(self):
        with self.assertRaises(qc.InputError):
            qc.run_check("  \n# nur Kommentar\n", self.finder)


class ForeignAddressTest(unittest.TestCase):
    def test_foreign_address_holds_received_coins(self):
        srv = start_server(build_chain())
        try:
            finder = qc.ServerFinder([("127.0.0.1", srv.server_address[1], False)])
            (row,) = qc.run_check(FOREIGN, finder)["sources"][0]["rows"]
            self.assertEqual(row["status"], "verborgen")
            self.assertEqual(row["balance_sat"], 43_000)
        finally:
            srv.shutdown()
            srv.server_close()


class FinderTests(unittest.TestCase):
    def test_falls_back_to_next_candidate_and_remembers_it(self):
        srv = start_server(FakeChain())
        try:
            good = ("127.0.0.1", srv.server_address[1], False)
            finder = qc.ServerFinder([("127.0.0.1", 1, False), good])
            with finder.open() as el:
                self.assertEqual(el.server_version[0], "FakeElectrum 1.0")
            self.assertEqual(finder.found, good)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_no_server_gives_helpful_message(self):
        finder = qc.ServerFinder([("127.0.0.1", 1, False)])
        with self.assertRaises(qc.ElectrumError) as ctx:
            finder.open()
        self.assertIn("Electrs", str(ctx.exception))

    def test_env_override(self):
        self.assertEqual(qc.server_candidates({"ELECTRUM_HOST": "fulcrum", "ELECTRUM_PORT": "50002",
                                               "ELECTRUM_SSL": "true"}), [("fulcrum", 50002, True)])
        self.assertEqual(qc.server_candidates({}), qc.DEFAULT_CANDIDATES)


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.esrv = start_server(build_chain())
        app = qc.App(qc.ServerFinder([("127.0.0.1", cls.esrv.server_address[1], False)]))
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), qc.make_handler(app))
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.esrv.shutdown()
        cls.esrv.server_close()

    def post(self, payload, headers=None):
        headers = headers or {"Content-Type": "application/json"}
        req = urllib.request.Request(self.base + "/api/check", data=json.dumps(payload).encode(), headers=headers)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_page_and_status(self):
        with urllib.request.urlopen(self.base + "/") as r:
            self.assertIn("Quanten-Check", r.read().decode())
            self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
        with urllib.request.urlopen(self.base + "/api/status") as r:
            j = json.loads(r.read())
        self.assertTrue(j["ok"])
        self.assertEqual(j["version"], qc.VERSION)

    def test_check_roundtrip_and_no_key_in_response(self):
        code, j = self.post({"input": ZPUB, "gap": 20})
        self.assertEqual(code, 200)
        self.assertEqual(j["totals"]["offen"], 60_000)
        self.assertNotIn(ZPUB, json.dumps(j))

    def test_bad_input_is_400(self):
        code, j = self.post({"input": XPRV})
        self.assertEqual(code, 400)
        self.assertIn("privater Schlüssel", j["error"])


class RobustnessTests(HttpTests):
    def test_foreign_site_and_wrong_content_type_are_refused(self):
        code, _ = self.post({"input": ZPUB}, {"Content-Type": "text/plain"})
        self.assertEqual(code, 403)
        code, _ = self.post({"input": ZPUB}, {"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"})
        self.assertEqual(code, 403)
        code, _ = self.post({"input": ZPUB}, {"Content-Type": "application/json; charset=utf-8",
                                              "Sec-Fetch-Site": "same-origin"})
        self.assertEqual(code, 200)

    def test_non_object_json_is_400(self):
        code, _ = self.post(["kein", "objekt"])
        self.assertEqual(code, 400)


class UnexpectedServerAnswerTest(unittest.TestCase):
    def test_garbage_from_electrum_gives_clean_500(self):
        chain = build_chain()
        chain.handle_orig = chain.handle

        def broken(method, params):
            if method == "blockchain.transaction.get":
                return "das ist keine Transaktion"
            return chain.handle_orig(method, params)

        chain.handle = broken
        srv = start_server(chain)
        try:
            app = qc.App(qc.ServerFinder([("127.0.0.1", srv.server_address[1], False)]))
            code, data = app.check(json.dumps({"input": ZPUB}).encode())
            self.assertEqual(code, 500)
            self.assertIn("unerwartet", data["error"])
            self.assertNotIn(ZPUB, data["error"])
            self.assertFalse(app.busy.locked())  # nächste Prüfung möglich
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
