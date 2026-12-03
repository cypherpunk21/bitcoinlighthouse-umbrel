#!/usr/bin/env python3
"""
Quanten-Check für umbrelOS

Prüft, ob Bitcoin auf Adressen liegt, deren öffentlicher Schlüssel schon in der
Blockchain steht. Ein künftiger Quantencomputer könnte aus einem bekannten
öffentlichen Schlüssel den privaten berechnen. Gefährdet sind deshalb:

  * Taproot-Adressen (bc1p…): Der Schlüssel steht direkt im Output.
  * Adressen, von denen schon einmal ausgegeben wurde und auf denen noch
    Guthaben liegt: Beim Ausgeben landet der Schlüssel in der Blockchain.

Man fügt einen xpub/ypub/zpub, einen Wallet-Descriptor oder einzelne Adressen
ein. Die App leitet die Adressen selbst ab und fragt nur den Electrum-Server
auf demselben Umbrel (electrs oder Fulcrum). Nichts geht ins Internet,
nichts wird gespeichert, und die Eingaben landen in keinem Log.

Python-Standardbibliothek plus embit (Ableitung von Adressen aus xpubs).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from embit import script as btc_script
from embit.descriptor import Descriptor
from embit.networks import NETWORKS
from embit.transaction import Transaction

VERSION = "0.1.1"
NET = NETWORKS["main"]

GAP_DEFAULT = 20
GAP_MAX = 200
MAX_ADDRESSES = 6000      # Obergrenze abgeleiteter Adressen pro Prüfung
MAX_TRANSACTIONS = 8000   # Obergrenze geladener Transaktionen pro Prüfung
MAX_INPUT_BYTES = 64 * 1024

# Wo der Electrum-Server auf einem Umbrel zu finden ist, in dieser Reihenfolge.
# 10.21.0.1 ist der Host selbst, dort veröffentlichen electrs (50001) und
# Fulcrum (50002) ihre Ports.
DEFAULT_CANDIDATES = [
    ("electrs_electrs_1", 50001, False),
    ("10.21.22.4", 50001, False),
    ("fulcrum_fulcrum_1", 50002, False),
    ("10.21.0.1", 50001, False),
    ("10.21.0.1", 50002, False),
]


# --------------------------------------------------------------------------
# Electrum-Protokoll
# --------------------------------------------------------------------------

class ElectrumError(Exception):
    pass


class Electrum:
    """Minimaler Electrum-Client: JSON-RPC über TCP, Anfragen im Paket."""

    def __init__(self, host: str, port: int, use_ssl: bool = False, timeout: float = 30):
        self.host, self.port = host, port
        sock = socket.create_connection((host, port), timeout=timeout)
        if use_ssl:
            # Eigener Server im Heimnetz, meist mit selbstsigniertem Zertifikat.
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        self.sock = sock
        self.reader = sock.makefile("rb")
        self.next_id = 0
        self.server_version = self.call("server.version", "quanten-check " + VERSION, "1.4")

    def close(self) -> None:
        try:
            self.reader.close()
            self.sock.close()
        except OSError:
            pass

    def __enter__(self) -> "Electrum":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def batch(self, calls: list[tuple[str, list]], chunk: int = 100) -> list:
        results: list = []
        for start in range(0, len(calls), chunk):
            part = calls[start:start + chunk]
            index_of: dict[int, int] = {}
            payload = bytearray()
            for i, (method, params) in enumerate(part):
                self.next_id += 1
                index_of[self.next_id] = i
                payload += json.dumps({"jsonrpc": "2.0", "id": self.next_id,
                                       "method": method, "params": params}).encode() + b"\n"
            self.sock.sendall(payload)
            out: list = [None] * len(part)
            pending = set(index_of)
            while pending:
                line = self.reader.readline()
                if not line:
                    raise ElectrumError("Der Electrum-Server hat die Verbindung beendet.")
                msg = json.loads(line)
                for m in (msg if isinstance(msg, list) else [msg]):
                    mid = m.get("id")
                    if mid not in pending:
                        continue  # Benachrichtigung oder fremde Antwort
                    if m.get("error"):
                        method = part[index_of[mid]][0]
                        raise ElectrumError(f"{method}: {m['error']}")
                    out[index_of[mid]] = m.get("result")
                    pending.discard(mid)
            results.extend(out)
        return results

    def call(self, method: str, *params):
        return self.batch([(method, list(params))])[0]


def server_candidates(env: dict[str, str] | None = None) -> list[tuple[str, int, bool]]:
    env = os.environ if env is None else env
    host = env.get("ELECTRUM_HOST", "").strip()
    if host:
        port = int(env.get("ELECTRUM_PORT", "50001"))
        use_ssl = env.get("ELECTRUM_SSL", "").lower() in ("1", "true", "yes", "ja")
        return [(host, port, use_ssl)]
    return list(DEFAULT_CANDIDATES)


class ServerFinder:
    """Merkt sich den zuletzt erreichbaren Electrum-Server für eine Minute."""

    def __init__(self, candidates, connect=Electrum, ttl: float = 60, clock=time.time):
        self.candidates = candidates
        self.connect = connect
        self.ttl = ttl
        self.clock = clock
        self.found: tuple[str, int, bool] | None = None
        self.found_at = 0.0
        self.lock = threading.Lock()

    def open(self) -> Electrum:
        with self.lock:
            order = list(self.candidates)
            if self.found and self.clock() - self.found_at < self.ttl:
                order.remove(self.found)
                order.insert(0, self.found)
            errors = []
            for host, port, use_ssl in order:
                try:
                    client = self.connect(host, port, use_ssl)
                except (OSError, ElectrumError, ValueError) as exc:
                    errors.append(f"{host}:{port} ({exc.__class__.__name__})")
                    continue
                self.found, self.found_at = (host, port, use_ssl), self.clock()
                return client
            raise ElectrumError(
                "Kein Electrum-Server erreichbar. Bitte in umbrelOS die App „Electrs“ oder "
                "„Fulcrum“ installieren und warten, bis sie fertig synchronisiert ist. "
                "Versucht: " + ", ".join(errors)
            )


# --------------------------------------------------------------------------
# Eingaben verstehen
# --------------------------------------------------------------------------

KEY_RE = re.compile(r"\b([xyzXYZtuvUV]pub[1-9A-HJ-NP-Za-km-z]{100,115})\b")
DESCRIPTOR_START = ("wpkh(", "sh(", "pkh(", "tr(", "wsh(")

TYPE_LABELS = {
    "p2pkh": "Legacy (1…)",
    "p2sh": "Nested SegWit / P2SH (3…)",
    "p2wpkh": "Native SegWit (bc1q…)",
    "p2wsh": "SegWit-Multisig (bc1q…, lang)",
    "p2tr": "Taproot (bc1p…)",
}

# Bei einem nackten xpub weiß man nicht, für welchen Adresstyp er gedacht ist.
# Dann werden alle Typen abgesucht und nur die mit Aktivität angezeigt.
BARE_KEY_TYPES = {
    "zpub": ["wpkh({k}/<0;1>/*)"],
    "ypub": ["sh(wpkh({k}/<0;1>/*))"],
    "xpub": ["wpkh({k}/<0;1>/*)", "tr({k}/<0;1>/*)", "pkh({k}/<0;1>/*)", "sh(wpkh({k}/<0;1>/*))"],
}


class InputError(ValueError):
    pass


def mask_key(key: str) -> str:
    return f"{key[:8]}…{key[-4:]}"


def mask_keys(text: str) -> str:
    return KEY_RE.sub(lambda m: mask_key(m.group(1)), text)


@dataclass
class Source:
    label: str                       # für die Anzeige, Schlüssel gekürzt
    descriptors: list = field(default_factory=list)
    address: str | None = None
    guessed_types: bool = False      # nackter xpub: alle Typen durchsucht


def parse_line(line: str) -> Source:
    text = line.strip().strip("\"'").strip()
    text = re.sub(r"\s+", "", text)
    if not text:
        raise InputError("leer")
    low = text.lower()

    if low.startswith(DESCRIPTOR_START):
        text = text.split("#", 1)[0]  # Prüfsumme weglassen
        if "<" not in text and "/0/*" in text:
            text = text.replace("/0/*", "/<0;1>/*")  # Wechselgeld-Adressen mitnehmen
        try:
            desc = Descriptor.from_string(text)
        except Exception as exc:
            raise InputError(f"Descriptor nicht lesbar ({exc})") from None
        if any(getattr(k, "is_private", False) for k in desc.keys):
            raise InputError("Das ist ein privater Schlüssel. Bitte nur den öffentlichen (xpub) einfügen.")
        return Source(label=mask_keys(text), descriptors=[desc])

    if KEY_RE.fullmatch(text):
        prefix = text[:4]
        if prefix in ("tpub", "upub", "vpub", "Upub", "Vpub"):
            raise InputError("Testnet-Schlüssel werden nicht unterstützt.")
        if prefix in ("Ypub", "Zpub"):
            raise InputError(
                "Das ist ein Multisig-Schlüssel. Bitte den kompletten Wallet-Descriptor einfügen "
                "(z. B. aus Sparrow: Einstellungen → Export)."
            )
        try:
            descs = [Descriptor.from_string(t.format(k=text)) for t in BARE_KEY_TYPES[prefix]]
        except Exception:
            raise InputError("Schlüssel nicht lesbar (Tippfehler oder unvollständig kopiert?)") from None
        return Source(label=mask_key(text), descriptors=descs, guessed_types=prefix == "xpub")

    if low.startswith(("xprv", "yprv", "zprv", "tprv")):
        raise InputError("Das ist ein privater Schlüssel. Bitte nur den öffentlichen (xpub) einfügen.")

    try:
        spk = btc_script.address_to_scriptpubkey(text)
    except Exception:
        raise InputError("Weder xpub, Descriptor noch Bitcoin-Adresse") from None
    if spk.script_type() is None:
        raise InputError("Unbekannter Adresstyp")
    if text.lower().startswith(("tb1", "bcrt1")) or text[0] in "mn2":
        raise InputError("Testnet-Adressen werden nicht unterstützt.")
    return Source(label=text, address=text)


def parse_input(text: str) -> tuple[list[Source], list[str]]:
    sources, errors = [], []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.strip().startswith("#"):
            continue
        try:
            sources.append(parse_line(line))
        except InputError as exc:
            errors.append(f"Zeile {number}: {exc}")
    return sources, errors


# --------------------------------------------------------------------------
# Prüfen
# --------------------------------------------------------------------------

def scripthash(spk: bytes) -> str:
    return hashlib.sha256(spk).digest()[::-1].hex()


@dataclass
class Addr:
    address: str
    spk: bytes
    kind: str                     # p2wpkh, p2tr, …
    path: str = ""                # z. B. 0/5
    pubkey: bytes | None = None   # nur bei Einzelschlüssel-Adressen
    history: list = field(default_factory=list)
    utxos: list = field(default_factory=list)
    spent_before: bool = False

    @property
    def balance(self) -> int:
        return sum(u["value"] for u in self.utxos)


class Limit(Exception):
    pass


class Scanner:
    def __init__(self, client: Electrum, gap: int = GAP_DEFAULT):
        self.el = client
        self.gap = max(1, min(GAP_MAX, int(gap)))
        self.derived = 0
        self.tx_cache: dict[str, Transaction] = {}
        self.warnings: list[str] = []

    # -- Adressen finden -------------------------------------------------

    def _derive(self, desc, branch: int, index: int) -> Addr:
        self.derived += 1
        if self.derived > MAX_ADDRESSES:
            raise Limit()
        d = desc.derive(index, branch_index=branch) if desc.is_wildcard else desc
        spk = d.script_pubkey()
        key = getattr(d, "key", None)
        pubkey = key.get_public_key().sec() if key is not None and not desc.taproot else None
        path = f"{branch}/{index}" if desc.is_wildcard else ""
        return Addr(address=d.address(NET), spk=spk.data, kind=spk.script_type(), path=path, pubkey=pubkey)

    def _with_history(self, addrs: list[Addr]) -> list[Addr]:
        hist = self.el.batch([("blockchain.scripthash.get_history", [scripthash(a.spk)]) for a in addrs])
        for a, h in zip(addrs, hist):
            a.history = h or []
        return addrs

    def used_addresses(self, desc) -> list[Addr]:
        if not desc.is_wildcard:
            return [a for a in self._with_history([self._derive(desc, 0, 0)]) if a.history]
        used: list[Addr] = []
        for branch in range(desc.num_branches):
            index, unused = 0, 0
            while unused < self.gap:
                chunk = [self._derive(desc, branch, i) for i in range(index, index + self.gap)]
                for a in self._with_history(chunk):
                    if a.history:
                        used.append(a)
                        unused = 0
                    else:
                        unused += 1
                index += self.gap
        return used

    # -- Details zu benutzten Adressen ------------------------------------

    def _load_transactions(self, txids: list[str]) -> None:
        missing = [t for t in dict.fromkeys(txids) if t not in self.tx_cache]
        if len(self.tx_cache) + len(missing) > MAX_TRANSACTIONS:
            raise Limit()
        raws = self.el.batch([("blockchain.transaction.get", [t]) for t in missing], chunk=50)
        for txid, raw in zip(missing, raws):
            self.tx_cache[txid] = Transaction.parse(bytes.fromhex(raw))

    def fill_details(self, addrs: list[Addr]) -> None:
        if not addrs:
            return
        unspent = self.el.batch([("blockchain.scripthash.listunspent", [scripthash(a.spk)]) for a in addrs])
        for a, u in zip(addrs, unspent):
            a.utxos = u or []
        self._load_transactions([h["tx_hash"] for a in addrs for h in a.history])
        for a in addrs:
            # Alle Outputs, die je an diese Adresse gingen. Fehlt einer davon in
            # der Liste der unverbrauchten, wurde von der Adresse ausgegeben.
            received = set()
            for h in a.history:
                tx = self.tx_cache[h["tx_hash"]]
                for vout, out in enumerate(tx.vout):
                    if out.script_pubkey.data == a.spk:
                        received.add((h["tx_hash"], vout))
            still_there = {(u["tx_hash"], u["tx_pos"]) for u in a.utxos}
            a.spent_before = bool(received - still_there)


def classify(a: Addr, exposed_keys: set[bytes]) -> tuple[str, str]:
    """Liefert (Status, Begründung). Status: offen, taproot, verborgen, leer."""
    if a.balance == 0:
        return "leer", "Kein Guthaben mehr, also nichts zu holen."
    if a.kind == "p2tr":
        return "taproot", "Bei Taproot steht der öffentliche Schlüssel immer in der Blockchain."
    if a.spent_before:
        return "offen", "Von dieser Adresse wurde schon ausgegeben. Dabei wurde ihr Schlüssel öffentlich."
    if a.pubkey is not None and a.pubkey in exposed_keys:
        return "offen", "Derselbe Schlüssel wurde bei einer anderen Adresse (anderer Typ) schon offengelegt."
    return "verborgen", "Nur der Hash ist bekannt, der Schlüssel noch nicht."


def run_check(text: str, finder: ServerFinder, gap: int = GAP_DEFAULT) -> dict:
    if len(text.encode()) > MAX_INPUT_BYTES:
        raise InputError("Eingabe zu lang.")
    sources, errors = parse_input(text)
    if not sources:
        raise InputError("; ".join(errors) if errors else "Bitte einen xpub, Descriptor oder eine Adresse einfügen.")

    with finder.open() as el:
        scanner = Scanner(el, gap)
        per_source: list[tuple[Source, list[Addr]]] = []
        limited = False
        try:
            for src in sources:
                if src.address:
                    spk = btc_script.address_to_scriptpubkey(src.address)
                    a = Addr(address=src.address, spk=spk.data, kind=spk.script_type())
                    addrs = scanner._with_history([a])
                else:
                    addrs = []
                    for desc in src.descriptors:
                        addrs += scanner.used_addresses(desc)
                scanner.fill_details([a for a in addrs if a.history])
                per_source.append((src, addrs))
        except Limit:
            limited = True
        server = f"{el.server_version[0] if isinstance(el.server_version, list) else el.server_version}"

    exposed = {a.pubkey for _, addrs in per_source for a in addrs if a.spent_before and a.pubkey}
    totals = {"verborgen": 0, "taproot": 0, "offen": 0}
    out_sources = []
    for src, addrs in per_source:
        rows, empty_used, kinds = [], 0, set()
        for a in addrs:
            status, reason = classify(a, exposed)
            if a.history:
                kinds.add(a.kind)
            if status == "leer":
                empty_used += 1
                continue
            totals[status] += a.balance
            rows.append({
                "address": a.address, "path": a.path, "type": TYPE_LABELS.get(a.kind, a.kind),
                "balance_sat": a.balance, "utxos": len(a.utxos), "status": status, "reason": reason,
            })
        order = {"offen": 0, "taproot": 1, "verborgen": 2}
        rows.sort(key=lambda r: (order[r["status"]], -r["balance_sat"]))
        note = ""
        if src.address and not addrs[0].history:
            note = "Diese Adresse wurde noch nie benutzt."
        elif not src.address and not any(a.history for a in addrs):
            note = "Keine Transaktionen gefunden. Stimmt der Schlüssel, und ist der Electrum-Server fertig synchronisiert?"
        elif src.guessed_types:
            note = "Gefundene Adresstypen: " + ", ".join(TYPE_LABELS[k] for k in sorted(kinds))
        out_sources.append({"label": src.label, "rows": rows, "empty_used": empty_used, "note": note})

    warnings = list(errors)
    if limited:
        warnings.append("Die Prüfung wurde nach sehr vielen Adressen abgebrochen. Das Ergebnis ist unvollständig.")
    return {
        "server": server,
        "totals": totals,
        "sources": out_sources,
        "warnings": warnings,
        "checked_at": time.strftime("%d.%m.%Y %H:%M"),
    }


# --------------------------------------------------------------------------
# Weboberfläche
# --------------------------------------------------------------------------

PAGE = r"""<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Quanten-Check</title>
<style>
:root{--bg:#f4f7f9;--card:#fff;--ink:#14212b;--muted:#5b6b78;--line:#dde5ea;--blue:#0f3d57;
--green:#1f9d63;--orange:#e08a1e;--red:#d0453a}
@media (prefers-color-scheme:dark){:root{--bg:#0d1820;--card:#15242f;--ink:#e6eef3;--muted:#93a6b4;--line:#243845}}
*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--ink)}
main{max-width:880px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:1.6rem;margin:.2em 0}.card h2{margin-top:0}h2{font-size:1.15rem;margin:1.6em 0 .5em}
.lead{color:var(--muted);margin-top:0}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;margin:14px 0}
textarea{width:100%;min-height:120px;font:14px/1.4 ui-monospace,Menlo,monospace;padding:10px;border-radius:10px;
border:1px solid var(--line);background:var(--bg);color:var(--ink);resize:vertical}
button{background:var(--blue);color:#fff;border:0;border-radius:10px;padding:11px 20px;font-size:1rem;cursor:pointer}
button:disabled{opacity:.6;cursor:wait}
.row{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-top:12px}
.small{font-size:.88rem;color:var(--muted)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}
.tile{border-radius:12px;padding:14px;border:1px solid var(--line);background:var(--card)}
.tile b{display:block;font-size:1.35rem}
.dot{display:inline-block;width:11px;height:11px;border-radius:50%;margin-right:6px;vertical-align:middle}
.verborgen .dot,.dot.verborgen{background:var(--green)}.taproot .dot,.dot.taproot{background:var(--orange)}.offen .dot,.dot.offen{background:var(--red)}
table{width:100%;border-collapse:collapse;font-size:.92rem}
td,th{text-align:left;padding:8px 6px;border-top:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;border-top:0}
.addr{font-family:ui-monospace,Menlo,monospace;font-size:.82rem;word-break:break-all}
.num{text-align:right;white-space:nowrap}
.warn{border-left:4px solid var(--orange)}.err{border-left:4px solid var(--red)}
details summary{cursor:pointer;font-weight:600}
code{font-family:ui-monospace,Menlo,monospace;font-size:.9em}
</style></head><body><main>
<h1>Quanten-Check</h1>
<p class="lead">Zeigt, ob deine Bitcoin auf Adressen liegen, deren öffentlicher Schlüssel schon in der Blockchain steht.
Geprüft wird nur gegen deinen eigenen Electrum-Server auf diesem Umbrel.</p>

<div class="card">
<label for="inp"><b>xpub, zpub, Wallet-Descriptor oder Adressen</b> (eins pro Zeile)</label>
<textarea id="inp" spellcheck="false" autocomplete="off" placeholder="zpub6r…&#10;wpkh([d34db33f/84h/0h/0h]xpub…/<0;1>/*)&#10;bc1q…"></textarea>
<div class="row"><button id="go">Prüfen</button>
<label class="small">Lücke (Gap-Limit) <input id="gap" type="number" min="1" max="200" value="20" style="width:70px"></label>
<span id="status" class="small"></span></div>
<p class="small">Wird nicht gespeichert und nicht protokolliert. Nach dem Prüfen ist die Eingabe nur noch in diesem Browserfenster.
Niemals einen privaten Schlüssel oder die Wiederherstellungswörter eingeben.</p>
</div>

<div id="out"></div>

<h2>Was bedeuten die Farben?</h2>
<div class="card">
<p><span class="dot verborgen"></span><b>Verborgen:</b> Auf der Adresse liegt Guthaben, aber bisher ist nur ein Hash des Schlüssels bekannt.
So soll es sein.</p>
<p><span class="dot taproot"></span><b>Taproot:</b> Bei Taproot-Adressen (bc1p…) steht der öffentliche Schlüssel immer in der Blockchain.
Heute ist das kein Problem. Falls Quantencomputer ernsthaft näher rücken, wären diese Coins früher angreifbar.</p>
<p><span class="dot offen"></span><b>Offengelegt:</b> Von der Adresse wurde schon einmal ausgegeben, und es liegt noch etwas darauf.
Beim Ausgeben ist der Schlüssel öffentlich geworden.</p>
<p class="small">Einen Quantencomputer, der das kann, gibt es heute nicht. Es geht um Vorsorge, nicht um Alarm.</p>
</div>

<h2>Was tun?</h2>
<div class="card">
<p>Guthaben auf roten (und auf Wunsch orangen) Adressen in einer Transaktion an eine <b>neue, noch nie benutzte
bc1q-Adresse</b> deiner eigenen Wallet schicken. Danach zeigt der Check grün.</p>
<p>Künftig vermeiden: Adressen nie mehrfach verwenden. Gute Wallets erzeugen für jeden Empfang und für das Wechselgeld
automatisch eine neue Adresse.</p>
</div>

<h2>Wo finde ich meinen xpub?</h2>
<div class="card small">
<p><b>Sparrow:</b> Wallet öffnen → Settings → beim Keystore steht der xpub/zpub. Unter Export gibt es den ganzen Descriptor.</p>
<p><b>Trezor Suite:</b> Konto auswählen → Details → öffentlichen Schlüssel (XPUB) anzeigen.</p>
<p><b>BitBoxApp:</b> Konto auswählen → Kontoinformationen.</p>
<p><b>Ledger Live:</b> Konto auswählen → Schraubenschlüssel → Erweitert.</p>
<p>Mehrere Konten? Einfach alle xpubs untereinander einfügen.</p>
</div>
<p class="small" id="ver"></p>
</main>
<script>
const $=id=>document.getElementById(id);
const btc=s=>(s/1e8).toLocaleString('de-DE',{minimumFractionDigits:8,maximumFractionDigits:8})+' BTC';
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e};
const NAMES={verborgen:'Verborgen',taproot:'Taproot',offen:'Offengelegt'};
fetch('api/status').then(r=>r.json()).then(j=>{$('ver').textContent='Quanten-Check '+j.version+' · '+(j.server||'')}).catch(()=>{});
$('go').onclick=async()=>{
  const out=$('out');out.textContent='';$('go').disabled=true;$('status').textContent='Prüfe … das kann bei großen Wallets eine Minute dauern.';
  try{
    const r=await fetch('api/check',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({input:$('inp').value,gap:parseInt($('gap').value||'20',10)})});
    const j=await r.json();
    if(!r.ok){const c=el('div','card err');c.append(el('b',null,'Fehler: '),document.createTextNode(j.error||r.statusText));out.append(c);return}
    render(j);
  }catch(e){const c=el('div','card err',String(e));out.append(c)}
  finally{$('go').disabled=false;$('status').textContent=''}
};
function render(j){
  const out=$('out');
  for(const w of j.warnings){out.append(el('div','card warn',w))}
  const t=j.totals,tiles=el('div','tiles');
  for(const k of ['offen','taproot','verborgen']){
    const d=el('div','tile '+k);const h=el('div');h.append(el('span','dot'),document.createTextNode(NAMES[k]));
    d.append(h,el('b',null,btc(t[k])));tiles.append(d)}
  const sum=el('div','card');sum.append(el('h2',null,'Ergebnis'),tiles);
  const total=t.offen+t.taproot+t.verborgen;
  let verdict;
  if(total===0)verdict='Kein Guthaben gefunden.';
  else if(t.offen===0&&t.taproot===0)verdict='Alles grün: Bei keinem Guthaben ist der Schlüssel bekannt.';
  else verdict=Math.round((t.offen+t.taproot)/total*100)+' % deines Guthabens liegen auf Adressen mit bekanntem Schlüssel.';
  sum.append(el('p',null,verdict),el('p','small','Geprüft am '+j.checked_at+' über '+j.server));
  out.append(sum);
  for(const s of j.sources){
    const c=el('div','card');c.append(el('div','addr',s.label));
    if(s.note)c.append(el('p','small',s.note));
    if(s.rows.length){
      const tb=el('table');const hr=el('tr');for(const h of ['','Adresse','Guthaben'])hr.append(el('th',h==='Guthaben'?'num':null,h));tb.append(hr);
      for(const r of s.rows){const tr=el('tr',r.status);const d=el('td');d.append(el('span','dot'));d.title=NAMES[r.status];
        const a=el('td');a.append(el('div','addr',r.address),el('div','small',r.type+(r.path?' · Pfad '+r.path:'')));
        if(r.status!=='verborgen')a.append(el('div','small',r.reason));
        tr.append(d,a,el('td','num',btc(r.balance_sat)));tb.append(tr)}
      c.append(tb)}
    else c.append(el('p','small','Kein Guthaben.'));
    if(s.empty_used)c.append(el('p','small',s.empty_used+' benutzte Adresse(n) ohne Guthaben, dort ist nichts zu holen.'));
    out.append(c)}
}
</script></body></html>
"""


class App:
    def __init__(self, finder: ServerFinder):
        self.finder = finder
        self.busy = threading.Lock()

    def status(self) -> dict:
        try:
            with self.finder.open() as el:
                v = el.server_version
                name = v[0] if isinstance(v, list) else str(v)
                host, port, _ = self.finder.found
                return {"version": VERSION, "ok": True, "server": f"{name} ({host}:{port})"}
        except ElectrumError as exc:
            return {"version": VERSION, "ok": False, "server": str(exc)}

    def check(self, body: bytes) -> tuple[int, dict]:
        try:
            data = json.loads(body or b"{}")
            text = str(data.get("input", ""))
            gap = int(data.get("gap", GAP_DEFAULT))
        except (ValueError, TypeError, AttributeError):
            return 400, {"error": "Ungültige Anfrage."}
        if not self.busy.acquire(blocking=False):
            return 429, {"error": "Es läuft schon eine Prüfung. Bitte kurz warten."}
        try:
            return 200, run_check(text, self.finder, gap)
        except InputError as exc:
            return 400, {"error": str(exc)}
        except (ElectrumError, OSError) as exc:
            return 502, {"error": str(exc) or exc.__class__.__name__}
        except Exception as exc:
            # Unerwartete Antwort o. Ä.: eine verständliche Meldung statt eines
            # abgebrochenen Requests. Ins Log nur der Fehlertyp, nie Inhalte.
            sys.stderr.write(f"Prüfung fehlgeschlagen: {exc.__class__.__name__}\n")
            return 500, {"error": "Die Prüfung ist unerwartet fehlgeschlagen. Ist der Electrum-Server "
                                  "fertig synchronisiert? Bitte später noch einmal versuchen."}
        finally:
            self.busy.release()


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "quanten-check"
        sys_version = ""

        def log_message(self, fmt, *args):
            # Nur Methode und Pfad, nie Inhalte.
            sys.stderr.write(f"{self.command} {self.path.split('?')[0]}\n")

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, data: dict) -> None:
            self._send(code, json.dumps(data, ensure_ascii=False).encode(), "application/json; charset=utf-8")

        def do_GET(self):
            path = self.path.split("?")[0]
            if path in ("/", "/index.html"):
                self._send(200, PAGE.encode(), "text/html; charset=utf-8")
            elif path == "/api/status":
                self._json(200, app.status())
            else:
                self._json(404, {"error": "Nicht gefunden"})

        def do_POST(self):
            if self.path.split("?")[0] != "/api/check":
                return self._json(404, {"error": "Nicht gefunden"})
            # Nur Anfragen von der eigenen Seite. Eine fremde Website kann
            # ohne Rückfrage des Browsers weder diesen Content-Type setzen
            # noch Sec-Fetch-Site fälschen.
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            site = (self.headers.get("Sec-Fetch-Site") or "").lower()
            if ctype != "application/json" or site not in ("", "same-origin", "none"):
                return self._json(403, {"error": "Anfrage nicht erlaubt."})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._json(400, {"error": "Ungültige Anfrage."})
            if length > MAX_INPUT_BYTES * 2:
                return self._json(413, {"error": "Eingabe zu lang."})
            code, data = app.check(self.rfile.read(length))
            self._json(code, data)

    return Handler


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    app = App(ServerFinder(server_candidates()))
    httpd = ThreadingHTTPServer(("0.0.0.0", port), make_handler(app))
    print(f"Quanten-Check {VERSION} lauscht auf Port {port}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
