#!/usr/bin/env python3
"""
Alby-Widget für umbrelOS

Zeigt auf dem Startbildschirm, ob Alby Hub so läuft, dass Zahlungen ankommen:

  * Alby Hub:  Ist der Hub entsperrt und mit seinen Relays verbunden?
               (fragt den Hub direkt auf diesem Umbrel, /api/info)
  * NWC:       Antwortet der Hub auf eine verschlüsselte Anfrage über das Relay?
               (NIP-47 get_info, verschlüsselt nach NIP-44)
  * LUD-06:    Stellt die Lightning-Adresse eine gültige Rechnung aus, und stammt
               sie von diesem Hub? (LNURL-pay, Abgleich per NWC lookup_invoice)
  * LUD-21:    Meldet der Verify-Link dieser Rechnung ihren Status?

Die NWC-Verbindung darf nur lesen (get_info, lookup_invoice). Ihr Schlüssel wird
auf diesem Umbrel erzeugt und verlässt ihn nicht.

Python-Standardbibliothek plus embit (secp256k1: Schnorr-Signaturen und ECDH).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from embit import ec

VERSION = "0.1.1"
APP_NAME = "Alby-Widget"

# Kennung für Anfragen ins Internet (Relay, Server der Lightning-Adresse): die eines
# gewöhnlichen Browsers, damit nichts auf das Widget hinweist. Ganz ohne Kennung oder mit
# der von Python weisen Cloudflare und andere Schutzdienste Anfragen oft ab.
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36")

MAX_BODY = 8 * 1024             # größte Anfrage an die eigene Oberfläche
MAX_HTTP_BYTES = 256 * 1024     # größte Antwort eines LNURL-Servers oder des Hubs
MAX_WS_MESSAGE = 512 * 1024     # größte Nachricht eines Relays

# Rechte, die der Check in Alby Hub anfragt. Beide lesen nur.
REQUEST_METHODS = ("get_info", "lookup_invoice")


def env_int(name: str, default: int, minimum: int) -> int:
    try:
        return max(minimum, int(os.environ.get(name, default)))
    except ValueError:
        return default


# --------------------------------------------------------------------------
# Kryptografie: secp256k1 (embit), ChaCha20, NIP-44 v2
# --------------------------------------------------------------------------

def new_secret() -> bytes:
    while True:
        secret = os.urandom(32)
        try:
            ec.PrivateKey(secret)  # 0 < k < n
            return secret
        except Exception:
            continue


def xonly_pubkey(secret: bytes) -> bytes:
    return ec.PrivateKey(secret).xonly()


def schnorr_sign(msg32: bytes, secret: bytes) -> bytes:
    return ec.PrivateKey(secret).schnorr_sign(msg32).serialize()


def schnorr_verify(sig64: bytes, msg32: bytes, pub_x: bytes) -> bool:
    try:
        return ec.PublicKey.from_xonly(pub_x).schnorr_verify(ec.SchnorrSig.parse(sig64), msg32)
    except Exception:
        return False


def ecdh_x(secret: bytes, pub_x: bytes) -> bytes:
    """Ungehashte x-Koordinate von secret * P, P mit geradem y (wie NIP-44 verlangt)."""
    try:
        point = ec.PublicKey.parse(b"\x02" + pub_x)
        return bytes(ec.PrivateKey(secret).ecdh(point, hashfn=lambda x, y, data: bytes(x)))
    except Exception:
        raise ValueError("ungültiger Schlüssel") from None


def valid_xonly(hexkey: str) -> bool:
    try:
        ec.PublicKey.from_xonly(bytes.fromhex(hexkey))
        return len(hexkey) == 64
    except Exception:
        return False


_M32 = 0xFFFFFFFF


def _chacha_block(key_words: list[int], counter: int, nonce_words: list[int]) -> bytes:
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *key_words, counter & _M32, *nonce_words]
    x = state[:]

    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & _M32; x[d] ^= x[a]; x[d] = ((x[d] << 16) | (x[d] >> 16)) & _M32
        x[c] = (x[c] + x[d]) & _M32; x[b] ^= x[c]; x[b] = ((x[b] << 12) | (x[b] >> 20)) & _M32
        x[a] = (x[a] + x[b]) & _M32; x[d] ^= x[a]; x[d] = ((x[d] << 8) | (x[d] >> 24)) & _M32
        x[c] = (x[c] + x[d]) & _M32; x[b] ^= x[c]; x[b] = ((x[b] << 7) | (x[b] >> 25)) & _M32

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *((x[i] + state[i]) & _M32 for i in range(16)))


def chacha20(key: bytes, nonce: bytes, data: bytes, counter: int = 0) -> bytes:
    """ChaCha20 nach RFC 8439 (32-Byte-Schlüssel, 12-Byte-Nonce)."""
    kw = list(struct.unpack("<8I", key))
    nw = list(struct.unpack("<3I", nonce))
    out = bytearray()
    for i in range(0, len(data), 64):
        chunk = data[i:i + 64]
        block = _chacha_block(kw, counter + i // 64, nw)[:len(chunk)]
        out += (int.from_bytes(chunk, "little") ^ int.from_bytes(block, "little")).to_bytes(len(chunk), "little")
    return bytes(out)


def _hmac256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = _hmac256(prk, block + info + bytes([i]))
        out += block
        i += 1
    return out[:length]


def nip44_conversation_key(secret: bytes, pub_x: bytes) -> bytes:
    return _hmac256(b"nip44-v2", ecdh_x(secret, pub_x))  # HKDF-Extract(salt, IKM)


def nip44_message_keys(conversation_key: bytes, nonce: bytes) -> tuple[bytes, bytes, bytes]:
    if len(conversation_key) != 32 or len(nonce) != 32:
        raise ValueError("ungültige Schlüssellänge")
    keys = hkdf_expand(conversation_key, nonce, 76)
    return keys[0:32], keys[32:44], keys[44:76]


def nip44_padded_len(n: int) -> int:
    if n < 1:
        raise ValueError("leere Nachricht")
    if n <= 32:
        return 32
    next_power = 1 << (n - 1).bit_length()
    chunk = 32 if next_power <= 256 else next_power // 8
    return chunk * ((n - 1) // chunk + 1)


def nip44_encrypt(plaintext: str, conversation_key: bytes, nonce: bytes | None = None) -> str:
    raw = plaintext.encode("utf-8")
    if not 1 <= len(raw) <= 65535:
        raise ValueError("Nachricht zu kurz oder zu lang")
    nonce = os.urandom(32) if nonce is None else nonce
    ck, cn, hk = nip44_message_keys(conversation_key, nonce)
    padded = len(raw).to_bytes(2, "big") + raw + bytes(nip44_padded_len(len(raw)) - len(raw))
    ciphertext = chacha20(ck, cn, padded)
    mac = _hmac256(hk, nonce + ciphertext)
    return base64.b64encode(b"\x02" + nonce + ciphertext + mac).decode()


def nip44_decrypt(payload: str, conversation_key: bytes) -> str:
    if not payload or payload[0] == "#":
        raise ValueError("unbekannte Version")
    if not 132 <= len(payload) <= 87472:
        raise ValueError("ungültige Länge")
    data = base64.b64decode(payload, validate=True)
    if not 99 <= len(data) <= 65603:
        raise ValueError("ungültige Länge")
    if data[0] != 2:
        raise ValueError("unbekannte Version")
    nonce, ciphertext, mac = data[1:33], data[33:-32], data[-32:]
    ck, cn, hk = nip44_message_keys(conversation_key, nonce)
    if not hmac.compare_digest(_hmac256(hk, nonce + ciphertext), mac):
        raise ValueError("ungültige Prüfsumme (MAC)")
    padded = chacha20(ck, cn, ciphertext)
    n = int.from_bytes(padded[:2], "big")
    raw = padded[2:2 + n]
    if n == 0 or len(raw) != n or len(padded) != 2 + nip44_padded_len(n):
        raise ValueError("ungültiges Padding")
    return raw.decode("utf-8")


# --------------------------------------------------------------------------
# Nostr-Events (NIP-01)
# --------------------------------------------------------------------------

def _serialize(pubkey: str, created_at: int, kind: int, tags: list, content: str) -> bytes:
    return json.dumps([0, pubkey, created_at, kind, tags, content],
                      separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def make_event(secret: bytes, kind: int, content: str, tags: list, created_at: int | None = None) -> dict:
    pubkey = xonly_pubkey(secret).hex()
    created_at = int(time.time()) if created_at is None else created_at
    event_id = hashlib.sha256(_serialize(pubkey, created_at, kind, tags, content)).digest()
    return {"id": event_id.hex(), "pubkey": pubkey, "created_at": created_at, "kind": kind,
            "tags": tags, "content": content, "sig": schnorr_sign(event_id, secret).hex()}


def verify_event(ev: dict) -> bool:
    try:
        digest = hashlib.sha256(_serialize(ev["pubkey"], ev["created_at"], ev["kind"],
                                           ev["tags"], ev["content"])).digest()
        if digest.hex() != ev["id"]:
            return False
        return schnorr_verify(bytes.fromhex(ev["sig"]), digest, bytes.fromhex(ev["pubkey"]))
    except (KeyError, TypeError, ValueError):
        return False


# --------------------------------------------------------------------------
# WebSocket-Client (RFC 6455), gerade genug für Nostr-Relays
# --------------------------------------------------------------------------

class WsError(Exception):
    pass


class WebSocket:
    GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    def __init__(self, url: str, timeout: float = 15):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("ws", "wss") or not parts.hostname:
            raise WsError("Relay-Adresse muss mit wss:// beginnen")
        secure = parts.scheme == "wss"
        host = parts.hostname
        port = parts.port or (443 if secure else 80)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        host_header = f"[{host}]" if ":" in host else host
        if port != (443 if secure else 80):
            host_header += f":{port}"

        sock = socket.create_connection((host, port), timeout=timeout)
        try:
            if secure:
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            key = base64.b64encode(os.urandom(16)).decode()
            sock.sendall((
                f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                f"User-Agent: {USER_AGENT}\r\n\r\n"
            ).encode())
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    raise WsError("Relay hat die Verbindung beim Aufbau beendet")
                buf += chunk
                if len(buf) > 16384:
                    raise WsError("Relay antwortet nicht wie ein WebSocket-Server")
            head, rest = buf.split(b"\r\n\r\n", 1)
            lines = head.decode("latin-1").split("\r\n")
            status = lines[0].split(" ", 2)
            if len(status) < 2 or status[1] != "101":
                raise WsError(f"Relay antwortet mit „{lines[0][:80]}“")
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            expect = base64.b64encode(hashlib.sha1((key + self.GUID).encode()).digest()).decode()
            if headers.get("sec-websocket-accept") != expect:
                raise WsError("Relay antwortet nicht wie ein WebSocket-Server")
        except BaseException:
            sock.close()
            raise
        self.sock = sock
        self.buf = rest

    def _read(self, n: int, deadline: float) -> bytes:
        while len(self.buf) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError()
            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                raise TimeoutError() from None
            if not chunk:
                raise WsError("Relay hat die Verbindung beendet")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    @staticmethod
    def _mask(data: bytes, mask: bytes) -> bytes:
        if not data:
            return data
        full = (mask * (len(data) // 4 + 1))[:len(data)]
        return (int.from_bytes(data, "big") ^ int.from_bytes(full, "big")).to_bytes(len(data), "big")

    def send_frame(self, opcode: int, payload: bytes) -> None:
        header = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += n.to_bytes(2, "big")
        else:
            header.append(0x80 | 127)
            header += n.to_bytes(8, "big")
        mask = os.urandom(4)
        self.sock.settimeout(15)
        self.sock.sendall(bytes(header) + mask + self._mask(payload, mask))

    def send_text(self, text: str) -> None:
        self.send_frame(0x1, text.encode("utf-8"))

    def recv_text(self, deadline: float) -> str:
        message, started = bytearray(), False
        while True:
            b1, b2 = self._read(2, deadline)
            fin, opcode = b1 & 0x80, b1 & 0x0F
            masked, n = b2 & 0x80, b2 & 0x7F
            if n == 126:
                n = int.from_bytes(self._read(2, deadline), "big")
            elif n == 127:
                n = int.from_bytes(self._read(8, deadline), "big")
            if n > MAX_WS_MESSAGE:
                raise WsError("Nachricht des Relays zu groß")
            mask = self._read(4, deadline) if masked else b""
            payload = self._read(n, deadline)
            if mask:
                payload = self._mask(payload, mask)
            if opcode == 0x9:        # Ping
                self.send_frame(0xA, payload)
                continue
            if opcode == 0xA:        # Pong
                continue
            if opcode == 0x8:        # Close
                raise WsError("Relay hat die Verbindung geschlossen")
            if opcode in (0x1, 0x2):
                message, started = bytearray(payload), True
            elif opcode == 0x0 and started:
                message += payload
            else:
                raise WsError("Relay sendet ungültige Daten")
            if len(message) > MAX_WS_MESSAGE:
                raise WsError("Nachricht des Relays zu groß")
            if fin:
                return message.decode("utf-8", "replace")

    def close(self) -> None:
        try:
            self.send_frame(0x8, (1000).to_bytes(2, "big"))
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class Relay:
    """Nostr-Relay: JSON-Listen über einen WebSocket."""

    def __init__(self, url: str, timeout: float = 15):
        self.url = url
        self.ws = WebSocket(url, timeout)

    def send(self, *message) -> None:
        self.ws.send_text(json.dumps(list(message), separators=(",", ":"), ensure_ascii=False))

    def recv(self, deadline: float) -> list:
        while True:
            text = self.ws.recv_text(deadline)
            try:
                msg = json.loads(text)
            except ValueError:
                continue
            if isinstance(msg, list) and msg and isinstance(msg[0], str):
                return msg

    def close(self) -> None:
        self.ws.close()


# --------------------------------------------------------------------------
# Nostr Wallet Connect (NIP-47)
# --------------------------------------------------------------------------

HEX64 = re.compile(r"^[0-9a-f]{64}$")


class NwcError(Exception):
    """Der Hub hat geantwortet, aber mit einem Fehler (z. B. NOT_FOUND)."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}" if message else code)
        self.code, self.message = code, message


class NwcUnreachable(Exception):
    """Keine Antwort vom Hub, über keins der Relays."""


@dataclass
class NwcConnection:
    wallet_pubkey: str
    relays: list[str]
    secret: str
    lud16: str = ""


def valid_relay(url: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    return parts.scheme in ("wss", "ws") and bool(parts.hostname) and len(url) <= 300


def parse_nwc_uri(uri: str) -> NwcConnection:
    text = uri.strip()
    for prefix in ("nostr+walletconnect://", "nostrwalletconnect://", "nostr+walletconnect:"):
        if text.lower().startswith(prefix):
            text = text[len(prefix):]
            break
    else:
        raise ValueError("Der Code muss mit nostr+walletconnect:// beginnen.")
    pubkey, _, query = text.partition("?")
    pubkey = pubkey.strip("/").lower()
    if not HEX64.match(pubkey) or not valid_xonly(pubkey):
        raise ValueError("Im Code fehlt der Schlüssel der Wallet.")
    params = urllib.parse.parse_qs(query)
    relays = [r for r in params.get("relay", []) if valid_relay(r)]
    if not relays:
        raise ValueError("Im Code fehlt die Relay-Adresse.")
    secret = (params.get("secret") or [""])[0].lower()
    if not HEX64.match(secret):
        raise ValueError("Im Code fehlt das Geheimnis (secret).")
    try:
        ec.PrivateKey(bytes.fromhex(secret))
    except Exception:
        raise ValueError("Das Geheimnis im Code ist kein gültiger Schlüssel.") from None
    lud16 = (params.get("lud16") or [""])[0].strip().lower()
    return NwcConnection(wallet_pubkey=pubkey, relays=relays[:5], secret=secret,
                         lud16=lud16 if valid_address(lud16) else "")


class NwcClient:
    def __init__(self, conn: NwcConnection, timeout: float = 20, connect=Relay, clock=time.monotonic):
        self.conn = conn
        self.secret = bytes.fromhex(conn.secret)
        self.wallet = conn.wallet_pubkey
        self.timeout = timeout
        self.connect = connect
        self.clock = clock
        self.conversation_key = nip44_conversation_key(self.secret, bytes.fromhex(self.wallet))

    def request(self, method: str, params: dict | None = None) -> tuple[dict, dict]:
        """Liefert (Ergebnis, {relay, seconds}). Wirft NwcError oder NwcUnreachable."""
        content = nip44_encrypt(json.dumps({"method": method, "params": params or {}}), self.conversation_key)
        event = make_event(self.secret, 23194, content, [["p", self.wallet], ["encryption", "nip44_v2"]])
        problems = []
        for url in self.conn.relays:
            try:
                return self._via(url, event)
            except NwcError:
                raise
            except TimeoutError:
                problems.append(f"{url}: keine Antwort innerhalb von {self.timeout:.0f} s")
            except (OSError, WsError, ValueError) as exc:
                problems.append(f"{url}: {describe_error(exc)}")
        raise NwcUnreachable("; ".join(problems))

    def _via(self, url: str, event: dict) -> tuple[dict, dict]:
        start = self.clock()
        deadline = start + self.timeout
        relay = self.connect(url, min(15, self.timeout))
        sub = "lc" + event["id"][:16]
        try:
            relay.send("REQ", sub, {"kinds": [23195], "authors": [self.wallet], "#e": [event["id"]]})
            relay.send("EVENT", event)
            while True:
                msg = relay.recv(deadline)
                kind = msg[0]
                if kind == "OK" and len(msg) >= 3 and msg[1] == event["id"] and msg[2] is False:
                    reason = str(msg[3]) if len(msg) > 3 else ""
                    raise WsError(f"Relay nimmt die Anfrage nicht an ({reason[:120]})")
                if kind == "CLOSED" and len(msg) >= 2 and msg[1] == sub:
                    reason = str(msg[2]) if len(msg) > 2 else ""
                    raise WsError(f"Relay beendet das Abo ({reason[:120]})")
                if kind != "EVENT" or len(msg) < 3 or msg[1] != sub or not isinstance(msg[2], dict):
                    continue
                reply = msg[2]
                if reply.get("kind") != 23195 or reply.get("pubkey") != self.wallet or not verify_event(reply):
                    continue
                if ["e", event["id"]] not in [t[:2] for t in reply.get("tags", []) if isinstance(t, list)]:
                    continue
                content = reply.get("content", "")
                if "?iv=" in content:
                    raise NwcError("UNSUPPORTED_ENCRYPTION",
                                   "Der Hub antwortet nur mit der alten Verschlüsselung NIP-04. Bitte Alby Hub aktualisieren.")
                data = json.loads(nip44_decrypt(content, self.conversation_key))
                if not isinstance(data, dict):
                    raise WsError("unverständliche Antwort")
                err = data.get("error")
                if err:
                    code = str(err.get("code", "ERROR")) if isinstance(err, dict) else "ERROR"
                    text = str(err.get("message", "")) if isinstance(err, dict) else str(err)
                    raise NwcError(code, text[:300])
                result = data.get("result")
                return (result if isinstance(result, dict) else {}), {"relay": url, "seconds": self.clock() - start}
        finally:
            relay.close()


# --------------------------------------------------------------------------
# BOLT11 (nur lesen, ohne Signaturprüfung)
# --------------------------------------------------------------------------

BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
HRP_RE = re.compile(r"^ln(bcrt|bc|tbs|tb|sb)(\d*)([munp]?)$")


def _bech32_polymod(values) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def _words_to_bytes(words: list[int]) -> bytes:
    acc, bits, out = 0, 0, bytearray()
    for w in words:
        acc = (acc << 5) | w
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    return bytes(out)


def bolt11_decode(invoice: str) -> dict:
    s = invoice.strip()
    if s.lower().startswith("lightning:"):
        s = s[10:]
    if s != s.lower() and s != s.upper():
        raise ValueError("gemischte Groß-/Kleinschreibung")
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1:
        raise ValueError("keine Lightning-Rechnung")
    hrp, data = s[:pos], s[pos + 1:]
    try:
        words = [BECH32.index(c) for c in data]
    except ValueError:
        raise ValueError("ungültiges Zeichen in der Rechnung") from None
    if len(words) < 7 + 104 + 6:
        raise ValueError("Rechnung zu kurz")
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if _bech32_polymod(expanded + words) != 1:
        raise ValueError("Prüfsumme der Rechnung stimmt nicht")
    m = HRP_RE.match(hrp)
    if not m:
        raise ValueError("unbekanntes Rechnungsformat")
    prefix, amount, mult = m.groups()
    amount_msat = None
    if amount:
        n = int(amount)
        if mult == "p" and n % 10:
            raise ValueError("ungültiger Betrag")
        amount_msat = {"": n * 100_000_000_000, "m": n * 100_000_000, "u": n * 100_000,
                       "n": n * 100, "p": n // 10}[mult]
    elif mult:
        raise ValueError("ungültiger Betrag")
    words = words[:-6]
    timestamp = 0
    for w in words[:7]:
        timestamp = timestamp * 32 + w
    tagged = words[7:-104]
    out = {"network": prefix, "amount_msat": amount_msat, "timestamp": timestamp,
           "payment_hash": None, "description_hash": None, "description": None, "expiry": 3600}
    i = 0
    while i + 3 <= len(tagged):
        tag, length = tagged[i], tagged[i + 1] * 32 + tagged[i + 2]
        part = tagged[i + 3:i + 3 + length]
        i += 3 + length
        if len(part) != length:
            raise ValueError("Rechnung abgeschnitten")
        if tag == 1 and length == 52:
            out["payment_hash"] = _words_to_bytes(part).hex()
        elif tag == 23 and length == 52:
            out["description_hash"] = _words_to_bytes(part).hex()
        elif tag == 13:
            out["description"] = _words_to_bytes(part).decode("utf-8", "replace")
        elif tag == 6:
            exp = 0
            for w in part:
                exp = exp * 32 + w
            out["expiry"] = exp
    if not out["payment_hash"]:
        raise ValueError("Rechnung ohne Payment-Hash")
    return out


# --------------------------------------------------------------------------
# HTTP (Alby Hub im Umbrel-Netz, LNURL-Server im Internet)
# --------------------------------------------------------------------------

class FetchError(Exception):
    pass


def describe_error(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.URLError) and not isinstance(exc, urllib.error.HTTPError):
        exc = exc.reason if isinstance(exc.reason, BaseException) else exc
    if isinstance(exc, socket.gaierror):
        return "Adresse nicht gefunden (DNS)"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "TLS-Zertifikat ungültig"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "Zeitüberschreitung"
    if isinstance(exc, ConnectionRefusedError):
        return "Verbindung abgelehnt"
    if isinstance(exc, ConnectionResetError):
        return "Verbindung abgebrochen"
    text = str(exc).strip()
    return text[:200] if text else exc.__class__.__name__


class _Redirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, https_only: bool):
        super().__init__()
        self.https_only = https_only

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if self.https_only and urllib.parse.urlsplit(newurl).scheme != "https":
            raise FetchError("Weiterleitung auf eine unverschlüsselte Adresse")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_json(url: str, timeout: float = 15, https_only: bool = True):
    scheme = urllib.parse.urlsplit(url).scheme
    if scheme not in ("http", "https") or (https_only and scheme != "https"):
        raise FetchError("nur https://-Adressen erlaubt")
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               "User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(_Redirects(https_only))
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_HTTP_BYTES + 1)
    except urllib.error.HTTPError as exc:
        reason = ""
        try:
            data = json.loads(exc.read(MAX_HTTP_BYTES))
            if isinstance(data, dict):
                reason = str(data.get("reason") or data.get("message") or data.get("error") or "")
        except (ValueError, OSError):
            pass
        raise FetchError(f"HTTP {exc.code}" + (f": {reason[:200]}" if reason else "")) from None
    except FetchError:
        raise
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
        raise FetchError(describe_error(exc)) from None
    if len(body) > MAX_HTTP_BYTES:
        raise FetchError("Antwort zu groß")
    try:
        return json.loads(body)
    except ValueError:
        raise FetchError("Antwort ist kein JSON") from None


# --------------------------------------------------------------------------
# Ergebnisse
# --------------------------------------------------------------------------

OK, WARN, FAIL, OFF, WAIT = "ok", "warn", "fail", "off", "wait"
EMOJI = {OK: "✅", WARN: "⚠️", FAIL: "❌", OFF: "➖", WAIT: "⏳"}
CHECKS = ("hub", "nwc", "lud06", "lud21")
TITLES = {"hub": "Alby Hub", "nwc": "NWC", "lud06": "LUD-06", "lud21": "LUD-21"}


@dataclass
class Result:
    state: str
    short: str                  # fürs Widget, wenige Zeichen
    message: str                # ganzer Satz für die Seite
    details: list = field(default_factory=list)
    emoji: str = ""
    checked_at: float = 0.0

    @property
    def icon(self) -> str:
        return self.emoji or EMOJI[self.state]


def seconds_text(s: float) -> str:
    return f"{s:.1f} s".replace(".", ",")


def short_key(hexkey: str) -> str:
    return f"{hexkey[:8]}…{hexkey[-4:]}" if len(hexkey) > 12 else hexkey


# -- Alby Hub ---------------------------------------------------------------

BACKENDS = {"LDK": "LDK (eingebaut)", "LND": "LND (Lightning Node)", "PHOENIX": "Phoenixd",
            "CASHU": "Cashu", "CLN": "Core Lightning"}


def hub_result(info: dict) -> Result:
    details = []
    if info.get("version"):
        details.append(("Version", str(info["version"])))
    if info.get("backendType"):
        details.append(("Backend", BACKENDS.get(str(info["backendType"]).upper(), str(info["backendType"]))))
    if info.get("nodeAlias"):
        details.append(("Node", str(info["nodeAlias"])))
    if info.get("network"):
        details.append(("Netzwerk", str(info["network"])))
    if info.get("albyUserIdentifier") or "albyAccountConnected" in info:
        details.append(("Alby-Konto", "verbunden" if info.get("albyAccountConnected") else "nicht verbunden"))
    relays = [r for r in (info.get("relays") or []) if isinstance(r, dict)]
    for r in relays:
        details.append(("Relay", f"{r.get('url', '?')} ({'online' if r.get('online') else 'offline'})"))

    if info.get("nodeMigrationFileCreated"):
        return Result(FAIL, "Umzug", "Alby Hub ist für einen Umzug des Nodes angehalten.", details)
    if not info.get("setupCompleted"):
        return Result(WARN, "Setup", "Alby Hub ist installiert, aber noch nicht eingerichtet.", details)
    if info.get("running"):
        offline = [str(r.get("url", "?")) for r in relays if not r.get("online")]
        if relays and len(offline) == len(relays):
            return Result(FAIL, "Relay off", "Alby Hub läuft, ist aber mit keinem Relay verbunden. "
                          "Über NWC kommt gerade keine Anfrage an.", details)
        if offline:
            return Result(WARN, "Relay", "Alby Hub läuft, aber ein Relay ist nicht verbunden: "
                          + ", ".join(offline), details)
        return Result(OK, "läuft", "Alby Hub ist entsperrt, der Lightning-Node läuft und die Relays sind verbunden.",
                      details)
    if info.get("startupError"):
        return Result(FAIL, "Startfehler", f"Alby Hub konnte nicht starten: {str(info['startupError'])[:300]}",
                      details)
    if info.get("startupState"):
        return Result(WAIT, "startet", f"Alby Hub startet gerade ({info['startupState']}).", details)
    msg = ("Alby Hub ist gesperrt und nimmt keine Zahlungen an. Öffne Alby Hub und gib dein Passwort ein.")
    if info.get("autoUnlockPasswordSupported") and not info.get("autoUnlockPasswordEnabled"):
        msg += (" Damit das nach einem Neustart des Umbrel nicht wieder passiert, lässt sich in Alby Hub "
                "das automatische Entsperren einschalten.")
    return Result(FAIL, "gesperrt", msg, details, emoji="🔒")


def check_hub(base_url: str, fetch=fetch_json) -> Result:
    if not base_url:
        return Result(OFF, "aus", "Die Prüfung von Alby Hub ist abgeschaltet (ALBYHUB_URL leer).")
    try:
        info = fetch(base_url.rstrip("/") + "/api/info", timeout=8, https_only=False)
    except FetchError as exc:
        if str(exc).startswith("HTTP"):
            return Result(FAIL, "Fehler", f"Alby Hub meldet einen Fehler ({exc}).")
        return Result(FAIL, "aus", f"Alby Hub ist nicht erreichbar ({exc}). Ist die App installiert und gestartet?")
    if not isinstance(info, dict):
        return Result(FAIL, "Fehler", "Alby Hub antwortet unverständlich.")
    return hub_result(info)


# -- NWC --------------------------------------------------------------------

NWC_HINTS = {
    "UNAUTHORIZED": "Der Hub kennt diese Verbindung nicht mehr. Wurde sie in Alby Hub gelöscht?",
    "RESTRICTED": "Der Verbindung fehlt ein Recht. Bitte in Alby Hub „Read your node info“ erlauben.",
    "QUOTA_EXCEEDED": "Das Budget der Verbindung ist aufgebraucht.",
    "INTERNAL": "Interner Fehler im Hub.",
    "UNSUPPORTED_ENCRYPTION": "",
}


def nwc_result(result: dict, meta: dict) -> Result:
    seconds = meta.get("seconds", 0.0)
    methods = [str(m) for m in (result.get("methods") or [])]
    details = [("Antwortzeit", seconds_text(seconds)), ("Relay", meta.get("relay", "?"))]
    if result.get("alias"):
        details.append(("Node", str(result["alias"])))
    if result.get("network"):
        details.append(("Netzwerk", str(result["network"])))
    if result.get("block_height"):
        details.append(("Blockhöhe", f"{int(result['block_height']):,}".replace(",", ".")))
    if methods:
        details.append(("Rechte", ", ".join(methods)))
    dangerous = [m for m in methods
                 if m.startswith(("pay_", "multi_pay")) or m in ("sign_message", "create_connection")]
    if methods and "lookup_invoice" not in methods:
        return Result(WARN, "Rechte", "NWC antwortet, aber die Verbindung darf keine Rechnungen nachschlagen "
                      "(„Lookup status of invoices“). Ohne dieses Recht prüft der Check nicht, ob deine "
                      "Lightning-Adresse auf diesen Hub zeigt.", details)
    msg = f"Alby Hub antwortet über NWC in {seconds_text(seconds)}."
    if dangerous:
        msg += (" Hinweis: Die Verbindung hat mehr Rechte als nötig (" + ", ".join(dangerous) + "). "
                "Für den Check reichen „Read your node info“ und „Lookup status of invoices“.")
        return Result(WARN, seconds_text(seconds), msg, details)
    return Result(OK, seconds_text(seconds), msg, details)


def check_nwc(client: NwcClient | None) -> Result:
    if client is None:
        return Result(OFF, "einrichten", "Noch keine NWC-Verbindung. Unten „Mit Alby Hub verbinden“ wählen.")
    try:
        result, meta = client.request("get_info")
    except NwcError as exc:
        hint = NWC_HINTS.get(exc.code, "")
        return Result(FAIL, "Fehler", f"Alby Hub lehnt die Anfrage ab: {exc.code}"
                      + (f" ({exc.message})" if exc.message else "") + (f". {hint}" if hint else "."))
    except NwcUnreachable as exc:
        return Result(FAIL, "Timeout", "Keine Antwort über NWC. Ist Alby Hub entsperrt, und gibt es die "
                      f"Verbindung „{APP_NAME}“ dort noch? Einzelheiten: {exc}")
    except (ValueError, OSError) as exc:
        return Result(FAIL, "Fehler", f"NWC-Anfrage fehlgeschlagen: {describe_error(exc)}")
    return nwc_result(result, meta)


# -- LUD-06 / LUD-21 ---------------------------------------------------------

ADDRESS_RE = re.compile(r"^([a-z0-9\-_.+]+)@([a-z0-9\-]+(?:\.[a-z0-9\-]+)*(?::\d{1,5})?)$")


def valid_address(address: str) -> bool:
    return bool(address) and len(address) <= 200 and bool(ADDRESS_RE.match(address))


def lnurlp_url(address: str, scheme: str = "https") -> str:
    m = ADDRESS_RE.match(address)
    if not m:
        raise ValueError("Das ist keine Lightning-Adresse (name@domain).")
    user, domain = m.groups()
    return f"{scheme}://{domain}/.well-known/lnurlp/{user}"


def _msat_text(msat: int) -> str:
    sat = msat / 1000
    return (f"{sat:,.0f}" if sat == int(sat) else f"{sat:,.3f}").replace(",", ".") + " sat"


def check_lnurl(address: str, fetch=fetch_json, lookup=None, https_only: bool = True) -> tuple[Result, Result]:
    """Prüft eine Lightning-Adresse wie eine zahlende Wallet. Liefert (LUD-06, LUD-21).

    lookup(invoice) -> (True | False | None, Hinweis): Kennt der Hub die Rechnung?
    """
    pending = Result(OFF, "–", "Hängt von LUD-06 ab.")
    if not address:
        return (Result(OFF, "einrichten", "Keine Lightning-Adresse eingetragen."),
                Result(OFF, "einrichten", "Keine Lightning-Adresse eingetragen."))
    scheme = "https" if https_only else "http"
    try:
        url = lnurlp_url(address, scheme)
    except ValueError as exc:
        return Result(FAIL, "Adresse", str(exc)), pending

    def fail(short: str, message: str, details=None) -> tuple[Result, Result]:
        return Result(FAIL, short, message, details or []), pending

    try:
        pay = fetch(url, timeout=15, https_only=https_only)
    except FetchError as exc:
        return fail("Fehler", f"Die Lightning-Adresse {address} antwortet nicht ({exc}).")
    if not isinstance(pay, dict):
        return fail("Fehler", "Die Lightning-Adresse liefert eine unverständliche Antwort.")
    if str(pay.get("status", "")).upper() == "ERROR":
        return fail("Fehler", f"Die Lightning-Adresse meldet einen Fehler: {str(pay.get('reason', ''))[:200]}")
    callback = pay.get("callback")
    metadata = pay.get("metadata")
    try:
        min_s, max_s = int(pay.get("minSendable")), int(pay.get("maxSendable"))
    except (TypeError, ValueError):
        return fail("Fehler", "Der LNURL-Server nennt keinen gültigen Mindest- und Höchstbetrag.")
    if pay.get("tag") != "payRequest" or not isinstance(callback, str) or not isinstance(metadata, str):
        return fail("Fehler", "Die Antwort ist kein gültiger LNURL-pay-Auftrag (LUD-06).")
    if https_only and urllib.parse.urlsplit(callback).scheme != "https":
        return fail("Fehler", "Der Callback des LNURL-Servers ist nicht verschlüsselt (kein https).")
    amount = max(min_s, 1000)
    if min_s < 1 or amount > max_s:
        return fail("Fehler", f"Ungültiger Betragsbereich ({min_s}–{max_s} msat).")
    details = [("Adresse", address), ("Betragsbereich", f"{_msat_text(min_s)} – {_msat_text(max_s)}")]

    sep = "&" if "?" in callback else "?"
    try:
        cb = fetch(f"{callback}{sep}amount={amount}", timeout=20, https_only=https_only)
    except FetchError as exc:
        return fail("Fehler", f"Der LNURL-Server stellt keine Rechnung aus ({exc}).", details)
    if not isinstance(cb, dict):
        return fail("Fehler", "Der LNURL-Server liefert eine unverständliche Rechnung.", details)
    if str(cb.get("status", "")).upper() == "ERROR":
        return fail("Fehler", f"Der LNURL-Server stellt keine Rechnung aus: {str(cb.get('reason', ''))[:200]}",
                    details)
    pr = cb.get("pr")
    if not isinstance(pr, str):
        return fail("Fehler", "Der LNURL-Server liefert keine Rechnung (pr fehlt).", details)
    try:
        inv = bolt11_decode(pr)
    except ValueError as exc:
        return fail("Fehler", f"Die ausgestellte Rechnung ist ungültig ({exc}).", details)
    details.append(("Testrechnung", f"{_msat_text(inv['amount_msat'] or 0)}, Hash {short_key(inv['payment_hash'])}"))
    if inv["amount_msat"] != amount:
        return fail("Betrag", f"Die Rechnung lautet auf {_msat_text(inv['amount_msat'] or 0)} statt "
                    f"{_msat_text(amount)}. Wallets lehnen sie ab.", details)
    if inv["network"] != "bc":
        return fail("Netzwerk", "Die Rechnung ist nicht für Bitcoin-Mainnet.", details)
    if inv["description_hash"] != hashlib.sha256(metadata.encode("utf-8")).hexdigest():
        return fail("Hash", "Der Beschreibungs-Hash der Rechnung passt nicht zu den Metadaten der Adresse. "
                    "Viele Wallets lehnen solche Rechnungen ab.", details)

    origin, note = (None, "NWC ist nicht eingerichtet") if lookup is None else lookup(pr)
    if origin is True:
        lud06 = Result(OK, "OK", f"{address} stellt gültige Rechnungen aus, und sie kommen von deinem Alby Hub.",
                       details + [("Herkunft", "dieser Hub")])
    elif origin is False:
        lud06 = Result(WARN, "fremd", f"{address} stellt gültige Rechnungen aus, aber nicht über diesen Alby Hub. "
                       "Zahlungen an diese Adresse landen woanders.", details + [("Herkunft", "anderer Empfänger")])
    else:
        lud06 = Result(OK, "OK", f"{address} stellt gültige Rechnungen aus. Ob sie von diesem Hub kommen, ließ "
                       f"sich nicht prüfen ({note}).", details + [("Herkunft", "nicht geprüft")])

    verify = cb.get("verify")
    if not isinstance(verify, str) or not verify:
        return lud06, Result(FAIL, "fehlt", "Der LNURL-Server liefert keinen Verify-Link (LUD-21). Shops und Apps "
                             "können dann nicht nachsehen, ob eine Zahlung angekommen ist.")
    if https_only and urllib.parse.urlsplit(verify).scheme != "https":
        return lud06, Result(FAIL, "Fehler", "Der Verify-Link ist nicht verschlüsselt (kein https).")
    try:
        ver = fetch(verify, timeout=15, https_only=https_only)
    except FetchError as exc:
        return lud06, Result(FAIL, "Fehler", f"Der Verify-Link antwortet nicht ({exc}).")
    if not isinstance(ver, dict) or str(ver.get("status", "")).upper() != "OK":
        reason = str(ver.get("reason", "")) if isinstance(ver, dict) else ""
        return lud06, Result(FAIL, "Fehler", "Der Verify-Link meldet einen Fehler" + (f": {reason[:200]}" if reason else "."))
    if not isinstance(ver.get("settled"), bool):
        return lud06, Result(FAIL, "Fehler", "Der Verify-Link nennt keinen Zahlungsstatus (settled).")
    vdetails = [("Verify-Link", urllib.parse.urlsplit(verify).netloc),
                ("Status", "bezahlt" if ver["settled"] else "offen")]
    if ver["settled"]:
        return lud06, Result(WARN, "seltsam", "Der Verify-Link meldet die unbezahlte Testrechnung als bezahlt.",
                             vdetails)
    if isinstance(ver.get("pr"), str) and ver["pr"].lower() != pr.lower():
        return lud06, Result(WARN, "andere", "Der Verify-Link antwortet, nennt aber eine andere Rechnung.", vdetails)
    return lud06, Result(OK, "OK", "Der Verify-Link meldet den Status der Testrechnung (offen, wie erwartet).",
                         vdetails)


# --------------------------------------------------------------------------
# Einstellungen
# --------------------------------------------------------------------------

class Store:
    def __init__(self, data_dir: str):
        self.path = os.path.join(data_dir, "config.json")
        self.lock = threading.Lock()
        self.error = ""
        self.data = self._load()
        if not HEX64.match(str(self.data.get("client_secret", ""))):
            self.data["client_secret"] = new_secret().hex()
            try:
                self._save()
            except OSError:
                pass  # steht in self.error und auf der Seite

    def _load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"Einstellungen nicht lesbar: {exc.__class__.__name__}\n")
            return {}

    def _save(self) -> None:
        tmp = self.path + ".tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh)
            os.replace(tmp, self.path)
            self.error = ""
        except OSError as exc:
            self.error = (f"Einstellungen lassen sich nicht speichern ({exc.__class__.__name__}). "
                          "Nach einem Neustart der App sind sie weg.")
            raise

    def get(self, key: str, default=None):
        with self.lock:
            return self.data.get(key, default)

    def update(self, **values) -> None:
        with self.lock:
            self.data.update(values)
            self._save()

    def connection(self) -> NwcConnection | None:
        with self.lock:
            d = dict(self.data)
        if not (HEX64.match(str(d.get("wallet_pubkey", ""))) and d.get("relays")):
            return None
        return NwcConnection(wallet_pubkey=d["wallet_pubkey"], relays=list(d["relays"]),
                             secret=d["client_secret"], lud16=d.get("lud16", ""))

    def client_pubkey(self) -> str:
        return xonly_pubkey(bytes.fromhex(self.get("client_secret"))).hex()


# --------------------------------------------------------------------------
# Überwachung
# --------------------------------------------------------------------------

class Monitor:
    def __init__(self, store: Store, hub_url: str, intervals: dict, nwc_timeout: float = 20,
                 hub_check=check_hub, nwc_check=check_nwc, lnurl_check=check_lnurl, client_factory=NwcClient,
                 clock=time.time):
        self.store = store
        self.hub_url = hub_url
        self.intervals = intervals
        self.nwc_timeout = nwc_timeout
        self.hub_check, self.nwc_check, self.lnurl_check = hub_check, nwc_check, lnurl_check
        self.client_factory = client_factory
        self.clock = clock
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.results = {k: Result(WAIT, "…", "Noch nicht geprüft.") for k in CHECKS}
        self.events: deque = deque(maxlen=40)
        self.due = {"hub": 0.0, "nwc": 0.0, "lnurl": 0.0}
        self.busy = ""
        self.add_event("ℹ️", f"{APP_NAME} {VERSION} gestartet.")

    # -- Zustand ----------------------------------------------------------

    def add_event(self, icon: str, text: str) -> None:
        with self.lock:
            self.events.appendleft({"time": self.clock(), "icon": icon, "text": text})

    def set_result(self, key: str, result: Result) -> None:
        result.checked_at = self.clock()
        with self.lock:
            old = self.results[key]
            self.results[key] = result
        # Bei NWC ändert sich die Antwortzeit ständig, dort zählt nur der Zustand.
        changed = old.state != result.state or (key != "nwc" and old.short != result.short)
        if old.state != WAIT and changed:
            self.add_event(result.icon, f"{TITLES[key]}: {result.message}")

    def client(self) -> NwcClient | None:
        """NWC-Client oder None, wenn nicht eingerichtet. ValueError bei kaputtem Schlüssel."""
        conn = self.store.connection()
        return self.client_factory(conn, timeout=self.nwc_timeout) if conn else None

    def lookup(self, invoice: str):
        try:
            client = self.client()
        except ValueError:
            return None, "der Wallet-Schlüssel ist ungültig"
        if client is None:
            return None, "NWC ist nicht eingerichtet"
        try:
            client.request("lookup_invoice", {"invoice": invoice})
            return True, ""
        except NwcError as exc:
            if exc.code == "NOT_FOUND":
                return False, ""
            return None, f"NWC meldet {exc.code}"
        except (NwcUnreachable, OSError, ValueError, WsError):
            return None, "NWC antwortet nicht"

    # -- Prüfungen -------------------------------------------------------

    def run_hub(self) -> None:
        before = self.results["hub"].state
        result = self.hub_check(self.hub_url)
        self.set_result("hub", result)
        if result.state == OK and before not in (OK, WAIT):
            # Hub ist gerade (wieder) angelaufen: die anderen Prüfungen nachziehen.
            self.due["nwc"] = self.due["lnurl"] = 0.0
        self.due["hub"] = self.clock() + self.intervals["hub"]

    def run_nwc(self) -> None:
        try:
            result = self.nwc_check(self.client())
        except ValueError:
            result = Result(FAIL, "Schlüssel", "Der Wallet-Schlüssel der NWC-Verbindung ist ungültig. "
                            "Bitte die Verbindung trennen und neu einrichten.")
        self.set_result("nwc", result)
        retry = result.state == FAIL and self.store.connection() is not None
        self.due["nwc"] = self.clock() + (min(60, self.intervals["nwc"]) if retry else self.intervals["nwc"])

    def run_lnurl(self) -> None:
        address = self.store.get("address", "")
        lud06, lud21 = self.lnurl_check(address, lookup=self.lookup)
        self.set_result("lud06", lud06)
        self.set_result("lud21", lud21)
        retry = FAIL in (lud06.state, lud21.state) and address
        self.due["lnurl"] = self.clock() + (min(300, self.intervals["lnurl"]) if retry else self.intervals["lnurl"])

    def run_due(self) -> None:
        for name, func in (("hub", self.run_hub), ("nwc", self.run_nwc), ("lnurl", self.run_lnurl)):
            if self.due[name] <= self.clock():
                self.busy = name
                try:
                    func()
                except Exception as exc:  # nie die Schleife verlieren
                    sys.stderr.write(f"Prüfung {name} fehlgeschlagen: {exc.__class__.__name__}\n")
                    keys = ("lud06", "lud21") if name == "lnurl" else (name,)
                    for k in keys:
                        self.set_result(k, Result(FAIL, "Fehler", f"Interner Fehler bei der Prüfung "
                                                  f"({exc.__class__.__name__})."))
                    self.due[name] = self.clock() + 60
                finally:
                    self.busy = ""

    def loop(self) -> None:
        while True:
            self.run_due()
            wait = max(0.5, min(self.due.values()) - self.clock())
            self.wake.wait(wait)
            self.wake.clear()

    def check_now(self, which=("hub", "nwc", "lnurl")) -> None:
        for name in which:
            self.due[name] = 0.0
        self.wake.set()

    # -- Ausgabe -----------------------------------------------------------

    def widget(self) -> dict:
        with self.lock:
            items = [{"title": TITLES[k], "text": f"{self.results[k].icon} {self.results[k].short}"} for k in CHECKS]
        return {"type": "four-stats", "refresh": "30s", "link": "", "items": items}

    def status(self, hub_web_port: int) -> dict:
        with self.lock:
            checks = [{"key": k, "title": TITLES[k], "state": r.state, "icon": r.icon, "short": r.short,
                       "message": r.message, "details": [list(d) for d in r.details], "checked_at": r.checked_at}
                      for k, r in self.results.items()]
            events = list(self.events)
        conn = self.store.connection()
        return {
            "version": VERSION,
            "busy": self.busy,
            "checks": checks,
            "events": events,
            "intervals": self.intervals,
            "setup": {
                "connected": conn is not None,
                "client_pubkey": self.store.client_pubkey(),
                "wallet_pubkey": short_key(conn.wallet_pubkey) if conn else "",
                "relays": conn.relays if conn else [],
                "address": self.store.get("address", ""),
                "lud16": self.store.get("lud16", ""),
                "hub_port": hub_web_port,
                "methods": " ".join(REQUEST_METHODS),
                "store_error": self.store.error,
            },
        }


# --------------------------------------------------------------------------
# Weboberfläche
# --------------------------------------------------------------------------

PAGE = r"""<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Alby-Widget</title>
<style>
:root{--bg:#f4f7f9;--card:#fff;--ink:#14212b;--muted:#5b6b78;--line:#dde5ea;--blue:#0f3d57;
--green:#1f9d63;--orange:#e08a1e;--red:#d0453a}
@media (prefers-color-scheme:dark){:root{--bg:#0d1820;--card:#15242f;--ink:#e6eef3;--muted:#93a6b4;--line:#243845}}
*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--ink)}
main{max-width:880px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:1.6rem;margin:.2em 0}h2{font-size:1.15rem;margin:1.6em 0 .5em}h3{font-size:1rem;margin:0 0 .3em}
.lead{color:var(--muted);margin-top:0}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;margin:14px 0}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.tile{border-radius:12px;padding:14px;border:1px solid var(--line);background:var(--card)}
.tile .t{color:var(--muted);font-size:.9rem}.tile b{display:block;font-size:1.25rem;margin-top:2px}
.tile.ok{border-left:5px solid var(--green)}.tile.warn{border-left:5px solid var(--orange)}
.tile.fail{border-left:5px solid var(--red)}.tile.off,.tile.wait{border-left:5px solid var(--line)}
button{background:var(--blue);color:#fff;border:0;border-radius:10px;padding:10px 18px;font-size:1rem;cursor:pointer}
button.ghost{background:transparent;color:var(--ink);border:1px solid var(--line)}
button:disabled{opacity:.6;cursor:wait}
input,textarea{width:100%;font:15px/1.4 system-ui,sans-serif;padding:9px 10px;border-radius:10px;border:1px solid var(--line);
background:var(--bg);color:var(--ink)}
textarea{min-height:80px;font-family:ui-monospace,Menlo,monospace;font-size:13px}
.row{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-top:12px}
.small{font-size:.88rem;color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:.9rem;margin-top:8px}
td{padding:5px 6px;border-top:1px solid var(--line);vertical-align:top;word-break:break-word}
td:first-child{color:var(--muted);white-space:nowrap;width:1%}
.mono{font-family:ui-monospace,Menlo,monospace;font-size:.85rem;word-break:break-all}
.err{border-left:4px solid var(--red)}.note{border-left:4px solid var(--orange)}
details summary{cursor:pointer;font-weight:600}
ul.ev{list-style:none;padding:0;margin:0}ul.ev li{padding:6px 0;border-top:1px solid var(--line);font-size:.92rem}
ul.ev li:first-child{border-top:0}
</style></head><body><main>
<h1>Alby-Widget</h1>
<p class="lead">Zeigt, ob dein Alby Hub läuft und Zahlungen annimmt: über NWC und über deine Lightning-Adresse
(LUD-06 und LUD-21). Das Ergebnis steht auch als Widget auf dem Startbildschirm.</p>

<div id="connectBack"></div>
<div id="storeErr"></div>
<div class="tiles" id="tiles"></div>
<div class="row"><button id="now">Jetzt prüfen</button><span id="busy" class="small"></span></div>
<div id="cards"></div>

<h2>Einrichten</h2>
<div class="card" id="setup"></div>
<div class="card">
<h3>Lightning-Adresse</h3>
<p class="small">Diese Adresse ruft der Check auf wie eine zahlende Wallet. Leer lassen, wenn du keine hast.</p>
<div class="row"><input id="addr" placeholder="name@getalby.com" autocomplete="off" spellcheck="false" style="flex:1;min-width:220px">
<button id="saveAddr">Speichern</button></div>
<p class="small" id="addrMsg"></p>
</div>

<h2>Letzte Ereignisse</h2>
<div class="card"><ul class="ev" id="events"></ul></div>

<h2>Was wird geprüft?</h2>
<div class="card">
<p><b>Alby Hub</b> (alle <span data-int="hub"></span>): Der Check fragt Alby Hub direkt auf diesem Umbrel, ob er entsperrt
ist und seine Relays erreicht. Nach einem Neustart bleibt Alby Hub gesperrt, bis jemand das Passwort eingibt. Bis dahin
kommt keine Zahlung an.</p>
<p><b>NWC</b> (alle <span data-int="nwc"></span>): Eine verschlüsselte Anfrage geht über das Relay an deinen Hub, und
der Check misst, wie schnell die Antwort kommt. Diesen Weg nehmen auch Alby Go, die Browser-Erweiterung und Nostr-Apps.</p>
<p><b>LUD-06</b> (alle <span data-int="lnurl"></span>): Der Check ruft deine Lightning-Adresse auf wie eine zahlende Wallet
und lässt sich eine Rechnung über 1 sat ausstellen. Geprüft werden Betrag und Beschreibung, und per NWC, ob die Rechnung
wirklich von deinem Hub stammt.</p>
<p><b>LUD-21</b>: Der Verify-Link dieser Rechnung muss ihren Status melden. Darüber sehen Shops und Apps, ob eine Zahlung
angekommen ist.</p>
</div>
<h2>Grenzen</h2>
<div class="card small">
<p>Eine ausgestellte Rechnung heißt noch nicht, dass jede Zahlung durchkommt. Dafür braucht dein Hub genug eingehende
Liquidität in offenen Kanälen, und das zeigt nur eine echte Zahlung.</p>
<p>Jede LUD-06-Prüfung legt eine unbezahlte Rechnung über 1 sat an. Sie verfällt von selbst und taucht in der
Transaktionsliste von Alby Hub nicht auf.</p>
<p>Die Prüfungen von NWC und Lightning-Adresse gehen ins Internet (zum Relay und zum Server deiner Lightning-Adresse),
genau wie jede Zahlung auch. Die Prüfung von Alby Hub bleibt auf dem Umbrel.</p>
</div>
<p class="small" id="ver"></p>
</main>
<script>
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e};
const when=t=>t?new Date(t*1000).toLocaleString('de-DE',{dateStyle:'short',timeStyle:'medium'}):'noch nie';
const dur=s=>s>=3600?(s/3600)+' Stunde'+(s===3600?'':'n'):s>=60?(s/60)+' Minute'+(s===60?'':'n'):s+' Sekunden';
let st=null,addrDirty=false;
async function post(path,data){
  const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data||{})});
  let j={};try{j=await r.json()}catch(e){}
  if(!r.ok)throw new Error(j.error||r.statusText);return j}
async function load(){
  try{const r=await fetch('api/status');st=await r.json();render()}catch(e){}
}
function render(){
  const tiles=$('tiles');tiles.textContent='';
  for(const c of st.checks){const t=el('div','tile '+c.state);t.append(el('div','t',c.title),el('b',null,c.icon+' '+c.short));tiles.append(t)}
  const cards=$('cards');cards.textContent='';
  for(const c of st.checks){
    const d=el('div','card');d.append(el('h3',null,c.icon+' '+c.title),el('p',null,c.message));
    if(c.details.length){const tb=el('table');for(const [k,v] of c.details){const tr=el('tr');tr.append(el('td',null,k),el('td',null,v));tb.append(tr)}d.append(tb)}
    d.append(el('p','small','Zuletzt geprüft: '+when(c.checked_at)));cards.append(d)}
  $('busy').textContent=st.busy?'Prüfe gerade …':'';
  for(const s of document.querySelectorAll('[data-int]'))s.textContent=dur(st.intervals[s.dataset.int]);
  const ev=$('events');ev.textContent='';
  for(const e of st.events){const li=el('li');li.append(el('span','small',when(e.time)+'  '),document.createTextNode(' '+e.icon+' '+e.text));ev.append(li)}
  $('storeErr').textContent='';if(st.setup.store_error)$('storeErr').append(el('div','card err',st.setup.store_error));
  if(!addrDirty&&document.activeElement!==$('addr'))$('addr').value=st.setup.address||'';
  renderSetup();
  $('ver').textContent=APP+' '+st.version+' · inoffiziell, nicht von Alby';
}
const APP='Alby-Widget';
function hubBase(){return location.protocol+'//'+location.hostname+':'+st.setup.hub_port}
function renderSetup(){
  const s=st.setup,box=$('setup');if(box.dataset.connected===String(s.connected)&&box.childElementCount)return;
  box.dataset.connected=String(s.connected);box.textContent='';
  if(s.connected){
    box.append(el('h3',null,'NWC-Verbindung'));
    const tb=el('table');for(const [k,v] of [['Wallet-Schlüssel',s.wallet_pubkey],['Relay',s.relays.join(', ')],['Schlüssel dieser App',s.client_pubkey]]){
      const tr=el('tr');tr.append(el('td',null,k),el('td','mono',v));tb.append(tr)}
    box.append(tb,el('p','small','Die Verbindung darf nur Node-Infos lesen und den Status von Rechnungen abfragen. Geld bewegen kann sie nicht.'));
    const b=el('button','ghost','Verbindung trennen');b.onclick=async()=>{
      if(!confirm('Verbindung trennen? Danach in Alby Hub die Verbindung „'+APP+'“ löschen.'))return;
      try{await post('api/disconnect');box.textContent='';load()}catch(e){alert(e.message)}};
    const row=el('div','row');row.append(b);box.append(row);return}
  box.append(el('h3',null,'Mit Alby Hub verbinden'));
  box.append(el('p',null,'Öffnet Alby Hub mit einer vorbereiteten Verbindung, die nur lesen darf („Read your node info“ und „Lookup status of invoices“). Dort bestätigen, danach geht es automatisch hierher zurück. Alby Hub muss dafür entsperrt sein.'));
  const b=el('button',null,'Mit Alby Hub verbinden');b.onclick=()=>{
    const q=new URLSearchParams({name:APP,pubkey:s.client_pubkey,request_methods:s.methods,return_to:location.origin+location.pathname});
    location.href=hubBase()+'/apps/new?'+q.toString()};
  const row=el('div','row');row.append(b);box.append(row);
  box.append(el('p','small','Der Schlüssel für diese Verbindung wird auf diesem Umbrel erzeugt und verlässt ihn nicht. Alby Hub erfährt nur den öffentlichen Teil.'));
  const det=el('details');det.append(el('summary',null,'Andere Wallet oder Alby Hub woanders: Verbindungs-Code einfügen'));
  det.append(el('p','small','In der Wallet eine NWC-Verbindung mit den Rechten get_info und lookup_invoice anlegen und den Code (nostr+walletconnect://…) hier einfügen. Bitte keine Verbindung mit Zahlungsrecht verwenden.'));
  const ta=el('textarea');ta.spellcheck=false;ta.autocomplete='off';ta.placeholder='nostr+walletconnect://…';
  const sb=el('button',null,'Speichern');const msg=el('p','small');
  sb.onclick=async()=>{try{await post('api/connection-string',{uri:ta.value});ta.value='';box.textContent='';load()}catch(e){msg.textContent=e.message}};
  const r2=el('div','row');r2.append(sb);det.append(ta,r2,msg);box.append(det);
}
function handleReturn(){
  const q=new URLSearchParams(location.search);const pk=q.get('pubkey'),relays=q.getAll('relay');
  if(!pk||!relays.length)return;
  const c=el('div','card note');c.append(el('h3',null,'Verbindung von Alby Hub übernehmen?'));
  const tb=el('table');for(const [k,v] of [['Wallet-Schlüssel',pk],['Relay',relays.join(', ')],['Lightning-Adresse',q.get('lud16')||'–']]){
    const tr=el('tr');tr.append(el('td',null,k),el('td','mono',v));tb.append(tr)}
  const b=el('button',null,'Übernehmen');const x=el('button','ghost','Verwerfen');const m=el('p','small');
  const done=()=>{history.replaceState(null,'',location.pathname);$('connectBack').textContent=''};
  b.onclick=async()=>{try{await post('api/connect',{wallet_pubkey:pk,relays:relays,lud16:q.get('lud16')||''});done();$('setup').textContent='';load()}catch(e){m.textContent=e.message}};
  x.onclick=done;const row=el('div','row');row.append(b,x);c.append(tb,row,m);$('connectBack').append(c)}
$('now').onclick=async()=>{$('now').disabled=true;try{await post('api/check');setTimeout(load,1500)}finally{setTimeout(()=>{$('now').disabled=false},3000)}};
$('addr').oninput=()=>{addrDirty=true};
$('saveAddr').onclick=async()=>{$('addrMsg').textContent='';try{await post('api/address',{address:$('addr').value});addrDirty=false;$('addrMsg').textContent='Gespeichert, wird gleich geprüft.';setTimeout(load,1500)}catch(e){$('addrMsg').textContent=e.message}};
handleReturn();load();setInterval(load,5000);
</script></body></html>
"""


class App:
    def __init__(self, store: Store, monitor: Monitor, hub_web_port: int):
        self.store = store
        self.monitor = monitor
        self.hub_web_port = hub_web_port

    def status(self) -> dict:
        return self.monitor.status(self.hub_web_port)

    def _save(self, **values) -> tuple[int, dict] | None:
        try:
            self.store.update(**values)
        except OSError:
            return 500, {"error": self.store.error}
        return None

    def handle(self, path: str, data: dict) -> tuple[int, dict]:
        if path == "/api/check":
            self.monitor.check_now()
            return 202, {"ok": True}

        if path == "/api/address":
            address = str(data.get("address", "")).strip().lower()
            if address.startswith("lightning:"):
                address = address[10:]
            if address and not valid_address(address):
                return 400, {"error": "Das ist keine Lightning-Adresse (name@domain)."}
            err = self._save(address=address)
            if err:
                return err
            self.monitor.check_now(("lnurl",))
            return 200, {"ok": True}

        if path == "/api/connect":
            wallet = str(data.get("wallet_pubkey", "")).strip().lower()
            relays = data.get("relays")
            lud16 = str(data.get("lud16", "")).strip().lower()
            if not HEX64.match(wallet) or not valid_xonly(wallet):
                return 400, {"error": "Ungültiger Wallet-Schlüssel."}
            if not isinstance(relays, list) or not relays or not all(isinstance(r, str) and valid_relay(r) for r in relays):
                return 400, {"error": "Ungültige Relay-Adresse."}
            values = {"wallet_pubkey": wallet, "relays": relays[:5],
                      "lud16": lud16 if valid_address(lud16) else ""}
            if values["lud16"] and not self.store.get("address"):
                values["address"] = values["lud16"]
            err = self._save(**values)
            if err:
                return err
            self.monitor.add_event("🔗", "NWC-Verbindung mit Alby Hub eingerichtet.")
            self.monitor.check_now()
            return 200, {"ok": True}

        if path == "/api/connection-string":
            try:
                conn = parse_nwc_uri(str(data.get("uri", "")))
            except ValueError as exc:
                return 400, {"error": str(exc)}
            values = {"wallet_pubkey": conn.wallet_pubkey, "relays": conn.relays,
                      "client_secret": conn.secret, "lud16": conn.lud16}
            if conn.lud16 and not self.store.get("address"):
                values["address"] = conn.lud16
            err = self._save(**values)
            if err:
                return err
            self.monitor.add_event("🔗", "NWC-Verbindung per Code eingerichtet.")
            self.monitor.check_now()
            return 200, {"ok": True}

        if path == "/api/disconnect":
            # Neuer Schlüssel: Die alte Verbindung in Alby Hub ist damit wertlos.
            err = self._save(wallet_pubkey="", relays=[], lud16="", client_secret=new_secret().hex())
            if err:
                return err
            self.monitor.add_event("✂️", "NWC-Verbindung getrennt.")
            self.monitor.check_now()
            return 200, {"ok": True}

        return 404, {"error": "Nicht gefunden"}


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "alby-widget"
        sys_version = ""

        def log_message(self, fmt, *args):
            # Nur Methode und Pfad, nie Inhalte. Die Abfragen des Widgets nicht.
            path = self.path.split("?")[0]
            if path not in ("/widgets/status", "/api/status"):
                sys.stderr.write(f"{self.command} {path}\n")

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
            elif path == "/widgets/status":
                self._json(200, app.monitor.widget())
            else:
                self._json(404, {"error": "Nicht gefunden"})

        def do_POST(self):
            path = self.path.split("?")[0]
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
            if length > MAX_BODY:
                return self._json(413, {"error": "Anfrage zu groß."})
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._json(400, {"error": "Ungültige Anfrage."})
            if not isinstance(data, dict):
                return self._json(400, {"error": "Ungültige Anfrage."})
            code, body = app.handle(path, data)
            self._json(code, body)

    return Handler


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "/data")
    hub_url = os.environ.get("ALBYHUB_URL", "http://albyhub_server_1:8080").strip()
    hub_web_port = env_int("ALBYHUB_WEB_PORT", 59000, 1)
    intervals = {
        "hub": env_int("HUB_INTERVAL", 30, 10),
        "nwc": env_int("NWC_INTERVAL", 300, 60),
        "lnurl": env_int("LNURL_INTERVAL", 1800, 300),
    }
    store = Store(data_dir)
    monitor = Monitor(store, hub_url, intervals, nwc_timeout=env_int("NWC_TIMEOUT", 20, 5))
    threading.Thread(target=monitor.loop, name="monitor", daemon=True).start()
    httpd = ThreadingHTTPServer(("0.0.0.0", port), make_handler(App(store, monitor, hub_web_port)))
    print(f"{APP_NAME} {VERSION} lauscht auf Port {port}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
