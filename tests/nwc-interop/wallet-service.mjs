// Gegenstelle für den Interop-Test des Alby-Widgets.
//
// Startet ein kleines Nostr-Relay (ws) und dahinter Albys eigene
// NWC-Wallet-Service-Implementierung aus @getalby/sdk. Der Python-Client muss
// mit beiden zurechtkommen: Das Relay prüft jede Signatur mit nostr-tools,
// der Wallet-Service entschlüsselt NIP-44 mit Albys Code.
//
// Aufruf: node wallet-service.mjs <client-pubkey> <bekannte-rechnung>
// Gibt eine Zeile JSON aus ({relay, wallet_pubkey}) und läuft, bis stdin endet.

import { WebSocketServer } from "ws";
import { NWCWalletService, NWCWalletServiceKeyPair } from "@getalby/sdk/nwc";
import { generateSecretKey, getPublicKey, verifyEvent } from "nostr-tools/pure";

const [clientPubkey, knownInvoice] = process.argv.slice(2);

// -- Relay ------------------------------------------------------------------

const subs = new Map(); // Verbindung -> Map(Abo-ID -> Filter)

function matches(f, ev) {
  if (f.ids && !f.ids.includes(ev.id)) return false;
  if (f.kinds && !f.kinds.includes(ev.kind)) return false;
  if (f.authors && !f.authors.includes(ev.pubkey)) return false;
  if (f.since && ev.created_at < f.since) return false;
  if (f.until && ev.created_at > f.until) return false;
  for (const [key, values] of Object.entries(f)) {
    if (key[0] !== "#") continue;
    if (!ev.tags.some((t) => t[0] === key.slice(1) && values.includes(t[1]))) return false;
  }
  return true;
}

function sendFragmented(ws, text) {
  // Zwei Frames (Text + Fortsetzung), damit der Client Fragmente zusammensetzen muss.
  const cut = Math.floor(text.length / 2);
  ws.send(text.slice(0, cut), { fin: false });
  ws.send(text.slice(cut), { fin: true });
}

const wss = new WebSocketServer({ host: "127.0.0.1", port: 0 });
wss.on("connection", (ws) => {
  const mine = new Map();
  subs.set(ws, mine);
  ws.ping(Buffer.from("hallo")); // Der Client muss mit Pong antworten und weitermachen.
  ws.on("message", (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      return;
    }
    if (msg[0] === "EVENT") {
      const ev = msg[1];
      if (!verifyEvent(ev)) {
        ws.send(JSON.stringify(["OK", ev.id, false, "invalid: bad signature"]));
        return;
      }
      ws.send(JSON.stringify(["OK", ev.id, true, ""]));
      for (const [client, m] of subs) {
        for (const [id, filters] of m) {
          if (filters.some((f) => matches(f, ev))) sendFragmented(client, JSON.stringify(["EVENT", id, ev]));
        }
      }
    } else if (msg[0] === "REQ") {
      const [, id, ...filters] = msg;
      mine.set(id, filters);
      ws.send(JSON.stringify(["EOSE", id]));
    } else if (msg[0] === "CLOSE") {
      mine.delete(msg[1]);
    }
  });
  ws.on("close", () => subs.delete(ws));
});
await new Promise((resolve) => wss.once("listening", resolve));
const relayUrl = `ws://127.0.0.1:${wss.address().port}`;

// -- Wallet-Service -----------------------------------------------------------

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const walletSecret = hex(generateSecretKey());
const walletPubkey = getPublicKey(Buffer.from(walletSecret, "hex"));

const service = new NWCWalletService({ relayUrls: [relayUrl] });
const keypair = new NWCWalletServiceKeyPair(walletSecret, clientPubkey);

await service.subscribe(keypair, {
  getInfo: async () => ({
    result: {
      alias: "Interop-Hub",
      color: "#ff9900",
      pubkey: "02" + "11".repeat(32),
      network: "mainnet",
      block_height: 900000,
      block_hash: "00".repeat(32),
      methods: ["get_info", "lookup_invoice"],
    },
    error: undefined,
  }),
  lookupInvoice: async (request) =>
    request.invoice === knownInvoice
      ? {
          result: {
            type: "incoming",
            state: "pending",
            invoice: request.invoice,
            description: "",
            description_hash: "",
            preimage: "",
            payment_hash: "00".repeat(32),
            amount: 1000,
            fees_paid: 0,
            settled_at: 0,
            created_at: Math.floor(Date.now() / 1000),
            expires_at: Math.floor(Date.now() / 1000) + 600,
          },
          error: undefined,
        }
      : { result: undefined, error: { code: "NOT_FOUND", message: "transaction not found" } },
});

console.log(JSON.stringify({ relay: relayUrl, wallet_pubkey: walletPubkey }));

process.stdin.on("end", () => {
  service.close();
  wss.close();
  process.exit(0);
});
process.stdin.resume();
