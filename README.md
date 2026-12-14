# Bitcoinlighthouse App Store für umbrelOS

Kleine Apps für umbrelOS: zuverlässigere Backups, ein Quanten-Check für die eigene Wallet und
ein Status-Widget für Alby Hub.
Installation ohne Terminal:
**App Store → ⋯ → Community App Stores** und `https://github.com/cypherpunk21/bitcoinlighthouse-umbrel`
hinzufügen.

| App | Wofür |
|---|---|
| [Netzlaufwerk-Wächter](#netzlaufwerk-wächter) | Hängt abgerissene Netzwerkfreigaben (SMB) automatisch neu ein, z. B. für Backups auf ein NAS |
| [Backup-Spiegel](#backup-spiegel) | Kopiert das Umbrel-Backup von der USB-Platte jede Nacht per SFTP auf eine Hetzner Storage Box |
| [Quanten-Check](#quanten-check) | Zeigt per Ampel, welche Bitcoin auf Adressen mit offengelegtem Schlüssel liegen, geprüft nur gegen die eigene Node |
| [Alby-Widget](#alby-widget) | Widget auf dem Startbildschirm: Läuft Alby Hub so, dass NWC-Zahlungen und die Lightning-Adresse (LUD-06, LUD-21) funktionieren? |

---

# Netzlaufwerk-Wächter

Eine kleine Umbrel-App, die abgerissene Netzwerkfreigaben (SMB) wieder in Gang bringt.
Gedacht für Backups auf ein NAS, einen zweiten Umbrel oder eine Storage Box: Nach einem
IP-Wechsel des Routers oder einem kurzen Netzausfall läuft das Backup wieder von selbst,
ohne Neustart und ohne Terminal.

## Das Problem

Reißt die SMB-Verbindung ab, bleibt im Kernel ein toter Mount zurück. umbrelOS prüft jede
Minute mit `mountpoint`, ob die Freigabe eingehängt ist
(`packages/umbreld/source/modules/files/network-storage.ts`). `mountpoint` greift dabei auf
den Pfad zu, bekommt `EHOSTDOWN` und meldet „nicht eingehängt“. umbrelOS will daraufhin neu
einhängen, scheitert aber schon am `mkdir` auf dem toten Pfad. Beim Aufräumen hängt es den
toten Mount nicht aus, weil `mountpoint` ihn ja nicht als eingehängt erkennt. Ergebnis:
„host is down“ im Backup, „nicht verbunden“ in Dateien, bis zum Neustart.

## Was der Wächter macht

1. Er liest jede Minute die Mount-Tabelle des Systems, ohne die Pfade anzufassen.
2. Jede SMB-Freigabe im Netzwerkordner von umbrelOS muss innerhalb von 20 Sekunden ein
   Verzeichnis-Listing liefern. Das stößt nebenbei auch die automatische Wiederverbindung
   des Kernels an.
3. Antwortet eine Freigabe dreimal in Folge nicht, hängt er sie aus (`umount -l`).
4. Den Rest erledigt umbrelOS: Seine Minutenschleife hängt die Freigabe wieder ein, sobald
   der Server erreichbar ist. Das nächste stündliche Backup läuft normal.

Die Statusseite (App öffnen) zeigt den Zustand jeder Freigabe und die letzten Ereignisse.
Kommt eine Freigabe nach 10 Minuten nicht zurück, steht dort ein Hinweis. Dann liegt es
nicht mehr am toten Mount, sondern am Weg zum Server (z. B. Port 445 gesperrt).

## Installation auf dem Umbrel (ohne Terminal)

1. **App Store** öffnen → oben rechts **⋯** → **Community App Stores**.
2. `https://github.com/cypherpunk21/bitcoinlighthouse-umbrel` einfügen und hinzufügen.
3. Im neuen Store **Netzlaufwerk-Wächter** installieren.
4. App öffnen: Die Statusseite listet die eingehängten Freigaben.

## Testen

Zum Testen reicht eine beliebige SMB-Freigabe, auch eine vom Laptop im Heimnetz.

1. Freigabe in umbrelOS hinzufügen und im Wächter prüfen, dass sie als **Verbunden** steht.
2. Ausfall simulieren, z. B. per SSH auf dem Umbrel den SMB-Verkehr sperren:
   ```sh
   sudo iptables -I OUTPUT -p tcp --dport 445 -j DROP
   ```
   Alternativ das Netzwerkkabel des Servers ein paar Minuten abziehen.
3. Nach etwa 3–4 Minuten meldet der Wächter **Tote Verbindung ausgehängt**.
4. Sperre wieder aufheben:
   ```sh
   sudo iptables -D OUTPUT -p tcp --dport 445 -j DROP
   ```
5. Innerhalb von etwa einer Minute steht im Wächter **umbrelOS hat … wieder eingehängt**, und in
   Dateien ist die Freigabe wieder verbunden. **Einstellungen → Backups → Jetzt sichern** prüft,
   ob das Backup durchläuft.

Wer erst nur beobachten will: In `docker-compose.yml` `DRY_RUN: "true"` setzen. Dann meldet der
Wächter nur, was er tun würde.

## Grenzen

- Ist der Server dauerhaft nicht erreichbar (z. B. weil ein VPN oder der Provider Port 445
  sperrt), kann niemand einhängen. Der Wächter zeigt das dann an.
- Apps, denen du in umbrelOS 2.x einen Ordner auf der Netzwerkfreigabe zugewiesen hast, sehen
  nach dem Neueinhängen möglicherweise erst nach einem Neustart der App wieder die Freigabe.
- Der Container läuft mit `privileged: true` und `pid: host`, weil er Mounts auf dem System
  aushängen muss. Er liest keine Dateien und ändert keine Daten. Der ganze Code steckt in
  einer Datei (`image/waechter.py`, nur Python-Standardbibliothek), damit man ihn prüfen kann.

## Neue Version veröffentlichen

1. Version an drei Stellen anheben, beim Wächter: `VERSION` in `image/waechter.py`, `version` in
   `lighthouse-netzlaufwerk-waechter/umbrel-app.yml` und den Image-Tag in
   `lighthouse-netzlaufwerk-waechter/docker-compose.yml`. Beim Backup-Spiegel entsprechend in
   `image-backup-spiegel/backup_spiegel.py` und `lighthouse-backup-spiegel/`, beim Quanten-Check in
   `image-quanten-check/quanten_check.py` und `lighthouse-quanten-check/`, beim Alby-Widget in
   `image-alby-widget/alby_widget.py` und `lighthouse-alby-widget/`.
2. Auf `main` pushen. Die GitHub-Action prüft, dass die Version an allen drei Stellen
   gleich ist, testet den Code und baut das Image für amd64 und arm64 nach
   `ghcr.io/cypherpunk21/netzlaufwerk-waechter`.
3. Umbrels mit installierter App bieten danach ein Update an.

Store-ID (`lighthouse`) und Name stehen in `umbrel-app-store.yml`. Wer sie ändert, muss
Ordnername, `id` in `umbrel-app.yml` und `APP_HOST` in `docker-compose.yml` mit ändern
(die App-ID muss mit der Store-ID beginnen).

---

# Backup-Spiegel

umbrelOS sichert sich verschlüsselt auf eine USB-Platte. Der Backup-Spiegel kopiert dieses Backup
jede Nacht auf eine Hetzner Storage Box oder einen anderen SFTP-Server. So liegt eine Kopie zu Hause
und eine außer Haus.

- **Funktioniert hinter jedem VPN und Router:** SFTP über Port 23, ausgehend. Jeder Abgleich baut eine
  frische Verbindung auf, nichts bleibt dauerhaft eingehängt.
- **Bleibt verschlüsselt:** Kopiert wird das fertige, von umbrelOS verschlüsselte Backup, 1:1. Die
  Storage Box sieht nur unlesbare Blöcke.
- **Ein Formular statt vieler Einstellungen:** Server, Benutzer, Passwort. Was gesichert wird und wie
  viele Stände es gibt, regelt weiterhin umbrelOS.

## Einrichten

1. In umbrelOS unter **Einstellungen → Backups** ein Backup auf eine USB-Platte einrichten.
2. Bei Hetzner in der Storage Box **SSH-Support** und **Externe Erreichbarkeit** einschalten.
   Empfehlung: einen **Sub-Account** nur für dieses Backup anlegen, beschränkt auf ein eigenes
   Verzeichnis.
3. Backup-Spiegel öffnen, Server (z. B. `u123456.your-storagebox.de`), Benutzer und Passwort
   eintragen, Port `23` lassen, **Speichern und Verbindung testen**.
4. Mit **Jetzt abgleichen** gleich die erste Kopie anstoßen. Danach läuft der Abgleich jede Nacht um
   die eingestellte Uhrzeit (Standard 03:30). Der erste Abgleich dauert je nach Größe und Upload
   Stunden, danach werden nur Änderungen übertragen.

Beim ersten Verbindungstest speichert die App den Hostschlüssel der Storage Box. Danach verweigert
sie jede Verbindung zu einem Server mit anderem Schlüssel.

## Wiederherstellen

1. Eine USB-Platte mit genug freiem Platz anschließen.
2. Im Backup-Spiegel unter **Zurückholen** auf **Backups auf der Storage Box anzeigen** klicken,
   Backup und Platte wählen, **Zurückholen**.
3. Die App legt auf der Platte den Ordner „Von der Storage Box zurückgeholt …“ an. In umbrelOS unter
   **Einstellungen → Backups → Wiederherstellen** (oder bei der Neuinstallation) diese Platte und
   diesen Ordner auswählen und mit dem Backup-Passwort wiederherstellen.

Bei einem Totalausfall des Umbrel geht das auch ohne die App: Den Ordner per SFTP (z. B. mit
FileZilla, Port 23) von der Storage Box auf eine Platte kopieren und in umbrelOS von dort
wiederherstellen.

## Gut zu wissen

- **Spiegel, kein Archiv:** Löscht umbrelOS alte Stände, verschwinden sie beim nächsten Abgleich auch
  auf der Storage Box. Als Schutz gegen versehentliches Löschen oder einen Angreifer mit Zugriff auf
  den Umbrel am besten bei Hetzner **automatische Snapshots** der Storage Box einschalten.
- **Abgezogene Platte:** Findet die App kein Backup auf einer USB-Platte, gleicht sie nicht ab und
  lässt die Kopie auf der Storage Box unverändert.
- **Laufendes Backup:** Sichert umbrelOS gerade, wartet der Abgleich bis zu 30 Minuten, bis es fertig
  ist.
- **Upload-Limit:** Bei langsamen Anschlüssen z. B. `2M` eintragen, damit der Upload die Leitung nicht
  blockiert.
- **Rechte:** Die App läuft mit `privileged: true` und `pid: host`, weil sie über das Dateisystem des
  Systems auf die USB-Platten zugreift. Der Code steckt in einer Datei
  (`image-backup-spiegel/backup_spiegel.py`, Python-Standardbibliothek plus rclone).

## Ende-zu-Ende-Test

Die GitHub-Action testet jeden Stand gegen einen echten SFTP-Server: Verbindungstest, Abgleich,
Nachziehen von Änderungen, Schutz bei abgezogener Platte, Warten auf ein laufendes Backup,
Zurückholen, falsches Passwort und geänderter Hostschlüssel. Lokal:

```sh
BACKUP_SPIEGEL_E2E="host:port:benutzer:passwort:/home/benutzer" python3 -m unittest tests.test_backup_spiegel_e2e -v
```

---

# Quanten-Check

Ein künftiger Quantencomputer könnte aus einem öffentlichen Schlüssel den privaten berechnen. Bei
den meisten Adressen steht in der Blockchain nur ein Hash des Schlüssels. Der Schlüssel selbst wird
erst beim Ausgeben öffentlich. Gefährdet sind deshalb:

- **Taproot-Adressen (bc1p…):** Der Schlüssel steht direkt im Output.
- **Adressen, von denen schon ausgegeben wurde und auf denen noch etwas liegt:** typisch bei
  wiederverwendeten Adressen.

Der Quanten-Check zeigt das per Ampel. Man fügt einen xpub/ypub/zpub, einen Wallet-Descriptor (z. B.
aus Sparrow) oder einzelne Adressen ein, mehrere untereinander. Die App leitet die Adressen selbst ab
und fragt nur den Electrum-Server auf demselben Umbrel.

- **Bleibt zu Hause:** Keine Verbindung ins Internet, nichts wird gespeichert, Eingaben landen in
  keinem Log. Darum gehört so ein Check auf die eigene Node. Ein xpub verrät alle Adressen und
  Schlüssel einer Wallet, auf einer fremden Website hätte man genau das Problem, das man prüfen will.
- **Findet den Server selbst:** erst electrs, dann Fulcrum. Festlegen lässt er sich über
  `ELECTRUM_HOST`, `ELECTRUM_PORT` und `ELECTRUM_SSL` in `docker-compose.yml`.
- **Nackter xpub:** Ohne Angabe des Typs werden Legacy, Nested SegWit, Native SegWit und Taproot
  abgesucht. Dabei fällt auch auf, wenn derselbe Schlüssel über einen anderen Adresstyp schon
  offengelegt wurde.
- **Gap-Limit:** Standard 20 wie in den meisten Wallets, in der App einstellbar (bis 200).
- Läuft ohne Root, ohne Volume, ohne erweiterte Rechte. Der Code steckt in einer Datei
  (`image-quanten-check/quanten_check.py`). Dazu kommt nur [embit](https://github.com/diybitcoinhardware/embit)
  für die Ableitung, per Prüfsumme festgenagelt.

Unterstützt: Einzelsignatur-Wallets (pkh, sh-wpkh, wpkh, tr) und Multisig-Descriptors (wsh, sh-wsh).
Nicht unterstützt: Testnet, Multisig als nackter Ypub/Zpub (dann den Descriptor einfügen).

---

# Alby-Widget

Inoffizielle App von Bitcoinlighthouse, nicht von Alby.

Alby Hub kann laufen und trotzdem keine Zahlung annehmen. Nach einem Neustart des Umbrel bleibt er
gesperrt, bis jemand das Passwort eingibt. Ein Relay kann weg sein, oder die Lightning-Adresse zeigt
auf eine andere Wallet. Das Alby-Widget prüft das laufend und zeigt es als Widget auf dem
Startbildschirm.

| Kachel | Was geprüft wird | Wie oft |
|---|---|---|
| **Alby Hub** | Entsperrt, Node läuft, Relays verbunden. Fragt `/api/info` direkt im Umbrel-Netz. | 30 s |
| **NWC** | Eine verschlüsselte Anfrage `get_info` geht über das Relay an den Hub (NIP-47, NIP-44). Angezeigt wird die Antwortzeit. | 5 min |
| **LUD-06** | Die Lightning-Adresse stellt eine Rechnung über 1 sat aus. Geprüft werden Betrag und Beschreibungs-Hash, und per `lookup_invoice`, ob die Rechnung von diesem Hub stammt. | 30 min |
| **LUD-21** | Der Verify-Link dieser Rechnung meldet ihren Status (offen). | 30 min |

Schlägt eine Prüfung fehl, kommt sie früher wieder dran: NWC nach einer Minute, die Lightning-Adresse
nach fünf. Wird Alby Hub nach dem Entsperren wieder grün, laufen NWC und Lightning-Adresse sofort
hinterher. Die App-Seite zeigt zu jeder Kachel die Einzelheiten und die letzten Zustandswechsel.

## Einrichten

1. **Alby-Widget** aus dem Store installieren. Es setzt Alby Hub voraus.
2. App öffnen und **Mit Alby Hub verbinden** klicken (Alby Hub muss dafür entsperrt sein). Alby Hub öffnet sich mit einer vorbereiteten
   Verbindung „Alby-Widget“, die nur zwei Rechte hat: *Read your node info* und *Lookup status of
   invoices*. Bestätigen. Alby Hub schickt dich zurück, dort **Übernehmen** klicken.
3. Die Lightning-Adresse aus Alby Hub wird mit übernommen. Eine andere lässt sich darunter eintragen.
4. Auf dem Startbildschirm **Widgets bearbeiten** (Rechtsklick auf den Hintergrund oder „Widgets“ im
   Dock) und das Alby-Widget hinzufügen.

Den Schlüssel der Verbindung erzeugt die App selbst. Alby Hub bekommt nur den öffentlichen Teil, das
Geheimnis wandert weder durch den Browser noch über das Relay. Läuft Alby Hub auf einem anderen Gerät
oder geht es um eine andere NWC-Wallet: Unter „Verbindungs-Code einfügen“ lässt sich ein
`nostr+walletconnect://…`-Code eintragen. Bitte keinen mit Zahlungsrecht. Darf eine Verbindung zahlen
oder signieren, zeigt die NWC-Kachel Orange.

## Grenzen

- **Liquidität:** Eine ausgestellte Rechnung heißt noch nicht, dass jede Zahlung durchkommt. Dafür
  braucht der Hub genug eingehende Liquidität in offenen Kanälen. Das zeigt nur eine echte Zahlung.
- **Testrechnungen:** Jede LUD-06-Prüfung legt eine unbezahlte Rechnung über 1 sat an. Sie verfällt
  von selbst und taucht in der Transaktionsliste von Alby Hub nicht auf (die zeigt nur bezahlte).
- **Internet:** Die Prüfungen von NWC und Lightning-Adresse gehen ins Internet, zum Relay und zum
  Server der Lightning-Adresse, genau wie jede Zahlung. Die Prüfung von Alby Hub bleibt im Umbrel.
- **Keine Benachrichtigung:** Das Widget zeigt den Zustand, es schickt keine Nachricht aufs Handy.

## Technik

Der Code steckt in einer Datei (`image-alby-widget/alby_widget.py`): Python-Standardbibliothek
plus [embit](https://github.com/diybitcoinhardware/embit) für secp256k1 (Schnorr-Signaturen, ECDH),
per Prüfsumme festgenagelt. WebSocket, NIP-44 (ChaCha20, HKDF) und das Lesen von BOLT11-Rechnungen sind
darin selbst umgesetzt, damit keine weiteren Abhängigkeiten nötig sind. Abgesichert wird das durch
Tests: NIP-44 gegen die offiziellen Testvektoren, BOLT11 gegen die Beispiele aus der Spezifikation,
und NWC gegen Albys eigene Wallet-Service-Implementierung (`@getalby/sdk`) über ein echtes Relay, das
jede Signatur mit `nostr-tools` prüft.

Die App läuft ohne Root und ohne erweiterte Rechte. Sie speichert nur ihre Einstellungen in
`data/config.json` (nur für den Besitzer lesbar). Einstellbar über Umgebungsvariablen in
`docker-compose.yml`: `ALBYHUB_URL` (`http://albyhub_server_1:8080`), `ALBYHUB_WEB_PORT` (59000),
`HUB_INTERVAL` (30), `NWC_INTERVAL` (300), `LNURL_INTERVAL` (1800), `NWC_TIMEOUT` (20).

---

## Entwicklung

```sh
python3 -m unittest discover -s tests -v
```

Für die Tests des Quanten-Checks braucht es embit:
`pip install --require-hashes -r image-quanten-check/requirements.txt`. Ein kleiner Electrum-Server
im Test spielt dabei die Blockchain nach.

Der Interop-Test des Alby-Widgets braucht zusätzlich Node:
`npm ci --prefix tests/nwc-interop`. Ohne Node werden diese Tests übersprungen, die GitHub-Action
lässt sie immer laufen.

Einstellungen des Wächters über Umgebungsvariablen: `CHECK_INTERVAL` (60), `CHECK_TIMEOUT` (20),
`FAIL_THRESHOLD` (3), `REMOUNT_WARN` (600), `NETWORK_ROOT` (`/home/umbrel/umbrel/network`),
`DRY_RUN` (false).

Der eigentliche Fix gehört in umbrelOS: `#isMounted` sollte die Mount-Tabelle lesen statt den
Pfad anzufassen, und ein eingehängter, aber toter Mount sollte vor dem Neueinhängen mit
`umount -l` gelöst werden (siehe https://github.com/getumbrel/umbrel/issues/2318). Bis das
upstream passiert, überbrückt der Wächter die Lücke.
