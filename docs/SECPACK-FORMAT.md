# Formato del pacchetto dati di sicurezza ("secpack"), versione 1

Il pacchetto porta al client le CVE dei pacchetti delle distribuzioni, già ridotte per rilascio
e fuse con CISA KEV ed EPSS. Il perché delle scelte sta in `SECURITY-ANALYSIS-DESIGN.md` §3.3 e
§3.5; qui c'è il contratto fra il compilatore (`crates/secpack`, passo S6) e il client
(`crates/secscan/src/{pack,cve}.rs`). Un cambio incompatibile alza `format`.

## Disposizione

```
<origine>/sec/v1/manifest.json      elenco dei file, firmato
<origine>/sec/v1/manifest.sig       firma Ed25519: 64 byte grezzi
<origine>/sec/v1/files/<sha256>.gz  file gzip, immutabili, nominati col proprio SHA-256
```

L'origine è il CDN o una cartella locale: il client non fa differenza, verifica sempre tutto.

## Manifest

JSON UTF-8, al massimo 1 MiB. I tempi sono secondi Unix (interi: niente date da interpretare).

```json
{
  "format": 1,
  "seq": 1797900000,
  "generated_at": 1797908400,
  "expires_at": 1800500400,
  "min_engine": 1,
  "files": [
    { "name": "cve/debian-12", "sha256": "<64 cifre esadecimali minuscole>", "size": 1830211 }
  ],
  "sources": [
    { "name": "OSV Debian", "license": "CC-BY-4.0", "url": "https://osv.dev", "fetched_at": "2026-12-22T03:00:00Z" }
  ]
}
```

| Campo | Regola |
|---|---|
| `format` | deve valere 1, altrimenti "serve aggiornare l'app" |
| `seq` | in produzione sono i secondi Unix della compilazione (predefinito del compilatore, `--seq` serve solo ai test); il client rifiuta un `seq` minore dell'ultimo accettato |
| `generated_at` | oltre 7 giorni da questo istante i dati restano validi ma ogni analisi li segnala come vecchi |
| `expires_at` | deve essere dopo `generated_at`; oltre questo istante il pacchetto è rifiutato. Il compilatore usa `generated_at` + 30 giorni |
| `generated_at` nel futuro | oltre un giorno rispetto all'orologio del dispositivo il pacchetto è rifiutato (vedi sotto) |
| `min_engine` | versione minima del motore di corrispondenza; maggiore di quella del client = rifiutato |
| `files[].name` | segmenti separati da `/`, solo `a-z 0-9 . _ -`, ogni segmento inizia con lettera o cifra, niente `..`, al massimo 128 caratteri, nessun doppione |
| `files[].sha256` | SHA-256 dei byte gzip, esadecimale minuscolo |
| `files[].size` | byte gzip, al massimo 32 MiB |
| `sources` | attribuzioni mostrate in "Informazioni" e nei report (licenza del pacchetto CC-BY-SA 4.0) |

I campi sconosciuti si ignorano: un campo nuovo e facoltativo non richiede un nuovo `format`.

### Firma

```
firma = Ed25519(chiave privata, "opskey/secpack/manifest/v1\0" || byte esatti di manifest.json)
```

- L'etichetta separa il dominio: una firma della stessa chiave fatta per altro non vale.
- La verifica usa `verify_strict` di `ed25519-dalek` (niente firme malleabili né chiavi di
  ordine piccolo) e avviene **prima** di interpretare il JSON.
- Il client accetta le chiavi di `TRUSTED_KEYS` (`crates/secscan/src/pack.rs`): quella in uso
  e la successiva, per ruotare senza un rilascio d'emergenza. **Oggi l'elenco è vuoto**: la
  chiave di produzione non esiste ancora e finché non c'è ogni pacchetto è rifiutato. La sua
  creazione (chiave non esportabile nel cloud) va chiesta all'utente.
- Prove in locale: `opskey-secpack keygen <file>` crea una chiave **di prova** (seme esadecimale,
  da non committare) e stampa la pubblica; `opskey-secpack build --key <file>` (oppure la
  variabile `OPSKEY_SECPACK_KEY`) firma con quella. L'app la accetta solo nelle build di debug,
  se la pubblica è in `OPSKEY_SECPACK_DEV_KEY` (`apps/desktop/src-tauri/src/secdata.rs`): in
  `--release` il codice che legge la variabile non è compilato.

### Prova nell'app (Windows, PowerShell)

Dalla radice del repo. Chiave, dump e pacchetto stanno fuori dal repo; il dump Debian è grande
(centinaia di MB). Con `pnpm dev` l'app usa il vault reale del profilo.

```powershell
$d = "$env:LOCALAPPDATA\opskey-secpack-prova"
New-Item -ItemType Directory -Force "$d\input\osv\Debian" | Out-Null
Invoke-WebRequest https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip -OutFile "$d\input\osv\Debian\all.zip"
Invoke-WebRequest https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json -OutFile "$d\input\kev.json"
Invoke-WebRequest https://epss.empiricalsecurity.com/epss_scores-current.csv.gz -OutFile "$d\input\epss.csv.gz"
# facoltativo: ciclo di vita (file `lifecycle`), un file per prodotto di `lifecycle::PRODUCTS`
New-Item -ItemType Directory -Force "$d\input\eol" | Out-Null
foreach ($p in "debian","ubuntu","php","python","nodejs","nginx") { Invoke-WebRequest "https://endoflife.date/api/$p.json" -OutFile "$d\input\eol\$p.json" }

# keygen stampa la chiave pubblica e non sovrascrive un file esistente
$env:OPSKEY_SECPACK_DEV_KEY = cargo run --release -q -p opskey-secpack -- keygen "$d\chiave-di-prova"
cargo run --release -q -p opskey-secpack -- build --input "$d\input" --out "$d\pack" --release debian-12 --key "$d\chiave-di-prova"
pnpm dev
```

Poi, nell'app: Impostazioni → Dati CVE → scegliere `%LOCALAPPDATA%\opskey-secpack-prova\pack`, e su
un server Debian 12 lanciare la scansione. In un terminale nuovo, con la chiave già creata, la
pubblica va rimessa a mano in `$env:OPSKEY_SECPACK_DEV_KEY` (la stampa anche `build`).

L'ultimo `seq` accettato sta in `secpack-seq`, nella cartella dati dell'app (accanto a
`device-id`), o in `secpack-seq-dev` quando è attiva la chiave di prova: un pacchetto più vecchio
viene rifiutato. Fa da soglia anche il registro di ciascun server (sincronizzato): un pacchetto più
vecchio di quello già usato per quel server non chiude né apre CVE. Vale anche per i pacchetti di
prova: dopo una prova, quel server accetta solo pacchetti compilati più tardi. Se il file è
danneggiato va cancellato; la soglia del registro resta.

Con il vault reale non usare `--seq` per i pacchetti di prova: un valore alto resta nel registro
sincronizzato e blocca i pacchetti di produzione su quel server finché non lo si corregge a mano.

### Ordine dei controlli sul client

1. dimensione del manifest;
2. firma, con le chiavi fidate;
3. JSON e regole dei campi della tabella;
4. `seq` ≥ ultimo accettato (anti-rollback);
5. `expires_at` non superato;
6. `generated_at` non oltre un giorno nel futuro.

Il punto 6 è un rifiuto e non un avviso: il compilatore scrive l'ora della firma, quindi uno
scarto maggiore vuol dire che l'orologio del dispositivo è indietro (e allora scadenza ed età
dei dati non si possono giudicare) oppure che il pacchetto è difettoso. L'errore chiede di
controllare l'orologio. Un giorno di tolleranza copre fusi e orologi poco precisi.

Il chiamante conserva l'ultimo `seq` accettato e lo aggiorna solo dopo un esito positivo; ogni
risultato di analisi registra il `seq` usato.

Per ogni file usato: dimensione e SHA-256 contro il manifest, poi la decompressione (al più
128 MiB in uscita, contro le bombe gzip), poi il JSON.

## File di un rilascio: `cve/<rilascio>`

Un file per rilascio, JSON compresso con gzip. La chiave del rilascio viene da
`/etc/os-release` (`release_key`):

| `ID` | chiave | esempio |
|---|---|---|
| `debian` | `debian-<maggiore>` | `debian-12` |
| `ubuntu` | `ubuntu-<maggiore.minore>` | `ubuntu-24.04` |
| `alpine` | `alpine-<maggiore.minore>` | `alpine-3.20` |
| `rhel`, `rocky`, `almalinux` | `<id>-<maggiore>` | `rocky-9` |

Altre distribuzioni o `VERSION_ID` assente (Debian testing): nessun riscontro CVE e un avviso
esplicito.

```json
{
  "format": 1,
  "release": "debian-12",
  "ecosystem": "Debian:12",
  "scheme": "dpkg",
  "by": "source",
  "suffix": "deb12",
  "packages": {
    "openssh": [
      { "id": "CVE-2024-6387", "fixed": "1:9.2p1-2+deb12u3", "sev": "critical", "adv": "DSA-5724-1" },
      { "id": "CVE-2023-51767", "fixed": null, "sev": "low", "note": "no-dsa" }
    ]
  },
  "cves": {
    "CVE-2024-6387": { "summary": "al più 160 caratteri", "published": "2024-07-01", "kev": true, "epss": 941 }
  }
}
```

| Campo | Significato |
|---|---|
| `release` | uguale al nome del file senza `cve/`; il client lo controlla |
| `ecosystem` | ecosistema OSV di provenienza, solo informativo |
| `scheme` | confronto versioni: `dpkg`, `rpm` o `apk` (`crates/secscan/src/vercmp/`) |
| `by` | `source`: chiavi = pacchetto sorgente (Debian, Ubuntu; su Alpine l'origine `o`); `binary`: chiavi = pacchetto binario (avvisi RPM) |
| `vendors` | solo rpm, facoltativo: `VENDOR` della distribuzione; un pacchetto con un altro vendor non vuoto è di terzi e non si confronta |
| `suffix` | solo dpkg, facoltativo: un riscontro su una versione senza questo testo esce "origine da verificare" |
| `packages` | per chiave, le CVE con la prima versione corretta; `fixed: null` = nessuna correzione pubblicata |
| `introduced` | facoltativo: prima versione vulnerabile (evento `introduced` di OSV); assente o `"0"` = da sempre. Vulnerabile se `introduced ≤ installata < fixed` |
| `sev` | gravità della distribuzione: `critical`, `high`/`important`, `medium`/`moderate`, `low`, altro |
| `adv`, `note` | avviso della distribuzione e nota (`no-dsa`…), mostrati così come sono |
| `cves` | dati per CVE: `kev` (in CISA KEV), `epss` in millesimi (0–1000), sommario |

Le voci che la distribuzione marca come trascurabili (`unimportant` su Debian, `negligible` su
Ubuntu) il compilatore **non** le scrive: sono migliaia e coprirebbero i problemi veri.

Come le scrive il compilatore oggi (Debian e Ubuntu, `crates/secpack`):

| Rilascio | Ecosistema OSV letto | Gravità `sev` | `adv` |
|---|---|---|---|
| `debian-12`, `debian-13` | `Debian:12`, `Debian:13` | `urgency` del tracker (`low`, `medium`, `high`); se `not yet assigned` o assente, la fascia del CVSS 3.x del record; vuota se manca. `end-of-life` → fascia CVSS e `note: "end-of-life"` | DSA, DLA o DTSA con la stessa versione corretta |
| `ubuntu-22.04`, `ubuntu-24.04` | `Ubuntu:22.04:LTS`, `Ubuntu:24.04:LTS` | `ubuntu_priority` del pacchetto, altrimenti la priorità Ubuntu della CVE, altrimenti la fascia CVSS 3.x | USN con la stessa versione corretta |

- Solo i record `DEBIAN-CVE-…` e `UBUNTU-CVE-…` danno voci; gli avvisi danno solo `adv`. I
  record ritirati (`withdrawn`) e le patch live del kernel (`LSN-…`) non entrano.
- `suffix` non si scrive per Debian e Ubuntu: le versioni originali del rilascio non hanno
  `deb12` o `ubuntu0.24.04`, e sono proprio quelle vulnerabili.
- Ubuntu Pro (`Ubuntu:Pro:24.04:LTS`, FIPS, Realtime) non entra: S14.
- Gli intervalli diversi da `ECOSYSTEM` e gli eventi `last_affected`/`limit` non si traducono;
  il compilatore li conta e avvisa (zero nei dump di Debian e Ubuntu del 22-12-2026).
- A parità di dati il file è identico byte per byte: chiunque ricompila e confronta gli hash.

### Perché JSON e gzip

- Il file di un rilascio si legge una volta e si tiene in una mappa ordinata
  (`BTreeMap`): la ricerca per pacchetto è logaritmica e il caricamento costa decine di
  millisecondi alle dimensioni stimate (da 0,5 a 3 MB compressi).
- `serde_json` c'era già; `flate2` (backend Rust puro `miniz_oxide`) era già nel grafo tramite
  `russh`. Un formato binario proprio avrebbe chiesto un parser scritto a mano da sottoporre a
  fuzzing per un guadagno non misurato; SQLite o zstd porterebbero codice C nella build.
- Il JSON resta leggibile: chiunque ricostruisce il pacchetto con `opskey-secpack` e confronta.
- Se S6 misurasse tempi o dimensioni inaccettabili si cambia formato con `format: 2`.

## File del ciclo di vita: `lifecycle` (facoltativo)

Date di fine supporto e ultima versione per ramo, compilate da
[endoflife.date](https://endoflife.date) (licenza MIT, "Copyright endoflife.date contributors";
in `sources` con `license: "MIT"`). Il compilatore non scarica nulla: legge
`<input>/eol/<prodotto>.json`, cioè le risposte di `https://endoflife.date/api/<prodotto>.json`,
per i prodotti di `lifecycle::PRODUCTS` (`crates/secscan/src/lifecycle.rs`) che trova. Senza la
cartella `eol/` il file non c'è.

```json
{
  "format": 1,
  "products": {
    "php": { "name": "PHP", "slug": "php", "cycles": [
      { "cycle": "8.4", "support": "2026-12-31", "eol": "2028-12-31", "latest": "8.4.29" },
      { "cycle": "7.4", "eol": true, "latest": "7.4.33" }
    ] },
    "os:debian": { "name": "Debian", "slug": "debian", "cycles": [ { "cycle": "12", "support": "2026-07-11", "eol": "2028-06-30", "latest": "12.15" } ] }
  }
}
```

| Campo | Significato |
|---|---|
| chiave di `products` | id dell'inventario: id del componente (`php`, `node`, `postgres`, `kernel`…) o `os:<ID di os-release>` |
| `cycles` | dal ramo più recente; un ramo senza `eol` utilizzabile non entra (meglio "sconosciuto" che "supportato") |
| `support` | fine del supporto attivo; assente se il prodotto non la distingue |
| `eol` | fine degli aggiornamenti di sicurezza: data `AAAA-MM-GG`, `true` (finito, data non nota), `false` (nessuna fine annunciata). Per le distribuzioni è il campo `eol` del sito, senza il supporto a pagamento (`extendedSupport`: ESM di Ubuntu, ELTS di Debian) |
| `latest` | ultima versione del ramo; vuota se non nota |

Il client rifiuta un `format` diverso da 1 e date non nel formato `AAAA-MM-GG`.

**Retrocompatibilità.** È un file in più nel manifest: i client che non lo conoscono lo ignorano
(cercano solo `cve/<rilascio>`), `format` del manifest non cambia. Un client nuovo con un pacchetto
che non ha `lifecycle` (o senza pacchetto) usa la tabella inclusa `crates/secscan/data/eol.json`:
solo la data di fine per ramo, niente ultima versione. La tabella resta come ripiego perché le
regole EOL devono funzionare anche senza pacchetto (è facoltativo e oggi non ancora pubblicato);
si potrà togliere quando il pacchetto sarà distribuito a tutti.

## Corrispondenza (client)

Per ogni pacchetto installato del server:

- chiave: con `by: source` il sorgente (o il nome, se il sorgente è lo stesso), con
  `by: binary` il nome;
- versione: con `by: source` la versione del sorgente se diversa da quella del binario
  (binNMU Debian, `.src.rpm`); su rpm l'epoca del binario si aggiunge alla versione del
  sorgente, che non la porta;
- vulnerabile se `installata ≥ introduced` (quando c'è) e `fixed` è `null` o `installata < fixed`,
  con lo schema del file.

I binari con la stessa chiave fanno un solo riscontro, con l'elenco dei binari e la versione
più bassa fra quelli vulnerabili. Se più voci nominano la stessa CVE per la stessa chiave
(rami diversi, avvisi con gravità diverse) resta un riscontro, quello di priorità più alta.

Più voci per la stessa CVE con `introduced` diversi descrivono rami diversi: il compilatore
scrive un intervallo per voce, come gli intervalli di OSV.

**Kernel.** Le immagini del kernel (su dpkg `linux-image-<cifra>…` e
`linux-image-unsigned-<cifra>…`, con sorgente diverso da `linux-meta*`; `kernel`, `kernel-core`,
`kernel-uek`, `kernel-uek-core` su rpm; `linux-lts`, `linux-virt`… su apk) non si confrontano
come gli altri pacchetti. I metapacchetti non sono immagini: `linux-image-generic` di Ubuntu
ha sorgente `linux-meta` e su 22.04 una versione come `5.15.0.217.182`, che per dpkg supera
ogni immagine `5.15.0-217.227`; `linux-image-amd64` di Debian ha il sorgente e la versione
dell'immagine più recente (forme reali in `crates/secscan/tests/fixtures/kernel/`).

Si prende l'immagine in esecuzione (su dpkg il nome che contiene `kernel_info.running`, cioè
`uname -r`; altrimenti la versione uguale a `kernel_info.package_version`; a pari merito il nome
minore) e la sua chiave: su dpkg `linux-signed[-x]`
diventa `linux[-x]`, e se quella chiave non c'è si usa `linux` (Debian ha gli avvisi solo su
`linux`, Ubuntu anche sulle varianti come `linux-aws`); su rpm si ripiega su `kernel`. Per ogni
CVE vulnerabile nella versione in esecuzione:

- se l'immagine più recente installata con la stessa chiave risolta (lo stesso ramo: il
  kernel HWE `linux-hwe-6.8` non conta per il generic `linux`) è già corretta, la CVE va in
  `reboot_pending`: un solo riscontro `kernel.reboot-fixes-cves` con l'elenco;
- altrimenti è un riscontro normale marcato `kernel`.

Gli altri pacchetti del kernel non si confrontano: il rischio è del kernel in esecuzione, e su
rpm i binari `installonly` restano installati anche nelle versioni vecchie. Sono esclusi i
pacchetti con chiave o sorgente fra quelle delle immagini installate e inoltre:

| Schema | Sorgenti esclusi |
|---|---|
| dpkg | `linux`, `linux-signed*`, `linux-meta*` (moduli, intestazioni, `linux-libc-dev`, metapacchetti) |
| rpm | `kernel`, `kernel-rt`, `kernel-uek*` (`kernel-modules*`, `kernel-devel`, `kernel-headers`, `kernel-tools`…) |
| apk | l'origine dell'immagine (`linux-lts-dev` di `linux-lts`) |

L'id è distinto dalla regola `kernel.reboot-pending` del motore (S4), che legge l'indicatore
della distribuzione (`/var/run/reboot-required`, solo Debian e Ubuntu) e vale anche per le
librerie. Le due cose possono comparire insieme o separate (indicatore assente su rpm e apk,
oppure kernel aggiornato senza CVE chiuse), hanno fonte e gravità diverse (qui la priorità
delle CVE, fino a KEV) e un id appartiene a una sola regola, con i suoi esempi. L'interfaccia
le può mostrare vicine.

Se l'immagine in esecuzione non si riconosce si usa l'immagine vera più recente installata, `kernel_running_unknown` è vero e nessuna CVE va
in `reboot_pending`.

**Priorità** (`priority`, più alto = prima): 10 se in KEV; altrimenti la gravità (critical 4,
high 3, medium 2, low 1, altro 0) più 1 se il pacchetto ha un processo in ascolto su tutte le
interfacce (la tabella pacchetto→processo viene dai dati delle regole e la passa il
chiamante). Ordine dei riscontri: priorità decrescente, EPSS decrescente, id, pacchetto.

## Limiti noti

- `TRUSTED_KEYS` vuoto finché non esiste la chiave di produzione.
- La scadenza dipende dall'orologio del dispositivo: un orologio indietro accetta dati
  scaduti, uno avanti li rifiuta prima.
- Un'installazione nuova non ha un `seq` di riferimento: accetta qualunque pacchetto firmato
  e non scaduto. La finestra di replay è quindi `expires_at`. Per i server che hanno già un registro fa da soglia il `seq` scritto lì.
- Stream dei moduli RHEL (`nodejs:18` e `nodejs:20`, `mysql:8.0`…): l'inventario non dice quale
  stream è abilitato. `introduced` evita i falsi positivi quando i rami hanno versioni
  disgiunte (il caso comune); se due stream si sovrappongono nelle versioni restano falsi
  positivi possibili, finché S6 non verifica sui dati OSV reali se serve anche lo stream.
- Il ramo del kernel si riconosce solo dalla chiave dell'avviso: su Debian tutto sta su `linux`
  e due flavour diversi (`amd64` e `cloud-amd64`) contano come lo stesso ramo.
- Ubuntu Pro/ESM resta da trattare. I pacchetti dpkg di provenienza esterna non si confrontano;
  quelli senza origine apt raccolta e senza un formato riconoscibile sì (S14), e `suffix` è solo
  un indizio.
