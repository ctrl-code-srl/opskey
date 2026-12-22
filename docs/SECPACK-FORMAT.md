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
  "seq": 412,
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
| `seq` | cresce a ogni pubblicazione; il client rifiuta un `seq` minore dell'ultimo accettato |
| `generated_at` | oltre 7 giorni da questo istante i dati restano validi ma ogni analisi li segnala come vecchi |
| `expires_at` | deve essere dopo `generated_at`; oltre questo istante il pacchetto è rifiutato. Il compilatore usa `generated_at` + 30 giorni |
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

### Ordine dei controlli sul client

1. dimensione del manifest;
2. firma, con le chiavi fidate;
3. JSON e regole dei campi della tabella;
4. `seq` ≥ ultimo accettato (anti-rollback);
5. `expires_at` non superato.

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
| `sev` | gravità della distribuzione: `critical`, `high`/`important`, `medium`/`moderate`, `low`, altro |
| `adv`, `note` | avviso della distribuzione e nota (`no-dsa`…), mostrati così come sono |
| `cves` | dati per CVE: `kev` (in CISA KEV), `epss` in millesimi (0–1000), sommario |

Le voci che la distribuzione marca come trascurabili (per esempio `unimportant` su Debian) il
compilatore **non** le scrive: sono migliaia e coprirebbero i problemi veri.

### Perché JSON e gzip

- Il file di un rilascio si legge una volta e si tiene in una mappa ordinata
  (`BTreeMap`): la ricerca per pacchetto è logaritmica e il caricamento costa decine di
  millisecondi alle dimensioni stimate (da 0,5 a 3 MB compressi).
- `serde_json` c'era già; `flate2` (backend Rust puro `miniz_oxide`) era già nel grafo tramite
  `russh`. Un formato binario proprio avrebbe chiesto un parser scritto a mano da sottoporre a
  fuzzing per un guadagno non misurato; SQLite o zstd porterebbero codice C nella build.
- Il JSON resta leggibile: chiunque ricostruisce il pacchetto con `opskey-secpack` e confronta.
- Se S6 misurasse tempi o dimensioni inaccettabili si cambia formato con `format: 2`.

## Corrispondenza (client)

Per ogni pacchetto installato del server:

- chiave: con `by: source` il sorgente (o il nome, se il sorgente è lo stesso), con
  `by: binary` il nome;
- versione: con `by: source` la versione del sorgente se diversa da quella del binario
  (binNMU Debian, `.src.rpm`); su rpm l'epoca del binario si aggiunge alla versione del
  sorgente, che non la porta;
- vulnerabile se `fixed` è `null` o `installata < fixed` con lo schema del file.

I binari con la stessa chiave fanno un solo riscontro, con l'elenco dei binari e la versione
più bassa fra quelli vulnerabili.

**Kernel.** Le immagini del kernel (`linux-image-*` su dpkg; `kernel`, `kernel-core`,
`kernel-uek`, `kernel-uek-core` su rpm; `linux-lts`, `linux-virt`… su apk) non si confrontano
come gli altri pacchetti. Si prende l'immagine in esecuzione (versione uguale a
`kernel_info.package_version` dell'inventario) e la sua chiave: su dpkg `linux-signed[-x]`
diventa `linux[-x]`, e se quella chiave non c'è si usa `linux` (Debian ha gli avvisi solo su
`linux`, Ubuntu anche sulle varianti come `linux-aws`); su rpm si ripiega su `kernel`. Per ogni
CVE vulnerabile nella versione in esecuzione:

- se l'immagine più recente installata dello stesso ramo è già corretta, la CVE va in
  `reboot_pending`: un solo riscontro `kernel.reboot-pending` con l'elenco;
- altrimenti è un riscontro normale marcato `kernel`.

Gli altri pacchetti dello stesso sorgente del kernel (`linux-libc-dev`, intestazioni) non si
confrontano: il rischio è del kernel in esecuzione. Se l'immagine in esecuzione non si
riconosce si usa la più recente installata, `kernel_running_unknown` è vero e nessuna CVE va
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
  e non scaduto. La finestra di replay è quindi `expires_at`.
- Ubuntu Pro/ESM e i pacchetti dpkg di terzi con lo stesso nome di uno della distribuzione
  restano da trattare (S14); `suffix` è solo un indizio.
