# Analisi di sicurezza dei server: progetto tecnico

Stato: proposta, dicembre 2026. Riguarda la funzione "Analizza" dei server SSH.
Si appoggia a `docs/CLOUD-DESIGN.md` (sync zero-knowledge, piani, costi) e ai
vincoli di `AGENTS.md`.

## 0. In breve

Oggi l'analisi è quasi tutta un'unica chiamata a un LLM che riceve un inventario
povero e deve ricordare le CVE a memoria. Da qui i tre difetti segnalati: non
conosce le CVE nuove, è lenta, cambia a ogni esecuzione.

La proposta rovescia i ruoli:

| Cosa | Chi lo fa | Dove |
|---|---|---|
| Raccolta dal server | uno script fisso, una sola sessione SSH | client |
| Riscontri (CVE, configurazione, esposizione, fuori supporto) | motore deterministico in Rust, regole dichiarative, database CVE locale | client, anche offline |
| Database CVE e regole aggiornate | pacchetto dati firmato Ed25519, ricostruito ogni giorno da fonti pubbliche | cloud (solo dati pubblici), scaricato da CDN |
| Stato dei riscontri (aperto, corretto, accettato, falso positivo) e storia | registro per server nel vault cifrato | client, sincronizzato col protocollo esistente |
| Spiegazione, priorità nel contesto, anomalie non coperte dalle regole | LLM, facoltativo, con una "skill" versionata e uscita validata | provider scelto dall'utente |

Il cloud non riceve mai l'inventario di un server: pubblica dati uguali per
tutti e il confronto avviene sul dispositivo. L'LLM non decide più quali
riscontri esistono e non può nominare una CVE che il database locale non
contiene.

## 1. Diagnosi dello stato attuale

### 1.1 Cosa succede oggi

1. **Scansione** (`server_scan`, `apps/desktop/src-tauri/src/lib.rs:520-539`):
   uno script fisso (`scan.rs:15-66`) eseguito con `sh -s`, limite 40 s
   (`lib.rs:524`) e 1 MiB di uscita (`scan.rs:69`). `scan::parse`
   (`scan.rs:183`) produce un `ServerInventory`
   (`crates/vault/src/model.rs:114-143`) salvato sulla voce del server.
2. **Analisi** (`ai_security`, `apps/desktop/src-tauri/src/ai.rs:161-186`):
   `security_rules` (`crates/vault/src/security.rs:56-147`) più una chiamata
   LLM (`crates/llm/src/lib.rs:152-155`) sull'inventario ripulito
   (`ai.rs:99-112`, `137-149`). Il report sostituisce il precedente
   (`crates/vault/src/lib.rs:977-981`).

### 1.2 Cosa è deterministico

Solo `security_rules`, scritto a mano in Rust:

- otto porte di archivi dati, API Docker 2375 e SSH 22 in ascolto su tutte le
  interfacce (`security.rs:7-16`, `67-105`);
- fuori supporto da una tabella di otto righe aggiornata a mano e confrontata
  su major.minor (`security.rs:18-30`, `107-124`; il commento stesso la chiama
  `shortcut`);
- disco e RAM al 90% (`security.rs:126-145`).

Nessuna regola guarda la configurazione (SSH, sudo, firewall) e nessuna
riguarda le CVE.

### 1.3 Cosa fa l'LLM

Tutto il resto, con un prompt di tredici righe (`crates/llm/src/security.rs:13-25`):
versioni obsolete, "possibili CVE", configurazioni rischiose, hardening. Il
prompt stesso dichiara che le CVE sono "solo POSSIBILI, dedotte dal confronto
delle versioni". La validazione controlla solo la forma `CVE-AAAA-NNNN`
(`security.rs:36-40`), non l'esistenza né la pertinenza.

### 1.4 Perché non copre le CVE nuove

- Le CVE vengono dalla memoria del modello, ferma alla data di addestramento.
- L'inventario è troppo povero per fare meglio: i pacchetti interrogati sono
  una lista fissa di circa venticinque nomi (`scan.rs:36-37`); `openssl`,
  `glibc`, `sudo`, `curl` e il kernel come pacchetto non compaiono. Il resto
  sono versioni lette da `<binario> --version` (`scan.rs:38-65`).
- La versione "upstream" non dice se una CVE è corretta: le distribuzioni
  riportano le correzioni senza cambiare la versione upstream (`OpenSSH 9.2p1`
  su Debian 12 può essere `1:9.2p1-2+deb12u3` o `u5`). Serve la versione del
  pacchetto e il confronto secondo le regole della distribuzione: oggi non c'è
  né l'una né l'altro. Da qui anche i falsi positivi.
- Del sistema operativo resta solo il nome leggibile (`scan.rs:189`), non
  `ID` e `VERSION_ID`.

### 1.5 Perché è lenta

- `ai_security` aspetta l'LLM prima di restituire qualunque cosa, anche gli
  alert delle regole (`ai.rs:167-185`). L'utente vede il risultato dopo la
  risposta del modello: limite 90 s per HTTP, 120 s per la CLI
  (`crates/llm/src/lib.rs:38-40`).
- Il modello deve *generare* fino a 30 alert con titolo, dettaglio e rimedio
  (`MAX_TOKENS` 8192, `crates/llm/src/http.rs:19`): il tempo è dominato dai
  token in uscita.
- Nessuna cache: stesso inventario, stessa chiamata, stesso costo.
- Nello script le 27 sonde `--version` girano in fila, ognuna con limite 3 s.

### 1.6 Perché non è ripetibile

- Nessun parametro di campionamento nelle richieste (`http.rs:147-156`,
  `181-187`): temperatura predefinita del provider.
- Il compito è aperto ("elenca i problemi"): il modello sceglie ogni volta cosa
  citare e come formularlo.
- Gli id degli alert AI sono posizionali, `ai:1`, `ai:2`…
  (`crates/llm/src/security.rs:72`): lo stesso problema cambia id fra due
  esecuzioni, quindi non si può seguirlo nel tempo.
- Il report viene sostituito per intero (`crates/vault/src/lib.rs:977-981`):
  nessuna memoria di ciò che era stato corretto o scartato.

## 2. Motore deterministico locale

Un crate nuovo, `crates/secscan` (`opskey-secscan`), puro: nessuna rete,
nessun accesso al disco, nessun orologio. Riceve inventario, regole, database
CVE e la data di valutazione; restituisce i riscontri. Stesso ingresso, stessa
uscita byte per byte. Usabile così com'è dall'agent della Fase 3 e dal mobile.

I tipi che finiscono nel vault restano in `crates/vault/src/model.rs`;
`secscan` dipende da `opskey-vault` come oggi fa l'app.

### 2.1 Inventario normalizzato

Lo script resta uno, fisso, in sola lettura e mostrato all'utente prima della
prima esecuzione (principio di `scan.rs:3`). Si estende, non si sostituisce.

| Sezione | Comando (sintesi) | Note |
|---|---|---|
| `os` | `/etc/os-release` | si conservano `ID`, `VERSION_ID`, `VERSION_CODENAME`, `ID_LIKE` |
| `pkg-dpkg` | `dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n'` | tutti i pacchetti; il pacchetto *sorgente* serve perché gli avvisi Debian/Ubuntu sono per sorgente |
| `pkg-rpm` | `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{VENDOR}\n'` | `VENDOR` distingue i pacchetti della distribuzione da quelli di terzi |
| `pkg-apk` | lettura di `/lib/apk/db/installed` (campi `P`, `V`, `o`) | `o` è il pacchetto di origine, usato da Alpine SecDB |
| `kernel` | `uname -r`, `uname -v`, `/proc/version_signature`, presenza di `/var/run/reboot-required` | il kernel *in esecuzione* può essere più vecchio di quello installato |
| `ports` | `ss -tulnpH` | oggi solo TCP (`scan.rs:31`); si aggiunge UDP |
| `sshd` | `sshd -T` se leggibile, altrimenti le sole chiavi di una lista fissa da `sshd_config` e `sshd_config.d/*.conf` | chiavi: `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `PubkeyAuthentication`, `X11Forwarding`, `MaxAuthTries`, `Protocol`, `KbdInteractiveAuthentication` |
| `accounts` | da `/etc/passwd`: numero di account con uid 0, account con shell di login; `id -u` dell'utente collegato | nessun contenuto di `/etc/shadow` |
| `firewall` | `systemctl is-active ufw firewalld nftables`; stato delle regole solo se leggibile | senza root resta "sconosciuto" |
| `updates` | `unattended-upgrades` / `dnf-automatic` attivi; data dell'ultimo aggiornamento degli indici | |
| `sysctl` | poche chiavi: `kernel.randomize_va_space`, `net.ipv4.ip_forward`, `net.ipv4.conf.all.rp_filter`, `kernel.unprivileged_bpf_disabled` | |
| `docker` | come oggi, più `docker inspect --format` con un modello fisso: `Privileged`, `NetworkMode`, `User`, sorgenti dei mount | mai `Env`, `Cmd`, `Labels`: possono contenere segreti |

Regole di raccolta:

- **Mai contenuti di file interi.** Lo script estrae sul server solo chiavi di
  una lista fissa; i valori passano da `clean` (`scan.rs`) come oggi. È il modo
  per garantire che nessun segreto entri nell'inventario, quindi nel vault e
  nel contesto LLM.
- **Tre esiti, non due.** Ogni fatto è `valore` oppure `sconosciuto` (comando
  assente, permesso negato, tempo scaduto). Una regola su un fatto sconosciuto
  dà "non valutabile", mai "superata".
- **Niente `sudo`.** Si raccoglie ciò che l'utente collegato può leggere. La
  scansione con privilegi è una decisione aperta (sezione 8).

Il modello Rust diventa un `Inventory` con: `os { id, version_id, codename }`,
`packages: Vec<Package { name, version, source, source_version, arch, vendor }>`
ordinato per nome, `kernel { running, package_version, reboot_required }`,
`facts: BTreeMap<String, Fact>` per le chiavi di configurazione
(`sshd.permitrootlogin`, `firewall.active`, …), più porte, servizi e container
di oggi. `ServerInventory` attuale resta per la mappa; i campi nuovi si
aggiungono con `#[serde(default)]`.

Dimensione: circa 2.500 pacchetti per 80 byte, 200 KiB di uscita; il limite di
1 MiB (`scan.rs:69`) sale a 2 MiB per avere margine.

Misurato (S2, container delle distribuzioni): 90-110 byte di JSON per pacchetto,
quindi circa 50 KiB per un server da 500 pacchetti e 100 KiB per uno da 1.000.
La busta del sync accetta 256 KiB di testo cifrato per l'intera voce: l'elenco
oltre 180 KiB di JSON (circa 1.800 pacchetti) non si salva e il fatto `packages`
resta sconosciuto. Per tenerlo serve un cambio di formato, non ancora fatto:
inventario compresso o in una voce o blob separato.

**Fuori dal primo rilascio**, dichiarato nell'interfaccia: CVE dentro le
immagini dei container (serve l'elenco dei pacchetti dell'immagine), librerie
di linguaggio (npm, PyPI…), software installato a mano fuori dal gestore dei
pacchetti. Per quest'ultimo restano le versioni da `--version` e le regole di
fuori supporto.

### 2.2 Regole dichiarative

**Formato: JSON**, un file per famiglia in `crates/secscan/rules/*.json`,
incluso nel binario con `include_str!`. JSON e non TOML o YAML perché
`serde_json` è già ovunque e lo stesso file va nel pacchetto dati senza
conversioni. Niente linguaggio di espressioni (Rego, CEL): un insieme chiuso di
operatori si legge, si valida e si testa in modo esaustivo.

```json
{
  "id": "ssh.root-login",
  "rev": 1,
  "severity": "high",
  "category": "hardening",
  "when": { "fact": "sshd.permitrootlogin", "op": "in", "value": ["yes"] },
  "title": "SSH accetta il login diretto di root",
  "detail": "PermitRootLogin è «{value}».",
  "remediation": "Imposta PermitRootLogin no (o prohibit-password) e ricarica sshd.",
  "refs": ["CIS Debian 12 5.1.20"],
  "examples": [
    { "facts": { "sshd.permitrootlogin": "yes" }, "expect": "fail" },
    { "facts": { "sshd.permitrootlogin": "prohibit-password" }, "expect": "pass" },
    { "facts": {}, "expect": "unknown" }
  ]
}
```

Tipi di condizione, tutti e soli:

| `when` | Significato | Soggetto del riscontro |
|---|---|---|
| `fact` + `op` (`eq`, `ne`, `in`, `lt`, `gt`, `absent`) | confronto su un fatto | la regola |
| `port` (`ports`, `bind: wildcard`, `proto`, `process` facoltativo) | porta in ascolto | la porta |
| `container` (`privileged`, `mount`, `network`) | proprietà di un container | il container |
| `eol` (`product`) | rilascio oltre la data di fine supporto (file `lifecycle` del pacchetto, o `eol.json`); i componenti della distribuzione seguono il supporto di questa | il componente |
| `resource` (`disk_pct`, `mem_pct`) | soglie di oggi | il mount |
| `all` / `any` | combinazione dei precedenti | del primo figlio |

Le regole di oggi (`security.rs:56-147`) diventano le prime righe di questi
file; la funzione Rust sparisce. Obiettivo del primo rilascio: circa 40 regole
(SSH, account, firewall, aggiornamenti automatici, esposizione, container,
kernel da riavviare, fuori supporto).

Le date di fine supporto vengono dal file `lifecycle` del pacchetto dati, che il
compilatore genera da endoflife.date (licenza MIT, verificata: "Copyright 2020
endoflife.date contributors"; formato in `SECPACK-FORMAT.md`). Senza pacchetto,
o con un pacchetto precedente senza quel file, vale la tabella inclusa
`data/eol.json` (prodotto, ramo, data), scritta a mano: resta finché il
pacchetto non è distribuito a tutti, perché le regole EOL devono funzionare
anche offline.

**Provenienza e supporto.** Un componente installato dal repository ufficiale
della distribuzione riceve i backport: è supportato finché lo è la
distribuzione, qualunque sia la data del ramo upstream (Python 3.9 di RHEL 9).
La regola `eol.runtime`/`eol.webserver`/`eol.database` valuta quindi solo i
componenti di terzi o di provenienza sconosciuta; quelli della distribuzione
li copre `eol.os`. Come si ricava la provenienza e la scheda per componente che
ne deriva: `crates/secscan/src/component.rs`, schema in
`docs/component-card.schema.json`.

**Scheda per componente.** Per ogni componente: provenienza (`distro`,
`external`, `unknown`, con il dato da cui si ricava), ramo, stato del supporto
con la data (della distribuzione per `distro`, del progetto per `external`),
ultima versione del ramo e ultimo ramo, CVE note e azione consigliata. Le CVE
contano solo per i pacchetti della distribuzione (quelli che il pacchetto dati
copre); per gli altri la scheda dice "non coperto", mai "nessuna CVE". Le
azioni: `distro` → "aggiorna il pacchetto" se il registro ha una correzione,
"pianifica l'aggiornamento della distribuzione" se questa è fuori supporto o
lo sarà entro 180 giorni, mai un cambio di ramo upstream; `external` →
"aggiorna a <ultima del ramo>" o "passa al ramo <x>" se il ramo è fuori
supporto o vicino alla fine; `unknown` → "verifica da dove è installato".

**Dove vivono e come si aggiornano.** Le regole stanno nel repo pubblico,
versionate e riviste come codice. Ogni rilascio dell'app le include. Il
pacchetto dati (sezione 3) porta una copia più recente con `rules_seq` e
`min_engine`: il client usa quella con `rules_seq` maggiore fra inclusa e
scaricata, e ignora le regole che chiedono un motore più nuovo. Così una
regola nuova arriva senza aggiornare l'app, ma solo se usa operatori che l'app
conosce.

### 2.3 Il riscontro

```rust
pub struct Finding {
    pub id: String,            // stabile: vedi sotto
    pub rule: String,          // "ssh.root-login" oppure "cve"
    pub severity: Severity,    // enum esistente (model.rs:298-304)
    pub category: AlertCategory,
    pub subject: String,       // "port:5432", "pkg:openssl", "ct:db", ""
    pub title: String,
    pub detail: String,
    pub evidence: Evidence,    // fatti che lo provano, vedi sotto
    pub remediation: String,
    pub cve: Option<CveInfo>,  // id, fixed, kev, epss, avviso della distro
    pub priority: u8,          // calcolata, sezione 3.5
}
```

- **Id stabile.** `<regola>` oppure `<regola>:<soggetto>` per le regole;
  `cve-pkg:<pacchetto sorgente>` per le CVE (un riscontro per pacchetto, con
  l'elenco delle CVE). Esempi: `ssh.root-login`,
  `net.data-port-exposed:5432`, `cve-pkg:openssh`. L'id non contiene
  versioni né testo: lo stesso problema ha lo stesso id per sempre, su ogni
  dispositivo. È la chiave del registro.
- **Evidenza.** Coppie chiave/valore ordinate (`installed = 1:9.2p1-2+deb12u2`,
  `fixed = 1:9.2p1-2+deb12u3`; oppure `sshd.permitrootlogin = yes`) più
  un'impronta SHA-256 troncata della loro forma canonica. L'impronta serve al
  registro per capire se uno scarto vale ancora (sezione 4.3).
- **Ordinamento dell'uscita**: priorità, poi gravità, poi id. Nessun `HashMap`
  in uscita, nessuna data letta dall'orologio: la data di valutazione è un
  parametro (serve alle regole `eol`).

`Alert` (`model.rs:320-333`) resta com'è per la lettura dei report vecchi; il
frontend passa a `Finding`.

### 2.4 Come si testa

- **Esempi dentro la regola.** Il test del crate carica ogni file, rifiuta una
  regola senza almeno un esempio `fail` e uno `pass`, ed esegue tutti gli
  esempi. Una regola non testata non compila la suite.
- **Golden.** `crates/secscan/tests/golden/<caso>/` contiene l'uscita grezza
  dello script (`scan.txt`), un mini database CVE e i riscontri attesi
  (`findings.json`). Il test fa parse, motore, confronto byte per byte. Casi
  iniziali presi da container reali: Debian 12, Ubuntu 22.04 e 24.04,
  AlmaLinux 9, Alpine 3.20, più un caso "utente senza permessi" dove molti
  fatti sono sconosciuti.
- **Determinismo.** Lo stesso caso valutato due volte, e con pacchetti e porte
  in ordine mescolato, dà la stessa uscita.
- **Id unici e stabili.** Un test fallisce se due regole hanno lo stesso id o
  se un id presente nel rilascio precedente sparisce senza una voce in
  `rules/RENAMED.json` (il registro degli utenti lo usa per seguire le rinomine).

## 3. Fonti CVE e pacchetto dati

### 3.1 Fonti

| Fonte | Uso | Formato e accesso | Licenza | Verificato |
|---|---|---|---|---|
| OSV.dev, dump per ecosistema | elenco delle CVE per pacchetto e versione corretta | `https://storage.googleapis.com/osv-vulnerabilities/<ECOSISTEMA>/all.zip` e `modified_id.csv` per gli aggiornamenti incrementali | dipende dalla fonte: Debian CC-BY 4.0, Ubuntu CC-BY-SA 4.0, Alpine SecDB CC-BY-SA 4.0, Red Hat CC-BY 4.0, SUSE CC-BY 4.0, Rocky BSD, AlmaLinux MIT | sì, documentazione OSV e richieste `HEAD` del 22-12-2026 |
| CISA KEV | "sfruttata attivamente": priorità massima | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, 1.861 voci | CC0 1.0 | sì (`license.txt` letto) |
| EPSS (FIRST) | probabilità di sfruttamento: ordina a parità di gravità | `https://epss.empiricalsecurity.com/epss_scores-AAAA-MM-GG.csv.gz`, circa 3,0 MB al giorno | uso libero con attribuzione a FIRST | URL e dimensione sì; termini *da verificare* |
| NVD API 2.0 | solo CVSS quando né la distribuzione né OSV danno una gravità | 5 richieste ogni 30 s senza chiave, 50 con chiave; avviso obbligatorio "This product uses the NVD API but is not endorsed or certified by the NVD" | pubblico dominio | **no**: la pagina non si è lasciata leggere, valori a memoria |
| endoflife.date | date di fine supporto | API JSON | MIT | **no** |

Dimensioni misurate degli `all.zip` (22-12-2026): Ubuntu 975 MB, Debian 94 MB,
Linux (kernel) 65 MB, SUSE 54 MB, Red Hat 32 MB, openSUSE 25 MB, Alpine 10 MB,
AlmaLinux 8 MB, Rocky Linux 7 MB.

Conseguenze:

- **Il client non scarica i dump di OSV.** Più di 1 GB, in un formato pensato
  per lo scambio e non per l'interrogazione. Serve un passo di compilazione che
  produca un indice compatto: è il lavoro del cloud.
- **Il client non usa l'API di OSV** (`/v1/querybatch`). Funziona e oggi non
  ha limiti dichiarati, ma manderebbe a Google l'elenco dei pacchetti dei
  server dei clienti.
- **La gravità viene dalla distribuzione** quando c'è (urgenza Debian,
  priorità Ubuntu, severità Red Hat): tiene conto di come il pacchetto è
  compilato e configurato lì. In mancanza si usa il CVSS presente nel record
  OSV. NVD entra solo se la misura sul pacchetto compilato mostra troppe CVE
  senza gravità: è lenta da interrogare e in ritardo nell'arricchimento.
- **Distribuzioni del primo rilascio**: Debian, Ubuntu, Alpine, AlmaLinux,
  Rocky Linux. Seconda ondata: RHEL, SUSE/openSUSE. Amazon Linux e Oracle Linux
  non sono fra gli ecosistemi di OSV: richiedono una fonte a parte (ALAS, ELSA)
  e restano fuori finché non c'è richiesta. Su un sistema non coperto
  l'interfaccia lo dice ("CVE non verificate per questa distribuzione") invece
  di mostrare zero riscontri.

Nomi degli ecosistemi letti sui dump del 22-12-2026 (passo S6): le cartelle
sono `Debian` e `Ubuntu`, il rilascio sta in `affected[].package.ecosystem`
di ogni record: `Debian:12`, `Debian:13`, `Ubuntu:22.04:LTS`,
`Ubuntu:24.04:LTS`. Ubuntu ha anche `Ubuntu:Pro:24.04:LTS`,
`Ubuntu:Pro:FIPS-updates:24.04:LTS`, `Ubuntu:Pro:Realtime:24.04:LTS` e
`Ubuntu:Nvidia-BlueField:24.04:LTS`, che il compilatore non legge (S14).
Da verificare ancora: `Alpine:v3.20`, `AlmaLinux:9` e la forma dei record
Red Hat.

### 3.2 Confronto delle versioni

Tre algoritmi, implementati nel crate `secscan` (`vercmp/{dpkg,rpm,apk}.rs`),
un centinaio di righe ciascuno:

| Formato | Regole | Vettori di test |
|---|---|---|
| dpkg | `epoca:upstream-revisione`, `~` prima di tutto, lettere prima dei simboli | dalla suite di dpkg (GPL-2+, compatibile) |
| rpm | `epoca:versione-rilascio`, `rpmvercmp` con `~` e `^` | dalla suite di rpm (GPL-2+) |
| apk | cifre, lettera, suffissi `_alpha` `_rc` `_p`…, `-rN` | **scritti da noi** e controllati con `apk version -t` in un container: i dati di test di apk-tools sono GPL-2.0-only, non copiabili in un progetto GPL-3.0-only |

Si implementano in casa perché sono algoritmi piccoli, stabili da vent'anni e
specificati dal comportamento degli strumenti originali; non è crittografia. I
crate esistenti non coprono i tre casi con una manutenzione affidabile:
`debversion` 0.5 è valido ma porta dipendenze per funzioni che non servono,
`deb-version` e `rpmvercmp` collegano librerie di sistema (`libapt`, `librpm`)
e non compilano su Windows, `rpm-version` è giovane, per apk non c'è nulla.
`debversion` e `rpm-version` si usano come **dev-dependency** per un test
differenziale a proprietà (versioni casuali, stesso ordinamento): nessuna
dipendenza nuova nel binario.

Un confronto sbagliato qui produce falsi negativi silenziosi: è il punto dove
la copertura dei test deve essere più alta.

### 3.3 Il pacchetto dati ("secpack")

Contenuto pubblico, uguale per tutti, indirizzato per contenuto:

```
https://data.opskey.dev/sec/v1/manifest.json        elenco dei file, pochi KiB
https://data.opskey.dev/sec/v1/manifest.sig         firma Ed25519 dei byte del manifest
https://data.opskey.dev/sec/v1/files/<sha256>.gz    immutabili, cache senza scadenza
```

```json
{
  "format": 1,
  "seq": 412,
  "generated_at": "2026-12-22T03:10:00Z",
  "min_engine": 1,
  "files": [
    { "name": "cve/debian-12", "sha256": "…", "size": 1830211 },
    { "name": "cve/ubuntu-24.04", "sha256": "…", "size": 2410077 },
    { "name": "rules", "sha256": "…", "size": 41200 },
    { "name": "eol", "sha256": "…", "size": 18900 }
  ],
  "sources": [
    { "name": "OSV Debian", "fetched_at": "…", "license": "CC-BY-4.0", "url": "…" }
  ]
}
```

Un file `cve/<distro>-<rilascio>` è JSON compresso con gzip:

```json
{
  "ecosystem": "Debian:12",
  "packages": {
    "openssh": [
      { "id": "CVE-2024-6387", "fixed": "1:9.2p1-2+deb12u3", "sev": "critical", "adv": "DSA-5724-1" },
      { "id": "CVE-2023-51767", "fixed": null, "sev": "info", "note": "no-dsa" }
    ]
  },
  "cves": {
    "CVE-2024-6387": { "summary": "…al più 160 caratteri", "published": "2024-07-01", "kev": true, "epss": 941 }
  }
}
```

Scelte:

- **JSON e gzip, non SQLite né zstd.** Il file di un rilascio si carica in una
  mappa in memoria in qualche decina di millisecondi; `serde_json` e `flate2`
  (già nell'albero tramite `russh`) bastano. SQLite e zstd porterebbero codice
  C nella build di tre piattaforme e del mobile senza un vantaggio misurabile a
  queste dimensioni.
- **Un file per rilascio.** Chi amministra solo Debian 12 scarica un file.
- **KEV ed EPSS già fusi** nella voce della CVE: una sola ricerca. `epss` è in
  millesimi.
- **`fixed: null`** significa "vulnerabile, nessuna correzione pubblicata".
  Questi riscontri vanno in un gruppo a parte ("senza correzione disponibile")
  e quelli che la distribuzione marca come trascurabili sono nascosti in
  partenza: su Debian sono migliaia e coprirebbero i problemi veri.
- **Firma.** Ed25519 sui byte esatti di `manifest.json`, verificata con
  `ed25519-dalek` (già in `crates/vault/Cargo.toml:20`); i file si verificano
  con SHA-256 (`sha2`, RustCrypto) contro il manifest. Il client ha due chiavi
  pubbliche fissate nel codice, quella in uso e la successiva, per poter
  ruotare senza un rilascio d'emergenza.
- **Anti-rollback e dati vecchi.** Il client rifiuta un manifest con `seq`
  minore di quello che ha. Se `generated_at` è più vecchio di 7 giorni ogni
  analisi mostra "database CVE fermo al …". Ogni risultato registra `seq`.
- **Licenza del pacchetto: CC-BY-SA 4.0**, con le attribuzioni in `sources`
  mostrate in "Informazioni" e in coda ai report. Deriva da dati CC-BY-SA
  (Ubuntu, Alpine), quindi non può essere chiuso: è un argomento in più per
  darlo a tutti (sezione 3.6).

**Stima delle dimensioni** fatta prima di S6: da 0,5 a 3 MB compressi per
rilascio (misure vere in 3.7); una ventina di rilasci
supportati, 30-60 MB in tutto sul CDN; un utente tipico scarica da 2 a 10 MB
la prima volta e poi solo i file cambiati, cioè quasi ogni giorno i rilasci che
usa.

### 3.4 Chi costruisce il pacchetto

Il **compilatore** è un programma a riga di comando nel repo pubblico
(`crates/secpack`, binario `opskey-secpack build --out <dir>`): scarica i dump,
li riduce, scrive file e manifest. Pubblico perché chiunque può ricostruire il
pacchetto e confrontare gli hash: per un prodotto di sicurezza è un argomento
di fiducia, e permette di usarlo senza cloud (primo passo del piano).

Il **cloud** lo esegue e firma, e non fa altro:

- EventBridge Scheduler, una volta al giorno, avvia una Lambda (Rust, come il
  resto del backend) con 10 GB di spazio temporaneo.
- Ogni giorno lavora in modo incrementale: legge `modified_id.csv` di ogni
  ecosistema, scarica solo i record cambiati, aggiorna lo stato tenuto in S3.
  Una ricostruzione completa dai dump settimanale corregge eventuali derive.
- Firma il manifest con una chiave Ed25519 non esportabile e carica su R2
  (Cloudflare è già previsto per CDN e download: uscita gratuita).
- Un allarme scatta se l'ultimo manifest pubblicato ha più di 36 ore; un
  controllo esterno scarica il manifest e ne verifica la firma.

La chiave di firma sta in AWS KMS se la regione offre chiavi Ed25519 (*da
verificare*; circa 1 $ al mese), altrimenti in SSM Parameter Store cifrato. La
sua creazione è un'azione da chiedere all'utente (`AGENTS.md`).

Alternativa scartata: GitHub Actions pianificato sul repo pubblico con
pubblicazione nelle Release. Costa zero e non richiede AWS, ma la chiave di
firma starebbe nei segreti di CI di un repo pubblico, i job pianificati
partono in ritardo e vengono sospesi sui repo inattivi. Resta buono come
verifica indipendente: un job che ricostruisce e confronta gli hash.

**Costi mensili stimati**, indipendenti dal numero di utenti: Lambda (5-10
minuti al giorno a 2 GB) dentro la soglia gratuita o sotto 0,50 $; S3 per lo
stato sotto 0,10 $; R2 sotto i 10 GB gratuiti, uscita gratuita; KMS 1 $.
**Circa 1-2 $ al mese.** Con S3 e CloudFront al posto di R2 il traffico di
1.000 utenti (5 MB al giorno) costerebbe circa 13 $ al mese: per questo R2.

### 3.5 Corrispondenza e priorità sul client

Per ogni pacchetto installato si cerca il sorgente nel file del rilascio; il
pacchetto è vulnerabile a una CVE se `installata < fixed` con il confronto
della distribuzione, o se `fixed` è nullo.

Casi curati:

- **Kernel.** Si confronta la versione del kernel *in esecuzione* (da
  `uname -v` su Debian, `/proc/version_signature` su Ubuntu, `uname -r` su
  RPM), non quella del pacchetto installato. Se il pacchetto è già aggiornato
  il riscontro è uno solo, `kernel.reboot-fixes-cves`, con l'elenco delle CVE
  che il riavvio chiude (distinto dalla regola `kernel.reboot-pending`, che
  legge `/var/run/reboot-required`; vedi `docs/SECPACK-FORMAT.md`).
- **Pacchetti di terzi** (nginx.org, Docker, PPA) con lo stesso nome di uno
  della distribuzione: il confronto con la versione corretta della
  distribuzione non vale. Su RPM si scartano con `VENDOR`; su dpkg quelli di
  provenienza esterna (origine apt, o formato della versione). Non si
  confrontano e i loro riscontri aperti restano non verificabili. Limite:
  l'origine apt si raccoglie solo per i pacchetti dei componenti (S14); per gli
  altri resta il formato della versione e il marchio "origine da verificare".
- **Distribuzione non coperta o rilascio sconosciuto**: nessun riscontro CVE e
  un avviso esplicito.

Priorità, calcolata e non decisa dall'LLM:

1. in KEV: priorità massima, qualunque gravità;
2. poi la gravità;
3. un livello in più se il pacchetto corrisponde a un processo in ascolto su
   tutte le interfacce (tabella pacchetto→processo nei dati delle regole);
4. a parità, EPSS decrescente, poi id.

### 3.6 Client, cloud, privacy, piani

| | Dove | Perché |
|---|---|---|
| Inventario, corrispondenza, riscontri, registro | client | l'elenco dei pacchetti di un server cliente non esce dal dispositivo se non cifrato nel vault |
| Compilazione e firma dei dati pubblici | cloud | 1 GB di dump al giorno non si elabora su un portatile |
| Distribuzione | CDN, senza autenticazione | nessun legame fra un account e i rilasci scaricati |

Ciò che il CDN vede: un indirizzo IP che scarica, per esempio, i file di
Debian 12 e Ubuntu 24.04. È un metadato (quali distribuzioni amministra
qualcuno a quell'IP), non l'inventario. Va scritto nel whitepaper. Chi non
vuole nemmeno questo può indicare un file locale o un mirror proprio:
"Impostazioni → Dati di sicurezza → origine".

**Offline.** L'analisi usa sempre la copia locale; l'aggiornamento è in
secondo piano e non blocca. Senza rete si lavora con l'ultimo pacchetto, con
l'avviso sull'età. Le regole e la tabella di fine supporto incluse nel binario
funzionano anche senza aver mai scaricato nulla.

**Free e Pro.** Seguendo la regola della roadmap (il lavoro locale è gratuito
e completo, si paga il servizio):

- **Free**: scansione, motore, pacchetto dati aggiornato, registro locale,
  revisione LLM con il proprio provider, export. Il pacchetto dati non si può
  comunque chiudere (CC-BY-SA) e un controllo di sicurezza con dati vecchi
  danneggia la reputazione del prodotto più di quanto renda trattenerlo.
- **Pro**: il registro e gli inventari si sincronizzano fra dispositivi (viene
  dal sync del vault); ricontrollo automatico di tutti i server quando esce un
  pacchetto nuovo, senza riconnettersi (sezione 6.3), con notifica; report per
  il cliente con intestazione propria; con il team, registro condiviso per
  collezione e chi ha accettato cosa.

### 3.7 Misure del compilatore (S6)

`opskey-secpack build` sui dump reali del 22-12-2026 (OSV Debian 89 MB e
Ubuntu 930 MB, KEV, EPSS del giorno), binario `--release` su Windows 11, un
solo thread:

| Rilascio | Pacchetti sorgente | Voci | CVE | JSON | gzip |
|---|---|---|---|---|---|
| `debian-12` | 3.320 | 64.211 | 55.836 | 17,4 MB | 2,95 MB |
| `debian-13` | 3.323 | 63.122 | 58.918 | 17,9 MB | 3,09 MB |
| `ubuntu-22.04` | 2.520 | 1.056.853 | 39.245 | 69,7 MB | 5,31 MB |
| `ubuntu-24.04` | 2.451 | 674.868 | 37.218 | 49,4 MB | 3,97 MB |

- **Tempo di compilazione**: 21,6 s per i quattro rilasci (20,3 s per i soli
  Debian 12 e Ubuntu 24.04), quasi tutto lettura dello zip di Ubuntu. La
  Lambda resta sotto il minuto anche senza aggiornamenti incrementali.
- **Client**, pacchetto in una cartella locale (`--release`, stessa macchina):
  verifica di firma e hash, decompressione e lettura in mappa 68 ms per
  `debian-12` e 188 ms per `ubuntu-24.04`; la corrispondenza con un
  inventario reale (119 e 146 pacchetti) meno di 1 ms.
- **Oltre la stima** per Ubuntu: il 96% delle voci di 24.04 (653.988) sono
  dei sorgenti del kernel (`linux-aws-6.14`, `linux-oem-6.11`… una cinquantina
  di varianti, ciascuna con le stesse migliaia di CVE). Restano nei limiti del
  formato (32 MiB compressi, 128 MiB decompressi) e il caricamento è sotto i
  200 ms, quindi `format` resta 1. Se servisse ridurre: un file a parte per le
  varianti del kernel, scaricato solo da chi ne ha una installata.
- Le voci che la distribuzione marca trascurabili non entrano: `unimportant`
  di Debian (4.197 voci su Debian 12) e `negligible` di Ubuntu (5.899 su
  24.04). Gravità: urgenza Debian o priorità Ubuntu quando ci sono; altrimenti
  la fascia del CVSS 3.x del record (su Debian quasi sempre, perché la
  maggioranza delle urgenze è `not yet assigned`); vuota se manca anche quello.
  I pacchetti `end-of-life` di Debian escono con la nota `end-of-life`.

**Confronto con gli strumenti delle distribuzioni**, sugli inventari reali
`apps/desktop/src-tauri/testdata/scan/{debian12,ubuntu2404}.txt` (riportati
in un `/var/lib/dpkg/status` minimo dentro un container):

- **Debian 12 contro `debsecan --suite bookworm`**: 134 coppie (CVE,
  sorgente) uguali. Solo `debsecan`: 10 voci `TEMP-…` (7 di `libseccomp`, 3
  di `xz-utils`), problemi senza CVE che il tracker tiene ma OSV non esporta
  (il dump ha solo `DEBIAN-CVE-…`): limite della fonte. Solo nostra:
  `CVE-2026-57062` su `gnupg2`, che il tracker dà vulnerabile in bookworm
  (`postponed`) ma che manca dal feed di `debsecan` per bookworm: non è un
  errore nostro.
- **Ubuntu 24.04 contro l'OVAL di Canonical** (`com.ubuntu.noble.cve.oval.xml`
  valutato con `oscap`): 69 CVE uguali su 69. Solo OVAL: `CVE-2016-20013`,
  priorità `negligible`, esclusa per scelta. `apt list --upgradable` non è
  servito come riferimento: senza gli indici di apt dell'epoca della
  scansione non dice nulla sulle versioni corrette.
- Durante il confronto è emerso un difetto nella preparazione del confronto
  (nomi con `:amd64` passati a `oscap`), nessuno nel compilatore né nel motore.

## 4. Registro dei riscontri

### 4.1 Dove si salva

Nel vault, in una **voce separata per server**, tipo nuovo `security_register`,
nella stessa collezione del server e nascosta dagli elenchi. Non dentro la voce
`server` come oggi (`model.rs:233-238`), per tre motivi:

- con l'inventario completo pesa 100-200 KiB e cambia a ogni scansione: la voce
  con le credenziali non deve essere riscritta e risincronizzata ogni volta;
- il sync risolve i conflitti per voce intera (`CLOUD-DESIGN.md` 2.5): due
  dispositivi che scansionano lo stesso server genererebbero una "copia in
  conflitto" della voce del server, cioè delle sue credenziali;
- nella stessa collezione si condivide con il team insieme al server, senza
  regole nuove.

La voce contiene: l'ultimo inventario, l'ultimo risultato (`seq` del pacchetto
dati, versione delle regole, data), i riscontri con il loro stato e gli eventi.

È un cambio di formato: **vault v4**, con migrazione testata che sposta `scan`
e `security` dalla voce del server alla voce di registro (gli alert vecchi
diventano la storia iniziale, senza stato). Va fatto ora, prima del rilascio,
per lo stesso motivo del v2: dopo bisognerebbe migrare i vault degli altri.

**Fusione nel sync.** Unica eccezione alla regola "nessuna fusione campo per
campo": per le voci `security_register` il conflitto si risolve con l'unione.
È sicura perché la struttura è fatta apposta: gli eventi sono solo aggiunti (poi
compattati per riscontro, sezione 4.3) e
identificati da `(riscontro, istante, dispositivo, tipo)`, lo stato corrente si
ricalcola dagli eventi, inventario e risultato sono "vince il più recente". Due
repliche che uniscono gli stessi eventi arrivano allo stesso stato. Si
aggiunge al motore di fusione (`crates/sync/src/merge.rs`, passo P5 del cloud)
con un test a proprietà.

Nessun segreto entra nel registro: contiene solo ciò che la raccolta ha già
ripulito e il testo scritto dall'utente nelle motivazioni.

### 4.2 Stati

| Stato | Chi lo imposta | Dati richiesti |
|---|---|---|
| `open` | il motore | |
| `fixed` | **solo il motore**, quando il riscontro non è più rilevato | evidenza prima e dopo |
| `accepted` (rischio accettato) | l'utente | motivazione, scadenza (predefinita 90 giorni, massimo 12 mesi) |
| `false_positive` | l'utente | motivazione |

L'utente non può mettere `fixed` a mano: può **dichiarare la correzione**
(evento `fix_declared` con una nota: "aggiornato openssl, riavviato nginx"), e
la scansione successiva la conferma o la smentisce. È la richiesta "controllo
automatico se corrisponde".

`accepted` e `false_positive` registrano l'**ambito** in cui valgono:
l'impronta dell'evidenza al momento della decisione (per una CVE: la versione
installata; per una regola: i valori dei fatti) e la gravità di allora.

### 4.3 Riconciliazione a ogni scansione

Funzione pura in `secscan`: `reconcile(registro, riscontri_nuovi, fatti_valutabili, adesso) → registro`.

| Stato precedente | Esito della scansione | Nuovo stato | Evento |
|---|---|---|---|
| assente | rilevato | `open` | `detected` |
| `open` | rilevato | `open` | nessuno (si aggiorna `last_seen`) |
| `open` con `fix_declared` | rilevato | `open`, in evidenza | `fix_not_confirmed` |
| `open` | non rilevato, soggetto valutabile | `fixed` | `fix_verified` con evidenza prima→dopo |
| `open` | **non valutabile** (sezione mancante, permesso negato) | `open`, "non verificabile" | `not_verifiable` |
| `fixed` | rilevato di nuovo | `open` | `regressed` |
| `accepted` / `false_positive` | rilevato, stessa impronta, non scaduto | invariato | nessuno |
| `accepted` / `false_positive` | rilevato, impronta diversa | `open` | `waiver_void` ("versione cambiata da X a Y") |
| `accepted` | scaduto | `open` | `waiver_expired` |
| `accepted` | la CVE entra in KEV o la gravità sale | `open` | `waiver_void` ("ora sfruttata attivamente") |
| `accepted` / `false_positive` | non rilevato, soggetto valutabile | `fixed` | `fix_verified` |

La regola che conta di più: **un riscontro non si chiude mai per mancanza di
dati**. Se la sezione `sshd` non è arrivata, i riscontri SSH restano aperti.

Ogni evento porta: istante, dispositivo e (nel team) autore, tipo, stato prima
e dopo, nota, evidenza, `seq` del pacchetto dati, versione delle regole. Sono
poche centinaia di byte per evento, ma un riscontro che oscilla a ogni
scansione crescerebbe senza fine: per ogni riscontro restano il primo evento e
gli ultimi 50 (`register::compact`, funzione dell'insieme degli eventi, quindi
compatibile con l'unione per id). Oltre i 3/4 del limite di una busta del sync
l'app avvisa l'utente.

Le CVE chiuse da più di 30 giorni su cui l'utente non è mai intervenuto escono
dal registro con la loro storia (funzione del registro e dell'ora). Il `seq` più
alto usato per il server resta nello stato della valutazione CVE (`cve.max_seq`,
in S13 vince il massimo): con un pacchetto più vecchio le CVE di quel server
sono non valutabili.

Riscontro di pacchetto `cve-pkg:<pacchetto>`: gravità ed EPSS sono i massimi,
KEV se lo è almeno una CVE, la versione che corregge è la più alta necessaria.
Elenca al massimo 10 CVE (KEV, gravità, EPSS) e conserva il totale. Si chiude
quando non ne resta nessuna fra quelle che contano: con una correzione, in KEV
o già elencate (quelle senza correzione non tengono aperto il riscontro). L'impronta copre CVE, versioni installate e
presenza in KEV: se cambiano, accettazione e falso positivo decadono. Le CVE
del kernel che si chiudono col riavvio stanno in `kernel.reboot-fixes-cves`.

Misura con 600 pacchetti installati (scansione di 45 KB), 1000 CVE di cui due
terzi del kernel: 113 KB con 61 pacchetti vulnerabili, 172 KB con 151 (222 KB
dopo la chiusura), 282 KB con 334. Oltre il limite resta solo l'avviso.

"Non valutabile" vale per soggetto: il motore riporta `<regola>:<soggetto>` per
i soggetti senza dati (container non ispezionato, disco con uso illeggibile,
versione non riconosciuta) anche quando la stessa regola ha riscontri su altri
soggetti. Se la regola intera non è valutabile, l'ambito è la regola.

Rinomina di una regola: `rules/RENAMED.json` (vecchio id → nuovo) viene
applicato al registro prima della riconciliazione, così lo stato segue.

### 4.4 Interfaccia ed export

Nella scheda "Sicurezza" di `MapPane.vue`: filtri per stato, gruppi per
priorità, per ogni riscontro evidenza, rimedio, storia e le azioni "Dichiara
corretto", "Accetta il rischio", "Falso positivo", "Riapri". In testa: data
dell'ultima scansione, età del database CVE, numero di fatti non valutabili.

Export, generato in Rust dal registro (nessun LLM, quindi ripetibile):

- **JSON** completo (sostituisce `scan_export`, `lib.rs:270-274`);
- **CSV** dei riscontri, per chi lavora con un foglio di calcolo;
- **HTML** stampabile, che è il report per il cliente: riepilogo, aperti per
  priorità, corretti dall'ultimo report con data di verifica, accettati con
  motivazione, autore e scadenza, attribuzione delle fonti. Il PDF lo fa la
  stampa del sistema: nessuna libreria PDF. Hostname e indirizzi solo se
  l'utente lo sceglie, come per l'LLM.

## 5. Ruolo dell'LLM e "skill"

### 5.1 Cosa fa e cosa non fa

L'LLM diventa facoltativo e arriva **dopo**: i riscontri sono già a schermo.

| Fa | Non fa |
|---|---|
| un riepilogo per un lettore non tecnico | creare, togliere o cambiare gravità ai riscontri |
| l'ordine d'intervento ragionato nel contesto ("Redis è esposto *e* ha una CVE: prima questo") | citare CVE che non sono nell'ingresso |
| un piano di rimedio: comandi concreti per quella distribuzione | eseguire comandi |
| **osservazioni**: configurazioni anomale che nessuna regola copre | scrivere nel registro stati o decisioni |

**Ingresso**: i riscontri deterministici (id, titolo, evidenza, CVE con
riassunto) e un inventario ridotto: sistema, kernel, porte con classe di bind,
servizi, container, fatti di configurazione, e dei pacchetti solo quelli
coinvolti in un riscontro o in ascolto. Passa da `security_inventory`
(`ai.rs:137-149`), con hostname e indirizzi solo su scelta, e da
`redact_secrets` (`crates/llm/src/redact.rs`) come seconda barriera sui campi
di testo. L'elenco completo dei pacchetti non parte.

**Uscita**: JSON con schema, niente testo libero fuori.

```json
{
  "summary": "…",
  "order": ["cve-pkg:openssh", "net.data-port-exposed:6379"],
  "plans": [ { "finding": "cve-pkg:openssh", "steps": ["apt update", "apt install --only-upgrade openssh-server"], "note": "…" } ],
  "observations": [ { "type": "service-unexpected", "subject": "port:8081", "severity": "warning", "text": "…", "check": "…" } ]
}
```

**Validazione in Rust**, estendendo `parse_alerts` (`crates/llm/src/security.rs:44-77`):

- `order` e `plans[].finding` devono essere id presenti nell'ingresso, il
  resto si scarta;
- ogni stringa `CVE-…` in qualunque campo di testo deve essere fra le CVE
  dell'ingresso (quindi nel database locale): un'osservazione o un piano che
  ne cita un'altra viene **scartato per intero** e contato;
- `observations[].type` è un insieme chiuso (una dozzina di tipi), `subject`
  deve esistere nell'inventario. L'id è `ai:<tipo>:<soggetto>`: stabile fra
  esecuzioni, quindi anche un'osservazione può essere scartata come falso
  positivo nel registro e non ripresentarsi;
- un'osservazione ha al massimo gravità `warning` ed è sempre mostrata come
  "osservazione AI, da verificare". Quando un tipo si ripete e si dimostra
  utile diventa una regola: è il canale con cui le regole crescono.

**Ripetibilità**, in ordine di importanza:

1. Il modello non decide più l'elenco dei riscontri: la parte che cambiava di
   più è sparita.
2. **Cache**: la risposta validata si salva nel registro con chiave
   `SHA-256(versione skill, provider, modello, ingresso canonico)`. Stessi
   riscontri, stesso testo, zero chiamate. "Rigenera" è un'azione esplicita.
3. Uscita strutturata del provider dove esiste (schema JSON nelle API di
   Anthropic e OpenAI, `format` con schema in Ollama: *da verificare per
   provider e modello*), sempre seguita dalla validazione locale.
4. Temperatura 0 e `seed` dove il provider li accetta. Non ci si conta: alcuni
   modelli recenti rifiutano i parametri di campionamento e la CLI non li
   espone. Per questo vengono per ultimi.

### 5.2 La skill

Una cartella versionata nel repo, `crates/llm/skills/security-review/`,
inclusa nel binario:

```
SKILL.md        prompt di sistema, con intestazione: name, version, schema
schema.json     schema JSON dell'uscita (lo stesso passato al provider e al validatore)
examples/       2-3 coppie ingresso → uscita corretta, incluse nel prompt
golden/         inventari e riscontri fissi per i test
CHANGELOG.md    cosa è cambiato a ogni versione e perché
```

`SKILL.md` contiene: il ruolo; l'elenco di ciò che non deve fare (5.1); la
regola "ogni affermazione cita l'id di un riscontro o un campo dell'ingresso";
"se un dato manca scrivi che manca, non dedurlo"; i tipi ammessi per le
osservazioni con una riga ciascuno; lo stile (italiano, frasi brevi, comandi
per la distribuzione indicata). È lo stesso testo per tutti i provider; con la
CLI di Claude viene passato come prompt di sistema, come oggi.

**Strumenti.** La revisione è una chiamata sola con tutti i dati: nessun ciclo
di strumenti, che aggiungerebbe latenza e variabilità. L'unico "strumento" è
lo schema dell'uscita. Per la chat (`ai_chat`) si aggiungono in un passo
successivo tre strumenti in sola lettura serviti dal registro locale:
`list_findings(stato, gravità)`, `get_finding(id)`, `cve_info(id)`; lo schema
sta nella stessa cartella. Così anche in chat una CVE viene dal database e non
dalla memoria del modello.

**Test.**

- *In CI, senza rete*: il validatore su risposte registrate (corrette, con CVE
  inventata, con id sconosciuto, JSON troncato, con un segreto finto
  nell'ingresso che non deve comparire nella richiesta); un test di istantanea
  fallisce se `SKILL.md` o `schema.json` cambiano senza aumentare `version`.
- *Valutazione a richiesta*, con le chiavi dello sviluppatore:
  `cargo run -p opskey-llm --example eval-security -- --provider … --runs 5`
  su ogni caso `golden/`. Misura e scrive in una tabella: uscite valide (soglia
  100%), CVE fuori dall'ingresso (soglia 0), sovrapposizione degli id delle
  osservazioni fra le esecuzioni (indice di Jaccard, soglia 0,8), stabilità di
  `order` sulle prime cinque posizioni, latenza mediana. Si esegue prima di
  ogni cambio di versione della skill e quando cambia il modello predefinito;
  i risultati vanno in `CHANGELOG.md`.

## 6. Velocità

### 6.1 Bilancio di tempo

| Fase | Oggi | Obiettivo |
|---|---|---|
| Raccolta SSH | fino a 40 s, sonde in fila | una sessione, tipico 3-6 s, limite 30 s |
| Motore e corrispondenza CVE | non esiste | sotto 200 ms |
| Riconciliazione e salvataggio | | sotto 100 ms |
| **Riscontri a schermo** | **dopo l'LLM, fino a 90-120 s** | **sotto 10 s** |
| LLM | 20-90 s, sempre | facoltativo, dopo; 0 s se in cache |

### 6.2 Come

- **Una sola sessione SSH**, come oggi. Le sonde `--version` (`scan.rs:38-65`)
  partono in parallelo (`&` e `wait`), ognuna con il suo limite: da "somma" a
  "massimo".
- **Due comandi Tauri** al posto di `ai_security`: `security_scan` (raccolta,
  motore, riconciliazione: restituisce subito) e `security_review` (LLM, a
  richiesta). L'interfaccia mostra i riscontri e poi, se chiesto, aggiunge il
  riepilogo.
- **Aggiornamento dei dati fuori dal percorso**: all'avvio e ogni 24 ore, in
  secondo piano, una richiesta condizionale del manifest; si scaricano solo i
  file dei rilasci presenti nel vault e solo se l'hash è cambiato.
- **Cache dell'LLM** per impronta dell'ingresso (5.1).
- **Database in memoria**: il file del rilascio si carica alla prima analisi e
  resta finché il vault è sbloccato.

### 6.3 Incrementalità

L'inventario salvato rende possibile il **ricontrollo senza SSH**: quando
arriva un pacchetto dati nuovo, il motore rivaluta gli inventari salvati di
tutti i server (millisecondi ciascuno) e segnala "3 server hanno una CVE nuova
dall'ultimo aggiornamento". Il risultato è marcato come "da inventario del
<data>": apre riscontri nuovi ma **non chiude** nulla, perché un riscontro si
chiude solo con una raccolta fresca.

La raccolta non si fa a pezzi: costa pochi secondi e una raccolta parziale
complicherebbe la regola "non valutabile".

## 7. Piano di lavoro

Passi **S** nel repo pubblico, **B** nel backend privato. Ogni passo ha un
criterio di fine e l'agent secondo `AGENTS.md`. I passi fino a S9 non
richiedono alcuna risorsa cloud.

### Repo pubblico

| # | Obiettivo | File | Fine quando | Dipende da | Agent |
|---|---|---|---|---|---|
| S1 | **Primo passo.** Separare i comandi: `security_scan` deterministico che risponde subito, `security_review` per l'LLM; l'interfaccia mostra le regole senza aspettare il modello | `apps/desktop/src-tauri/src/{ai,lib}.rs`, `src/lib/api.ts`, `MapPane.vue` | gli alert delle regole compaiono senza provider configurato e prima della risposta dell'LLM; test esistenti verdi | | implementer |
| S2 | Raccolta estesa e `Inventory` normalizzato (tabella 2.1), sonde in parallelo, tre esiti per fatto | `scan.rs`, `crates/vault/src/model.rs` | casi golden da container Debian 12, Ubuntu 22.04/24.04, AlmaLinux 9, Alpine 3.20 e "senza permessi"; nessun campo di `docker inspect` oltre il modello fisso | | implementer |
| S3 | Crate `secscan`: confronto versioni dpkg, rpm, apk | `crates/secscan/src/vercmp/` | vettori delle suite originali (apk: propri, controllati con `apk version -t`); test differenziale a proprietà con `debversion` e `rpm-version` come dev-dependency | | implementer |
| S4 | Motore delle regole dichiarative; le regole di `security.rs` portate in JSON più le nuove fino a circa 40; `Finding` con id stabile | `crates/secscan/src/{rules,engine}.rs`, `rules/*.json`; si elimina `crates/vault/src/security.rs` | ogni regola ha esempi `pass` e `fail`; golden byte per byte; test di determinismo con ingresso mescolato | S2 | senior-implementer |
| S5 | Formato del pacchetto dati, verifica di firma e hash, anti-rollback, corrispondenza CVE, priorità, caso kernel | `crates/secscan/src/{pack,cve}.rs`, `docs/SECPACK-FORMAT.md` | mini pacchetto di prova firmato con una chiave di test; manifest alterato, file alterato e `seq` vecchio vengono rifiutati; golden con CVE | S3, S4 | senior-implementer, poi reviewer |
| S6 | Compilatore `opskey-secpack`: dump OSV, KEV, EPSS, endoflife → pacchetto; caricamento da cartella locale nell'app | `crates/secpack/` | pacchetto costruito in locale per Debian 12 e Ubuntu 24.04; **dimensioni misurate** e riportate qui; un server reale di prova dà le stesse CVE di `debsecan` o dello strumento della distribuzione, differenze spiegate | S5 | senior-implementer |
| S7 | Vault v4: voce `security_register`, migrazione da v3, `reconcile` con la tabella 4.3 | `crates/vault/src/{model,lib,migrate}.rs`, `FORMAT.md`, `crates/secscan/src/register.rs` | un vault v3 con scansione e report si apre come v4 senza perdite; un test per ogni riga della tabella 4.3; un client v3 rifiuta il v4 con errore chiaro | S4 | senior-implementer, poi reviewer |
| S8 | Interfaccia del registro: stati, azioni con motivazione e scadenza, storia, filtri, età dei dati | `MapPane.vue` e componenti nuovi, `api.ts` | percorso completo a mano su un server di prova: aprire, accettare, far scadere, correggere, verificare | S7 | implementer |
| S9 | Skill: `SKILL.md`, schema, validatore con regola delle CVE, cache, ingresso ridotto, esempio di valutazione | `crates/llm/skills/security-review/`, `crates/llm/src/security.rs`, `ai.rs` | test senza rete verdi; valutazione eseguita su due provider con le soglie di 5.2 e risultati nel `CHANGELOG.md` | S4 (S5 per le CVE) | implementer |
| S10 | Scaricamento del pacchetto dal CDN in secondo piano, origine configurabile, avviso sui dati vecchi | `apps/desktop/src-tauri/src/secdata.rs`, `SettingsView.vue` | con rete: aggiorna solo i file cambiati; senza rete: lavora con la copia e avvisa | S5, B1 | implementer |
| S11 | Export JSON, CSV, HTML stampabile con attribuzioni | `crates/secscan/src/report.rs`, `lib.rs` | istantanee dei tre formati su un registro golden; nessun hostname senza scelta esplicita | S7 | implementer |
| S12 | Ricontrollo senza SSH all'arrivo di dati nuovi, con notifica | `secdata.rs`, `stores/app.ts` | un pacchetto di prova con una CVE in più apre il riscontro su un inventario salvato e non chiude nulla | S7, S10 | implementer |
| S13 | Fusione per unione delle voci `security_register` nel sync | `crates/sync/src/merge.rs` | test a proprietà: due repliche con eventi diversi convergono, nessun evento perso | S7, P5 del cloud | senior-implementer |
| S14 | Origine dei pacchetti dpkg: seconda richiesta mirata (`apt-cache policy` sui soli pacchetti con riscontri) | `scan.rs`, `cve.rs` | un pacchetto di nginx.org su Debian non produce CVE della versione Debian | S6 | implementer |
| S15 | Strumenti in sola lettura per la chat | `crates/llm/src/chat.rs`, cartella della skill | in chat una CVE assente dal database viene dichiarata sconosciuta | S9 | implementer |
| S16 | Whitepaper e README: cosa vede il CDN, cosa riceve l'LLM, fonti e licenze | `docs/SECURITY-WHITEPAPER.md`, `README.md` | | S10 | implementer |

### Backend privato

| # | Obiettivo | Fine quando | Dipende da |
|---|---|---|---|
| B1 | Bucket R2 e dominio `data.opskey.dev`, chiave di firma, Lambda pianificata che esegue il compilatore, firma e pubblica | il client di S10 verifica e usa il pacchetto pubblicato; ricostruzione completa settimanale funzionante | S6; **creazione di risorse e chiave: chiedere all'utente** |
| B2 | Allarme se il manifest ha più di 36 ore; controllo esterno della firma; job pubblico che ricostruisce e confronta gli hash | l'allarme scatta fermando la pianificazione in `dev` | B1 |

### Ordine consigliato

1. **S1 subito**: un giorno di lavoro, toglie l'attesa dell'LLM dal percorso e
   non dipende da nient'altro.
2. S2 e S3 in parallelo (file diversi), poi S4.
3. S5, S6: da qui le CVE sono vere, con un pacchetto costruito in locale.
   Misurare le dimensioni prima di creare qualunque risorsa cloud.
4. S7, S8: il registro. S7 tocca il formato del vault, va prima del rilascio.
5. S9 in parallelo a S7/S8 (crate diverso).
6. B1, S10, poi S11, S12, B2. S13 quando esiste il motore di sync.
7. S14, S15, S16.

Dipendenze nuove nel binario: nessuna oltre a `sha2` e `flate2` se non già
dirette nel workspace (entrambe già nell'albero). Solo per i test:
`debversion`, `rpm-version`.

### Rischi

| Rischio | Contromisura |
|---|---|
| Falso negativo per un confronto di versioni o un nome di ecosistema sbagliato | S6 confronta il risultato con lo strumento della distribuzione su server reali; test differenziali in S3 |
| Rumore: centinaia di CVE senza correzione | gruppo separato e nascosto in partenza; priorità calcolata |
| OSV cambia formato o percorsi | il compilatore fallisce in modo rumoroso, il pacchetto vecchio resta pubblicato, l'allarme di B2 scatta, il client avvisa sull'età |
| Chiave di firma compromessa | seconda chiave già fissata nel client; rotazione con un rilascio |
| Pacchetto dati più grande della stima | misurato in S6 prima del cloud; in caso, togliere i riassunti e servirli a parte |
| L'utente si fida di "zero riscontri" su un sistema non coperto | avviso esplicito di copertura e conteggio dei fatti non valutabili sempre visibili |

## 8. Decisioni aperte per l'utente

1. **Pacchetto dati gratuito per tutti** (raccomandato) o riservato a Pro?
2. **Cosa è Pro**: proposta in 3.6 (sync del registro, ricontrollo automatico
   con notifica, report con intestazione propria). Va bene?
3. **Scansione con `sudo`** facoltativa, per leggere firewall, `sshd -T` e
   sudoers? Più copertura, ma l'app eseguirebbe comandi con privilegi.
   Raccomandato: no nel primo rilascio.
4. **Vault v4 adesso**, prima del rilascio (raccomandato), o registro dentro la
   voce del server accettando i conflitti di sync?
5. **Chiave di firma del pacchetto**: KMS (circa 1 $ al mese, non esportabile)
   o Parameter Store? E chi custodisce la seconda chiave fuori linea.
6. **Dove gira il compilatore in produzione**: Lambda nel backend privato che
   usa il crate pubblico GPL (raccomandato; serve un'eccezione alla regola "il
   backend non collega crate GPL" di `CLOUD-DESIGN.md` §9, lecita perché il
   codice è tuo e non viene distribuito).
7. **Distribuzioni del primo rilascio**: Debian, Ubuntu, Alpine, AlmaLinux,
   Rocky. Serve subito RHEL o Amazon Linux?
8. **Dominio** del CDN dei dati (`data.opskey.dev`?) e creazione delle risorse
   R2/AWS: da autorizzare al passo B1.
9. **Licenze dei dati**: far confermare a un legale la lettura "pacchetto dati
   CC-BY-SA 4.0 con attribuzioni, app GPL-3.0 che lo legge come dato".
10. **Scadenza predefinita** di un rischio accettato: 90 giorni, massimo 12
    mesi. Va bene?

## Ipotesi non verificate

- Limiti e avviso d'uso di NVD, licenza di endoflife.date, termini d'uso di
  EPSS: non letti in questa sessione.
- Forma dei record Red Hat, Alpine e AlmaLinux in OSV (Debian e Ubuntu letti
  al passo S6, sezione 3.1).
- Chiavi Ed25519 in AWS KMS nella regione eu-west-1.
- Uscita strutturata con schema e parametri di campionamento accettati dai
  singoli provider e modelli.
- Tempi della Lambda: stima (le dimensioni del pacchetto sono misurate, 3.7).
- Numeri di riga citati: riferiti al commit `b12e556`.
