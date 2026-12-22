# OpsKey Cloud: progetto tecnico della Fase 1 (account, sync, backup) e preparazione della Fase 2 (team)

Versione 0.1, dicembre 2026. Stato: **in corso**: P1–P4 fatti (vault v3 con lapidi, lettura tollerante, accesso per il sync, specifica in `SYNC-PROTOCOL.md`); il resto è progetto.

Questo documento è pubblico. Descrive il protocollo fra client e server e il
modello di sicurezza, cioè tutto ciò che serve per verificare che il server non
possa leggere né falsificare i dati. Il codice del backend sta in un repository
privato; il client, il crate `vault` e il futuro crate `sync` sono GPL-3.0-only
in questo repository.

Riferimenti: [`ROADMAP.md`](../ROADMAP.md), [`crates/vault/FORMAT.md`](../crates/vault/FORMAT.md),
[`docs/SECURITY-WHITEPAPER.md`](SECURITY-WHITEPAPER.md).

## 0. Sintesi delle scelte

| Tema | Scelta |
|---|---|
| Unità di sync | La busta cifrata della voce (`entries/<id>.json`), identica su disco e sul server. Il server non la trasforma mai. |
| Contenitore | La collezione. Ogni collezione ha un contatore `seq` e uno stato firmato (manifest). Tutto è indirizzato per collezione, non per utente: è ciò che rende la Fase 2 un'aggiunta. |
| Scritture | Una `push` è atomica e condizionata a `seq` (compare-and-swap sulla collezione). Chi è indietro riceve 409, scarica, fonde e riprova. |
| Conflitti | Rilevati sul client, voce per voce, confrontando con l'ultimo stato sincronizzato. Non si perde mai una voce: in caso di dubbio si tengono entrambe le versioni. |
| Integrità | Ogni stato della collezione è descritto da un manifest firmato Ed25519 dal portachiavi. Il server non può alterare, omettere, riportare indietro o resuscitare voci senza essere scoperto. |
| Account | Cognito con login nel browser di sistema (OAuth 2.0 + PKCE). La password dell'account non è la password principale e l'app non la vede mai. |
| Chiavi | Il portachiavi esiste già nel vault. Il server ne conserva una copia sigillata con una **chiave di recupero** casuale di 256 bit, che sta solo nel kit di emergenza dell'utente. Nulla sul server dipende dalla password principale. |
| Scrivere richiede il portachiavi | Ogni modifica ai dati porta una firma Ed25519. Chi ruba l'account Cognito legge solo blocchi cifrati e non può scrivere. |
| Backup | Istantanee giornaliere delle collezioni cambiate, in S3 con Object Lock per 30 giorni. Il ripristino è una scrittura normale, non un ritorno indietro della storia. |
| Formato del vault | Serve la **v3**: lapidi per le eliminazioni. Migrazione dal v2: solo l'header. Dettagli nella sezione 11. |
| Infrastruttura | AWS CDK (TypeScript), tre Lambda Rust, una tabella DynamoDB, un bucket S3. Nessun costo fisso. |
| Pagamenti | Merchant of record; raccomandato Paddle. Decisione dell'utente. |

## 1. Identità e chiavi

### 1.1 Due segreti distinti

- **Password dell'account**: autentica verso Cognito. Si digita solo nel
  browser, nella pagina di login gestita da Cognito.
- **Password principale**: sblocca il vault locale (Argon2id, come oggi). Non
  esce mai dal dispositivo, in nessuna forma, nemmeno derivata.

Una sola password con due derivazioni (stile Bitwarden) è stata scartata:
richiede un flusso di autenticazione su misura in Cognito, un endpoint che
consegni il sale prima del login, e tiene allineati due sistemi a ogni cambio
password. Soprattutto mette sul server un verificatore che, rubato, permette di
provare password offline. Con due segreti il server non possiede nulla che
derivi dalla password principale, e la proprietà si verifica leggendo il codice
del client: la password entra solo in `crypto::derive_key`.

Il costo per l'utente è contenuto: il login dell'account si fa una volta per
dispositivo; poi il token di rinnovo resta sul dispositivo, sigillato con la
chiave della collezione personale (quindi utilizzabile solo a vault sbloccato),
e ogni giorno si digita solo la password principale.

### 1.2 Login

Authorization Code con PKCE (RFC 8252): l'app apre il browser di sistema sulla
pagina di login di Cognito e riceve il codice su `http://127.0.0.1:<porta>`
(su mobile, un deep link). Motivi:

- nessun codice SRP e nessun SDK AWS nel client, solo due chiamate HTTP;
- MFA (TOTP) e passkey si attivano in Cognito senza toccare l'app;
- la separazione fra i due segreti è visibile all'utente: uno nel browser,
  l'altro nell'app.

Token: accesso (1 ora) per l'API, rinnovo (30 giorni, con rotazione). La
registrazione verifica l'email; Cognito non riceve altro.

### 1.3 Legare l'account al portachiavi

Il portachiavi (X25519 per ricevere chiavi, Ed25519 per firmare) è quello che
il vault v2 ha già. Alla prima attivazione del sync il client:

1. registra le chiavi pubbliche con `PUT /v1/account/keys`, insieme alla firma
   Ed25519 di `"opskey/account-bind/v1" \0 sub \0 x25519`. Il record è
   scrivibile una volta sola;
2. genera la chiave di recupero e carica la copia di recupero (1.4);
3. carica le collezioni e le voci (sezione 2).

Un account ha un solo portachiavi. Da quel momento il server accetta scritture
sui dati di quell'account solo se firmate da quella chiave Ed25519.

**Cosa vede il server dell'identità:** email, `sub` di Cognito, le due chiavi
pubbliche, l'elenco dei dispositivi (nome scelto dall'utente, piattaforma,
data), il piano. Non vede password, chiavi private, chiavi di collezione.

### 1.4 Chiave di recupero e kit di emergenza

La chiave di recupero sono 32 byte casuali, mostrati una volta come testo
(base32 a gruppi) e QR. Si usa direttamente come chiave XChaCha20-Poly1305:

```
copia di recupero = XChaCha20-Poly1305(chiave di recupero,
                      privata X25519 || seme Ed25519,
                      AAD = "opskey/keyring-sealed/v1" \0 pubblica X25519 || pubblica Ed25519)
```

Deroga rispetto alla prima stesura (`"opskey/escrow/v1" \0 sub \0 …`, P3):
l'etichetta mantiene il prefisso storico `termadv/` come tutte le altre del
vault, ed è la stessa per chiave di recupero e di trasferimento; il `sub` non
entra nell'AAD perché il vault non conosce l'account. Le chiavi pubbliche sì
(lunghezza fissa, quindi senza separatore fra le due): chi apre la copia dà
quelle attese e il portachiavi aperto deve averle. Prendere le chiavi
pubbliche dall'account e confrontarle con il server è di P9.

Il server conserva solo la copia sigillata. Una chiave casuale di 256 bit non
si indovina: chi ruba il database non può provare password, a differenza di
quanto accadrebbe caricando `vault.json` (che è protetto solo dalla password
principale). Per questo l'header locale **non** si sincronizza.

Il **kit di emergenza** è una pagina che l'app genera in locale e fa stampare o
salvare: email dell'account, chiave di recupero, impronta della chiave pubblica
Ed25519, data. Non viene inviato a nessuno.

### 1.5 Nuovo dispositivo

Dopo il login nel browser il nuovo dispositivo deve ottenere il portachiavi.
Due strade, stesso meccanismo:

- **Da un dispositivo già attivo.** "Aggiungi dispositivo" chiede di nuovo la
  password principale, genera una chiave di trasferimento casuale usa e getta,
  carica il portachiavi sigillato con quella (scadenza 10 minuti, una sola
  lettura) e la mostra come QR e testo. Il blocco contiene anche il `seq`
  attuale di ogni collezione: il nuovo dispositivo rifiuta uno stato più
  vecchio (vedi 2.6).
- **Dal kit di emergenza.** Si digita o si scansiona la chiave di recupero.

In entrambi i casi il client verifica che le chiavi pubbliche ricavate dalle
private coincidano con quelle dell'account, poi fa scegliere la password
principale di quel dispositivo e scrive l'header locale. Il server manda una
email a ogni nuovo dispositivo registrato.

Un dispositivo che ha già un vault locale con un altro portachiavi (utente Free
con due computer mai sincronizzati) importa i propri dati nel vault
dell'account: le voci si ricifrano con le chiavi delle collezioni dell'account
e mantengono gli id.

### 1.6 Cambio password, password dimenticata, perdita di tutto

| Caso | Cosa succede |
|---|---|
| Cambio della password principale | Operazione locale, già esistente (`change_password`): risigilla il portachiavi. Il server non è coinvolto. Vale per quel dispositivo: la password principale è per dispositivo. |
| Cambio o reset della password dell'account | Flusso standard di Cognito via email. Non tocca i dati. |
| Password principale dimenticata, kit disponibile | Login, chiave di recupero, portachiavi dalla copia di recupero, nuovo header locale. Anche le modifiche locali non ancora sincronizzate si recuperano, perché le voci dipendono dal portachiavi e non dalla password. |
| Kit perso, un dispositivo sbloccato | Si genera una nuova chiave di recupero e si sostituisce la copia sul server (richiesta firmata). |
| Dispositivo perso o rubato | "Disconnetti tutti i dispositivi" revoca i token. I dati locali del dispositivo restano protetti dalla sua password principale. Se si teme che anche quella sia nota, i segreti contenuti vanno cambiati: la rotazione del portachiavi non è nella Fase 1 (decisione aperta). |
| Persi tutti i dispositivi e il kit, oppure password dimenticata ovunque e kit perso | I dati non sono recuperabili da nessuno. L'utente può azzerare l'account e ricominciare. Va detto con chiarezza alla creazione del kit. |

## 2. Protocollo di sync

### 2.1 Oggetti

| Oggetto | Sul server | Note |
|---|---|---|
| Voce (nodo, voce, impostazioni) | La busta `{id, collection, rev, modified, ct}` byte per byte come su disco | Chiave: `(collezione, id)`. L'id `settings` è fisso e vive nella collezione personale. |
| Lapide | Una busta come le altre, con contenuto cifrato `{"t":"deleted"}` | Autenticata dalla chiave della collezione: il server non può inventare un'eliminazione. |
| Blob (file allegato) | L'oggetto cifrato com'è su disco | Scritto una volta sola per `(collezione, id)`. |
| Collezione | `meta` cifrato e concessioni (`grants`) firmate, come in `collections/<id>.json` | Nella Fase 1 una concessione sola, verso sé stessi. |
| Manifest | Stato firmato della collezione (2.3) | Uno per collezione, sostituito a ogni push. |
| Portachiavi | Solo la copia di recupero e i trasferimenti temporanei (1.4, 1.5) | Mai l'header locale. |

L'albero non è un oggetto a parte: sono i nodi, voci come le altre.

### 2.2 Revisioni e contatori

- `rev` è per voce, è dentro l'AAD della busta e cresce sempre: una nuova
  scrittura usa `max(rev locale, rev remota nota) + 1`. Il server rifiuta una
  `rev` non maggiore di quella che ha.
- Due dispositivi possono produrre la stessa `rev` con contenuti diversi. Per
  questo l'identità di una versione è la coppia `(rev, h)` con
  `h = SHA-256(ct)`, non la sola `rev`.
- `seq` è per collezione, parte da 0 e aumenta di uno a ogni push accettata.
  È il cursore del sync incrementale.
- `modified` è l'orologio del dispositivo: serve solo da mostrare, nessuna
  decisione dipende da esso.

### 2.3 Manifest

A ogni push il client firma lo stato che la collezione avrà dopo la push:

```
digest = SHA-256( per ogni record della collezione, lapidi comprese, in ordine di id:
                  id || 0x00 || SHA-256(ct) )

firma  = Ed25519( "opskey/manifest/v1" \0 id collezione \0
                  seq (u64 BE) || numero di record (u64 BE) || firmato_il (u64 BE) ||
                  digest || SHA-256(meta) )

manifest = { seq, count, signed_at, digest, signer, sig }
```

Il client può calcolarlo perché la push è condizionata a `seq`: se il server
l'accetta, lo stato risultante è esattamente quello noto al client più le voci
della push.

### 2.4 Push e pull

**Pull** (`GET /changes?since=<seq>`): il server restituisce i record con
`seq` maggiore del cursore e il manifest corrente. Il client, senza ancora
scrivere nulla su disco:

1. decifra ogni busta (chiave della collezione, AAD con id, collezione, rev);
2. applica i cambi a una copia dello stato sincronizzato e ricalcola il digest;
3. verifica firma, digest, che `seq` non sia minore dell'ultimo visto e che,
   a parità di `seq`, il digest sia lo stesso;
4. solo allora fonde con lo stato locale (2.5) e scrive.

Se un controllo fallisce il sync di quella collezione si ferma e l'utente è
avvisato; il vault locale resta com'era.

**Push** (`POST /push`): `{base_seq, entries[], manifest}`. Il server, in una
transazione: verifica che `seq == base_seq`, che `manifest.seq == base_seq + 1`,
che la firma del manifest sia della chiave Ed25519 registrata, che ogni `rev`
superi quella presente, quote e piano; poi scrive voci e manifest. Risposta 409
con il manifest corrente se qualcun altro ha scritto prima: il client fa pull e
riprova. Con pochi dispositivi per utente, e pochi membri per collezione nella
Fase 2, il 409 è raro e costa una richiesta.

**Quando:** allo sblocco, dopo ogni salvataggio (con un breve ritardo), ogni 5
minuti a vault sbloccato, e a richiesta. Il controllo periodico legge solo i
`seq` delle collezioni. Niente canale push dal server nella Fase 1.

**Stato locale del sync:** per collezione, l'ultimo `seq` e digest verificati
e la mappa `id → (rev, h, eliminata)`. Sta nella cartella dati dell'app, fuori
dalla cartella del vault (che può trovarsi in Dropbox), e non contiene segreti.

### 2.5 Conflitti

Per ogni voce si confrontano tre stati: **base** (ultimo sincronizzato),
**locale** (su disco) e **remoto** (appena scaricato).

| Locale rispetto alla base | Remoto rispetto alla base | Esito |
|---|---|---|
| uguale | cambiato | si prende il remoto |
| cambiato | uguale | si invia il locale |
| cambiato | cambiato, voce | il remoto tiene l'id; la versione locale diventa una voce nuova "(copia in conflitto, data)" nello stesso nodo |
| cambiato | cambiato, nodo o impostazioni | vince il remoto; l'utente vede un avviso con il numero di modifiche sostituite |
| eliminato | cambiato | vince la modifica: la voce torna |
| cambiato | eliminato | vince la modifica: la voce si riscrive con `rev` maggiore della lapide |
| `rev` locale minore della base | qualsiasi | il disco è stato riportato indietro (ripristino di una vecchia copia): si riscarica |
| file mancante senza lapide | qualsiasi | non è un'eliminazione: si riscarica |

Regole dopo la fusione, per tenere valido l'albero: un nodo o una voce il cui
genitore è stato eliminato si riattacca alla radice della collezione; se due
spostamenti creano un ciclo, lo spostamento locale non ancora inviato si
annulla.

Non c'è fusione campo per campo. Per un gestore di credenziali due versioni
affiancate sono più sicure di una fusione automatica sbagliata, e la regola si
verifica con pochi test.

**Spostamento fra collezioni:** la voce conserva l'id; compare nella nuova
collezione con `rev + 1` e nella vecchia resta una lapide. Sono due push: prima
la nuova collezione, poi la lapide. Se il client si interrompe a metà, la voce
esiste viva in due collezioni: vale quella con `rev` maggiore, e il dispositivo
che ha fatto lo spostamento completa la lapide alla ripresa.

### 2.6 Cosa può e non può fare il server

Il server è trattato come non fidato per riservatezza e integrità, fidato solo
per la disponibilità.

| Tentativo del server (o di chi lo controlla) | Esito |
|---|---|
| Leggere contenuti, titoli, struttura | Impossibile: non ha chiavi di collezione. |
| Modificare una voce, cambiarle id, collezione, `rev` o data | Fallisce la decifratura (AEAD con AAD). |
| Inventare una voce o un'eliminazione | Impossibile senza chiave della collezione. |
| Far adottare una chiave di collezione che conosce | Impossibile: le concessioni valgono solo se firmate da un firmatario fidato (già nel v2). |
| Servire una versione vecchia di una voce, ometterne una, resuscitarne una eliminata | Il digest non coincide con il manifest firmato. |
| Servire un vecchio stato completo e coerente (rollback) a un dispositivo che ne ha visto uno più recente | `seq` minore dell'ultimo visto: rifiutato. |
| Lo stesso, a un dispositivo nuovo | Rifiutato se il dispositivo è stato aggiunto da un altro (riceve i `seq` nel blocco di trasferimento). Con il solo kit di emergenza non c'è riferimento: l'app mostra data e ora dell'ultimo stato firmato. **Rischio residuo.** |
| Mostrare storie diverse a dispositivi diversi (fork) | Non rilevato finché i dispositivi non si confrontano. **Rischio residuo**, accettato nella Fase 1. |
| Rifiutare il servizio, cancellare tutto | Possibile. Ogni dispositivo ha la copia locale completa: il prodotto resta local-first. |
| Ripetere una richiesta intercettata | Inutile: la push è condizionata a `seq`. |

Chi ottiene il solo accesso all'account (password Cognito, email compromessa)
può scaricare i blocchi cifrati e la copia di recupero, che non può aprire; non
può scrivere dati, perché non può firmare; può chiedere la cancellazione
dell'account, che ha 14 giorni di attesa ed è annullabile dall'email.

### 2.7 Limiti

| Limite | Valore | Motivo |
|---|---|---|
| Busta di una voce | 256 KiB di `ct` | Limite di 400 KB per elemento DynamoDB. Una voce più grande non si sincronizza e l'app lo segnala; l'estensione su S3 è prevista ma rimandata (passo B9). |
| Push | 25 voci e 3 MiB | Limiti della transazione DynamoDB e del payload Lambda. Il primo caricamento è una serie di push. |
| Pagina di `changes` | 3 MiB | Payload Lambda. |
| Blob | 100 MiB | Oggi il client cifra il file intero in memoria. |
| Voci per collezione | 20.000 | Il digest e la lettura dei cambi restano economici. |
| Collezioni per utente | 500 | |
| Spazio Pro | 1 GB fra voci e blob (ipotesi, decisione aperta) | |

Le lapidi non si eliminano nella Fase 1: sono poche centinaia di byte l'una.

### 2.8 Lo stesso motore per il sync a cartella (Free)

Sì, in parte. Il motore di fusione (base, locale, remoto → azioni) è una
funzione pura nel crate `sync` e non sa da dove arriva il remoto. Per il piano
Free il "remoto" è la cartella stessa, modificata da Dropbox o Syncthing:

- le lapidi propagano le eliminazioni senza ambiguità;
- un file "copia in conflitto" creato dal servizio di sync (nome diverso
  dall'id contenuto) si tratta come versione remota di quella voce e si fonde
  con le regole di 2.5. **Oggi un file simile impedisce l'apertura del vault**
  (sezione 11);
- l'app ricarica la cartella quando cambia.

Non si porta nella cartella il manifest firmato: senza un server che ordini le
scritture due dispositivi lo sovrascriverebbero a vicenda. Il sync a cartella
resta senza protezione dal rollback, com'è dichiarato oggi nel whitepaper.

## 3. API, modello dati, retention

### 3.1 API HTTP

Base `https://api.opskey.dev/v1`, JSON. Autenticazione: token di accesso
Cognito nell'header `Authorization`, verificato dall'autorizzatore JWT di API
Gateway; l'utente è il claim `sub`. Le richieste segnate con **F** portano
anche una firma Ed25519 del portachiavi sul contenuto.

| Metodo e percorso | Corpo essenziale | Risposta |
|---|---|---|
| `GET /account` | | chiavi pubbliche, piano, scadenza, quota, uso, dispositivi |
| `PUT /account/keys` **F** | `x25519`, `ed25519`, `bind_sig` | 201; 409 se già presenti |
| `PUT /account/escrow` **F** | `blob`, `sig` | 204 |
| `GET /account/escrow` | | `blob` |
| `POST /account/transfers` **F** | `blob`, `sig` | `id`, `expires` |
| `GET /account/transfers/{id}` | | `blob`, poi il record si cancella |
| `PUT /devices/{id}` | `name`, `platform` | 204 |
| `POST /account/signout-all` | | 204 |
| `DELETE /account` | | 202, cancellazione dopo 14 giorni |
| `GET /collections` | | per ogni collezione: `id`, `seq`, `role`, `bytes` |
| `PUT /collections/{c}` **F** | `meta`, `grants[]`, `manifest` con `seq` 0 | 201 |
| `GET /collections/{c}/changes?since=&cursor=` | | `manifest`, `meta`, `grants[]`, `entries[]`, `next` |
| `POST /collections/{c}/push` **F** | `base_seq`, `entries[]`, `manifest` | 200 `{seq}`; 409 `{manifest}`; 402; 413 |
| `POST /collections/{c}/blobs/{id}/upload-url` | `size`, `sha256` | URL firmato per il caricamento |
| `GET /collections/{c}/blobs/{id}/download-url` | `version` opzionale | URL firmato, 5 minuti |
| `GET /collections/{c}/backups` | | elenco: `id`, data, `seq`, dimensione |
| `GET /collections/{c}/backups/{b}/download-url` | | URL firmato |
| `POST /billing/checkout` | `plan` | URL del checkout |
| `GET /billing/portal` | | URL del portale cliente |
| `POST /webhooks/billing` | evento del rivenditore | senza JWT; firma del rivenditore |

Una voce in `entries[]` è la busta del vault più, se è un file,
`blob: {sha256, size}`. Il flag `deleted` in chiaro serve al server per quote e
pulizia dei blob; il client si fida solo del contenuto decifrato.

Errori: `{code, message}` con codici stabili (`stale_seq`, `plan_required`,
`quota_exceeded`, `entry_too_large`, `bad_signature`).

I blob non passano per Lambda: il client carica su un URL firmato che vincola
dimensione e checksum SHA-256, in un'area temporanea; la push che contiene la
voce li rende definitivi dopo aver verificato dimensione e checksum. Gli
oggetti mai confermati scadono dopo un giorno.

### 3.2 DynamoDB

Una tabella, a consumo, con recupero point-in-time. Nessun indice secondario
nella Fase 1.

| PK | SK | Contenuto |
|---|---|---|
| `USER#<sub>` | `PROFILE` | chiavi pubbliche, firma di legame, piano, `paid_until`, id cliente e abbonamento, `bytes_used`, quota |
| `USER#<sub>` | `ESCROW` | copia di recupero |
| `USER#<sub>` | `TRANSFER#<id>` | blocco di trasferimento, con TTL |
| `USER#<sub>` | `DEVICE#<id>` | nome, piattaforma, creato il |
| `USER#<sub>` | `COL#<cid>` | appartenenza: `role` (nella Fase 1 sempre `owner`) |
| `COL#<cid>` | `HEAD` | `seq`, manifest, `meta`, proprietario (`USER#…`; nella Fase 2 anche `ORG#…`), `bytes`, `seq` dell'ultimo backup |
| `COL#<cid>` | `GRANT#<x25519 del destinatario>` | concessione firmata |
| `COL#<cid>` | `E#<id>` | `rev`, `modified`, `seq`, `deleted`, `ct` (binario), `size`, eventuale `blob` |
| `EVT#<id evento>` | `EVT` | idempotenza dei webhook, con TTL |

- **Push:** una `TransactWriteItems`: condizione su `HEAD.seq`, scrittura delle
  voci, aggiornamento del contatore di spazio del proprietario con condizione
  sulla quota. L'autorizzazione è l'esistenza di `USER#<sub> / COL#<cid>` con
  ruolo adeguato.
- **Changes:** `Query` sulla partizione della collezione con filtro
  `seq > since`, lettura consistente. Legge l'intera collezione, ma solo quando
  `HEAD.seq` è cambiato; per vault di pochi MB costa frazioni di millesimo di
  dollaro. Se le collezioni crescono si aggiunge un indice su `seq` senza
  cambiare l'API.

### 3.3 S3

Un bucket per ambiente, creato con Object Lock (quindi con versioni), cifratura
SSE-S3, accesso pubblico bloccato.

| Prefisso | Contenuto | Regole |
|---|---|---|
| `incoming/` | caricamenti non ancora confermati | scadenza 1 giorno, nessun blocco |
| `blobs/<cid>/<id>` | blob confermati | blocco predefinito 30 giorni; versioni non correnti eliminate dopo 35 |
| `backups/<cid>/<data>-<seq>` | istantanee | blocco 30 giorni; scadenza a 35 |

### 3.4 Retention

| Dato | Durata |
|---|---|
| Voci e blob vivi | finché esiste l'account con un piano attivo, più il periodo di sola lettura (sezione 6) |
| Blob eliminati o sostituiti | 30–35 giorni come versione non corrente |
| Istantanee | 30–35 giorni |
| Recupero point-in-time di DynamoDB | 35 giorni (uso interno, per incidenti) |
| Account cancellato | dati vivi eliminati dopo 14 giorni; ciò che è sotto blocco sparisce entro altri 35 |
| Log applicativi | 30 giorni, senza contenuti, token o blocchi cifrati |

## 4. Backup

**Perché serve oltre al sync:** il sync propaga anche gli errori. Un client
difettoso, un ransomware che cifra la cartella o un'eliminazione sbagliata
arrivano su tutti i dispositivi. Il backup conserva stati passati che nessuno
può cancellare prima del tempo.

**Cosa si salva:** una volta al giorno una Lambda scrive, per ogni collezione
il cui `seq` è cambiato dall'ultima istantanea, un file con manifest, `meta`,
concessioni e tutte le buste. Il server non ha bisogno di chiavi: copia blocchi
cifrati. I blob non si copiano: sono già oggetti con versioni e blocco, e
l'istantanea ne registra l'id di versione.

**Ripristino:** il client scarica l'istantanea, verifica la firma del manifest
e decifra ogni busta, poi propone il ripristino dell'intera collezione, di
singole voci, oppure l'esportazione in una cartella come vault a sé. Il
ripristino riscrive le voci con una `rev` nuova: è una modifica come le altre,
si propaga agli altri dispositivi e non indebolisce la protezione dal rollback.

**Cosa garantisce Object Lock** (modalità Compliance in produzione): per 30
giorni nessuno può eliminare o sovrascrivere quella versione dell'oggetto: non
l'utente, non chi gli ha rubato l'account, non il backend compromesso, non
l'amministratore dell'account AWS. **Cosa non garantisce:** non protegge dati
persi da più di 30 giorni, non rende leggibile nulla senza il portachiavi, non
copre un guasto dell'intera regione (la replica in un'altra regione è una
decisione aperta).

**Conseguenze da accettare:** la cancellazione definitiva richiesta da un
utente si completa entro 35 giorni e va scritto nell'informativa privacy; in
ambiente di sviluppo si usa la modalità Governance, che si può rimuovere.

**Costo:** un'istantanea pesa quanto il vault senza i file (tipicamente 1–5
MB). Nel caso peggiore di un utente che modifica ogni giorno, 30 copie sono 150
MB, circa 0,004 $ al mese. I blob trattenuti dopo l'eliminazione contano nella
quota finché esistono, per evitare che il caricamento ripetuto diventi un costo
non limitato.

## 5. Preparazione della Fase 2 (team)

La Fase 1 è già organizzata per collezione; la Fase 2 aggiunge record e
controlli senza cambiare quelli esistenti.

| Funzione | Come si innesta | Cosa c'è già nella Fase 1 |
|---|---|---|
| Organizzazioni | `ORG#<id> / PROFILE` (piano, posti, quota) e `ORG#<id> / MEMBER#<sub>` | Il proprietario di una collezione è un campo di `HEAD`; quota e piano si leggono dal proprietario. |
| Membri di una collezione | Un `GRANT#…` in più e un `USER#<sub> / COL#<cid>` per membro | Le concessioni HPKE firmate esistono nel v2; `wrap_collection_key_for` è già nel crate. |
| Ruoli (lettura, modifica, amministrazione) | Il campo `role` dell'appartenenza; il server lo applica a push e concessioni | Il controllo di appartenenza è già nel percorso di ogni richiesta. |
| Chi può firmare | Elenco dei membri della collezione con chiavi e ruolo, firmato da un amministratore; i client accettano manifest e concessioni solo da firmatari in elenco | Il manifest porta già `signer`; oggi il firmatario fidato è solo sé stessi. |
| Autenticità delle chiavi dei colleghi | La chiave dell'amministratore si fissa all'ingresso nell'organizzazione e si conferma con l'impronta fuori banda | La firma di legame account–chiavi (1.3). |
| Revoca con rotazione | Nuova chiave di collezione con numero d'epoca; concessioni nuove ai membri rimasti; le chiavi precedenti stanno nel `meta` cifrato con la nuova; le buste portano l'epoca. Le voci si ricifrano alla prima modifica | Campo aggiuntivo e facoltativo nella busta: sarà un cambio di formato della Fase 2, con la sua versione. |
| Audit log | `ORG#<id> / AUDIT#<tempo>#<id>`: accessi, push, download di blob, concessioni, cambi di ruolo | Le Lambda emettono già un evento strutturato per ogni scrittura. |
| Chiave di recupero dell'organizzazione | Una concessione in più verso una chiave tenuta dall'amministratore | Stesso meccanismo delle concessioni. |

Due limiti da dire subito:

- L'audit log registra ciò che passa dal server (chi ha sincronizzato, chi ha
  scaricato). Non può registrare chi ha *letto* una voce dalla propria copia
  locale: in un sistema zero-knowledge e local-first non è osservabile.
- La revoca impedisce l'accesso ai dati futuri. Ciò che il membro ha già
  scaricato lo ha visto: i segreti di quella collezione vanno cambiati, e l'app
  deve elencarli.

Un punto del formato da sistemare nella Fase 2: il nodo radice di una
collezione porta `parent_id`, cioè la posizione nell'albero di chi l'ha creata.
In una collezione condivisa la posizione dovrà essere personale (salvata nella
collezione personale di ciascun membro).

## 6. Abbonamenti

**Raccomandazione: Paddle come merchant of record.** Con vendite a privati e
aziende in tutta l'UE e fuori, un rivenditore si occupa di IVA, fatture e
contestazioni, e gestisce gli abbonamenti a posti che serviranno al piano Team.
La commissione (circa 5 % più 0,50 $ per transazione, da verificare) pesa sul
mensile da 3,99 € per circa il 16 % e sull'annuale da 39 € per circa il 6 %:
conferma la scelta della roadmap di spingere l'annuale. Lemon Squeezy ha costi
simili ma un futuro meno chiaro dopo l'acquisizione da parte di Stripe. Stripe
diretto costa meno della metà, ma rende il titolare il venditore: registrazione
IVA OSS, fatturazione elettronica, gestione delle contestazioni. Ha senso solo
se quel lavoro è già organizzato. **La scelta resta all'utente.**

**Integrazione** (uguale per qualsiasi rivenditore):

1. `POST /billing/checkout` crea il checkout lato server con il `sub`
   dell'utente nei dati personalizzati e restituisce l'URL; l'app lo apre nel
   browser. Nessun dato di pagamento passa dall'app o dal backend.
2. Il rivenditore chiama `POST /webhooks/billing`. La Lambda verifica la firma
   HMAC, scarta gli eventi già visti (`EVT#…`) e aggiorna `PROFILE`: piano,
   stato, `paid_until`.
3. Ogni richiesta che scrive legge `PROFILE` e applica piano e quota. Nessun
   diritto è scritto nel token: un cambio di piano vale subito.

`paid_until` scade da solo: se un webhook si perde, il caso peggiore è un piano
che scade in anticipo, e "Aggiorna stato" lo ricontrolla presso il rivenditore.

**Alla scadenza:**

| Momento | Effetto |
|---|---|
| Pagamento fallito | 7 giorni di tolleranza, email di avviso, tutto funziona |
| Poi, per 90 giorni | Sola lettura: pull, download di blob e backup funzionano; push e caricamenti rispondono 402. I dispositivi possono completare il sync ed esportare |
| Dopo | Email di preavviso, poi i dati cloud si eliminano |

In ogni momento il vault locale resta completo, leggibile e modificabile:
l'app non chiede mai al server il permesso di sbloccarlo, e il sync a cartella
continua a funzionare.

## 7. Infrastruttura

### 7.1 Infrastruttura come codice: AWS CDK in TypeScript

- Genera CloudFormation: lo stato lo tiene AWS, non c'è un file di stato da
  proteggere e condividere (con Terraform/OpenTofu sì, e contiene segreti).
- I permessi minimi si esprimono in una riga per risorsa (`grantReadData`,
  `grantPut`), e per un prodotto di sicurezza mantenuto da una persona è la
  parte dove un errore costa di più.
- `cargo-lambda-cdk` compila e impacchetta le Lambda Rust.
- TypeScript è già nel progetto.

SAM è più semplice ma più povero fuori dalle Lambda (Cognito, Object Lock,
allarmi). OpenTofu avrebbe coperto anche Cloudflare, che però qui ha poche
risorse (DNS, R2 per i download) gestibili a parte.

### 7.2 Componenti

| Componente | Configurazione |
|---|---|
| API Gateway HTTP API | dominio `api.opskey.dev` (certificato ACM), autorizzatore JWT, limiti di frequenza sullo stage |
| Lambda `api` | Rust, ARM64, 256 MB; tutte le rotte autenticate; accesso a tabella e bucket |
| Lambda `billing-webhook` | solo scrittura su `PROFILE` ed `EVT#`; nessun accesso a S3 |
| Lambda `backup` | pianificata con EventBridge Scheduler; lettura della tabella, scrittura su `backups/` |
| Cognito | pool con email come nome utente, client pubblico con PKCE, TOTP facoltativo, email via SES |
| DynamoDB | una tabella a consumo, recupero point-in-time |
| S3 | un bucket (3.3) |
| Cloudflare | DNS senza proxy verso l'API: il traffico non passa da terzi |

### 7.3 Ambienti, segreti, rilascio

- **Ambienti:** `dev` e `prod`, uno stack ciascuno, in due account AWS separati
  (decisione aperta: gli account li crea l'utente). La separazione per account
  è l'isolamento più forte al costo più basso.
- **Segreti:** chiave del webhook e chiave API del rivenditore in SSM Parameter
  Store (SecureString, gratuito). Nessun segreto nel repository. Il rilascio
  parte dalla CI con un ruolo assunto via OIDC, senza chiavi di lunga durata.
- **Client:** URL dell'API, id del pool e del client Cognito sono valori
  pubblici compilati nell'app, sostituibili da variabile d'ambiente per `dev`.

### 7.4 Osservabilità

Log strutturati su CloudWatch con conservazione di 30 giorni: rotta, esito,
durata, `sub`, id della collezione, dimensioni. Mai token, blocchi cifrati o
indirizzi email. Allarmi via SNS su errori 5xx, errori delle Lambda, backup
giornaliero non eseguito, e un budget AWS con soglie di spesa.

### 7.5 Stima dei costi

Ipotesi per utente attivo: 2 dispositivi, circa 4.000 richieste al mese, 300
push, 5 MB di voci, 50 MB di file. Prezzi a consumo di eu-west-1, **indicativi
e da riverificare**; non considerano il livello gratuito dei primi 12 mesi.

| Voce | 0 utenti | 100 utenti | 1.000 utenti |
|---|---|---|---|
| API Gateway | 0 | 0,5 $ | 4,5 $ |
| Lambda | 0 | 0 | 0,6 $ |
| DynamoDB (letture, scritture, spazio, point-in-time) | 0 | 0,6 $ | 6 $ |
| S3 (file, versioni, istantanee) | 0 | 0,3 $ | 2,5 $ |
| Cognito (sotto la soglia gratuita, da verificare) | 0 | 0 | 0 |
| SES, CloudWatch, SNS | 0 | 0,3 $ | 2,5 $ |
| **Totale al mese** | **circa 0** | **circa 2 $** | **circa 16 $** |

Circa 0,02 $ per utente al mese contro un incasso netto di oltre 3 €. La voce
che può crescere è lo spazio dei file: 1.000 utenti con la quota di 1 GB piena
sono circa 25 $ al mese, più le versioni trattenute. Nessuna risorsa ha un
canone fisso: niente NAT, niente VPC, niente chiavi KMS dedicate.

## 8. Minacce specifiche del cloud

| Minaccia | Mitigazione | Residuo |
|---|---|---|
| Server o database compromesso | Solo blocchi cifrati sul client; nulla che derivi dalla password; integrità e rollback coperti dal manifest firmato (2.6) | Metadati (sotto), negazione del servizio, fork fra dispositivi |
| Furto dell'account (password, email) | Sola lettura di blocchi cifrati; scrivere richiede la firma del portachiavi; email a ogni nuovo dispositivo; cancellazione dell'account ritardata; TOTP facoltativo | Chi ha *anche* il kit di emergenza ha tutto: il kit va custodito come una chiave |
| Client malevolo o aggiornamento manomesso | Fuori dalla portata del protocollo: si affronta con firma del codice e build riproducibili (Fase 0) | Aperto |
| Sostituzione delle chiavi pubbliche da parte del server | Fase 1: il client confronta le chiavi dell'account con quelle del proprio portachiavi. Fase 2: elenco dei membri firmato e impronte | Nella Fase 2 il primo contatto resta sulla fiducia finché non si confronta l'impronta |
| Errore del client che corrompe i dati | Si decifra e si verifica prima di scrivere su disco; istantanee con Object Lock | |
| Abuso: registrazioni automatiche, uso come deposito | Nessuno spazio senza piano attivo; quote; limiti di frequenza. Turnstile sulla registrazione si aggiunge se serve | Email di verifica verso indirizzi altrui |
| Richiesta delle autorità o dipendente infedele | Possono ottenere solo ciò che il server ha: blocchi cifrati e metadati | |

**Metadati che il server vede in chiaro:** email e piano; indirizzi IP e orari
delle richieste; numero di dispositivi e i loro nomi; numero di collezioni (per
chi ha una collezione per cliente, il numero dei clienti); per ogni voce id
casuale, `rev`, data di modifica e dimensione; dimensione dei file.

**Come ridurli:**

- I nomi dei dispositivi li sceglie l'utente e possono essere generici.
- Le dimensioni delle voci si arrotondano aggiungendo spazi in coda al JSON
  prima di cifrare, fino al multiplo di 1 KiB: i lettori JSON li ignorano,
  quindi non è un cambio di formato. Nasconde il tipo di voce (una password, un
  kubeconfig) nella maggior parte dei casi.
- Le dimensioni dei file non si nascondono: va dichiarato.
- I log non conservano IP oltre i 30 giorni dell'accesso API.

## 9. Piano di lavoro

Ogni passo è piccolo, ha un criterio di fine verificabile e indica l'agent
adatto secondo `AGENTS.md`. I passi **P** vanno nel repository pubblico, i
passi **B** in quello privato del backend. I primi sei non richiedono alcuna
risorsa cloud.

Il backend non collega crate GPL: ridichiara i tipi del protocollo a partire
dalla specifica pubblica e dai vettori di test condivisi.

### Repository pubblico

| # | Obiettivo | File | Fine quando | Dipende da | Agent |
|---|---|---|---|---|---|
| P1 | Vault v3: lapidi in `tombstones/<collezione>/<id>.json`, `rev = max + 1`, migrazione v2→v3 | `crates/vault/src/{lib,migrate,tests}.rs`, `FORMAT.md` | un vault v2 si apre e diventa v3 senza perdite; eliminare e spostare lasciano una lapide decifrabile; un client v2 rifiuta il v3 con errore chiaro | | senior-implementer |
| P2 | Lettura tollerante: un file estraneo in `entries/` non blocca l'apertura; spazi di riempimento in coda | `crates/vault/src/lib.rs`, test | test con "copia in conflitto" e con file troncato: il vault si apre e segnala | P1 | implementer |
| P3 | Accesso a basso livello per il sync: elencare le buste con `(rev, h)`, applicare buste remote già verificate, aprire e sigillare il portachiavi con una chiave casuale | `crates/vault/src/lib.rs`, `crypto.rs` | test di andata e ritorno fra due cartelle temporanee | P1 | senior-implementer |
| P4 | Specifica pubblica e vettori di test (manifest, firme, copia di recupero) | `docs/SYNC-PROTOCOL.md`, `docs/vectors/*.json` | i vettori sono generati da un test e verificati da un secondo | P3 | implementer |
| P5 | Crate `sync`: motore di fusione puro con la tabella di 2.5 | `crates/sync/src/merge.rs` | test per ogni riga della tabella; test a proprietà: due repliche convergono e nessuna voce si perde | P3 | senior-implementer |
| P6 | Crate `sync`: manifest, stato locale, interfaccia `Remote`, server finto in memoria | `crates/sync/src/*` | test a due e tre dispositivi; test con server malevolo per ogni riga di 2.6 | P4, P5 | senior-implementer |
| P7 | Sync a cartella per il piano Free: ricarica e fusione delle copie in conflitto | `crates/sync`, `apps/desktop/src-tauri` | test con due cartelle e file in conflitto simulati | P5 | implementer |
| P8 | Login PKCE nel browser di sistema, sessione sigillata, client HTTP di `Remote` | `apps/desktop/src-tauri`, `crates/sync/src/http.rs` | la batteria di P6 passa contro il backend `dev` | P6, B3 | senior-implementer |
| P9 | Chiave di recupero, kit di emergenza, aggiunta di un dispositivo, recupero della password | `crates/vault`, `apps/desktop` | test: recupero da kit su cartella vuota e su vault locale con password dimenticata | P3, B5 | senior-implementer |
| P10 | Interfaccia: account, stato del sync, conflitti, dispositivi, ripristino da backup, piano | `apps/desktop/src` | test dei componenti; `pnpm typecheck` | P8, P9 | implementer |
| P11 | Whitepaper: la sezione 7 descrive il codice reale; revisione di sicurezza del diff | `docs/SECURITY-WHITEPAPER.md` | ogni affermazione rimanda a un test o a un file | tutti | reviewer, poi implementer |

### Repository privato

| # | Obiettivo | Fine quando | Dipende da | Agent |
|---|---|---|---|---|
| B1 | Scheletro: CDK, `cargo-lambda`, stack `dev`, CI con OIDC | `cdk deploy` crea uno stack vuoto e lo distrugge | account AWS | implementer |
| B2 | Cognito, autorizzatore JWT, `GET /account`, `PUT /account/keys` | test di integrazione con un utente di prova | B1 | implementer |
| B3 | Collezioni, `push`, `changes` con transazioni DynamoDB | la batteria di conformità (vettori di P4, scenari di P6) passa contro DynamoDB Local e contro `dev` | B2, P4 | senior-implementer |
| B4 | Blob: URL firmati, area temporanea, conferma nella push | caricamento e scaricamento di 100 MiB; un oggetto non confermato scade | B3 | implementer |
| B5 | Copia di recupero, trasferimenti, dispositivi, uscita da tutti | test di scadenza e di lettura unica | B2 | implementer |
| B6 | Backup: bucket con Object Lock, Lambda pianificata, elenco e download | un'eliminazione tentata con il ruolo del backend fallisce; un ripristino completo da client riesce | B3 | senior-implementer |
| B7 | Pagamenti: checkout, webhook, piano e quote, scadenza con sola lettura, email | eventi di prova del rivenditore: attivazione, rinnovo, mancato pagamento, cancellazione | B2, scelta del rivenditore | senior-implementer |
| B8 | Allarmi, budget, cancellazione dell'account, stack `prod`, procedure operative | prova di ripristino da point-in-time documentata | tutti | implementer |
| B9 | Voci oltre 256 KiB su S3 | una voce di 2 MiB si sincronizza | B4 | implementer |

**Ordine consigliato:** P1 → P2, P3 → P4 → P5, P6 (il protocollo è provato
per intero contro il server finto prima di spendere su AWS) → B1, B2, B3 con P7
in parallelo → P8 → B4, B5, P9 → B6 → B7 → P10 → B8, P11. B9 quando serve.

P1 e P2 migliorano il prodotto anche per chi resta nel piano Free e si possono
rilasciare subito.

## 10. Rischi del progetto

- **Nessun audit esterno.** Il progetto compensa con pochi meccanismi (una
  busta, un manifest, una chiave di recupero), nessuna primitiva nuova oltre a
  SHA-256, e una batteria di test con server malevolo pubblicata. Non è
  equivalente a un audit e va detto agli utenti.
- **Password principale per dispositivo.** È la conseguenza di non dare nulla
  al server. Alcuni utenti si aspettano una password unica: l'interfaccia deve
  spiegarlo (decisione aperta 1).
- **Il kit di emergenza è un punto unico.** Chi lo trova e ha l'account ha
  tutto; chi lo perde insieme ai dispositivi perde tutto.
- **Push condizionata alla collezione.** Semplice e verificabile, ma con molti
  scrittori contemporanei sulla stessa collezione aumenta i tentativi. Adeguata
  a team piccoli; da rimisurare nella Fase 2.
- **Costi dei file.** L'unica voce che cresce con l'uso: quota e conteggio
  delle versioni trattenute vanno applicati dal primo giorno.

## 11. Ostacoli nel formato v2 e modifica minima

| # | Ostacolo nel v2 attuale | Modifica minima |
|---|---|---|
| 1 | **Nessuna lapide.** `save` elimina il file della voce; un'eliminazione non si distingue da un file mancante e non si propaga. | **v3**: all'eliminazione e allo spostamento fra collezioni si scrive `tombstones/<collezione>/<id>.json`, una busta normale con contenuto `{"t":"deleted"}` e `rev + 1`. `entries/` continua a contenere solo voci vive. Migrazione v2→v3: si riscrive l'header con `version: 3` e si crea la cartella; le voci non si toccano. |
| 2 | **`rev` è un contatore locale** (`precedente + 1`): due dispositivi producono la stessa `rev` con contenuti diversi, entrambi validi. | Nessun cambio di formato. Una versione si identifica con `(rev, SHA-256(ct))`; la nuova `rev` è `max(locale, remota) + 1`. Serve il crate `sha2` come dipendenza diretta (RustCrypto, già presente in modo transitivo tramite `hpke`). |
| 3 | **Un file estraneo in `entries/` rende il vault inapribile.** `open` restituisce `Corrupt` se il nome del file non coincide con l'id contenuto: è ciò che producono le "copie in conflitto" di Dropbox e Syncthing. Riguarda già oggi il sync a cartella promesso dal piano Free. | Solo lettore: il file si mette da parte, si segnala, e con il motore di fusione si tratta come versione remota. |
| 4 | **Una sola busta illeggibile blocca l'intero vault.** Con il sync, uno scaricamento difettoso lo renderebbe inapribile. | Nessun cambio di formato: il sync decifra e verifica prima di scrivere su disco. Dal v3 (P2) anche il lettore è tollerante: una busta illeggibile in `entries/` o `tombstones/` si salta e si segnala, il file non si tocca e finché c'è nessuna voce cambia collezione; una collezione illeggibile blocca ancora l'apertura. |
| 5 | **L'id `settings` non è globale.** | Nessun cambio: sul server la chiave è `(collezione, id)`. Le impostazioni si sincronizzano come una voce sola, chiavi API dell'assistente comprese; in caso di conflitto vince il remoto. |
| 6 | **I blob non hanno revisione** (AAD: id e collezione). | Nessun cambio, purché resti vero che un blob si scrive una volta sola per voce (oggi `import_file` crea sempre una voce nuova). Va scritto in `FORMAT.md` come invariante. Uno spostamento fra collezioni ricifra e ricarica il file. |
| 7 | **L'header non ha un identificativo del vault** e non va sincronizzato. | Nessun cambio: il legame con l'account sta nello stato locale del sync e nelle chiavi pubbliche. |
| 8 | **Firmatario fidato solo sé stessi; nessuna epoca della chiave; `parent_id` della radice dentro la collezione.** | Nulla nella Fase 1. Sono i cambi di formato della Fase 2 (sezione 5). |

**Stato dopo P1 e P2** (`crates/vault/FORMAT.md`): righe 1 e 3 fatte come
previsto, con queste precisazioni. La lapide nella vecchia collezione si scrive
prima della voce nella nuova (ordine su disco; quello dei due push della sezione 2.5 non cambia):
un'interruzione lascia la voce viva con `rev` minore della lapide nella stessa
collezione, e il primo salvataggio la riscrive con `rev` maggiore togliendo la
lapide; nulla si cancella da solo. Una voce che torna in una collezione dove ha
una lapide la sostituisce: per ogni `(collezione, id)` su disco c'è una voce o
una lapide. Le lapidi non hanno scadenza (questo documento non ne fissa una).
La riga 6 è scritta in `FORMAT.md` come invariante.

**Stato dopo P3** (`crates/vault/src/remote.rs`, sezione "Accesso per il sync"
di `FORMAT.md`): nessun cambio di formato. La riga 2 è fatta: `sha2` è una
dipendenza diretta e `h` è lo SHA-256 dei byte di `ct` decodificati. La
`rev` della prossima scrittura conta anche le lapidi illeggibili (la `rev` in
chiaro della busta) e le `rev` remote che il motore di fusione dichiara con
`note_remote_rev`: non sono autenticate e alzano il valore al più di 2^20 oltre
la massima `rev` autenticata nota, e `save` rifiuta una `rev` oltre 2^53; in più `sync_records` rifiuta di elencare una collezione
con una voce o una lapide illeggibile, e `apply_remote` non tocca mai una voce
illeggibile. Scelte dove il documento lasciava margine:

- ogni applicazione è condizionata all'`h` locale che il chiamante ha visto
  (un confronto e scambio sul disco): il vault non risolve conflitti, verifica
  e rifiuta;
- una voce viva che arriva in un'altra collezione con `rev` maggiore è uno
  spostamento fatto altrove e prende il posto di `entries/<id>.json` (su disco
  c'è un solo file per id); la lapide nella vecchia collezione arriva a parte,
  come nei due push della sezione 2.5. Lo spostamento passa solo se il
  chiamante dà la versione della vecchia collezione che ha visto e su disco c'è
  ancora quella: una modifica locale non inviata fa rifiutare, e il motore di
  fusione ne fa una copia in conflitto;
- una lapide remota si applica togliendo prima la voce: un'interruzione non
  lascia una voce viva sotto la lapide, che il `save` successivo resusciterebbe;
- un blob applicato senza la sua voce resta su disco: la pulizia dei blob
  orfani è del motore di sync;
- il blob di un file va applicato prima della voce, che altrimenti si rifiuta;
  un blob già presente con un altro contenuto si rifiuta (riga 6);
- il portachiavi si sigilla con una chiave di 256 bit con l'etichetta nuova
  `opskey/keyring-sealed/v1` legata alle chiavi pubbliche (sezione 1.4), la
  stessa per chiave di recupero e di trasferimento: cosa sia la chiave (kit,
  QR) è di P9;
- le `rev` remote note valgono per la sessione: conservarle fra un'apertura e
  l'altra è dello stato locale del sync (P6).

**Stato dopo P5** (`crates/sync/src/merge.rs`): il motore di fusione è una
funzione pura `plan(tipo, versioni per collezione) → azioni` con test per ogni
riga di 2.5 e test a proprietà su due e tre repliche (convergenza, una sola
voce viva per id, nessun contenuto di voce perso). Rispetto alla tabella di 2.5
e all'API di P3 si è deciso così, sempre senza perdere versioni vive:

- **Si ragiona per id, non per `(collezione, id)`.** La lapide lasciata da uno
  spostamento non è un'eliminazione: "una modifica vince" non la batte, vince la
  voce viva nell'altra collezione. Spostamento e modifica concorrenti, o due
  spostamenti concorrenti, sono due versioni vive in conflitto (riga "cambiato,
  cambiato"): per una voce resta una copia in conflitto, anche quando il
  contenuto è identico, perché il motore vede solo `(rev, h)`. Fra due lapidi
  vince quella con `(rev, h)` maggiore.
- **Il remoto che vince può avere `rev` minore della locale** (più modifiche
  locali contro una remota, un'eliminazione locale contro una modifica remota,
  due spostamenti con la stessa `rev`). `apply_remote` lo rifiuta, giustamente.
  Il motore restituisce l'azione `Adopt`: scrivere la versione remota con una
  `rev` nuova, con gli stessi controlli (`expected`, `moved_from`) di
  `apply_remote`, e inviarla al giro dopo. **Al vault manca questa
  operazione**: va aggiunta in P6 (ad esempio `Vault::adopt_remote`).
- **"Cambiato, eliminato"**: se la `rev` locale non supera la lapide, l'azione
  è `Rewrite` (`note_remote_rev` e `save`, invio al giro dopo); altrimenti `Push`.
- **"`rev` locale minore della base"** vale per collezione, anche per una voce
  viva ripristinata dove la base ha una lapide. Una modifica fatta dopo il
  ripristino e prima del sync si distingue da una copia vecchia solo se il vault
  conosce già le `rev` della base: lo stato del sync le dichiara con
  `note_remote_rev` all'apertura, prima di ogni `save`. **Senza questo P6
  perde quella modifica.**
- **`rev` remota minore della base** (il server ripropone una versione vecchia,
  che il manifest firmato dovrebbe già impedire): non è una modifica, si
  reinvia la locale.
- **La base si aggiorna così**: dopo un giro diventa la versione remota vista
  per ogni `(collezione, id)`, poi quella inviata. Altrimenti `Adopt` e
  `Rewrite` si ripeterebbero a ogni giro.

Restano a P6: manifest, stato locale, `Remote`, server finto; l'operazione
`Adopt` nel vault; l'esecuzione delle azioni con i blob prima delle voci; il
tipo della voce (nodo, voce, impostazioni) letto dalla voce locale; le regole
sull'albero dopo la fusione (genitore eliminato, cicli), che richiedono i
contenuti e restano fuori dal motore.

**Stato dopo P6** (`crates/sync`, `crates/vault/src/manifest.rs`, sezioni
"Accesso per il sync" e "Stato locale del sync" di `FORMAT.md`): nessun cambio
al formato del vault; un file nuovo, lo stato locale del sync, con la sua
versione. Fatto e deciso:

- **Manifest** firmato e verificato nel vault (la chiave Ed25519 non ne esce);
  anti-rollback (`seq` minore) e fork (stesso `seq`, digest diverso) rilevati
  prima di ricalcolare il digest.
- **Stato locale del sync** firmato dal portachiavi e legato a un id casuale
  del dispositivo (file accanto), non cifrato (non ha segreti), fuori dalla
  cartella del vault. La firma ferma uno stato modificato e quello di un altro
  dispositivo; **non** ferma una copia vecchia dello stesso dispositivo né la
  cancellazione di entrambi i file (rischio residuo, con test). Stato sparito
  e id presente: si riparte con un avviso. Il `seq` più alto verificato si
  salva subito dopo il manifest, anche se il giro poi si ferma. Letto all'apertura con
  `Syncer::open`, che dichiara al vault le `rev` della base con
  `note_base_rev` prima di ogni `save`. `note_base_rev` è nuova: al contrario
  di `note_remote_rev` non fa riscrivere la voce, altrimenti ogni apertura
  riscriverebbe le voci ripristinate da una copia vecchia.
- **`Vault::adopt_remote`** per l'azione `Adopt`.
- **Esecuzione**: tutti i blob prima di qualsiasi voce; copie in conflitto
  scritte su disco (con il file ricifrato) prima di applicare la versione
  remota che le sostituisce, con `Vault::insert_copy`; albero sistemato e un solo `save` alla fine.
- **Albero**: figli di un nodo eliminato alla radice della collezione (in cima
  se non c'è); un ciclo si rompe staccando il nodo con l'id minore, perché la
  base non conserva il genitore precedente e "annullare lo spostamento locale"
  non si può ricostruire. Niente si cancella.
- **Busta byte per byte**: `apply_remote` scrive i byte ricevuti dopo la
  verifica, non una riserializzazione.
- **Etichette**: criterio unico, `termadv/` solo per quelle del formato v3
  rilasciato, `opskey/` per tutte le successive. `termadv/keyring-sealed/v1`
  diventa `opskey/keyring-sealed/v1`: nessuna versione rilasciata la scrive
  (non c'è ancora l'interfaccia per chiave di recupero e trasferimento, P9),
  quindi non esistono dati con la vecchia. Vettore aggiornato.
- **Server in memoria** con l'API della sezione 3 (`seq` per collezione, push
  condizionata con 409, pull incrementale) e un server malevolo con un attacco
  per riga di 2.6: busta alterata, con un'altra `rev` o un altro id, inventata
  da un altro account, di un'altra collezione; versione vecchia, voce omessa o
  eliminata resuscitata; rollback coerente; manifest vecchio; collezione
  scambiata; chiave di collezione nota al server; collezione cancellata;
  servizio negato; blob scambiato; push ripetuta. Ognuno si rifiuta senza
  scrivere né sul vault né sullo stato, poi il server onesto riallinea.
  I due rischi residui sono fissati da test: rollback verso un dispositivo
  nuovo (accettato) e fork (rilevato solo quando un dispositivo rivede la
  storia dell'altro).

- **Correzioni dalla revisione**: buste remote con campi sconosciuti o oltre
  i limiti (360 KiB, `ct` 256 KiB) rifiutate, le voci locali troppo grandi
  restano locali; nessuna copia in conflitto né avviso fra versioni con
  contenuto decifrato uguale (la stessa riparazione dell'albero fatta da due
  dispositivi); `Vault::hold_moves` durante l'applicazione, così un giro
  fermato a metà non fa spostare voci al `save` dopo; `adopt_remote` rifiuta
  esplicitamente `rev` = 2^53 (irraggiungibile con dispositivi propri: il
  giro si ferma con un errore, non gira all'infinito).

Restano a P7 e oltre:

- un controllo fallito ferma tutto il giro e non solo la collezione;
- se l'app si chiude a metà di un giro, `hold_moves` (che vale per la
  sessione) si perde e il primo `save` dopo la riapertura può spostare voci
  in base a un albero incompleto: due spostamenti concorrenti al giro dopo,
  con una copia in conflitto ma senza perdite;
- copie in conflitto duplicate dopo un'interruzione fra la copia e
  l'applicazione della versione remota;
- pulizia dei blob senza voce; limite di 3 MiB per push e paginazione di
  `changes`; `signed_at` mostrato all'utente; il legame account-chiavi (8).

L'AAD della busta (`id`, collezione, `rev`, `modified`) non lega dati locali e
va bene com'è; gli id sono UUID casuali e quindi globali.

**Stato dopo P7** (`crates/sync/src/folder.rs`, `crates/vault/src/folder.rs`,
"Cartella sincronizzata" di `FORMAT.md`): nessun cambio al formato del vault.
Fusione delle copie in conflitto allo sblocco e con "Ricarica dalla cartella".
Non si tiene una base locale: senza, una copia vecchia di una voce eliminata la
ripristina e una copia vecchia di una voce modificata diventa una "copia in
conflitto" (in entrambi i casi nulla si perde). Una busta oltre i limiti delle
buste remote non si fonde e resta dov'è. I conflitti su `vault.json`,
`collections/` e `blobs/` non si toccano.

## 12. Ipotesi non verificate

- Prezzi AWS, soglia gratuita di Cognito e commissioni dei rivenditori sono
  ricordati, non riletti dai listini.
- Che `serde_json` accetti spazi in coda è il comportamento documentato; il
  riempimento va comunque coperto da un test con un lettore v2.
- Che la pagina di login gestita da Cognito copra TOTP e passkey nel piano
  tariffario scelto va verificato prima di B2.
- `cargo-lambda-cdk` e la verifica del checksum SHA-256 sugli URL firmati di S3
  vanno provati in B1 e B4.
- Non è stato misurato quanto pesano le voci reali più grandi (scansioni dei
  server con grafo): determina l'urgenza di B9.

## 13. Decisioni aperte per l'utente

Decise il 22 dicembre 2026: password principale **per dispositivo** (1), rivenditore **Paddle** (3), **un solo account AWS** con risorse separate per ambiente (4). Le altre restano aperte.

1. **Password principale per dispositivo** (raccomandato, il server non ha
   nulla da attaccare) oppure copia dell'header sul server (una password
   ovunque, ma esposta a tentativi offline se il database viene rubato).
2. **Login dell'account:** password più TOTP facoltativo (raccomandato per
   partire) oppure senza password, con codice via email o passkey.
3. **Rivenditore:** Paddle (raccomandato), Lemon Squeezy o Stripe diretto.
4. **Account AWS:** due separati per `dev` e `prod` (raccomandato) o uno solo.
5. **Quota Pro:** 1 GB e file fino a 100 MiB, o altri valori.
6. **Object Lock:** modalità Compliance per 30 giorni (raccomandato) o
   Governance; durate maggiori per il piano Team.
7. **Prova gratuita:** nessuna, oppure 14 giorni con quota ridotta.
8. **Dopo la scadenza:** 90 giorni di sola lettura prima dell'eliminazione, o
   un'altra durata.
9. **Replica dei backup in una seconda regione UE:** non prevista nella Fase 1.
10. **Rotazione del portachiavi** (dispositivo rubato con password nota):
    rimandata alla Fase 2 insieme alla rotazione delle chiavi di collezione, o
    anticipata.
11. **Nome del repository privato e dominio dell'API** (`api.opskey.dev`).
