# Formato del vault (v4)

Questo documento descrive come OpsKey salva il vault su disco: file, chiavi,
cosa resta in chiaro e come si passa dai formati v1, v2 e v3. Il codice di riferimento è
in `src/lib.rs`, `src/crypto.rs` e `src/migrate.rs`.

## Obiettivi

- Nessun contenuto in chiaro su disco: nomi, campi, segreti, note e file sono
  sempre cifrati.
- Ogni voce cifrata da sola, con id e revisione leggibili: un futuro sync può
  confrontare e unire voce per voce senza decifrare.
- Collezioni: gruppi di voci (per esempio il sottoalbero di un cliente) con una
  chiave propria, che si potrà dare ad altri membri senza dare il resto del vault.
- Solo costruzioni standard e crate della famiglia RustCrypto/dalek.

## Primitive

| Uso | Primitiva | Crate |
|---|---|---|
| Chiave dalla password | Argon2id, 64 MiB, t=3, p=1, sale casuale di 16 byte | `argon2` |
| Cifratura di voci, file, metadati, portachiavi | XChaCha20-Poly1305, nonce casuale di 24 byte | `chacha20poly1305` |
| Avvolgere una chiave di collezione per un utente | HPKE (RFC 9180), modo base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 | `hpke` |
| Firmare una concessione | Ed25519, verifica `verify_strict` | `ed25519-dalek` |

Tutte le chiavi simmetriche sono di 32 byte casuali dal generatore del sistema
operativo. Un blocco sigillato con XChaCha20-Poly1305 è `nonce (24) || testo
cifrato || tag (16)`; in JSON è in base64 standard.

### Perché HPKE

Avvolgere una chiave per la chiave pubblica di qualcun altro è esattamente il
caso d'uso di HPKE: RFC 9180, con vettori di test, analizzato, e il crate
`hpke` lo implementa sopra `x25519-dalek`, `hkdf` e `chacha20poly1305`. Comporre
a mano X25519 + HKDF + AEAD avrebbe dato lo stesso risultato con più scelte
nostre da giustificare (etichette, cosa entra nella derivazione, gestione dei
punti di ordine basso). L'id della collezione entra nell'AAD, una stringa di
contesto fissa nell'`info`.

### Perché anche una firma

Nel modo base di HPKE chiunque conosca la chiave pubblica del destinatario può
cifrargli qualcosa. Senza firma un terzo (in futuro, il server di sync) potrebbe
consegnare all'utente una "chiave di collezione" scelta da lui: il client la
userebbe per cifrare voci nuove, che il terzo saprebbe leggere. Per questo ogni
concessione è firmata con Ed25519 da chi la concede, e chi la apre deve dire di
quale firmatario si fida. Oggi l'unico firmatario accettato è l'utente stesso.

## Gerarchia delle chiavi

```
password
  └─ Argon2id(sale) ─► chiave della password (KEK, solo in memoria)
       └─ sigilla ─► portachiavi: privata X25519 + seme Ed25519   (vault.json)
                        └─ X25519 apre ─► chiave di ogni collezione   (collections/<id>.json)
                                             ├─ cifra ─► voci        (entries/<id>.json)
                                             ├─ cifra ─► file        (blobs/<collezione>/<id>.enc)
                                             └─ cifra ─► metadati della collezione
```

Il cambio password ricalcola la KEK con un sale nuovo e risigilla solo il
portachiavi: `vault.json` è l'unico file che cambia. Le chiavi delle collezioni
non dipendono dalla password e quindi non vanno ridistribuite agli altri membri.

## Layout su disco

```
<cartella del vault>/
  vault.json                    header
  collections/<id>.json         una per collezione
  entries/<id>.json             uno per nodo, voce, registro dei riscontri (dal v4) e "settings"
  blobs/<collezione>/<id>.enc   contenuto dei file allegati
  tombstones/<collezione>/<id>.json  lapidi di voci eliminate o spostate (dal v3)
  conflicts-resolved/           copie in conflitto già fuse (vedi "Cartella sincronizzata")
  v1-backup/                    solo dopo una migrazione dal v1 (vedi sotto)
```

Ogni file si scrive su un temporaneo `*.tmp`, portato su disco con `fsync`, e
poi rinominato sul definitivo (su Unix si sincronizza anche la cartella): dopo
un'interruzione resta la versione vecchia o la nuova, mai una a metà. I `*.tmp`
rimasti si ignorano. Alla creazione l'header si scrive per ultimo: è la sua
presenza che fa esistere il vault. Se manca, `entries/`, `collections/` e
`blobs/` rimasti da una creazione interrotta sono indecifrabili (il portachiavi
non è mai arrivato su disco) e la creazione successiva li cancella.

### `vault.json`

```json
{
  "version": 4,
  "kdf": { "salt": "<b64>", "m_kib": 65536, "t": 3, "p": 1 },
  "keyring": {
    "x25519": "<b64, chiave pubblica>",
    "ed25519": "<b64, chiave pubblica>",
    "sealed": "<b64, XChaCha20-Poly1305(KEK, privata X25519 || seme Ed25519)>"
  }
}
```

All'apertura si verifica che le pubbliche ricavate dalle private coincidano con
quelle scritte.

`kdf` non è autenticato prima della derivazione, quindi a ogni lettura (anche
dell'header v1 in migrazione) i parametri si controllano **prima** di chiamare
Argon2id; fuori da questi limiti lo sblocco fallisce con un errore, senza
allocare:

| Parametro | Minimo | Massimo |
|---|---|---|
| `m_kib` | 19456 (19 MiB) | 1048576 (1 GiB) |
| `t` | 2 | 10 |
| `p` | 1 | 16 |

L'app ha sempre scritto 65536/3/1 (v1 e v2), che resta dentro i limiti. I
massimi impediscono a un `vault.json` alterato di chiedere memoria o tempo tali
da bloccare o abbattere l'app prima che la password sia verificata; i minimi
(quelli raccomandati da OWASP per Argon2id) rifiutano parametri ridicolmente
deboli imposti da chi riscrive il file.

### `collections/<id>.json`

```json
{
  "id": "<uuid>",
  "grants": [
    { "recipient": "<b64 X25519>", "enc": "<b64>", "ct": "<b64>", "signer": "<b64 Ed25519>", "sig": "<b64>" }
  ],
  "meta": "<b64, XChaCha20-Poly1305(chiave della collezione, {\"root\": id del nodo radice | null})>"
}
```

- `grants`: la chiave della collezione avvolta con HPKE per ogni destinatario
  (oggi solo l'utente). `enc` è la chiave incapsulata, `ct` la chiave cifrata.
- La firma copre `"termadv/grant/v2\0" || id || "\0" || recipient || enc || ct`.
- `meta` contiene il nodo radice del sottoalbero. La collezione con radice
  `null` è la collezione personale: ce n'è esattamente una.

### `entries/<id>.json`

```json
{ "id": "<uuid | settings>", "collection": "<uuid>", "rev": 3, "modified": 1765000000, "ct": "<b64>" }
```

Il testo cifrato è JSON `{"t": "node" | "item" | "settings" | "security_register", "v": ...}`
con il nodo, la voce, impostazioni e chiavi API dell'assistente o il registro
dei riscontri di un server (vedi sotto). All'apertura l'id
dentro al contenuto deve coincidere con quello della busta e col nome del file.

Ogni salvataggio riscrive solo le voci cambiate. La nuova `rev` è
`max(rev della voce, rev di ogni sua lapide) + 1`: cresce sempre, anche quando
una voce torna in una collezione da cui era stata spostata. Nel massimo entrano
anche le lapidi illeggibili (si prende la `rev` in chiaro della busta) e le
revisioni remote che il sync ha visto (`note_remote_rev`). Questi due valori
non sono autenticati: alzano la prossima `rev` al più di 2^20 oltre la massima
autenticata nota per quell'id (voce o lapide leggibile), così un valore
inventato non esaurisce lo spazio delle revisioni. Una `rev` oltre 2^53 non si
accetta dal sync e `save` rifiuta di scriverla: resta un numero esatto anche in
JavaScript.

### Registro dei riscontri (dal v4)

Una busta `security_register` per server, id `sr-<id del server>`, nella
collezione del server (lo segue se il server cambia collezione, sparisce con
lui). Non compare negli elenchi; l'app la legge con `security_register`.
Il legame si controlla a ogni lettura:

- `id` deve essere `sr-` + `server_id`, e gli id `sr-…` sono riservati: un
  nodo o una voce con quel prefisso è illeggibile (si salta e si segnala) e il
  sync lo rifiuta;
- il registro deve stare nella collezione del suo server (o in quella dove il
  server ha la lapide, per uno spostamento a metà). Altrimenti all'apertura si
  ignora con un avviso, senza toccare il file; il sync non lo applica, lo
  segnala nel resoconto del giro (`misplaced`) e prosegue: lo avrebbe scritto
  chi ha la chiave di un'altra collezione ma non quella del server;
- un registro il cui server è stato eliminato (lapide e nessuna voce in nessuna
  collezione, né leggibile né illeggibile; anche su un altro dispositivo mentre
  qui si modificava il registro) si elimina al salvataggio. La lapide lasciata
  da uno spostamento non basta.

Contiene (`SecurityRegister` in `src/model.rs`):

```json
{
  "id": "sr-<uuid>", "server_id": "<uuid>",
  "scan": { "scanned_at": 0, "inventory": {}, "graph": null, "notes": "" },
  "security": { "analyzed_at": 0, "provider_model": "", "alerts": [] },
  "findings": { "<id riscontro>": { "status": "open | fixed | accepted | false_positive", "severity": "high",
                 "title": "", "fingerprint": "", "evidence": "", "first_seen": 0, "last_seen": 0,
                 "waiver": { "fingerprint": "", "evidence": "", "severity": "high", "kev": false, "expires": 0 } } },
  "events": [ { "id": "<32 hex>", "finding": "", "at": 0, "device": "", "kind": "detected",
                "before": "open", "after": "fixed", "note": "", "evidence": "",
                "verification": { "method": { "type": "check", "check": "port-filtered:3306" }, "outcome": "resolved" } } ]
}
```

- `scan` e `security` sono l'ultima scansione e l'ultimo report, prima nella
  voce `server` (che nel v4 li ha sempre `null`). Stanno fuori perché pesano e
  cambiano a ogni scansione: la voce con le credenziali non si riscrive né si
  risincronizza ogni volta, e due dispositivi che scansionano non creano una
  copia in conflitto delle credenziali.
- `events` è la storia: gli eventi si aggiungono e non si modificano, e per
  ogni riscontro restano il primo e gli ultimi 50 (vedi sotto). `kind` è uno di
  `detected`, `fix_not_confirmed`, `fix_verified`, `not_verifiable`,
  `regressed`, `waiver_void`, `waiver_expired` (dalla riconciliazione a ogni
  scansione, `crates/secscan/src/register.rs`), `fix_declared`, `accepted`,
  `false_positive`, `reopened`, `verified` (dall'utente) e `legacy` (alert dei
  report v3 migrati, senza stato). `verified` registra una verifica puntuale
  (metodo `check` con l'id del controllo, o `manual` con la motivazione; esito
  `resolved`, `still_present` o `undetermined`) senza cambiare lo stato.
- L'id di un evento è SHA-256 di `riscontro \0 istante \0 dispositivo \0 tipo`,
  troncato a 16 byte: stabile, così due repliche che uniscono gli stessi eventi
  non li duplicano (fusione per unione, `docs/SECURITY-ANALYSIS-DESIGN.md` 4.1).
  Il dispositivo è un id casuale per installazione, fuori dal vault.
- `findings` è lo stato corrente, ricalcolabile dagli eventi.
- **Limite della storia**: per ogni riscontro restano il primo evento e gli
  ultimi 50, in ordine `(at, id)`; gli altri si tolgono a ogni riconciliazione
  o azione dell'utente (`register::compact`). La scelta dipende solo
  dall'insieme degli eventi, quindi è compatibile con l'unione per id: unire
  due storie compattate e ricompattare dà la compattazione dell'unione.
  L'inventario resta il grosso della voce: se il registro supera i 3/4 di
  `MAX_REMOTE_CT` l'app avvisa l'utente, perché oltre quel limite la busta non
  si sincronizza più (il sync la segnala in `too_large`).
- Nessun segreto: solo dati già ripuliti dalla raccolta e testo scritto
  dall'utente; note ed evidenze si accorciano a 2000 caratteri.

Finché il sync non fonde gli eventi (passo S13), due versioni concorrenti di un
registro si risolvono come un nodo: vince la più recente, senza copia in
conflitto (la perdente, nella sincronizzazione a cartella, resta in
`conflicts-resolved/`).

### `tombstones/<collezione>/<id>.json` (dal v3)

Eliminare un nodo o una voce, o spostarla in un'altra collezione, lascia nella
collezione di partenza una lapide: una busta identica a quelle di `entries/`
(stessi campi in chiaro, stessa chiave e stessa AAD `termadv/entry/v2`) con
contenuto cifrato `{"t":"deleted"}` e `rev` calcolata come sopra. In chiaro ci
sono solo id, collezione, `rev` e `modified`, come per ogni busta. Il sync
distingue così "eliminato" da "mai visto", e nessuno può inventare
un'eliminazione senza la chiave della collezione.

`entries/` contiene solo voci vive; per ogni `(collezione, id)` c'è al più una
voce o una lapide. Ordine delle scritture:

- eliminazione: lapide, poi rimozione della voce, poi del blob;
- spostamento: blob nella nuova collezione, lapide nella vecchia, voce nella
  nuova, rimozione del blob vecchio;
- voce scritta in una collezione dove c'era una sua lapide: la voce, poi via la
  lapide (la voce ha `rev` maggiore).

Un'interruzione dopo la lapide lascia una voce viva con `rev` minore della
lapide nella stessa collezione. All'apertura la voce resta (nulla si cancella
da solo) e il primo salvataggio la riscrive con `rev` maggiore, togliendo la
lapide: per il sync vince la modifica, come nella tabella dei conflitti.

Le lapidi non scadono: `docs/CLOUD-DESIGN.md` non fissa una durata minima, e
una lapide pesa poche centinaia di byte. Un'eventuale pulizia va decisa con il
sync (deve sopravvivere a ogni dispositivo che non l'ha ancora vista).

### Invariante dei blob

Un blob si scrive una volta sola per `(collezione, id)`: `import_file` crea
sempre una voce nuova, e l'AAD del blob non contiene la revisione. Uno
spostamento fra collezioni lo ricifra nella nuova.

### Cartella sincronizzata

Se la cartella del vault sta in Dropbox, Syncthing o OneDrive, allo sblocco (e
con "Ricarica dalla cartella") le copie in conflitto in `entries/` e
`tombstones/<collezione>/` si fondono (`opskey-sync`, `folder`). Si riconosce
come copia un file `<id><separatore>….json` che contiene una busta di `<id>`
verificata come una remota (firma AEAD, collezione, limiti di
`docs/SYNC-PROTOCOL.md`, 10). Le altre restano dove sono.

- Voce in due versioni: vince la `rev` maggiore (a parità l'`h` maggiore),
  l'altra diventa una voce "copia in conflitto" con un id derivato dal suo
  contenuto, così ripetere la fusione non la moltiplica.
- Nodo e impostazioni: vince la `rev` maggiore, con un avviso.
- Una modifica vince sempre su un'eliminazione.

Una voce illeggibile (o una lapide illeggibile) blocca la fusione delle copie
della sua collezione che richiedono di scrivere o confrontare versioni: restano
in `entries/`, con un avviso, finché il file non viene ripristinato.

Il file incorporato si sposta in `conflicts-resolved/`, dove finisce anche la
versione di `entries/` che una copia ha sostituito (`<id>.prima-….json`): l'app
non cancella mai niente da lì. Prima di sovrascrivere o togliere un file di
`entries/` cambiato da fuori a vault aperto, lo salva come
`<id>.sync-conflict-opskey-….json`, da fondere alla rilettura successiva.
Senza manifest non c'è protezione dal rollback.

### Lettura tollerante

All'apertura:

- file nascosti (`.DS_Store`) e senza estensione `.json` (`desktop.ini`) in
  `entries/`, `tombstones/` e `tombstones/<collezione>/` si ignorano in silenzio;
- un file di `entries/` (o di `tombstones/<collezione>/`) il cui nome non è un
  id valido si ignora e si segnala: sono le "copie in conflitto" di Dropbox
  (`<id> (copia in conflitto ….).json`) e Syncthing (`<id>.sync-conflict-….json`).
  Lo stesso per `<id><suffisso>.json` che contiene la busta di `<id>` (OneDrive:
  `<id>-NOMEPC.json`), anche se il nome passerebbe come id;
- una busta di `entries/` o `tombstones/` illeggibile (JSON rovinato, nome che
  non coincide con l'id, collezione sconosciuta, autenticazione fallita) si
  salta e si segnala con il solo tipo di errore (mai il messaggio del parser,
  che potrebbe citare dati decifrati); il file non si riscrive né si cancella
  mai. Se è `settings` valgono le impostazioni predefinite e ogni tentativo di
  salvare impostazioni o chiavi API fallisce con un errore esplicito
  (`check_settings_writable`). Finché c'è una voce illeggibile nessuna voce
  esistente cambia collezione (un nodo mancante staccherebbe i figli dalla loro
  radice): `create_collection` e gli spostamenti verso un'altra collezione
  falliscono con un errore esplicito;
- una lapide con `rev` minore di una voce viva nella stessa collezione è
  superata (scrittura interrotta prima di toglierla) e si cancella;
- spazi, tabulazioni e a capo in coda a qualsiasi JSON si accettano (il
  riempimento previsto dal sync per arrotondare le dimensioni).

Gli avvisi, in italiano, si leggono con `open_warnings()`; l'app li mostra dopo
lo sblocco. Un file di `collections/` illeggibile invece blocca ancora
l'apertura: senza la chiave nessuna voce di quella collezione si leggerebbe.

### `blobs/<collezione>/<id>.enc`

Il contenuto di un file allegato, sigillato con la chiave della collezione della
sua voce. Nome, dimensione e tipo stanno nella voce, cifrati.

## Tipi di voce nuovi

Un tipo di voce (`kind`) nuovo **non** cambia la versione dell'header. Una
versione dell'app che non lo conosce tratta la busta come illeggibile: avvisa,
non la riscrive e non la elimina, e il sync di quella collezione si ferma invece
di applicarci sopra qualcosa; dal server o da una copia in conflitto la rifiuta
prima di scrivere. Lo provano `unknown_item_kind_is_never_lost` e
`unknown_item_kind_from_outside_is_refused_untouched` in `src/tests.rs`.

Il nodo che la contiene sembra però vuoto a chi non legge la voce. `delete_node`
rifiuta quindi se nella collezione del nodo c'è una voce illeggibile, o una busta
di cui non si sa la collezione; impostazioni e registri non contano. Le versioni
precedenti a questa regola il nodo lo eliminano: la voce resta senza nodo, e chi
la legge la tratta come in "Nodo mancante" (sezione "Collezioni e albero").

Vale solo per i **tipi** nuovi. Un **campo** ignoto su un tipo noto si perde al
primo salvataggio fatto da una versione vecchia: i dati di un tipo nuovo stanno
quindi solo nelle sue voci, e i campi aggiunti si omettono dal JSON delle altre
(così aprire il vault non le riscrive).

Voce `totp` (codice 2FA, RFC 6238): campo `totp` con `secret` (Base32 maiuscolo
senza padding), `algorithm` (`sha1`, `sha256`, `sha512`), `digits` (6-8),
`period` (10-300 secondi), `issuer`, `account` e `credential_id`, la voce
`credential` collegata. Il riferimento sta nella voce 2FA e non nella
credenziale, per la regola qui sopra; può puntare a una voce che non c'è più.

## Segreti in memoria

Nel backend i valori segreti delle voci (`Field::value`, chiave privata e
passphrase SSH, password del server, kubeconfig, chiave dei codici 2FA, testo
`content`, chiavi API)
sono del tipo `Secret`, che si azzera al drop; in JSON è una stringa normale.
I buffer di decifratura e di serializzazione del vault sono `Zeroizing`.

Restano copie non azzerate, per scelta di proporzione:

- quelle che vanno alla webview (risposta IPC di `item_get` e i valori che
  l'interfaccia rimanda per salvare o copiare) e quelle interne di serde/IPC
  (buffer di scrittura del JSON, stringhe con escape);
- le vecchie allocazioni lasciate da una `String` che cresce (riallocazione);
- le copie passate a librerie esterne: password SSH a `russh`, chiave API al
  client HTTP dell'assistente, YAML dei kubeconfig a `serde_yaml`;
- ciò che il sistema operativo scrive su disco (swap, file di ibernazione).

## Cosa resta in chiaro

| Dato | Dove | Perché |
|---|---|---|
| Versione del formato, parametri Argon2id e sale | `vault.json` | servono prima di avere qualsiasi chiave |
| Chiavi pubbliche X25519 ed Ed25519 | `vault.json`, `grants` | sono pubbliche per costruzione |
| Id delle voci e delle collezioni (UUID casuali, più l'id fisso `settings`) | nomi dei file, buste | sync e merge per voce |
| Collezione di ogni voce | busta, cartella dei blob | scegliere la chiave senza provarle tutte |
| Revisione e ora dell'ultima scrittura | busta | sync |
| Numero di voci per collezione, dimensione approssimativa di ogni voce e file | file system | inevitabile senza imbottitura |

Non sono in chiaro: nomi e tipo dei nodi, tipo delle voci (credenziale, server,
documento…), titoli, campi, tag, cartelle, file e loro nomi, struttura
dell'albero (genitori), radice delle collezioni, impostazioni.

## AAD

Ogni blocco è legato al suo ruolo e alla sua posizione: spostato, copiato sotto
un altro id o con i metadati in chiaro modificati, non si decifra.

Le etichette di dominio mantengono il prefisso storico `termadv/` (nome precedente del prodotto, ora OpsKey): cambiarle renderebbe illeggibili i vault esistenti. Quelle introdotte dopo il rilascio del v3 (sigillo del portachiavi, manifest, stato del sync, legame con l'account) usano `opskey/`: il criterio è la data di nascita dell'etichetta, non la parte del codice.

| Blocco | AAD |
|---|---|
| Portachiavi | `"termadv/keyring/v2" \|\| pubblica X25519 \|\| pubblica Ed25519` |
| Chiave di collezione (HPKE) | AAD = id della collezione; `info` = `"termadv/collection-key/v2"` |
| Metadati della collezione | `"termadv/collection/v2\0" \|\| id` |
| Voce | `"termadv/entry/v2\0" \|\| id \|\| "\0" \|\| collezione \|\| "\0" \|\| rev \|\| "\0" \|\| modified` (numeri in decimale) |
| File | `"termadv/blob/v2\0" \|\| id della voce \|\| "\0" \|\| collezione` |
| Portachiavi sigillato con una chiave casuale (recupero, trasferimento) | `"opskey/keyring-sealed/v1\0" \|\| pubblica X25519 \|\| pubblica Ed25519` |

Firme Ed25519 del portachiavi (verifica stretta):

| Messaggio | Contenuto |
|---|---|
| Concessione | `"termadv/grant/v2\0" \|\| id \|\| "\0" \|\| destinatario \|\| enc \|\| ct` |
| Manifest | `"opskey/manifest/v1\0" \|\| …` (`docs/SYNC-PROTOCOL.md`, sezione 7) |
| Stato locale del sync | `"opskey/sync-state/v1\0" \|\| corpo` (sotto) |

Gli id sono UUID o `settings` e si accettano solo con lettere, cifre, `-` e `_`,
quindi `\0` non è ambiguo.

## Accesso per il sync

`src/remote.rs` dà al futuro crate `sync` l'accesso a basso livello descritto
in `docs/CLOUD-DESIGN.md` (sezione 2). Nessun cambio al formato su disco.

- `sync_records(collezione)`: buste e lapidi con `(id, rev, h)`, dove `h` è lo
  SHA-256 dei byte di `ct` decodificati (`nonce || testo cifrato`). Ogni busta
  si rilegge e si verifica; l'elenco si rifiuta se la collezione ha una voce o
  una lapide illeggibile o una scrittura interrotta (voce e lapide insieme).
- `read_record_raw`, `read_blob_raw`, `read_collection_raw`: i byte come stanno
  su disco, dopo averli verificati.
- `apply_remote(collezione, byte, h visto, h visto nella vecchia collezione)`: verifica la busta (JSON, id,
  collezione attesa e nota, `rev` ≤ 2^53, AAD, contenuto coerente: id uguale,
  `settings` solo nella collezione personale e mai come lapide) e la scrive
  con i byte ricevuti (non riserializzata), solo se la versione locale è quella che il chiamante dichiara di
  aver visto, la `rev` remota non è minore, la voce locale si legge e non ha
  modifiche in memoria non salvate. La stessa versione non fa nulla. Una voce
  viva che arriva in un'altra collezione con `rev` maggiore è uno spostamento
  fatto altrove: sostituisce `entries/<id>.json` e il blob lascia la vecchia
  collezione, solo se il chiamante dà l'`h` della voce viva nella vecchia
  collezione e su disco c'è ancora quella (verificata, invariata
  dall'apertura); altrimenti si rifiuta, perché c'è una modifica locale non
  inviata e il motore di fusione deve farne una copia in conflitto. Il blob di
  un file deve essere già arrivato, altrimenti la voce si rifiuta. Una lapide
  toglie la voce viva della stessa collezione e il suo blob, in quest'ordine:
  voce, lapide, blob. È l'inverso del `save` locale perché l'eliminazione è
  autenticata e già decisa: interrotta, lascia la voce senza lapide (il sync
  rivede la lapide remota e la riapplica), mai una voce viva sotto una lapide
  che il `save` successivo resusciterebbe.
- `apply_remote_blob`: verifica l'AAD; un blob già presente deve avere lo
  stesso contenuto (invariante dei blob), altrimenti si rifiuta. Un blob senza
  voce (applicato e poi mai seguito dalla sua voce) resta su disco: la pulizia
  dei blob orfani è rimandata al motore di sync, che sa quali voci aspetta.
- `apply_remote_collection`: la concessione deve essere per questo portachiavi
  e firmata da esso; una collezione già nota deve avere la stessa chiave e
  radice; una seconda collezione personale si rifiuta.
- `adopt_remote`: come `apply_remote`, per una versione remota che vince ma
  non supera la `rev` locale (o quella nella vecchia collezione): stessi
  controlli, ma la busta si riscrive con lo stesso contenuto e una `rev` nuova
  (oltre la locale, la remota e le `rev` note), da inviare al giro dopo.
- buste remote (`apply_remote`, `adopt_remote`, `check_remote`): solo i cinque
  campi (un campo sconosciuto si rifiuterebbe, e si scriverebbe su disco così
  com'è), al più 360 KiB in tutto e 256 KiB di `ct` decodificato.
  `adopt_remote` rifiuta esplicitamente una `rev` remota uguale a 2^53.
- `same_content`: la busta remota ha lo stesso contenuto della voce in memoria?
  Serve al sync per non fare copie in conflitto fra versioni con `h` diversi e
  contenuto uguale (la stessa riparazione dell'albero su due dispositivi).
- `hold_moves(sì/no)`: finché è attivo `save` non sposta voci già scritte fra
  collezioni; il sync lo attiva durante l'applicazione delle versioni remote,
  così un giro fermato a metà non fa spostare voci in base a un albero
  incompleto. Vale per la sessione.
- `check_remote`: le verifiche di `apply_remote` senza scrivere; restituisce
  versione, tipo (nodo, voce, impostazioni, lapide), se ha un file e il genitore.
- `note_base_rev(id, rev)`: la `rev` di `id` nella base del sync. Come
  `note_remote_rev` alza la `rev` della prossima scrittura (stesso margine di
  2^20, non è autenticata davanti al vault), ma non fa riscrivere la voce.
  Il sync la chiama all'apertura per tutta la base, prima di ogni `save`:
  dopo il ripristino di una copia vecchia una modifica ha così `rev` maggiore
  della base e non sembra una copia vecchia.
- `insert_copy(voce, file)`: aggiunge e scrive subito una voce nuova (id
  nuovo) con il suo file ricifrato per l'id nuovo, prima il file e poi la voce,
  senza un `save` completo. Serve alle copie in conflitto, che devono essere su
  disco prima che la versione remota sostituisca quella locale.
- `sign_manifest` / `verify_manifest`: il manifest della sezione 7 di
  `docs/SYNC-PROTOCOL.md`; la chiave Ed25519 non esce dal vault e firma solo
  messaggi con le etichette della tabella sopra.
- `seal_keyring(chiave)` / `create_with_keyring(cartella, password, sigillo,
  chiave, collezioni)`: il portachiavi (64 byte) sigillato con una chiave
  casuale di 256 bit (XChaCha20-Poly1305, AAD `opskey/keyring-sealed/v1\0`
  seguita dalle due chiavi pubbliche; all'apertura il chiamante dà le chiavi
  pubbliche attese e il portachiavi aperto deve averle), e
  la creazione su un nuovo dispositivo di un vault con la sua password
  principale e le collezioni scaricate, tutte verificate. L'header è locale e
  non si sincronizza.

Il motore di fusione decide l'ordine; il vault non controlla l'albero fra
un'applicazione e l'altra. Un `save` con l'albero incompleto (una voce arrivata
prima del suo nodo) sposterebbe la voce nella collezione calcolata: si salva
solo dopo aver applicato tutto.

## Stato locale del sync

Il crate `sync` conserva fra un'apertura e l'altra, per collezione, l'ultimo
`seq` e digest verificati e la base `id → (rev, h, eliminata)`. Non contiene
segreti (sono dati che il server vede comunque), quindi non è cifrato; è
**firmato**, perché proteggerlo dalla modifica è ciò che conta: chi potesse
abbassare un `seq` farebbe passare un rollback del server, chi togliesse una
`rev` della base farebbe perdere una modifica dopo un ripristino.

Sta fuori dalla cartella del vault (l'app sceglie dove; il vault può essere in
Dropbox, lo stato è per dispositivo), in due file: `<nome>.json` e accanto
`<nome>.device`, che contiene solo l'id casuale del dispositivo (stessi
caratteri degli id), creato al primo sync. File dello stato, versione 1:

```json
{ "version": 1, "body": "<b64 corpo>", "sig": "<b64 64 byte>" }
```

`sig` = Ed25519 del portachiavi su
`"opskey/sync-state/v1\0" || id del dispositivo || "\0" || corpo`.

Cosa ferma la firma:

- uno stato modificato o inventato (un `seq` abbassato, una `rev` tolta);
- lo stato di un altro portachiavi o di un **altro dispositivo** dello stesso
  account (stessa chiave Ed25519, id diverso).

Cosa **non** ferma (rischio residuo, fissato da un test):

- una copia più vecchia dello stato **dello stesso dispositivo** (da un backup
  della cartella dati): ha una firma valida e riporta l'anti-rollback a quel
  momento;
- la cancellazione di entrambi i file: il dispositivo riparte come nuovo.

Lettura: versione sconosciuta, firma non valida, stato senza il file dell'id:
errore (ripartire da zero in silenzio perderebbe l'anti-rollback). Nessuno dei
due file: primo sync, id nuovo. Solo l'id: il dispositivo aveva già
sincronizzato e lo stato è sparito; si riparte come un dispositivo nuovo con
un avviso esplicito per l'utente (l'indizio sta accanto allo stato e non nel
vault, così il formato del vault non cambia).

Il corpo, versione 1 (JSON, campi sconosciuti rifiutati, `h` e `digest` in
esadecimale minuscolo; `seen` è il `seq` più alto verificato per collezione,
salvato subito dopo la verifica del manifest anche se il giro poi si ferma):

```json
{ "collections": { "<id>": { "seq": 7, "digest": "<hex>",
                             "records": { "<id>": [3, "<hex di h>", false] } } },
  "seen": { "<id>": [8, "<hex>"] } }
```

Una versione successiva del corpo cambierà `version` e porterà la lettura del
formato precedente.

## Collezioni e albero

La collezione di un nodo è quella del nodo radice più vicino risalendo
l'albero; se non ce n'è, la personale. Una voce sta nella collezione del suo
nodo (la personale se non ne ha). Il calcolo si rifà a ogni salvataggio, quindi
spostare un nodo o una voce sotto un'altra collezione la ricifra con la chiave
nuova.

**Nodo mancante.** Se il nodo di una voce (o il genitore di un nodo) non c'è più,
la voce resta nella collezione in cui è scritta, con il riferimento com'è:
nessuna lapide, nessuno spostamento nella personale. L'apertura la segnala e
l'utente le sceglie una posizione. Solo `node_id: null` vuol dire personale.

`create_collection(nodo)` crea la chiave, scrive `collections/<id>.json` e poi
ricifra il sottoalbero. Per un file l'ordine è: blob nella nuova collezione,
voce, eliminazione del blob vecchio; un'interruzione lascia al più un blob
orfano, mai una voce senza il suo.

## Migrazione dal v3

Header, collezioni, lapidi e blob del v3 non cambiano: il v4 aggiunge le buste
`security_register`. Al primo sblocco di un v3, con la password giusta, si
riscrive l'header con `version: 4` come nella migrazione dal v2 (stesso lock,
stessa verifica della password, stessa scrittura atomica). Poi, per ogni voce
`server` con `scan` o `security`: si crea il registro con quella scansione e
quel report, gli alert del report diventano eventi `legacy` (storia iniziale,
nessuno stato), e si salva. Il registro si scrive prima della voce del server
senza scansione: un'interruzione lascia la scansione in almeno uno dei due e lo
sblocco successivo riprende (gli eventi hanno id stabili e non si duplicano).
Le altre voci non si riscrivono.

Il passo dei registri si scrive solo con l'header già v4: se la cartella non è
scrivibile il vault si apre con un avviso, la migrazione resta in memoria e le
voci su disco restano v3. Un registro illeggibile si salta e si segnala come
ogni voce; la scansione resta allora sulla voce del server e il registro non si
sovrascrive.

Se il registro ha già una scansione o un report, vince il più recente
(`scanned_at`, `analyzed_at`): un'app v3 che riscrive la voce del server con
una scansione vecchia non fa arretrare il registro. Lo stesso passo si rifà
dopo `reload` (sync a cartella). Una voce server con scansione che arriva dal
sync cloud resta com'è fino allo sblocco successivo; nel frattempo l'app mostra
la più recente fra quella e il registro, e `save_item` non la cancella: la
scansione nella voce del server può essere l'unica copia.

**Un'app v3 davanti a un registro.** Un client v3 non apre un vault v4 (header),
ma nel sync cloud può ricevere da un dispositivo v4 una busta
`security_register`: per lui è un contenuto non valido, la rifiuta e il suo
giro di sync si ferma con un errore, senza scrivere nulla. Nella sync a
cartella la vede come voce illeggibile, la segnala e non la tocca. Non si può
cambiare un client già rilasciato; lato v4 non serve nessuna azione: le buste
restano valide e il v3 non le sovrascrive. Il caso si chiude aggiornando l'app
su tutti i dispositivi.

Un'app v3 rifiuta un v4 con `versione del vault non supportata: 4`, con
l'invito ad aggiornare l'app, senza toccare file. Questa versione rifiuta allo
stesso modo le versioni successive alla 4.

## Migrazione dal v2

Il v3 ha lo stesso header e le stesse buste del v2, più `tombstones/`. Al primo
sblocco di un v2, con la password giusta: si prende `migrate.lock` (come sotto),
si rilegge la versione, si verifica la password sul portachiavi (sbagliata: si
esce senza toccare file) e si riscrive l'header con la versione corrente in modo
atomico. Voci, collezioni e blob non si toccano; `tombstones/` nasce con la
prima lapide. Prima della riscrittura il vault è un v2 valido e il prossimo
sblocco rifà il passo; dopo è un v3. Se la cartella non è scrivibile (supporto
in sola lettura) il v2 si apre com'è, con un avviso, e si migra al prossimo
sblocco.

`migrate.lock` più vecchio di 10 minuti si considera di un processo morto e si
ignora: una migrazione che durasse di più (v1 con molti allegati su disco
lentissimo) potrebbe in teoria correre con una seconda istanza. La v2→v3 è una
sola scrittura atomica e non ne risente.

Un'app che conosce solo il v2 rifiuta un v3 con `versione del vault non
supportata: 3`, senza toccare file. Dopo l'header si applica anche il passo
v3 → v4 qui sopra.

## Migrazione dal v1

Un v1 si migra direttamente al formato corrente (v3): nei passi sotto "v2"
indica le parti per voce comuni a v2 e v3.

Il v1 aveva `vault.json` (`version: 1`, parametri Argon2id, chiave dati DEK
sigillata con la KEK, AAD `termadv/dek/v1`), `data.enc` con tutti i dati
(AAD `termadv/data/v1`) e `blobs/<id>.enc` (AAD = id).

Al primo sblocco di un vault v1, con la password giusta:

0. Si prende `migrate.lock` (creazione esclusiva): una seconda istanza
   dell'app riceve un errore e riprova; se il lock è più vecchio di 10 minuti
   è di un processo morto e si ignora. Con il lock si rilegge la versione
   dell'header: se un'altra istanza ha già migrato si apre il v2.
1. Si legge il v1. Con la password sbagliata ci si ferma qui, senza toccare file.
2. Si toglie ciò che un tentativo precedente interrotto può aver lasciato
   (`v2-staging/`, `entries/`, `collections/`, sottocartelle di `blobs/`):
   finché l'header è v1 non sono mai dati in uso.
3. Si costruisce un vault v2 completo in `v2-staging/` (portachiavi nuovo,
   collezione personale, una voce per file, blob ricifrati, header).
   Un blob v1 mancante o che non si decifra non blocca la migrazione: la voce
   passa senza contenuto, l'originale (se c'è) finisce in `v1-backup/` e
   `migration_skipped_files()` restituisce gli id, perché l'app possa avvisare.
4. Si riapre `v2-staging/` con la password e si confronta con i dati v1, file
   compresi. Se qualcosa non coincide la migrazione si ferma e il v1 resta in uso.
5. Si spostano `entries/`, `collections/` e `blobs/<collezione>/` nella cartella
   del vault: nomi diversi da quelli v1, nulla viene sovrascritto. Si copia
   l'header v1 in `v1-backup/vault.json`.
6. Punto di non ritorno: rinomina atomica dell'header v2 su `vault.json`.
7. Si apre il v2 e si spostano `data.enc` e i blob v1 in `v1-backup/`.

Prima del passo 6 l'header è v1 e i dati v1 sono intatti: il prossimo sblocco
rifà la migrazione da capo. Dopo il passo 6 il vault è v2 e verificato; ogni
sblocco v2 completa il passo 7 se era rimasto a metà. Il passo 7 è un
riordino fatto al meglio: se fallisce il vault v2 si apre lo stesso. I test interrompono la
migrazione dopo ciascun passo e controllano che il vault si apra con tutti i
dati.

`v1-backup/` contiene il vault v1 completo, ancora apribile con la password di
allora, quindi con le credenziali di allora. Si cancella con `delete_v1_backup()`
e automaticamente a ogni cambio password (prima di scrivere il nuovo header:
chi cambia password può farlo perché la vecchia è trapelata). La cancellazione
sovrascrive ogni file con zeri, lo porta su disco e lo rimuove, poi rimuove le
cartelle; su SSD e file system copy-on-write la sovrascrittura non garantisce
che i blocchi vecchi spariscano dal supporto.

## Fuzzing

Il parser di ciò che si legge dal disco o arriva dal server (buste, collezioni, manifest, stato del sync) si fuzza con cargo-fuzz: istruzioni in `fuzz/README.md`.

## Limiti noti

- Le lapidi (dal v3) non scadono e non c'è ancora una pulizia: va decisa con il
  sync.
- Una lapide illeggibile si salta: la `rev` della prossima scrittura di quella
  voce non ne tiene conto e potrebbe non superarla.
- `rev` è un contatore locale: per unire modifiche da più dispositivi servirà
  un orologio per dispositivo o vettoriale.
- La protezione dal rollback di una singola voce a una sua versione precedente
  valida (stessa chiave) non c'è: la busta è autenticata ma non c'è un indice
  firmato delle revisioni.
- Le concessioni sono firmate, ma l'elenco dei membri di una collezione e la
  rotazione della chiave quando un membro esce non sono ancora definiti.
- I metadati non sono imbottiti: la dimensione di ogni voce e file è visibile.
