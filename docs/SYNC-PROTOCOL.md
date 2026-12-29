# OpsKey: protocollo di sync, versione 1 (bozza)

Questa specifica serve a scrivere un client compatibile con OpsKey Cloud:
formati byte per byte, regole di verifica e vettori di test. Il progetto e le
sue motivazioni stanno in [`CLOUD-DESIGN.md`](CLOUD-DESIGN.md); il formato su
disco in [`crates/vault/FORMAT.md`](../crates/vault/FORMAT.md).

## 0. Stato e convenzioni

"DEVE", "NON DEVE" e "PUÒ" hanno il senso di MUST, MUST NOT e MAY (RFC 2119).

| Parte | Stato |
|---|---|
| Portachiavi, collezioni, concessioni, buste, lapidi, blob, portachiavi sigillato, verifica e applicazione di oggetti remoti | **Implementata** (`crates/vault`), con vettori |
| Manifest (7) | **Implementata** (`crates/vault/src/manifest.rs`), con vettori generati dallo stesso codice |
| Pull, push, fusione dei conflitti (9) | **Implementata** (`crates/sync`) contro un server in memoria; nessun vettore |
| Legame account-chiavi (8), API (10) | **Normativa, non ancora implementata**: i vettori di 8 sono generati da codice di test. Può ancora cambiare prima della prima implementazione |
| Ciò che è elencato nella sezione 13 | **Non definito**: un client NON DEVE inventarlo e aspettarsi compatibilità |

### Codifiche

- Stringhe: UTF-8. `"…\0"` indica la stringa seguita da un byte `0x00`.
- `||` è la concatenazione di byte, senza lunghezze né separatori impliciti.
- Base64: alfabeto standard (RFC 4648 §4) **con** padding.
- Numeri nelle AAD delle buste: decimale ASCII, senza segno né zeri iniziali.
  Numeri nel manifest: u64 big-endian, 8 byte.
- Tempi: secondi dall'epoca Unix.
- Id (voci, collezioni): non vuoti, solo `A-Z a-z 0-9 - _`. Il client di
  riferimento usa UUID v4 minuscoli; l'unico id fisso è `settings`. Un id con
  altri caratteri DEVE essere rifiutato (diventa un nome di file).
- JSON: l'ordine dei campi e gli spazi non sono significativi. Nessuna firma e
  nessuna AAD è calcolata sul testo JSON. Spazi, tabulazioni e a capo in coda
  DEVONO essere accettati.

Le etichette di dominio iniziano con `termadv/` (nome precedente del prodotto)
se esistevano già nel formato v3 del vault rilasciato, con `opskey/` se sono
nate dopo (sigillo del portachiavi, manifest, legame con l'account, stato
locale del sync). Vanno usate esattamente come scritte qui e non cambiano:
cambiarle renderebbe illeggibili i dati esistenti.

## 1. Algoritmi

| Uso | Algoritmo |
|---|---|
| Cifratura simmetrica | XChaCha20-Poly1305, chiave 32 byte, nonce casuale di 24 byte, tag di 16 |
| Chiave di collezione per un utente | HPKE (RFC 9180), modo base, KEM 0x0020 DHKEM(X25519, HKDF-SHA256), KDF 0x0001 HKDF-SHA256, AEAD 0x0003 ChaCha20-Poly1305 |
| Firme | Ed25519 (RFC 8032), verifica **stretta** (`verify_strict` di `ed25519-dalek`: rifiuta `S` non canonico e punti di ordine basso) |
| Hash | SHA-256 |

Un **blocco sigillato** è sempre `nonce (24) || testo cifrato || tag (16)`.
Nonce e chiavi DEVONO venire da un generatore crittografico del sistema; i
valori fissi dei vettori servono solo ai test.

La password principale (Argon2id) e l'header `vault.json` sono locali al
dispositivo, **non fanno parte del protocollo** e NON DEVONO arrivare al server.

## 2. Portachiavi

64 byte segreti: `privata X25519 (32) || seme Ed25519 (32)`. Le pubbliche si
ricavano dalle private (RFC 7748 e RFC 8032) e sono di 32 byte.

### 2.1 Portachiavi sigillato (recupero, trasferimento)

```
chiave  = 32 byte casuali (chiave di recupero o di trasferimento)
AAD     = "opskey/keyring-sealed/v1\0" || pubblica X25519 || pubblica Ed25519
sigillo = blocco sigillato dei 64 byte del portachiavi        (104 byte)
```

La chiave casuale è direttamente la chiave XChaCha20-Poly1305: nessuna
derivazione, nessuna password. Chi apre DEVE fornire le chiavi pubbliche che si
aspetta (quelle dell'account) e, dopo la decifratura, DEVE ricavare le
pubbliche dalle private e rifiutare se non coincidono.

Vettore: [`vectors/keyring.json`](vectors/keyring.json).

## 3. Collezioni e concessioni

La collezione è l'unità di chiave e di sync. Ogni collezione ha una chiave
simmetrica casuale di 32 byte. L'oggetto:

```json
{
  "id": "<id>",
  "grants": [
    { "recipient": "<b64 32 byte>", "enc": "<b64 32 byte>", "ct": "<b64 48 byte>",
      "signer": "<b64 32 byte>", "sig": "<b64 64 byte>" }
  ],
  "meta": "<b64 blocco sigillato>"
}
```

- Concessione: `HPKE.Seal(recipient, info = "termadv/collection-key/v2",
  aad = id della collezione, plaintext = chiave della collezione)` produce
  `enc` e `ct`.
- `sig = Ed25519("termadv/grant/v2\0" || id || "\0" || recipient || enc || ct)`
  con la chiave di `signer`; i campi binari entrano decodificati.
- `meta`: blocco sigillato con la chiave della collezione, AAD
  `"termadv/collection/v2\0" || id`, contenuto `{"root": "<id del nodo>" | null}`.

Un client DEVE rifiutare la collezione se: l'`id` non è quello atteso; non c'è
una concessione con `recipient` uguale alla propria pubblica X25519; il
`signer` non è un firmatario fidato (**nella versione 1 solo la propria chiave
Ed25519**); la firma non è valida; la chiave aperta non è di 32 byte; `meta`
non si decifra.

La firma è indispensabile: nel modo base di HPKE chiunque conosca la pubblica
può cifrare verso di essa, quindi senza firma un server potrebbe far adottare
una chiave che conosce.

Esiste **esattamente una** collezione personale (`root: null`). Una collezione
già nota PUÒ essere ricevuta di nuovo solo con la stessa chiave e la stessa
radice; una seconda collezione personale si rifiuta.

Appartenenza: un nodo sta nella collezione la cui radice è il suo antenato più
vicino (sé stesso compreso), altrimenti nella personale; una voce sta nella
collezione del suo nodo (la personale se non ha nodo); `settings` sta nella
personale.

## 4. Buste, lapidi, blob

### 4.1 Busta

```json
{ "id": "<id>", "collection": "<id>", "rev": 3, "modified": 1765000000, "ct": "<b64>" }
```

`ct` è un blocco sigillato con la chiave di `collection` e AAD:

```
"termadv/entry/v2\0" || id || "\0" || collection || "\0" || rev || "\0" || modified
```

(`rev` e `modified` in decimale). L'identità di una busta è il valore di questi
cinque campi, non il testo JSON. Il client di riferimento scrive su disco una
busta ricevuta con i byte ricevuti, dopo averla verificata, e la reinvia così;
quelle che scrive lui sono JSON compatto con i soli cinque campi. Un client
NON DEVE aggiungere campi propri alla busta: una busta remota con altri campi
DEVE essere rifiutata, come una busta oltre 360 KiB (spazi compresi) o con `ct`
decodificato oltre 256 KiB (sezione 10).

- `rev`: intero, `0 ≤ rev ≤ 2^53`. Oltre si rifiuta.
- `modified`: orologio del dispositivo, solo da mostrare; nessuna decisione
  dipende da esso.
- `h = SHA-256(ct decodificato da base64)`, cioè su `nonce || testo cifrato ||
  tag`. Una **versione** è la coppia `(rev, h)`: due dispositivi possono
  produrre la stessa `rev` con contenuti diversi.

La chiave di un oggetto è `(collezione, id)`: per ogni coppia esiste al più una
busta viva o una lapide.

### 4.2 Contenuto

JSON cifrato dentro `ct`:

| `t` | `v` | Vincoli |
|---|---|---|
| `"node"` | nodo | `v.id` = id della busta, diverso da `settings` |
| `"item"` | voce | come sopra |
| `"settings"` | `{"settings": {…}, "ai_keys": {…}}` | id `settings`, collezione personale |
| `"deleted"` | assente | **lapide**; mai per `settings` |

Qualsiasi altro `t` o incoerenza si rifiuta.

**Nodo**: `id`, `kind` (`group`, `client`, `brand`, `project`), `name`;
facoltativi `parent_id` (stringa o null), `description`, `folders` (stringhe).

**Voce**: `id`, `kind` (`credential`, `ssh_key`, `server`, `document`, `file`,
`kubeconfig`, `totp`), `title`. Facoltativi, con il valore vuoto o 0 se assenti:

| Campo | Tipo |
|---|---|
| `node_id` | stringa o null |
| `description`, `folder`, `url`, `content` | stringa |
| `tags` | elenco di stringhe |
| `fields` | elenco di `{name, value, secret}` (`name` e `value` obbligatori) |
| `key` | null o `{algorithm, public_key, private_key, passphrase, fingerprint}` (stringhe) |
| `server` | null o `{host, port, username, password, key_item_id, host_key, os, scan, security, jump_host_id, tunnels}` |
| `kube` | null o `{config, default_context, contexts, jump_server_id}` |
| `totp` | solo e sempre nelle voci `totp`: `{secret, algorithm, digits, period, issuer, account, credential_id}` ([`FORMAT.md`](../crates/vault/FORMAT.md), "Tipi di voce nuovi") |
| `file` | null o `{name, size}`; se presente la voce ha un blob |
| `updated_at`, `secret_changed_at` | secondi |

`tunnels` è un elenco di `{local_port, remote_host, remote_port}`. La struttura
di `os`, `scan` (inventario del server) e `security` (avvisi) è quella di
[`crates/vault/src/model.rs`](../crates/vault/src/model.rs); un client che non
la usa li riscrive come li ha letti.

**Settings**: `auto_lock_minutes`, `clipboard_clear_seconds`,
`secret_max_age_days` (interi), `ai` = `{provider, model, base_url,
cloud_consent}` (stringhe). **ai_keys**: `{anthropic, openai}` (stringhe,
segrete).

Compatibilità: il client di riferimento rigenera il contenuto dal proprio
modello quando riscrive una voce. Campi sconosciuti **vanno persi** e un valore
sconosciuto di `kind` rende la busta illeggibile. Un client di terzi NON DEVE
aggiungerne e DOVREBBE conservare quelli che non conosce.

Riempimento (**normativo, il client di riferimento non lo scrive ancora**):
chi scrive PUÒ aggiungere spazi in coda al JSON prima di cifrare, fino al
multiplo di 1 KiB, per nascondere le dimensioni. Chi legge DEVE accettarli.

### 4.3 Revisioni

Una nuova scrittura, lapidi comprese, usa:

```
nota    = max(rev della voce viva locale, rev di ogni sua lapide in qualsiasi collezione)
non_aut = max(rev di lapidi illeggibili, rev remote viste ma non verificate)
rev     = max(nota, min(non_aut, nota + 2^20)) + 1
```

`nota` è autenticata dall'AAD. `non_aut` non lo è: il margine di `2^20`
impedisce che un numero inventato esaurisca lo spazio delle revisioni. Se il
risultato supera `2^53` la voce NON DEVE essere scritta.

Una voce che torna in una collezione dove ha una lapide la sostituisce, con
`rev` maggiore. Le lapidi non scadono nella versione 1.

### 4.4 Blob

Il file allegato a una voce con `file`: blocco sigillato con la chiave della
collezione, binario (non base64), AAD

```
"termadv/blob/v2\0" || id della voce || "\0" || collection
```

Si scrive **una volta sola** per `(collezione, id)`: l'AAD non contiene la
revisione. Un blob già presente con un contenuto in chiaro diverso si rifiuta.
Uno spostamento fra collezioni lo ricifra.

Vettori di collezione, buste, lapidi, casi da rifiutare e blob:
[`vectors/records.json`](vectors/records.json).

## 5. Spostamento fra collezioni

La voce conserva l'id: compare nella nuova collezione con `rev` maggiore, e
nella vecchia resta una lapide (con la stessa regola di revisione). Sono due
push: **prima** la nuova collezione (con il suo blob), poi la lapide. Se ci si
interrompe la voce è viva in due collezioni: vale quella con `rev` maggiore, e
il dispositivo che ha spostato completa la lapide alla ripresa.

La lapide parte solo se la voce è già viva sul server nella nuova collezione:
se la nuova versione resta locale (oltre il limite di 4.1, o per un giro
fermato prima) la lapide resta trattenuta anche lei (`held` nel resoconto del
giro) e gli altri dispositivi continuano a vedere la voce nella vecchia
collezione. Le due push partono insieme al primo giro in cui la nuova
versione può essere inviata.

## 6. Verifica e applicazione di oggetti remoti

Il server non è fidato. Prima di scrivere qualsiasi cosa, per ogni busta o
lapide ricevuta per la collezione `C`:

1. il JSON ha i cinque campi con il tipo giusto e nessun altro, rispetta i
   limiti di dimensione (4.1); l'id è valido;
2. `collection == C` e `C` è una collezione già verificata (sezione 3);
3. `rev ≤ 2^53`;
4. `ct` si decifra con la chiave di `C` e l'AAD ricostruita dalla busta;
5. il contenuto rispetta la tabella di 4.2.

Se un controllo fallisce l'oggetto si rifiuta e il disco resta com'era.

Applicazione (implementata in `Vault::apply_remote`):

- ogni scrittura è un confronto e scambio: chi applica dichiara l'`h` locale
  che ha visto (o nessuno) e, se è cambiato, si riconsidera;
- stessa `h`: nessuna operazione. `rev` remota minore della locale: rifiuto;
- non si sovrascrive una voce locale illeggibile, con modifiche non salvate o
  lasciata a metà (viva e lapide insieme);
- una voce viva il cui id è vivo in un'altra collezione è uno spostamento: si
  accetta solo con `rev` maggiore e solo se la versione nella vecchia
  collezione è ancora quella vista; altrimenti c'è una modifica locale non
  inviata, che diventa una copia in conflitto;
- il blob si applica **prima** della voce che lo usa;
- una lapide si applica togliendo nell'ordine voce, poi scrivendo la lapide,
  poi togliendo il blob: un'interruzione non deve lasciare una voce viva sotto
  una lapide, che al salvataggio successivo risorgerebbe.

Ordine di un pull: collezioni, blob, buste e lapidi; l'albero (genitori,
collezione calcolata) si ricontrolla e si salva solo dopo aver applicato tutto.

## 7. Manifest

Il manifest è lo stato firmato di una collezione dopo una push.

```
record  = buste e lapidi della collezione, una per id, ordinate per i byte dell'id
digest  = SHA-256( per ogni record: id || 0x00 || h )          h = 32 byte (4.1)
messaggio = "opskey/manifest/v1\0" || id collezione || "\0"
            || seq (u64 BE) || count (u64 BE) || signed_at (u64 BE)
            || digest (32) || SHA-256(meta decodificato da base64) (32)
sig     = Ed25519(messaggio)
```

```json
{ "seq": 7, "count": 4, "signed_at": 1765000000,
  "digest": "<b64 32 byte>", "signer": "<b64 32 byte>", "sig": "<b64 64 byte>" }
```

- Una collezione vuota ha `count` 0 e `digest` = SHA-256 della stringa vuota.
- `seq` parte da 0 alla creazione della collezione e aumenta di 1 a ogni push
  accettata. `seq` e `count` DOVREBBERO restare ≤ 2^53.
- I blob non entrano nel digest: li vincola la voce (AAD e invariante 4.4).
- Le concessioni non entrano nel manifest: valgono per la loro firma.

Il client DEVE rifiutare lo stato se:

1. `signer` non è un firmatario fidato (versione 1: la propria chiave);
2. `count` o `digest` non coincidono con quelli ricalcolati dai record
   (stato sincronizzato precedente più i cambi ricevuti);
3. la firma, verificata sul messaggio ricostruito con l'id della collezione
   **richiesta** e con il `meta` **ricevuto**, non è valida;
4. `seq` è minore dell'ultimo verificato;
5. `seq` è uguale all'ultimo verificato ma il digest è diverso.

"Ultimo verificato" è il più alto stato che ha passato le regole 1-3, anche in
un giro che poi si è fermato prima di fondere: il client lo ricorda subito.

Vettori: [`vectors/manifest.json`](vectors/manifest.json).

## 8. Legame account-chiavi (normativo, non ancora implementato)

Alla prima attivazione il client registra le chiavi pubbliche con

```
bind_sig = Ed25519("opskey/account-bind/v1\0" || sub || "\0" || pubblica X25519)
```

dove `sub` sono i byte UTF-8 del claim `sub` del token. Il record si scrive una
volta sola. La pubblica Ed25519 è quella che verifica la firma. Un client DEVE
confrontare le chiavi dell'account con quelle del proprio portachiavi e
fermarsi se differiscono.

Vettori delle firme (legame e concessione):
[`vectors/signatures.json`](vectors/signatures.json).

## 9. Sync

### 9.1 Pull

1. `GET …/changes?since=<ultimo seq>`: record cambiati, manifest, `meta`,
   concessioni;
2. verificare concessioni (3) e ogni record (6, passi 1-5), senza scrivere;
3. applicare i cambi a una copia dello stato sincronizzato e verificare il
   manifest (7);
4. solo allora fondere con lo stato locale (9.3) e scrivere.

Se un controllo fallisce, il sync di quella collezione si ferma, l'utente è
avvisato e il vault resta com'era.

### 9.2 Push

`{base_seq, entries[], manifest}` con `manifest.seq = base_seq + 1`, firmato
sullo stato che la collezione avrà **dopo** la push. Il server accetta in modo
atomico solo se il suo `seq` è `base_seq`, la firma è della chiave registrata e
ogni `rev` supera quella che ha. Con 409 (restituisce il manifest corrente) il
client fa pull, fonde e riprova. Il client aggiorna il proprio stato
sincronizzato solo dopo la risposta positiva.

Stato locale del sync, per collezione: ultimo `seq` e digest verificati e la
mappa `id → (rev, h, eliminata)`. Non contiene segreti e non va nella cartella
del vault. È locale e non fa parte del protocollo; il client di riferimento lo
firma con il portachiavi (`crates/vault/FORMAT.md`, "Stato locale del sync")
perché un `seq` abbassato su disco disattiverebbe il controllo 4 della sezione 7.

Il client di riferimento (`crates/sync`, `Syncer::round`) fa un giro così:

1. elenco delle collezioni; una collezione nota che manca sul server ferma il
   giro (ricrearla azzererebbe `seq`);
2. pull e verifica di ogni collezione (9.1), con i controlli 4 e 5 della
   sezione 7 prima di ricalcolare il digest; una collezione locale assente
   sul server si crea con un manifest `seq` 0;
3. `rev` dell'ultimo stato verificato dichiarate al vault, fusione per id (9.3)
   con il tipo letto dalla busta locale o remota;
4. blob di tutte le voci da applicare, verificati e scritti **prima** di
   qualsiasi voce; poi copie in conflitto, versioni remote, regole sull'albero
   e un solo salvataggio;
5. push per collezione, prima le voci vive di tutte le collezioni e poi le
   lapidi, al più 25 per push, ciascuna con il suo blob; dopo ogni push
   accettata lo stato locale si aggiorna. Un 409 chiude il giro con la
   richiesta di farne un altro.

Un controllo fallito ferma l'intero giro, non solo la collezione. Se succede
nella verifica non si è scritta nessuna voce; dopo, le versioni remote già
applicate (autenticate) restano e il client non sposta voci fra collezioni
finché un giro non finisce. Due versioni con `h` diverso e contenuto decifrato
uguale non fanno copia in conflitto né avviso. Una voce locale oltre i limiti
di 4.1 non si invia: resta solo sul dispositivo e l'app lo segnala.

### 9.3 Conflitti

| Locale rispetto alla base | Remoto rispetto alla base | Esito |
|---|---|---|
| uguale | cambiato | si prende il remoto |
| cambiato | uguale | si invia il locale |
| cambiato | cambiato, voce | il remoto tiene l'id; la versione locale diventa una voce nuova "(copia in conflitto, data)" nello stesso nodo |
| cambiato | cambiato, nodo o impostazioni | vince il remoto, con avviso |
| eliminato | cambiato | vince la modifica: la voce torna |
| cambiato | eliminato | vince la modifica: la voce si riscrive con `rev` maggiore della lapide |
| `rev` locale minore della base | qualsiasi | disco riportato indietro: si riscarica |
| file mancante senza lapide | qualsiasi | non è un'eliminazione: si riscarica |

Dopo la fusione: un nodo o una voce il cui genitore è stato eliminato si
riattacca alla radice della collezione, o in cima all'albero se sta nella
collezione personale. Se è stata eliminata la radice stessa resta com'è, nella
sua collezione e con il riferimento al genitore mancante: in cima all'albero
passerebbe nella personale, con una lapide per gli altri dispositivi. Se due
spostamenti creano un ciclo si annulla quello locale non ancora inviato. Non
c'è fusione campo per campo.

Il client di riferimento, per i cicli, stacca e porta in cima il nodo del ciclo
con l'id minore: lo stato sincronizzato ha solo `(rev, h)` e non il genitore di
prima, e la scelta così è la stessa su ogni dispositivo. Nessun nodo né voce si
cancella. La copia in conflitto di una voce resta nel nodo della voce e
prende il titolo `"<titolo> (copia in conflitto, AAAA-MM-GG)"` (data UTC).

## 10. API e limiti (normativo, non ancora implementato)

Base `https://api.opskey.dev/v1`, JSON, `Authorization` con il token di accesso
OAuth 2.0 (login con PKCE nel browser di sistema). Con **F** le richieste che
portano una firma del portachiavi.

| Metodo e percorso | Corpo | Risposta |
|---|---|---|
| `GET /account` | | chiavi pubbliche, piano, scadenza, quota, uso, dispositivi |
| `PUT /account/keys` **F** | `x25519`, `ed25519`, `bind_sig` | 201; 409 se già presenti |
| `PUT /account/escrow` **F** | `blob`, `sig` | 204 |
| `GET /account/escrow` | | `blob` |
| `POST /account/transfers` **F** | `blob`, `sig` | `id`, `expires` (10 minuti, una lettura) |
| `GET /account/transfers/{id}` | | `blob` |
| `PUT /devices/{id}` | `name`, `platform` | 204 |
| `POST /account/signout-all` | | 204 |
| `DELETE /account` | | 202, dopo 14 giorni |
| `GET /collections` | | per collezione: `id`, `seq`, `role`, `bytes` |
| `PUT /collections/{c}` **F** | `meta`, `grants[]`, `manifest` con `seq` 0 | 201 |
| `GET /collections/{c}/changes?since=&cursor=` | | `manifest`, `meta`, `grants[]`, `entries[]`, `next` |
| `POST /collections/{c}/push` **F** | `base_seq`, `entries[]`, `manifest` | 200 `{seq}`; 409 `{manifest}`; 402; 413 |
| `POST /collections/{c}/blobs/{id}/upload-url` | `size`, `sha256` (del blob cifrato) | URL firmato |
| `GET /collections/{c}/blobs/{id}/download-url` | `version` facoltativo | URL firmato |
| `GET /collections/{c}/backups` | | `id`, data, `seq`, dimensione |
| `GET /collections/{c}/backups/{b}/download-url` | | URL firmato |
| `POST /billing/checkout` | `plan` | URL |
| `GET /billing/portal` | | URL |

Una voce in `entries[]` è la busta, più `blob: {sha256, size}` se è un file. Il
flag `deleted` in chiaro serve solo al server: il client si fida del contenuto
decifrato. Errori: `{code, message}`, con `stale_seq`, `plan_required`,
`quota_exceeded`, `entry_too_large`, `bad_signature`.

| Limite | Valore |
|---|---|
| `ct` di una busta (decodificato) | 256 KiB |
| Busta intera (JSON, spazi compresi) | 360 KiB |
| Push | 25 voci e 3 MiB |
| Pagina di `changes` | 3 MiB |
| Blob | 100 MiB |
| Voci per collezione | 20.000 |
| Collezioni per utente | 500 |
| `rev` | 2^53 |

## 11. Cosa può e non può fare un server malevolo

Ogni riga ha un test nel crate `sync` contro un server malevolo in memoria
(`crates/sync/src/remote.rs`, `Malicious`).

| Tentativo | Esito |
|---|---|
| Leggere contenuti, titoli, struttura | No: non ha chiavi di collezione |
| Cambiare `ct`, id, collezione, `rev` o data | No: la decifratura fallisce (4.1) |
| Inventare una voce o un'eliminazione | No senza la chiave della collezione |
| Far adottare una chiave che conosce | No: concessione firmata (3) |
| Servire una versione vecchia, omettere una voce, resuscitarne una eliminata | Il digest non coincide con il manifest |
| Rollback a uno stato coerente precedente, con un dispositivo che ne ha visto uno più recente | `seq` minore: rifiutato |
| Lo stesso con un dispositivo nuovo | Rilevabile solo se il dispositivo ha ricevuto i `seq` da un altro. Con il solo kit di emergenza **no**: si mostra `signed_at` |
| Mostrare storie diverse a dispositivi diversi (fork) | **Non rilevato** finché non si confrontano |
| Negare il servizio o cancellare tutto | Sì; ogni dispositivo ha la copia locale |
| Ripetere una push intercettata | Inutile: condizionata a `seq` |

Il server vede in chiaro: id casuali, collezione di ogni voce, `rev`, data,
dimensioni, numero di collezioni e voci, chiavi pubbliche, email, indirizzi IP,
nomi dei dispositivi. Chi ruba solo l'account scarica blocchi cifrati ma non può
scrivere, perché non può firmare.

## 12. Vettori di test

In [`vectors/`](vectors). I valori con suffisso `_hex` sono esadecimali
minuscoli, `_b64` base64; `envelope` e `collection_file` sono il testo JSON.
Chiavi e nonce derivano da un seme fisso e **non vanno mai usati** fuori dai
test.

| File | Contenuto |
|---|---|
| `keyring.json` | portachiavi, AAD e sigillo di recupero; chiave pubblica da rifiutare |
| `records.json` | collezione con concessione, buste di nodo, voce e impostazioni, lapide, casi da rifiutare (`motivo`: `id`, `collezione`, `rev`, `aead`, `contenuto`), blob |
| `signatures.json` | messaggi firmati di concessione e legame account |
| `manifest.json` | manifest validi (anche vuoto) e stati da rifiutare |

Li genera e controlla `crates/vault/src/vectors.rs`; li verifica in modo
indipendente, con le sole primitive, `crates/vault/tests/protocol_vectors.rs`.
`cargo test -p opskey-vault` li esegue entrambi.

## 13. Non definito in questa versione

- Il contenuto firmato delle richieste **F** diverse da push (manifest) e
  `PUT /account/keys` (`bind_sig`): `sig` di `escrow` e `transfers`, e la firma
  di `PUT /collections/{c}` oltre al manifest.
- La codifica in JSON dei campi binari dell'API (`x25519`, `blob`, `meta`, …);
  la proposta è base64 standard, come nel vault.
- La codifica testuale e QR della chiave di recupero, e il blocco di
  trasferimento che porta anche i `seq` delle collezioni (il sigillo di 2.1
  contiene solo il portachiavi).
- Il formato delle istantanee di backup.
- Membri, ruoli, rotazione delle chiavi (team).
