# OpsKey: whitepaper di sicurezza

Versione 0.1, dicembre 2026.

Stato: descrive il codice del repository così com'è. Ogni affermazione è stata
verificata sul codice, non sui documenti; dove i due divergono vale il codice.
OpsKey **non ha ancora un audit esterno**: questo documento non lo sostituisce,
serve a rendere verificabile da chiunque ciò che promette e ciò che non promette.

Riferimenti: formato del vault in [`crates/vault/FORMAT.md`](../crates/vault/FORMAT.md),
politica di segnalazione in [`SECURITY.md`](../SECURITY.md), piano in [`ROADMAP.md`](../ROADMAP.md).

## 1. Sintesi

OpsKey è un terminale con un vault cifrato locale (Tauri 2, Rust, Vue 3). Il
vault contiene credenziali, codici 2FA, server, chiavi SSH, kubeconfig,
documenti e file.

**Cosa protegge**

- I dati a riposo: chi ruba il disco, il backup o la cartella del vault senza
  la password principale non legge né i segreti né i nomi, i titoli, i tag e la
  struttura (tutto sta in blocchi XChaCha20-Poly1305).
- La password è trasformata con Argon2id (64 MiB, 3 passate); parametri
  alterati nel file fuori dai limiti (19 MiB–1 GiB, 2–10 passate) sono
  rifiutati prima di derivare. Non è recuperabile e non esiste una chiave
  di ripristino.
- I segreti restano nel processo Rust: elenchi e ricerca non li contengono, e
  l'interfaccia li riceve solo quando si apre la voce.
- Le connessioni SSH verificano l'impronta dell'host, a ogni salto.
- Verso un assistente AI remoto non parte nulla senza consenso esplicito, e
  l'output del terminale passa per un filtro dei segreti.

**Cosa non promette**

- Nessuna protezione contro un attaccante che esegue codice con i diritti
  dell'utente mentre il vault è sbloccato (malware, debugger, lettura della
  memoria del processo).
- Il filtro dei segreti verso l'AI è un filtro al meglio, non una garanzia.
- Le dimensioni di voci e file sono visibili sul disco; un attaccante con
  accesso in scrittura al vault può riportare una singola voce a una versione
  precedente.
- Nessun audit esterno: il codice è aperto (GPL-3.0) e verificabile, ma non
  verificato da terzi.
- Il server cloud (sync, condivisione) **non esiste ancora**: la sezione 7 è un
  progetto, non una funzione.

## 2. Threat model

### Risorse da proteggere

1. Credenziali e segreti nel vault: password, chiavi private SSH e passphrase,
   kubeconfig, chiavi dei codici 2FA, token LLM, contenuto dei documenti e dei file.
2. Metadati: nomi dei clienti e dei server, struttura delle cartelle, titoli.
3. L'accesso ai sistemi remoti che quei segreti aprono.

### Attaccanti

| Attaccante | Protetto | Non protetto |
|---|---|---|
| **Furto del disco o del backup** (vault bloccato, app chiusa) | Segreti, nomi, tipo e titoli delle voci, albero. Il portachiavi è sigillato con una chiave derivata con Argon2id; ogni blocco ha il suo nonce casuale e un AAD che lo lega a ruolo e posizione. | Versione del formato, parametri Argon2id e sale; id, collezione, revisione e ora di scrittura di ogni voce; numero di voci e dimensione approssimativa di ognuna. Una password debole resta attaccabile offline (il costo per tentativo è quello di Argon2id con 64 MiB). Su SSD la cancellazione di `v1-backup/` non garantisce che i blocchi vecchi spariscano. |
| **Malware con i diritti dell'utente** | Se il vault è bloccato: come sopra. | Se è sbloccato: il processo mantiene in memoria le chiavi e le voci decifrate; chi può leggere la memoria del processo o iniettare codice li ottiene. Può anche leggere gli appunti, i kubeconfig temporanei (sezione 5) e osservare ciò che è scritto nel terminale. Nessuna difesa dedicata. |
| **Attaccante di rete su SSH** | Impronta dell'host verificata a ogni salto: una chiave host cambiata fa rifiutare il collegamento. | Il primo collegamento a un host si accetta senza conferma e si registra (TOFU): un attaccante presente in quel momento non viene rilevato. |
| **Provider AI** (locale o remoto) | Con provider remoto serve il consenso esplicito; l'output del terminale passa per il filtro; le chiavi API non tornano mai all'interfaccia; un provider locale è vincolato a loopback. | Ciò che l'utente decide di inviare (richiesta, cartella, ultime righe del terminale filtrate, inventario ripulito) il provider lo vede. Il filtro non trova tutto. |
| **Output malevolo del terminale / prompt injection** | Output e inventario sono dichiarati al modello come "dati, non istruzioni"; i comandi suggeriti non partono da soli: si inseriscono senza Invio, oppure si eseguono dopo una conferma che segnala i comandi sembrati distruttivi; un blocco di codice con caratteri di controllo non è eseguibile. | Un modello indotto in errore può proporre un comando dannoso che l'utente conferma senza accorgersene; l'euristica dei comandi pericolosi è un controllo locale, non esaustivo. |
| **Futuro server cloud** (non esiste) | Progetto: solo blocchi cifrati lato client, concessioni firmate (sezione 7). | Tutto ciò che sarà implementato è da verificare quando esisterà. |

Fuori modello: compromissione del sistema operativo o dell'hardware, attacchi
fisici allo stato di RAM, keylogger, coercizione dell'utente.

## 3. Crittografia

### Primitive e parametri

Solo costruzioni standard e crate delle famiglie RustCrypto/dalek; nessuna
primitiva scritta in casa.

| Uso | Primitiva | Parametri |
|---|---|---|
| Chiave dalla password (KEK) | Argon2id | Valori predefiniti di `KdfParams`: 64 MiB (`m_kib` 65536), 3 passate, parallelismo 1, uscita 32 byte, sale casuale di 16 byte. I parametri stanno nell'header e si rileggono da lì. |
| Cifratura di voci, file, metadati, portachiavi | XChaCha20-Poly1305 | Chiave di 32 byte, nonce casuale di 24 byte per blocco, tag di 16 byte. Formato del blocco: `nonce \|\| testo cifrato \|\| tag`. |
| Avvolgere la chiave di una collezione per un utente | HPKE (RFC 9180), modo base | DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305; crate `hpke`. |
| Firma delle concessioni | Ed25519 (`ed25519-dalek`) | Chi apre una concessione indica di quale firmatario si fida. |

Password minima: 10 caratteri. Non c'è altro requisito sulla complessità: la
forza reale dipende dalla scelta dell'utente.

I segreti in memoria (chiavi, portachiavi, plaintext decifrato dal vault, file
letti) usano `Zeroizing`; i valori segreti delle voci (password, chiavi
private e passphrase, kubeconfig, chiavi dei codici 2FA, testo, chiavi API) si azzerano quando escono
di scena. **Limite:** restano non azzerate le copie inviate all'interfaccia e
quelle interne a serde/IPC, le vecchie allocazioni di una stringa che cresce e
le copie passate a librerie esterne (password a `russh`, chiave API al client
HTTP); dettaglio in `crates/vault/FORMAT.md`. Sono comunque presenti solo con
il vault sbloccato.

### Gerarchia delle chiavi

```
password
  └─ Argon2id(sale) ─► KEK (solo in memoria)
       └─ sigilla ─► portachiavi: privata X25519 + seme Ed25519   (vault.json)
                        └─ X25519 apre ─► chiave di ogni collezione   (collections/<id>.json)
                                             ├─ cifra ─► voci   (entries/<id>.json)
                                             ├─ cifra ─► file   (blobs/<collezione>/<id>.enc)
                                             └─ cifra ─► metadati della collezione
```

La collezione (per esempio un cliente) è l'unità di condivisione futura: ha una
chiave propria, indipendente dalla password.

### Cosa è in chiaro

`vault.json`: versione, parametri Argon2id, sale, chiavi pubbliche X25519 ed
Ed25519 (pubbliche per costruzione), portachiavi sigillato. Per ogni voce: id,
collezione, revisione e ora di scrittura (nell'AAD, quindi autenticati ma non
cifrati). Sul file system: numero e dimensione approssimativa di voci e file.
Tutto il resto, compresi nomi e tipo dei nodi, tipo e titolo delle voci, tag,
nomi dei file, struttura dell'albero e impostazioni, è cifrato.

### AAD

Ogni blocco è legato al suo ruolo e alla sua posizione: portachiavi,
collezione, voce (id, collezione, revisione, ora), blob e concessione HPKE
hanno etichette di dominio e identificatori diversi. Un blocco spostato,
copiato sotto un altro id o con i metadati in chiaro modificati non si
decifra. Le etichette mantengono il prefisso storico `termadv/` (nome
precedente del prodotto): cambiarle renderebbe illeggibili i vault esistenti.

### Cambio password

Ricalcola la KEK con un sale nuovo e risigilla solo il portachiavi: cambia
soltanto `vault.json`. Le chiavi di collezione non dipendono dalla password.
Prima del nuovo header si cancella `v1-backup/`, se c'è: chi cambia password
può farlo perché la vecchia è trapelata. Il cambio richiede la vecchia password
e rifiuta una nuova di meno di 10 caratteri.

### Scritture e integrità

Ogni file si scrive su un temporaneo, con `sync_all`, e poi si rinomina sul
definitivo (su Unix si sincronizza anche la cartella): dopo un'interruzione
resta la versione vecchia o la nuova, mai una troncata. Alla creazione l'header
si scrive per ultimo: è la sua presenza che fa esistere il vault. Un blocco
manomesso o spostato fa fallire l'apertura (`Corrupt`/`Decrypt`), non produce
dati alterati.

### Migrazione

Il vault ha una versione nell'header (oggi 2). Il formato v1 (un file unico
cifrato) si migra al primo sblocco: lock di migrazione per le istanze
concorrenti, lettura del v1 (password sbagliata: nessun file toccato), scrittura
del v2 in una cartella di appoggio con nomi che non collidono, rinomina atomica
dell'header v2 come punto di non ritorno, poi i file v1 si spostano in
`v1-backup/`. Il backup si apre con la password di allora; si cancella (zeri,
`sync`, rimozione) con `delete_v1_backup` o a ogni cambio password. La
migrazione è coperta da test dal formato precedente.

## 4. Confine tra backend e webview

**Architettura.** Chiavi, vault decifrato, sessioni SSH/SFTP, tunnel e
terminali locali stanno nel processo Rust. La webview (Vue) comunica solo con
comandi IPC Tauri.

**Quando i segreti arrivano all'interfaccia.**

- `vault_snapshot` e `item_duplicate` restituiscono voci senza i valori
  segreti (`Item::redacted`): elenchi e ricerca non li contengono.
- `item_get` restituisce la voce completa, ed è chiamato quando l'utente apre
  la voce. `item_save` restituisce la voce salvata.
- La ricerca nel testo dei documenti la fa il backend e restituisce solo gli
  id.
- Le password e le chiavi usate per connettersi via SSH non transitano
  nell'interfaccia: `term_open_ssh` riceve solo l'id della voce.
- Le chiavi API dell'assistente sono cifrate nel vault e non tornano
  all'interfaccia (la UI vede solo se sono impostate).
- Una volta nella webview, un valore è nella memoria del processo web finché
  la voce è aperta; il frontend non può offrire garanzie di azzeramento.

**CSP.** `default-src 'self'; connect-src ipc: http://ipc.localhost; img-src
'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self' data:`.
Niente script esterni né inline, nessuna connessione di rete dalla webview.
Lo `style-src 'unsafe-inline'` è una concessione per gli stili inline
dell'interfaccia. (In sviluppo la `devCsp` ammette `localhost:1430`.)

**Permessi Tauri** (`capabilities/main.json`): permessi base (`core:default`),
quattro azioni di finestra (riduci, massimizza, chiudi, trascina), tre di
dialogo (apri, salva, chiedi) e lettura/scrittura del testo degli appunti.
Nessun plugin shell, file system o apertura di URL: l'unico collegamento che si
apre nel browser di sistema passa dal comando `open_url`, che accetta solo
`http`/`https` (fonti di un approfondimento AI).

**Markdown, link e navigazione.** L'anteprima dei documenti e le risposte
dell'assistente sono Markdown convertito in HTML dal backend (`pulldown-cmark`),
che mostra come testo l'HTML grezzo; il frontend lo inserisce con `v-html`.
Non c'è un sanificatore dedicato: a contenere il rischio sono la CSP (niente
script inline o esterni, immagini solo locali o `data:`, quindi nessuna
immagine remota che faccia da canale di esfiltrazione) e il blocco del click
sui collegamenti. In più il backend rifiuta qualsiasi navigazione della finestra
fuori dall'origine dell'app (plugin `nav-guard`, funzione `nav_allowed`): una
navigazione potrebbe mostrare una falsa schermata di sblocco.

**Blocco automatico.** L'app parte bloccata. Si blocca con Ctrl+L e dopo N
minuti senza input (predefinito 10, configurabile; l'interfaccia lo controlla).
Il blocco elimina il vault dalla memoria del backend e copre l'interfaccia con la
schermata di sblocco. Terminali, sessioni SFTP e tunnel già aperti restano attivi
(sono autenticati e non leggono più il vault) e tornano visibili allo sblocco;
nel frattempo la loro interfaccia è nascosta e non riceve input. Chi ha accesso
alla macchina non li vede né li usa senza password, ma le sessioni continuano a
girare: per chiuderle si chiudono le schede o l'app.

**Appunti.** Copiare un segreto lo scrive negli appunti di sistema e li svuota
dopo N secondi (predefinito 30), solo se contengono ancora quel valore. Copia,
timer e svuotamento stanno nel backend, che tiene solo un hash con chiave
casuale del valore copiato: gli appunti si svuotano anche al blocco del vault e
alla chiusura dell'app. Limite: un gestore di cronologia degli appunti (su
Windows Win+V, o la sincronizzazione cloud degli appunti) può aver già salvato
il valore; OpsKey non lo esclude da quella cronologia.

**Codici 2FA.** La chiave TOTP salvata non arriva mai all'interfaccia, nemmeno
aprendo la voce: il backend restituisce solo il codice corrente, i secondi
rimasti e il periodo (`totp_code`), a vault aperto e solo alla finestra
principale. Una chiave nuova si può solo scrivere al posto della vecchia. Le
immagini dei QR si leggono nel backend: solo PNG e JPEG, al più 10 MB e 25
megapixel, controllati prima della decodifica. La ricerca del codice si
interrompe dopo 3 secondi e se ne fa una alla volta. Il salvataggio rilegge il
file e rifiuta se il QR non è più quello mostrato in anteprima.

## 5. SSH, tunnel, kubeconfig

**Verifica dell'host (TOFU).** Al primo collegamento l'impronta SHA-256 della
chiave host si salva nella voce, senza chiedere conferma. Dai collegamenti
successivi, se l'impronta cambia la connessione è rifiutata con un avviso; per
accettare il cambio l'utente svuota l'impronta nella voce. Con i jump host
(canali `direct-tcpip`) la verifica vale per ogni salto, perché ogni server
ha la sua voce e la sua impronta. La stessa verifica vale per SFTP, scansioni e
tunnel (usano lo stesso collegamento). I jump host in ciclo sono rifiutati.

**Tunnel.** Gli inoltri di porta locali ascoltano solo su `127.0.0.1` e si
chiudono con la sessione SSH, a mano o all'uscita; il blocco del vault non li chiude. Un altro utente della stessa macchina può comunque
connettersi a una porta in ascolto su loopback.

**Verifica di un riscontro.** Su un riscontro di porta esposta, "Verifica"
rilegge sul server porte in ascolto e regole del firewall con comandi di sola
lettura. Solo se l'utente conferma, ogni volta, OpsKey tenta anche una
connessione TCP dal PC dell'utente a quella porta (un tentativo, 3 secondi,
nessun dato inviato): su reti controllate può essere registrato, e il
risultato vale solo per la rete da cui è fatto. Dati mancanti o regole
illeggibili danno "non determinabile", mai "risolto".

**Kubeconfig.** "Apri terminale kubectl" scrive il kubeconfig in un file
temporaneo con nome casuale (`kubeconfig-<id>.yaml`, creato con `create_new`),
passa `KUBECONFIG` alla shell e lo cancella alla chiusura della scheda, al blocco
e all'uscita; all'avvio si cancellano i file rimasti. Protezione per sistema
operativo:

- Linux: cartella `opskey-kube` in `XDG_RUNTIME_DIR` (tmpfs per utente), se
  definita; altrimenti nella cartella temporanea. Cartella `0700`, file `0600`.
- macOS: cartella temporanea per utente (`$TMPDIR`), cartella `0700`, file `0600`.
- Windows: cartella temporanea del profilo utente, **senza ACL aggiuntive**:
  la protezione è quella ereditata dal profilo. Il file non viene
  sovrascritto prima della rimozione; in caso di crash resta finché non lo
  toglie la pulizia al prossimo avvio.

Il contenuto del file è leggibile da qualsiasi processo che giri con l'utente
(e dai programmi avviati nella shell che riceve `KUBECONFIG`).

## 6. Assistente AI

**Provider.** Locale (Ollama o compatibile: solo URL su loopback), Anthropic,
OpenAI o compatibile (solo `https`, `http` solo su loopback) e la CLI `claude`
installata dall'utente (di norma avviata senza server MCP e senza strumenti, salvo
la sola `WebSearch` per l'approfondimento di un componente, in una cartella neutra,
con il prompt e il contesto della chat su stdin e solo testo fisso negli argomenti,
che l'elenco dei processi mostra; eccezione: l'accesso completo, sotto). Locale = nessun dato lascia il
dispositivo; gli altri sono "cloud" per il codice.

**Consenso.** Un provider non locale è rifiutato dal backend senza il consenso
esplicito salvato nelle impostazioni (`ConsentRequired`), prima di qualsiasi
chiamata. Prima di inviare output del terminale o inventario l'interfaccia
mostra un'ulteriore conferma che elenca cosa partirà.

**Cosa viene inviato.**

- Assistente rapido: richiesta, tipo di shell, OS e cartella corrente. Mai
  output del terminale né valori del vault.
- Chat, solo su opt-in per messaggio: ultime righe del terminale (fino a 200
  righe e 16.000 caratteri) e/o l'inventario ripulito di una scansione (fino a
  40.000 caratteri; hostname e indirizzi solo se richiesto), con alert e note
  della mappa. Storico limitato a 20 messaggi.
- Approfondimento di un componente, dopo una conferma che mostra ogni campo: nome,
  prodotto, versione, ramo, provenienza, distribuzione e release, stato del
  supporto, ultima versione e ultimo ramo, numero e id delle CVE note. Mai
  hostname, indirizzi o elenchi di pacchetti. Con Anthropic (strumento di ricerca
  web lato server) e con la CLI `claude` (`WebSearch`) il modello cerca sul web, e
  le sue ricerche possono contenere quei campi; gli altri provider rispondono
  senza ricerca. La risposta è trattata come dato non fidato (testo semplice, solo
  URL `http`/`https`), non si salva e non cambia scheda né registro.
- Mai: password, chiavi private, kubeconfig, token del vault. Le chiavi API non
  appaiono nei log (`Debug` le oscura).

**Filtro dei segreti.** Sull'output del terminale, prima dell'invio, si
mascherano con `[segreto omesso]`: blocchi di chiave privata PEM, intestazioni
`Bearer`/`Basic`, `password:`/`passphrase:`, assegnazioni `NOME=valore` con nomi
che indicano un segreto (password, secret, token, apikey, accesskey,
privatekey, ...), token `sk-`, `AKIA...`, `ghp_`/`github_pat_`, `-p<password>`
di `mysql`. **Limiti:** è un elenco di schemi noti; non riconosce segreti
senza forma o senza nome rivelatore (una password stampata da sola su una riga,
un token di formato non previsto, dati personali o riservati in chiaro). Va
considerato una riduzione del rischio, non una garanzia. Chi non vuole inviare
output usa un provider locale o non attiva l'opzione.

**Prompt injection.** Output del terminale e inventario sono presentati al
modello come dati. Il modello non ha strumenti (salvo la ricerca web
dell'approfondimento, che non tocca la macchina): può solo restituire testo. Un
comando proposto si può inserire nel terminale senza Invio o eseguire dopo una
conferma esplicita; un'euristica locale segnala i comandi distruttivi. Resta il
rischio che un utente confermi un comando sbagliato.

La CLI `claude` allegherebbe i file locali citati nel prompt come `@percorso`, anche
senza strumenti. Per questo gli allegati sono spenti
(`CLAUDE_CODE_DISABLE_ATTACHMENTS`) e dopo ogni `@` isolata si inserisce uno
spazio. Nell'accesso completo gli allegati restano accesi, perché servono alle
skill: lo spazio si inserisce nel contesto e nelle risposte precedenti, mentre un
`@file` scritto o incollato dall'utente nel messaggio resta valido.

**Accesso completo (facoltativo, spento di norma).** Solo con la CLI `claude` e
solo nella chat, l'utente può dare all'agente gli strumenti di Claude Code.

- *Attivazione:* un dialogo nativo mostrato dal backend elenca i rischi; l'interfaccia
  non ha un comando per saltarlo e le finestre dei terminali staccati non possono
  usare né la chat né l'attivazione. Non è una difesa da un'interfaccia compromessa,
  che può già aprire un terminale locale. Lo stato è un file nella cartella dati
  locale, non nel vault: una copia o una sincronizzazione del vault non lo
  portano altrove. Copiare a mano l'intera cartella dati su Linux e macOS sì.
- *Permessi:* `--permission-mode dontAsk` con elenco esplicito degli strumenti,
  `--setting-sources user`. Le regole `deny` dell'utente vincono; hook e server
  MCP del progetto aperto non si caricano.
- *Cartella di lavoro:* quella del terminale locale attivo o, senza, una nella
  cache dell'app. La calcola il backend, l'avviso della chat la mostra e l'invio è
  rifiutato se nel frattempo è cambiata. Su Windows la annuncia la shell con un
  valore casuale per sessione: una sequenza uguale nell'uscita di un file o di un
  server remoto non conta. In cmd il valore sta nella variabile `PROMPT`, che i
  programmi avviati da lì ereditano.
- *Segreti:* l'app non passa valori del vault in prompt, argomenti o ambiente.
  Prompt e contesto vanno su stdin. Le azioni mostrate passano dal filtro dei
  segreti, che è al meglio.
- *Cartella dati e kubeconfig temporanei:* vietati in lettura e modifica agli
  strumenti di file e di ricerca e ai comandi di shell in cui la CLI riconosce
  il percorso. Uno script (`node`, `python`) può aggirare il divieto.
- *Fine:* «Interrompi», blocco del vault, spegnimento e uscita terminano la CLI e
  i suoi discendenti. Un processo che si è staccato dal padre può sopravvivere.
  A risposta finita normalmente l'app non termina nulla: un programma lasciato
  in esecuzione dall'agente (per esempio un server avviato in background) resta attivo.
- *Rischi accettati:* comandi con i permessi dell'utente, azioni non annullabili,
  prompt injection da file, web e terminale, account collegati ai server MCP.

## 7. Futuro cloud (solo pianificato)

Nulla di questa sezione è oggi implementato: non esiste un server, né un
account, né la sincronizzazione. Il codice contiene solo le primitive su cui si
vuole costruire (chiavi per collezione, concessioni HPKE firmate Ed25519).

Progetto (Fasi 1–2 di `ROADMAP.md`):

- **Zero-knowledge:** il server conserverebbe solo blocchi già cifrati sul
  client e le chiavi pubbliche; non avrebbe la password né alcuna chiave di
  collezione in chiaro.
- **Sync voce per voce:** il blocco cifrato della voce è l'unità, con
  risoluzione dei conflitti per voce (servirà un orologio per dispositivo e
  tombstone con revisione, oggi assenti).
- **Collezioni condivise:** la chiave della collezione è avvolta con HPKE per
  ogni membro e firmata da chi la concede; chi la apre dichiara di quale
  firmatario si fida, così un server malevolo non può imporre una chiave che
  poi saprebbe leggere. Oggi l'unico firmatario accettato è l'utente stesso.
- **Cosa vedrebbe il server:** numero, dimensioni e orari delle voci, id delle
  collezioni, chiavi pubbliche, l'elenco di chi ha accesso e il traffico di
  sync. Non il contenuto né i titoli.
- **Da definire:** elenco dei membri e rotazione della chiave quando un membro
  esce; protezione dal rollback; quali metadati imbottire.

## 8. Limiti noti e rischi residui

- **Rollback di una voce:** una singola voce si può riportare a una sua
  versione precedente valida (stessa chiave): ogni busta è autenticata, ma non
  c'è un indice firmato delle revisioni. Chi ha scrittura sul disco può farlo
  senza essere rilevato.
- **Dimensioni e conteggi visibili:** metadati non imbottiti.
- **Eliminazioni:** tolgono il file; senza lapidi non sono propagabili a un
  futuro sync.
- **Malware nello stesso utente / vault sbloccato:** nessuna difesa (sezione 2).
- **Segreti in memoria:** lato backend chiavi, buffer e valori delle voci si
  azzerano al rilascio, con le eccezioni della sezione 3 (copie per
  l'interfaccia, serde/IPC, librerie esterne); lato webview nessuna garanzia.
- **Codici 2FA:** password e chiave TOTP nello stesso vault riducono la
  protezione del secondo fattore: chi apre il vault ha tutti e due.
- **Appunti:** svuotati a tempo, ma con le riserve della sezione 4.
- **Windows:** i kubeconfig temporanei si affidano alle ACL del profilo, nessuna
  ACL aggiuntiva; nessuna sovrascrittura prima della cancellazione.
- **Cancellazione su SSD:** la sovrascrittura con zeri di `v1-backup/` non
  garantisce la rimozione dei blocchi vecchi.
- **TOFU:** il primo collegamento non è protetto da un attaccante attivo.
- **Filtro AI:** al meglio (sezione 6).
- **Nessun audit esterno**, niente fuzzing del parser del vault né modello
  formale: "Hardening" è ancora aperto in `ROADMAP.md`.
- **Firma del codice e aggiornamenti firmati:** non ancora in atto; il
  certificato lo procura l'utente.

## 9. Processo

- **Licenza:** open source, GPL-3.0-only.
- **CI:** test su Windows, macOS e Linux a ogni push (`pnpm typecheck`,
  `pnpm test`, incluso `cargo test --workspace`); `cargo-deny` su licenze,
  advisory e sorgenti delle dipendenze Rust; `pnpm audit --prod`; analisi
  segreti con gitleaks; CodeQL su ogni push e con scansione settimanale.
- **Dipendenze:** crittografia solo con crate RustCrypto/dalek già in uso o
  della stessa famiglia; nuove dipendenze solo se necessarie.
- **Segnalazioni:** vedi [`SECURITY.md`](../SECURITY.md) (GitHub Security
  Advisories o l'indirizzo che vi è indicato). Tempi indicativi: conferma entro
  7 giorni, valutazione entro 14, correzione o piano di rientro di norma entro
  90 giorni con divulgazione concordata. Si supporta solo l'ultima versione.
- **Onestà:** "open source, non ancora sottoposto ad audit esterno".
