# Roadmap

OpsKey diventa un prodotto da vendere, con un criterio: deve costare meno usarlo che rifarselo. Il lavoro in locale resta gratuito e completo; si paga il servizio (sync, condivisione, avvisi, monitoring).

## Decisioni prese

| Tema | Decisione |
|---|---|
| Cloud | AWS serverless, regione eu-west-1 (Irlanda): Cognito, API Gateway HTTP API, Lambda in Rust (`cargo-lambda`), DynamoDB, S3, EventBridge Scheduler, SES/SNS. Cloudflare solo per DNS, CDN, download degli installer su R2, Turnstile. |
| Crittografia | Zero-knowledge: chiavi generate e tenute sul client. Cognito identifica l'utente, non cifra nulla. Solo primitive RustCrypto, niente crittografia fatta in casa. |
| Interfaccia | Tauri 2 + Vue anche su mobile. Niente Dioxus, Slint o Makepad. |
| Agent sui server | Solo chiamate HTTP in uscita, quando uno stato cambia, più un heartbeat ogni N ore. Niente MQTT, niente tempo reale: il tempo reale si fa dal client via SSH. |
| Audit esterno | Nessun budget per ora. Si esce col piano Team anche senza, compensando con codice aperto, strumenti automatici e comunicazione onesta. L'audit si fa quando i ricavi lo permettono. |
| Repository pubblico | GitHub (CI con GitHub Actions, CodeQL, Dependabot). Lo sviluppo privato resta su GitLab finché non si pubblica. |
| Licenza | **GPL-3.0-only** per client desktop/mobile, crate `vault` e agent; backend cloud chiuso, con il protocollo documentato. |

## Prezzi (ipotesi)

| Piano | Prezzo | Contenuto |
|---|---|---|
| Free | 0 | Tutto in locale, senza limiti. Sync tramite una cartella (Dropbox, Syncthing, OneDrive). |
| Pro | 3,99 €/mese, 39 €/anno | Sync e backup cloud con versioni, app mobile, push, 20 controlli esterni, 5 host con agent. |
| Team | 5,99 €/utente/mese annuale, 6,99 € mensile | Collezioni per cliente, ruoli, audit log, quote maggiori. |
| Host extra | 0,50–1 €/host/mese | Oltre la quota inclusa. |
| Founder | Prezzo bloccato per i primi N clienti | Al posto delle offerte lifetime. |

Con prezzi così bassi la commissione del rivenditore (Paddle, Lemon Squeezy) pesa: si spinge l'abbonamento annuale. Prezzi dei concorrenti e commissioni sono da verificare prima di pubblicare il listino.

## Fase 0: pronto al rilascio

- [x] **Vault v2**: ogni voce cifrata da sola; collezioni con una chiave propria (l'unità di condivisione, per esempio un cliente); portachiavi dell'utente con coppia di chiavi X25519/Ed25519. Versione del formato nell'header e migrazione testata dal formato v1. Va fatto prima del rilascio: dopo bisognerebbe migrare i vault degli altri.
- [x] **Tunnel SSH e jump host**: servono anche a Kubernetes e al gestore database.
- [x] **Kubeconfig nel vault**: contesti salvati sotto il cliente; "apri terminale" con `KUBECONFIG` su un file temporaneo `0600` cancellato alla chiusura. Il server di accesso (jump o tunnel) è solo un campo: il tunnel automatico verso l'API resta da fare.
- [ ] **CI su Windows, macOS e Linux**: build, test, `cargo-deny` (anche advisory), `pnpm audit`, CodeQL, gitleaks. Firma del codice e aggiornamento automatico firmato (i certificati li procura l'utente).
- [ ] **Hardening**: nessun segreto nel contesto mandato agli LLM (`crates/llm/src/redact.rs`), CSP e permessi Tauri, segreti nella webview, fuzzing del parser del vault (fatto: `crates/vault/fuzz/`, job CI), limiti massimi ai parametri Argon2id letti dall'header, azzeramento dei valori delle voci in memoria (oggi `String` normali).
- [ ] **Documenti pubblici**: whitepaper e threat model (fatto: `docs/SECURITY-WHITEPAPER.md`), `SECURITY.md`, `security.txt`. La comunicazione dice "open source, non ancora sottoposto ad audit esterno".
- [x] **Licenza** GPL-3.0-only applicata (`LICENSE`, campo `license` in `Cargo.toml`).
- [x] Nome del prodotto: OpsKey (prima termAdv). Domini `opskey.dev` e forse `opskey.net`. Marchio da verificare.

## Fase 1: account, sync e backup (piano Pro)

Progetto tecnico: [`docs/CLOUD-DESIGN.md`](docs/CLOUD-DESIGN.md) (protocollo, chiavi, API, costi, piano a passi).

- [ ] Registrazione e login con Cognito.
- [ ] Sync cifrato voce per voce, con risoluzione dei conflitti per voce.
- [ ] Backup su S3 con versioni e Object Lock.
- [ ] Pagamenti, gestione dell'abbonamento, termini d'uso, privacy.
- [ ] Analisi di sicurezza dei server deterministica: regole locali, pacchetto CVE firmato (OSV, KEV, EPSS) aggiornato ogni giorno, registro dei riscontri con verifica automatica, AI vincolata da una skill versionata. Progetto: [`docs/SECURITY-ANALYSIS-DESIGN.md`](docs/SECURITY-ANALYSIS-DESIGN.md).

## Fase 2: team e clienti (piano Team)

- [ ] Organizzazioni e membri; la chiave della collezione è cifrata per ogni membro con la sua chiave pubblica.
- [ ] Ruoli per collezione (lettura, modifica, amministrazione). Esempio: il team dedicato a un cliente vede e gestisce solo quella collezione.
- [ ] Revoca con rotazione della chiave della collezione.
- [ ] Chiave di recupero dell'organizzazione (opzionale).
- [ ] Audit log degli accessi.
- [ ] Accordo sul trattamento dei dati (DPA) per i clienti.

## Fase 3: monitoring e mobile

- [ ] Controlli e scansioni programmati in locale; chi richiede credenziali resta sempre sul client.
- [ ] Controlli esterni dal cloud, senza credenziali: HTTP, scadenza TLS, DNS, porte, dominio. Lambda non fa ping ICMP.
- [ ] Avvisi: email, push, webhook (Slack, Teams, Telegram).
- [ ] Agent in Rust: registrazione con codice monouso, un token per agent revocabile, `POST` solo al cambio di stato, heartbeat ogni N ore. Una Lambda programmata segnala gli agent muti. La configurazione nuova arriva nella risposta all'heartbeat: nessuna porta in ingresso. Per default legge e basta.
- [ ] App mobile Tauri: vault in sola lettura, sblocco biometrico, push, approvazioni. Su mobile niente terminale locale (`portable-pty` non funziona lì); SSH sì. Per iOS serve un Mac.
- [ ] Kubernetes: esploratore di risorse con il crate `kube` (pod, deployment, log, exec, port-forward); eventi del cluster come avvisi.

## Fase 4: piattaforma

- [ ] Plugin in sandbox WASM (Extism o wasmtime) con permessi espliciti; mai JavaScript arbitrario nella webview che vede il vault. Registro dei plugin firmato, marketplace con commissione del 15–20 %.
- [ ] Gestore database (Postgres, MySQL, SQLite, Mongo, Redis) come primo plugin ufficiale, con credenziali dal vault e tunnel SSH.

## Idee da valutare

- Report mensile in PDF per cliente (uptime, scansioni, certificati in scadenza), da girare al cliente.
- Rotazione automatica delle credenziali e delle chiavi SSH sui server.
- SSH CA con certificati a breve durata per i team.
- Registrazione delle sessioni come prova per NIS2.
- Runbook e snippet condivisi con variabili dal vault.
- Scadenzario: certificati, domini, licenze, password vecchie o compromesse.
- CLI per iniettare segreti in script e CI (`opskey run -- …`).
- Crediti AI ospitati per chi non vuole gestire chiavi proprie.
- White-label per MSP.
- Server self-hosted con licenza enterprise.
