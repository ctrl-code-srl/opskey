# OpsKey

Terminale con vault cifrato locale: credenziali, codici 2FA, chiavi SSH, server, kubeconfig, documenti md e file, organizzati per gruppo → cliente → progetto. Apre terminali locali (PowerShell, cmd, Git Bash, WSL) e sessioni SSH/SFTP con le credenziali del vault.

Stack ripreso da ai2Brain: Tauri 2, Rust, Vue 3, Tailwind 4, reka-ui, stesso `theme.css`.

## Avvio

```
pnpm install
pnpm dev        # finestra di sviluppo
pnpm test       # test frontend + cargo test
pnpm build      # installer NSIS
```

## Struttura

- `crates/vault`: formato e crittografia del vault, con test.
- `apps/desktop/src-tauri`: comandi IPC, SSH/SFTP (`ssh.rs`, russh) con jump host a catena, tunnel locali `-L` (`tunnel.rs`), terminali locali (`term.rs`, portable-pty), kubeconfig temporanei per i terminali kubectl (`kube.rs`), codici 2FA e lettura dei QR (`totp.rs`).
- `apps/desktop/src`: interfaccia. `lib/generate.ts` (generatore), `lib/search.ts` (albero e ricerca) hanno test.

## Sicurezza

- Vault in `%APPDATA%/dev.opskey.app/vault/`, formato v2 descritto in [`crates/vault/FORMAT.md`](crates/vault/FORMAT.md). `vault.json` contiene i parametri Argon2id e le chiavi private dell'utente (X25519, Ed25519) cifrate con la password principale; ogni nodo, voce e file sta in un blocco XChaCha20-Poly1305 separato, cifrato con la chiave della sua collezione.
- Le installazioni precedenti alla rinomina (termAdv) tenevano i dati in `%APPDATA%/it.naccio.termadv/`: al primo avvio OpsKey li sposta da sé nella cartella nuova, se lì non c'è già un vault (altrimenti usa quello nuovo e lascia intatto il vecchio). Le preferenze dell'interfaccia (dimensione del font del terminale, vista dell'elenco) ripartono dai valori predefiniti.
- Cambiare password risigilla solo le chiavi private in `vault.json`.
- Un vault del formato precedente (v1) si migra al primo sblocco; i file v1 restano in `v1-backup/`, apribili con la password di allora. Il cambio password li cancella (sovrascritti con zeri e rimossi; su SSD non è una garanzia), oppure li toglie `Vault::delete_v1_backup`.
- All'avvio l'app è bloccata. Si blocca anche con Ctrl+L e dopo N minuti di inattività (Impostazioni).
- I segreti restano nel backend: elenco e ricerca non li contengono, né il testo dei documenti (la ricerca nel testo la fa il backend e restituisce solo gli id). Le credenziali arrivano al frontend solo quando apri la voce.
- Gli appunti si svuotano dopo N secondi se contengono ancora il segreto copiato.
- SSH: alla prima connessione viene salvata l'impronta dell'host (TOFU). Se poi cambia, la connessione viene rifiutata. Con i jump host la verifica vale per ogni salto.
- I tunnel locali ascoltano solo su 127.0.0.1 e si chiudono all'uscita (restano aperti, come i terminali, quando il vault si blocca); il frontend li avvia con l'id della voce, senza ricevere credenziali.
- Codici 2FA (TOTP): la chiave resta nel backend e non si può rileggere dall'interfaccia, che riceve solo il codice corrente. Tenere password e codice nello stesso vault riduce la protezione del secondo fattore.
- Kubeconfig: "Apri terminale kubectl" apre una shell locale con `KUBECONFIG` su un file scritto dal backend (nome casuale, prefisso `kubeconfig-` in una cartella `opskey-kube`): `0600` in una cartella `0700` su Unix (su Linux in `XDG_RUNTIME_DIR` se c'è), su Windows nella cartella temporanea del profilo utente, senza ACL aggiuntive. Il file si cancella alla chiusura della scheda, al blocco del vault e all'uscita; all'avvio si tolgono quelli rimasti.
- Descrizione completa delle garanzie, del threat model e dei limiti noti: [`docs/SECURITY-WHITEPAPER.md`](docs/SECURITY-WHITEPAPER.md).
- L'assistente AI di norma non ha strumenti: propone comandi e li esegui tu. Con la CLI `claude` si può attivare l'**accesso completo** nella sola chat (Impostazioni > Assistente AI): vedi sotto.
- La password principale non si può recuperare.

### Accesso completo dell'assistente

Spento di norma. Si attiva con una conferma, si spegne con un clic e vale solo per il computer su cui lo attivi: non è nel vault. Claude usa skill, sotto-agenti, comandi, file, web e i tuoi server MCP, senza chiedere ogni volta. Rischi che accetti attivandolo:

- i comandi girano con i tuoi permessi e le azioni fatte non si annullano;
- istruzioni nascoste in file, pagine web o output del terminale possono ingannare l'agente;
- i server MCP agiscono sugli account collegati;
- vault e kubeconfig temporanei sono vietati agli strumenti di file, ma uno script può aggirare il divieto. Il vault su disco resta cifrato.

Le regole `deny` della tua configurazione di Claude restano valide. La risposta si ferma con «Interrompi», al blocco del vault (anche automatico) e all'uscita. L'agente lavora nella cartella del terminale locale attivo (PowerShell, cmd e Git Bash su Windows, ogni shell su Linux e macOS), altrimenti in una cartella neutra: l'avviso nella chat mostra quale. Un programma che l'agente lascia in background resta attivo anche a risposta finita.

## Non ancora fatto

- Passkey/Windows Hello per lo sblocco: oggi si sblocca solo con la password principale.
- OpenBao come backend: il formato è proprio. Il crate `vault` è il punto in cui sostituirlo.
- Inoltro dell'agent SSH e tunnel remoti (`-R`) o dinamici (`-D`).

## Licenza

GPL-3.0-only: vedi [`LICENSE`](LICENSE). Il backend cloud (sync, team, monitoring) non è incluso in questo repository.
