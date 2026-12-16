# termAdv

Terminale con vault cifrato locale: credenziali, chiavi SSH, server, documenti md e file, organizzati per gruppo → cliente → progetto. Apre terminali locali (PowerShell, cmd, Git Bash, WSL) e sessioni SSH/SFTP con le credenziali del vault.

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
- `apps/desktop/src-tauri`: comandi IPC, SSH/SFTP (`ssh.rs`, russh) con jump host a catena, tunnel locali `-L` (`tunnel.rs`), terminali locali (`term.rs`, portable-pty).
- `apps/desktop/src`: interfaccia. `lib/generate.ts` (generatore), `lib/search.ts` (albero e ricerca) hanno test.

## Sicurezza

- Vault in `%APPDATA%/it.naccio.termadv/vault/`. `vault.json` contiene i parametri Argon2id e la chiave dati cifrata con la password principale; i dati e ogni file stanno in blocchi XChaCha20-Poly1305 separati.
- Cambiare password ricifra solo la chiave dati.
- All'avvio l'app è bloccata. Si blocca anche con Ctrl+L e dopo N minuti di inattività (Impostazioni).
- I segreti restano nel backend: elenco e ricerca non li contengono. Le credenziali arrivano al frontend solo quando apri la voce.
- Gli appunti si svuotano dopo N secondi se contengono ancora il segreto copiato.
- SSH: alla prima connessione viene salvata l'impronta dell'host (TOFU). Se poi cambia, la connessione viene rifiutata. Con i jump host la verifica vale per ogni salto.
- I tunnel locali ascoltano solo su 127.0.0.1 e si chiudono al blocco del vault e all'uscita; il frontend li avvia con l'id della voce, senza ricevere credenziali.
- La password principale non si può recuperare.

## Non ancora fatto

- Passkey/Windows Hello per lo sblocco: oggi si sblocca solo con la password principale.
- OpenBao come backend: il formato è proprio. Il crate `vault` è il punto in cui sostituirlo.
- Inoltro dell'agent SSH e tunnel remoti (`-R`) o dinamici (`-D`).
