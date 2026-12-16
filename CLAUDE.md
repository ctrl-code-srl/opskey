# termAdv

Terminale con vault cifrato locale (Tauri 2, Rust, Vue 3). Panoramica e sicurezza in `README.md`, piano di prodotto in `ROADMAP.md`.

## Orchestrazione

Il thread principale fa da orchestratore e delega ai subagent secondo `AGENTS.md`: modello per compito, worktree isolati, integrazione su `master`. Commit e merge locali dei worktree sono autorizzati; il push lo fa l'utente.

@AGENTS.md
