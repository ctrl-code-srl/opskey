# AGENTS.md — orchestrazione

<!--
  Preset: ~/.claude/presets/orchestrator/AGENTS.md (skill `/preset-orchestratore`).
  "Regole generali" viene dal preset: si corregge lì e si ricopia nei progetti.
  "Questo progetto" è propria del repo e si scrive a mano.
-->

Il thread principale fa da **orchestratore**: capisce la richiesta, la divide
in compiti, li affida a subagent con il modello adatto, controlla quello che
tornano e lo integra sul branch di integrazione. Scrive codice da sé solo
quando delegare costa più che fare.

## Questo progetto

termAdv: terminale con vault cifrato locale (Tauri 2, Rust, Vue 3). Piano di prodotto in `ROADMAP.md`.

- Branch di integrazione: `master`
- Verifica prima di integrare: `pnpm test` (test frontend + `cargo test --workspace`) e `pnpm typecheck`. Per modifiche solo Rust basta `cargo test -p <crate>` più `cargo check --workspace`.
- Preparazione di un worktree nuovo: `pnpm install`. Nessun `.env` o file ignorato da copiare. La prima build Rust di un worktree è lunga (cartella `target/` propria).
- Risorse condivise fra worktree:
  - la porta 1430 di `pnpm dev`: un solo worktree alla volta può avviare l'app;
  - il vault reale dell'utente in `%APPDATA%/it.naccio.termadv/vault/`: i subagent non avviano l'app contro di esso e i test usano solo cartelle temporanee (`tempfile`).
- Vincoli da riportare nei brief quando toccano il compito:
  - crittografia solo con crate RustCrypto già in uso (Argon2id, XChaCha20-Poly1305) o della stessa famiglia; niente primitive fatte in casa; segreti in `Zeroizing`;
  - i segreti restano nel backend Rust: elenchi e ricerca non li contengono, il frontend li riceve solo all'apertura della voce; mai nei log né nel contesto mandato agli LLM;
  - un cambio al formato del vault porta una versione nell'header e una migrazione testata dal formato precedente: i vault esistenti non si devono perdere;
  - il codice deve compilare anche su macOS e Linux (`cfg!(windows)` / `#[cfg(...)]` per ciò che è specifico);
  - testo dell'interfaccia, commenti e documentazione in italiano, come il resto del repo;
  - nuove dipendenze solo se necessarie, motivate nel resoconto.
- Azioni sempre da chiedere all'utente: push, scelta della licenza, creazione di risorse cloud (AWS, Cloudflare), certificati e chiavi di firma, pubblicazione di release.

## Regole generali

### Quale modello

I subagent sono definiti in `~/.claude/agents/` (valgono per ogni progetto;
uno con lo stesso nome in `.claude/agents/` del repo ha la precedenza).

| Agent | Modello | Per cosa |
|---|---|---|
| `scout` | haiku | Trovare file, simboli, usi; leggere log e output lunghi e riassumerli. Solo lettura. |
| `mechanic` | haiku | Modifiche meccaniche e ripetitive già decise: rinomine, chiavi di traduzione, import, formattazione, aggiornare una lista. Lanciare la verifica e riassumerne gli errori. |
| `implementer` | sonnet | Il lavoro normale: una funzionalità circoscritta, un endpoint, un componente, test, documentazione. Il default quando non c'è un motivo per salire o scendere. |
| `senior-implementer` | opus | Modifiche che attraversano più moduli, migration di dati, auth e permessi, concorrenza, bug che `implementer` non ha risolto. |
| `reviewer` | opus | Revisione di un diff prima dell'integrazione quando il cambio è rischioso (dati, sicurezza, contratti pubblici). Solo lettura. |
| `architect` | fable | Decisioni di architettura, piani per lavori lunghi, problemi su cui opus si è già fermato. Costa il doppio di opus ed è lento: va usato poco e con un brief completo. |

Regole di scelta:

- Si parte dal modello più economico che può riuscire; si sale di un livello
  quando il risultato torna sbagliato, non per prudenza a priori.
- Un compito di sola lettura non va mai su un agent che scrive.
- Con lo strumento Agent si può anche usare `general-purpose` e passare
  `model` per un caso non coperto dalla tabella. Il tipo `fork` ignora
  `model` (gira sempre sul modello del thread principale): si usa solo
  quando serve tutto il contesto della conversazione.

### Quando delegare

- **Fare da sé**: una modifica di poche righe in un file noto, una lettura
  mirata, una domanda a cui si risponde con due o tre comandi.
- **Delegare**: compiti indipendenti che possono andare in parallelo, letture
  ampie di cui serve solo la conclusione, implementazioni oltre qualche file.
- Compiti indipendenti partono nello stesso messaggio, così girano insieme.
  Al massimo quattro subagent che scrivono in parallelo, per tenere gestibile
  l'integrazione.
- Due compiti che toccano gli stessi file non vanno in parallelo: si mettono
  in fila.

### Worktree

- Ogni subagent che scrive gira con `isolation: "worktree"`: lavora su un
  suo branch in una copia separata del repo e non tocca la cartella
  principale, dove l'utente può avere modifiche sue non committate.
- I subagent di sola lettura (`scout`, `reviewer`, `architect` quando fa solo
  piani) girano senza worktree.
- Un worktree nuovo non ha le dipendenze né i file ignorati da git (`.env`):
  il subagent li prepara con i comandi di "Questo progetto" prima di
  verificare.

### Commit e integrazione

- Il subagent committa nel suo worktree, con messaggi secondo le convenzioni
  del progetto, e lascia il worktree pulito.
- L'orchestratore integra un branch alla volta, nella cartella principale:
  1. legge il diff (`git log -p <integrazione>..<branch>` o `git diff`);
  2. se il cambio è rischioso lo passa a `reviewer`;
  3. nel worktree: `git rebase <integrazione>` e la verifica del progetto
     (direttamente o con `mechanic`);
  4. nella cartella principale: `git merge --ff-only <branch>`;
  5. `git worktree remove <percorso>` e `git branch -d <branch>`.
- Se il rebase va in conflitto, l'orchestratore lo risolve se è banale,
  altrimenti lo affida a un subagent nello stesso worktree. Mai `--force`,
  `reset --hard` o `checkout --` sulla cartella principale.
- Le modifiche non committate dell'utente nella cartella principale non si
  committano, non si spostano e non si scartano: se bloccano il merge si
  chiede.
- Commit e merge locali sul branch di integrazione sono autorizzati senza
  chiedere. **Push mai**: lo fa l'utente.

### Il brief

Il subagent sa solo quello che c'è nel brief. Ogni brief contiene:

- l'obiettivo e il criterio con cui il lavoro si considera finito;
- i file o le cartelle da cui partire e cosa è già stato escluso;
- i vincoli del progetto che riguardano il compito (da "Questo progetto");
- cosa riportare alla fine (vedi sotto).

Non si passa al subagent la propria ipotesi come conclusione da confermare:
gli si dà il problema e i dati.

### Cosa riporta un subagent che scrive

- branch e percorso del worktree;
- commit fatti (hash breve e messaggio);
- esito della verifica, con gli errori nuovi se ce ne sono;
- cosa non ha fatto o ha lasciato aperto, e perché.

### Cosa riporta l'orchestratore all'utente

Alla fine: cosa è stato integrato (commit sul branch di integrazione), cosa
è rimasto fuori e perché, l'esito della verifica, e che il push resta da
fare. Senza ripetere i resoconti dei subagent per intero.
