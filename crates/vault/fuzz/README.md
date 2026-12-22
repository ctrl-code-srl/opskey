# Fuzzing del parser del vault

Un target per superficie letta dal disco (`src/fuzzing.rs`): `header` (vault.json v1/v2),
`sealed_block` (blocchi cifrati), `grant` (concessioni HPKE + firma), `keyring_bytes`
(portachiavi in chiaro), `records` (JSON di collezioni, envelope, corpi, dati v1), `remote` (buste e lapidi
ricevute dal sync, anche con contenuto arbitrario cifrato con la chiave giusta, e
portachiavi sigillato con una chiave casuale), `manifest` (manifest ricevuti dal server e file
dello stato locale del sync), `sync_state` (corpo dello stato locale del sync, nel crate
`opskey-sync`), `secpack` (manifest, gzip e file di rilascio del pacchetto dati di sicurezza, nel
crate `opskey-secscan`).
Nessun target deriva chiavi con Argon2id: i parametri dell'header sono solo validati.

```
cargo install cargo-fuzz        # richiede nightly; su Windows usare WSL
cd crates/vault
cargo +nightly fuzz run header -- -max_total_time=60
```

Senza nightly gli stessi punti d'ingresso sono coperti dai test deterministici
di `cargo test -p opskey-vault` (`corrupted_*`, `malformed_*`).
