//! Pacchetto dati di sicurezza ("secpack"): verifica del manifest firmato, degli hash dei file
//! e dell'anti-rollback. Formato in `docs/SECPACK-FORMAT.md`.
//!
//! Tutto ciò che arriva qui è non fidato finché la firma non è verificata: la firma si controlla
//! sui byte grezzi *prima* di interpretare il JSON, e ogni lettura ha un limite di dimensione.

use std::fmt;
use std::io::Read;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Separazione di dominio: la firma copre `SIGN_LABEL || byte del manifest`, così una firma
/// fatta con la stessa chiave per un altro scopo non vale come manifest.
pub const SIGN_LABEL: &[u8] = b"opskey/secpack/manifest/v1\0";
/// Versione del formato del manifest e dei file che questo codice capisce.
pub const FORMAT: u32 = 1;
/// Versione del motore di corrispondenza: un manifest con `min_engine` maggiore va rifiutato.
pub const ENGINE: u32 = 1;
/// Oltre questa età (dalla generazione) i dati sono validi ma vanno segnalati come vecchi.
pub const STALE_AFTER_SECS: u64 = 7 * 24 * 3600;
/// Tolleranza su `generated_at` nel futuro (orologi un po' avanti o indietro).
pub const FUTURE_SKEW_SECS: u64 = 24 * 3600;
pub const MAX_MANIFEST: usize = 1 << 20;
pub const MAX_FILES: usize = 4096;
/// Limite del file compresso e del JSON decompresso: ferma le bombe gzip.
pub const MAX_FILE: usize = 32 << 20;
pub const MAX_INFLATED: usize = 128 << 20;

/// Chiavi pubbliche Ed25519 fidate in produzione: quella in uso e la successiva, per ruotare
/// senza un rilascio d'emergenza.
///
/// Segnaposto: la chiave di produzione non esiste ancora (va creata dall'utente, vedi
/// `AGENTS.md`). Con l'elenco vuoto ogni pacchetto è rifiutato: meglio nessun dato che dati
/// non autenticati. I test usano una chiave propria passata a [`verify_manifest`].
pub const TRUSTED_KEYS: &[[u8; 32]] = &[];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackError {
    /// Manifest, file o dati decompressi oltre i limiti.
    TooLarge,
    /// Firma assente, malformata, sbagliata o di una chiave non fidata.
    Signature,
    /// JSON non valido o campi fuori dalle regole del formato.
    Malformed(String),
    /// Formato o motore più nuovi di questo client: serve aggiornare l'app.
    Unsupported { format: u32, min_engine: u32 },
    /// `seq` minore di quello già accettato: possibile replay di un pacchetto vecchio.
    Rollback { have: u64, got: u64 },
    /// Oltre `expires_at`: i dati non si usano più.
    Expired,
    /// `generated_at` oltre un giorno nel futuro: orologio del dispositivo sbagliato o
    /// pacchetto difettoso; in entrambi i casi scadenza ed età non si possono giudicare.
    FromFuture,
    MissingFile(String),
    /// Dimensione o SHA-256 diversi da quelli del manifest.
    Hash(String),
    /// Il file non è del rilascio del server analizzato.
    WrongRelease { expected: String, got: String },
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "dati di sicurezza troppo grandi"),
            Self::Signature => write!(f, "firma dei dati di sicurezza non valida"),
            Self::Malformed(m) => write!(f, "dati di sicurezza malformati: {m}"),
            Self::Unsupported { format, min_engine } => {
                write!(f, "dati di sicurezza per una versione più nuova dell'app (formato {format}, motore {min_engine})")
            }
            Self::Rollback { have, got } => write!(f, "dati di sicurezza più vecchi di quelli già in uso ({got} < {have})"),
            Self::Expired => write!(f, "dati di sicurezza scaduti"),
            Self::FromFuture => write!(f, "dati di sicurezza datati nel futuro: controlla l'orologio del dispositivo"),
            Self::MissingFile(n) => write!(f, "file {n} assente dal manifest"),
            Self::Hash(n) => write!(f, "file {n} alterato o incompleto"),
            Self::WrongRelease { expected, got } => write!(f, "dati CVE di {got}, il server è {expected}"),
        }
    }
}

impl std::error::Error for PackError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    /// Numero di sequenza, cresce a ogni pubblicazione.
    pub seq: u64,
    /// Secondi Unix.
    pub generated_at: u64,
    /// Secondi Unix; dopo questa data il pacchetto è rifiutato.
    pub expires_at: u64,
    pub min_engine: u32,
    pub files: Vec<FileEntry>,
    #[serde(default)]
    pub sources: Vec<Source>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Nome logico, es. `cve/debian-12`.
    pub name: String,
    /// SHA-256 in esadecimale minuscolo dei byte compressi; è anche il nome sul CDN.
    pub sha256: String,
    pub size: u64,
}

/// Attribuzione di una fonte, da mostrare in "Informazioni" e nei report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Source {
    pub name: String,
    pub license: String,
    pub url: String,
    pub fetched_at: String,
}

/// Verifica `manifest.json` e `manifest.sig` (64 byte grezzi).
///
/// `last_seq` è il `seq` dell'ultimo manifest accettato, che il chiamante conserva (0 se
/// nessuno) e aggiorna solo dopo un `Ok`; `now` sono i secondi Unix correnti.
pub fn verify_manifest(bytes: &[u8], sig: &[u8], trusted: &[[u8; 32]], last_seq: u64, now: u64) -> Result<Manifest, PackError> {
    if bytes.len() > MAX_MANIFEST {
        return Err(PackError::TooLarge);
    }
    let sig = Signature::from_bytes(sig.try_into().map_err(|_| PackError::Signature)?);
    let msg = [SIGN_LABEL, bytes].concat();
    // `verify_strict`: rifiuta firme malleabili e chiavi di ordine piccolo, come il vault.
    let signed = trusted.iter().any(|k| VerifyingKey::from_bytes(k).is_ok_and(|vk| vk.verify_strict(&msg, &sig).is_ok()));
    if !signed {
        return Err(PackError::Signature);
    }
    let m = parse_manifest(bytes)?;
    if m.seq < last_seq {
        return Err(PackError::Rollback { have: last_seq, got: m.seq });
    }
    if now > m.expires_at {
        return Err(PackError::Expired);
    }
    // Rifiuto e non avviso: il compilatore scrive l'ora della firma, quindi uno scarto oltre la
    // tolleranza vuol dire orologio sbagliato (scadenza e anti-replay inaffidabili) o pacchetto
    // difettoso; l'errore dice all'utente cosa controllare.
    if m.generated_at > now.saturating_add(FUTURE_SKEW_SECS) {
        return Err(PackError::FromFuture);
    }
    Ok(m)
}

/// Interpreta e valida un manifest già autenticato. Pubblica per il fuzzing e per il compilatore.
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest, PackError> {
    let m: Manifest = serde_json::from_slice(bytes).map_err(|e| PackError::Malformed(e.to_string()))?;
    if m.format != FORMAT || m.min_engine > ENGINE {
        return Err(PackError::Unsupported { format: m.format, min_engine: m.min_engine });
    }
    if m.expires_at <= m.generated_at {
        return Err(PackError::Malformed("expires_at non successivo a generated_at".into()));
    }
    if m.files.len() > MAX_FILES {
        return Err(PackError::TooLarge);
    }
    let mut names: Vec<&str> = Vec::with_capacity(m.files.len());
    for f in &m.files {
        if !valid_name(&f.name) || f.sha256.len() != 64 || !f.sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(PackError::Malformed(format!("voce di file non valida: {:?}", f.name)));
        }
        if f.size > MAX_FILE as u64 {
            return Err(PackError::TooLarge);
        }
        names.push(&f.name);
    }
    names.sort_unstable();
    if names.windows(2).any(|w| w[0] == w[1]) {
        return Err(PackError::Malformed("nome di file ripetuto".into()));
    }
    Ok(m)
}

/// Nomi relativi semplici (`cve/debian-12`): niente percorsi assoluti, `..` o maiuscole, così
/// il chiamante può usarli come percorso in cache senza sorprese.
fn valid_name(n: &str) -> bool {
    n.len() <= 128
        && n.split('/').all(|seg| {
            seg.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && seg.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
                && !seg.contains("..")
        })
}

impl Manifest {
    pub fn file(&self, name: &str) -> Option<&FileEntry> {
        self.files.iter().find(|f| f.name == name)
    }

    /// Dati da segnalare come vecchi ("database CVE fermo al …").
    pub fn is_stale(&self, now: u64) -> bool {
        now.saturating_sub(self.generated_at) > STALE_AFTER_SECS
    }

    /// Controlla dimensione e SHA-256 dei byte (compressi) del file `name`.
    pub fn verify_file(&self, name: &str, bytes: &[u8]) -> Result<(), PackError> {
        let entry = self.file(name).ok_or_else(|| PackError::MissingFile(name.into()))?;
        if bytes.len() as u64 != entry.size || hex(&Sha256::digest(bytes)) != entry.sha256 {
            return Err(PackError::Hash(name.into()));
        }
        Ok(())
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Decomprime un file gzip senza superare [`MAX_INFLATED`].
pub fn inflate(bytes: &[u8]) -> Result<Vec<u8>, PackError> {
    if bytes.len() > MAX_FILE {
        return Err(PackError::TooLarge);
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .take(MAX_INFLATED as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| PackError::Malformed(format!("gzip: {e}")))?;
    if out.len() > MAX_INFLATED {
        return Err(PackError::TooLarge);
    }
    Ok(out)
}
