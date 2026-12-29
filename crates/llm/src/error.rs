//! Errori tipizzati. I messaggi non contengono mai prompt, output del modello,
//! body HTTP né segreti: possono essere mostrati e registrati senza rischi.

use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LlmError {
    #[error("assistente AI non configurato")]
    Disabled,
    /// Provider cloud senza attivazione esplicita dell'utente.
    #[error("attiva esplicitamente il provider cloud nelle Impostazioni")]
    ConsentRequired,
    #[error("chiave API non impostata")]
    SecretUnavailable,
    #[error("configurazione non valida: {reason}")]
    InvalidConfig { reason: &'static str },
    #[error("richiesta non valida: {reason}")]
    InvalidRequest { reason: &'static str },
    #[error("nessuna risposta entro {} s", .after.as_secs())]
    Timeout { after: Duration },
    /// Nessun server in ascolto o connessione rifiutata.
    #[error("provider non raggiungibile")]
    Unreachable,
    #[error("errore di trasporto HTTP")]
    Transport,
    #[error("autenticazione rifiutata dal provider (HTTP {status})")]
    Unauthorized { status: u16 },
    #[error("modello o endpoint non trovato (HTTP 404)")]
    NotFound,
    #[error("limite di richieste raggiunto (HTTP 429)")]
    RateLimited,
    #[error("errore del provider (HTTP {status})")]
    Http { status: u16 },
    /// Il provider rifiuta una richiesta che contiene il livello di precisione.
    #[error("il provider ha rifiutato la richiesta (HTTP {status}): il modello potrebbe non accettare la precisione scelta. Cambiala nelle Impostazioni o lascia «Predefinita»")]
    EffortRejected { status: u16 },
    #[error("risposta oltre il limite di {limit} byte")]
    ResponseTooLarge { limit: usize },
    #[error("risposta del provider non valida: {reason}")]
    InvalidResponse { reason: &'static str },
    /// La CLI `claude` non è installata o non è avviabile.
    #[error("CLI `claude` non trovata (serve claude.exe nel PATH o in ~/.local/bin)")]
    CliNotFound,
    #[error("CLI `claude` senza login: eseguila una volta in un terminale per accedere")]
    CliNotLoggedIn,
    #[error("la CLI `claude` ha restituito un errore")]
    CliFailed,
}

impl LlmError {
    pub(crate) fn from_reqwest(err: &reqwest::Error) -> Self {
        if err.is_connect() || err.is_timeout() { Self::Unreachable } else { Self::Transport }
    }

    pub(crate) fn from_status(status: u16) -> Self {
        match status {
            401 | 403 => Self::Unauthorized { status },
            404 => Self::NotFound,
            429 => Self::RateLimited,
            _ => Self::Http { status },
        }
    }
}
