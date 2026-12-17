//! Connessione SSH (russh) con credenziali prese dal vault e generazione chiavi.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client;
use russh::keys::ssh_key::{LineEnding, private::{KeypairData, RsaKeypair}};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use opskey_vault::{Server, ServerOs, SshKey};

pub struct Handler {
    /// Impronta attesa (vuota = primo collegamento, si accetta e si registra).
    expected: String,
    seen: Arc<Mutex<String>>,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let data = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.key_data().clone(),
            PublicKeyOrCertificate::Certificate(c) => c.public_key().clone(),
        };
        let fp = data.fingerprint(HashAlg::Sha256).to_string();
        let ok = self.expected.is_empty() || self.expected == fp;
        *self.seen.lock().unwrap() = fp;
        Ok(ok)
    }
}

pub type Handle = client::Handle<Handler>;

/// Esito del collegamento: la sessione e l'impronta host vista
/// (da salvare nella voce se era il primo collegamento).
pub struct Connected {
    pub handle: Handle,
    pub host_key: String,
}

/// Sessione verso il server finale con i jump host attraversati: questi
/// restano aperti finché vive la sessione (si chiudono dopo, nell'ordine dei campi).
pub struct Conn {
    pub handle: Handle,
    pub _jumps: Vec<Handle>,
}

impl std::ops::Deref for Conn {
    type Target = Handle;
    fn deref(&self) -> &Handle {
        &self.handle
    }
}

/// Ordine di collegamento dal primo jump host fino a `target` compreso.
/// `jump_of(id)` restituisce il jump host della voce `id` (o un errore se la voce non va bene).
pub fn jump_chain(target: &str, jump_of: impl Fn(&str) -> Result<Option<String>, String>) -> Result<Vec<String>, String> {
    let mut chain = vec![target.to_string()];
    while let Some(next) = jump_of(chain.last().unwrap())? {
        if chain.contains(&next) {
            return Err("i jump host formano un ciclo: un server non può passare, direttamente o tramite altri, da sé stesso".into());
        }
        chain.push(next);
    }
    chain.reverse();
    Ok(chain)
}

/// Collega `server` direttamente o, con `via`, attraverso un canale `direct-tcpip`
/// aperto sul jump host. L'impronta host si verifica comunque per questo server (TOFU).
pub async fn connect(server: &Server, key: Option<&SshKey>, via: Option<&Handle>) -> Result<Connected, String> {
    if server.host.trim().is_empty() || server.username.trim().is_empty() {
        return Err("host e utente sono obbligatori".into());
    }
    let config = Arc::new(client::Config {
        keepalive_interval: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let seen = Arc::new(Mutex::new(String::new()));
    let handler = Handler { expected: server.host_key.clone(), seen: seen.clone() };
    let port = if server.port == 0 { 22 } else { server.port };
    let host = server.host.trim();
    let fut = async {
        match via {
            None => client::connect(config, (host, port), handler).await.map_err(|e| format!("collegamento fallito: {e}")),
            Some(jump) => {
                let ch = jump
                    .channel_open_direct_tcpip(host, port.into(), "127.0.0.1", 0)
                    .await
                    .map_err(|e| format!("il jump host non riesce a raggiungere {host}:{port}: {e}"))?;
                client::connect_stream(config, ch.into_stream(), handler).await.map_err(|e| format!("collegamento fallito: {e}"))
            }
        }
    };
    let mut handle = match tokio::time::timeout(Duration::from_secs(15), fut).await {
        Err(_) => return Err(format!("timeout collegandosi a {host}:{port}")),
        Ok(Err(e)) => {
            let seen = seen.lock().unwrap().clone();
            if !server.host_key.is_empty() && !seen.is_empty() && seen != server.host_key {
                return Err(format!(
                    "ATTENZIONE: la chiave host è cambiata.\nAttesa: {}\nRicevuta: {seen}\nCollegamento rifiutato. Se il cambio è legittimo, svuota l'impronta host nella voce del server.",
                    server.host_key
                ));
            }
            return Err(e);
        }
        Ok(Ok(h)) => h,
    };
    let user = server.username.trim().to_string();
    let mut authed = false;
    if let Some(k) = key.filter(|k| !k.private_key.trim().is_empty()) {
        let pass = (!k.passphrase.is_empty()).then_some(k.passphrase.as_str());
        let kp = decode_secret_key(&k.private_key, pass).map_err(|e| format!("chiave privata non leggibile: {e}"))?;
        let hash = handle.best_supported_rsa_hash().await.map_err(|e| e.to_string())?.flatten();
        authed = handle
            .authenticate_publickey(user.clone(), PrivateKeyWithHashAlg::new(Arc::new(kp), hash))
            .await
            .map_err(|e| e.to_string())?
            .success();
    }
    if !authed && !server.password.is_empty() {
        authed = handle.authenticate_password(user, server.password.to_string()).await.map_err(|e| e.to_string())?.success();
    }
    if !authed {
        return Err("autenticazione rifiutata dal server".into());
    }
    let host_key = seen.lock().unwrap().clone();
    Ok(Connected { handle, host_key })
}

/// Genera una coppia di chiavi in formato OpenSSH; la privata è cifrata se `passphrase` non è vuota.
pub fn generate_key(algorithm: &str, comment: &str, passphrase: &str) -> Result<SshKey, String> {
    let mut rng = rand::rng();
    let mut key = match algorithm {
        "ed25519" => PrivateKey::random(&mut rng, Algorithm::Ed25519),
        "rsa-4096" => RsaKeypair::random(&mut rng, 4096).and_then(|kp| PrivateKey::new(KeypairData::Rsa(kp), "")),
        "rsa-3072" => RsaKeypair::random(&mut rng, 3072).and_then(|kp| PrivateKey::new(KeypairData::Rsa(kp), "")),
        other => return Err(format!("algoritmo non supportato: {other}")),
    }
    .map_err(|e| e.to_string())?;
    key.set_comment(comment);
    describe(&key, algorithm, passphrase, &mut rng)
}

/// Legge una chiave privata incollata dall'utente e ne ricava pubblica e impronta.
pub fn inspect_key(private_key: &str, passphrase: &str) -> Result<SshKey, String> {
    let pass = (!passphrase.is_empty()).then_some(passphrase);
    let key = decode_secret_key(private_key, pass).map_err(|e| format!("chiave non valida o passphrase errata: {e}"))?;
    Ok(SshKey {
        algorithm: key.algorithm().to_string(),
        public_key: key.public_key().to_openssh().map_err(|e| e.to_string())?,
        private_key: (private_key.trim().to_string() + "\n").into(),
        passphrase: passphrase.into(),
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
    })
}

fn describe(key: &PrivateKey, algorithm: &str, passphrase: &str, rng: &mut rand::rngs::ThreadRng) -> Result<SshKey, String> {
    let public_key = key.public_key().to_openssh().map_err(|e| e.to_string())?;
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    let stored = if passphrase.is_empty() { key.clone() } else { key.encrypt(rng, passphrase).map_err(|e| e.to_string())? };
    Ok(SshKey {
        algorithm: algorithm.to_string(),
        public_key,
        private_key: stored.to_openssh(LineEnding::LF).map_err(|e| e.to_string())?.as_str().into(),
        passphrase: passphrase.into(),
        fingerprint,
    })
}

/// Esegue `cmd` su un canale exec già aperto, passa `stdin` e raccoglie
/// stdout fino a EOF, `cap` byte o la scadenza `limit` (uscita parziale, non errore).
pub async fn exec_capture(ch: &mut russh::Channel<russh::client::Msg>, cmd: &str, stdin: &[u8], cap: usize, limit: std::time::Duration) -> Result<Vec<u8>, String> {
    let deadline = tokio::time::Instant::now() + limit;
    let start = async {
        ch.exec(true, cmd).await?;
        if !stdin.is_empty() {
            ch.data(stdin).await?;
            ch.eof().await?;
        }
        Ok::<_, russh::Error>(())
    };
    tokio::time::timeout_at(deadline, start).await.map_err(|_| "timeout".to_string())?.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    while let Ok(Some(msg)) = tokio::time::timeout_at(deadline, ch.wait()).await {
        match msg {
            russh::ChannelMsg::Data { data } => {
                out.extend_from_slice(&data[..data.len().min(cap - out.len())]);
                if out.len() >= cap {
                    break;
                }
            }
            russh::ChannelMsg::Eof | russh::ChannelMsg::Close => break,
            _ => {}
        }
    }
    let _ = ch.close().await;
    Ok(out)
}

/// Comando del rilevamento OS: prima riga `uname`, poi `/etc/os-release` se c'è.
pub const OS_PROBE: &str = "uname -srm; cat /etc/os-release 2>/dev/null";

/// Interpreta l'uscita di [`OS_PROBE`]. L'uscita viene dal server: non fidata,
/// quindi senza caratteri di controllo e accorciata. `None` se non c'è niente di utile.
pub fn parse_os(out: &str) -> Option<ServerOs> {
    let clean = |v: &str| v.trim().trim_matches(['"', '\'']).chars().filter(|c| !c.is_control()).take(200).collect::<String>().trim().to_string();
    let mut lines = out.lines().map(str::trim).filter(|l| !l.is_empty()).peekable();
    let kernel = lines.next_if(|l| !l.contains('=')).map(clean).unwrap_or_default();
    let mut vars = HashMap::new();
    for l in lines.filter(|l| !l.starts_with('#')) {
        if let Some((k, v)) = l.split_once('=') {
            vars.entry(k.trim()).or_insert_with(|| clean(v));
        }
    }
    let get = |k: &str| vars.get(k).cloned().unwrap_or_default();
    let pretty_name = match get("PRETTY_NAME") {
        p if !p.is_empty() => p,
        _ => clean(&format!("{} {}", get("NAME"), get("VERSION_ID"))),
    };
    (!pretty_name.is_empty() || !kernel.is_empty()).then_some(ServerOs { pretty_name, kernel, checked_at: 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_probe_output_is_parsed_and_sanitized() {
        let out = "Linux 6.1.0-18-amd64 x86_64\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\n";
        let os = parse_os(out).unwrap();
        assert_eq!(os.pretty_name, "Debian GNU/Linux 12 (bookworm)");
        assert_eq!(os.kernel, "Linux 6.1.0-18-amd64 x86_64");
        // senza PRETTY_NAME, con commenti e apici singoli
        let os = parse_os("Linux 5.4 x86_64\n# c\nNAME='Alpine Linux'\nVERSION_ID=3.19.1\n").unwrap();
        assert_eq!(os.pretty_name, "Alpine Linux 3.19.1");
        // senza os-release (BSD/macOS)
        let os = parse_os("Darwin 23.1.0 arm64\n").unwrap();
        assert_eq!((os.pretty_name.as_str(), os.kernel.as_str()), ("", "Darwin 23.1.0 arm64"));
        // senza uname: la prima riga è già os-release
        assert_eq!(parse_os("PRETTY_NAME=\"Ubuntu 24.04 LTS\"").unwrap().kernel, "");
        // niente di utile (Windows, shell ristrette)
        assert!(parse_os("").is_none());
        assert!(parse_os("\n  \n").is_none());
        // controllo e lunghezza
        let os = parse_os(&format!("PRETTY_NAME=\"\x1b[31mevil\x07{}\"", "x".repeat(500))).unwrap();
        assert!(!os.pretty_name.chars().any(char::is_control));
        assert_eq!(os.pretty_name.chars().count(), 200);
    }

    #[test]
    fn generated_key_roundtrips_with_passphrase() {
        let k = generate_key("ed25519", "me@pc", "pass phrase").unwrap();
        assert!(k.public_key.starts_with("ssh-ed25519 "));
        assert!(k.private_key.contains("OPENSSH PRIVATE KEY"));
        assert!(inspect_key(&k.private_key, "wrong").is_err());
        let back = inspect_key(&k.private_key, "pass phrase").unwrap();
        assert_eq!(back.fingerprint, k.fingerprint);
        assert_eq!(back.public_key, k.public_key);
    }

    fn chain(target: &str, links: &[(&str, &str)]) -> Result<Vec<String>, String> {
        jump_chain(target, |id| Ok(links.iter().find(|(a, _)| *a == id).map(|(_, b)| b.to_string())))
    }

    #[test]
    fn jump_chain_orders_from_first_hop() {
        assert_eq!(chain("a", &[]).unwrap(), ["a"]);
        assert_eq!(chain("a", &[("a", "b"), ("b", "c")]).unwrap(), ["c", "b", "a"]);
    }

    #[test]
    fn jump_chain_rejects_cycles() {
        assert!(chain("a", &[("a", "a")]).unwrap_err().contains("ciclo"));
        assert!(chain("a", &[("a", "b"), ("b", "c"), ("c", "b")]).unwrap_err().contains("ciclo"));
    }

    #[test]
    fn jump_chain_propagates_lookup_errors() {
        let r = jump_chain("a", |id| if id == "a" { Ok(Some("x".into())) } else { Err("manca".into()) });
        assert_eq!(r.unwrap_err(), "manca");
    }
}
