//! Inoltri di porta locali (`ssh -L`): ascolto su 127.0.0.1 e, per ogni
//! connessione accettata, un canale `direct-tcpip` sulla sessione SSH.

use serde::Serialize;
use termadv_vault::TunnelDef;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::ssh::Conn;

/// Controlla le definizioni di un server prima di salvarle o avviarle.
pub fn validate(defs: &[TunnelDef]) -> Result<(), String> {
    for (i, d) in defs.iter().enumerate() {
        let n = i + 1;
        if d.local_port == 0 {
            return Err(format!("tunnel {n}: manca la porta locale"));
        }
        if d.remote_port == 0 {
            return Err(format!("tunnel {n}: manca la porta remota"));
        }
        let host = d.remote_host.trim();
        if host.is_empty() {
            return Err(format!("tunnel {n}: manca l'host remoto (es. localhost o 10.0.0.5)"));
        }
        if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("tunnel {n}: l'host remoto non può contenere spazi"));
        }
        if defs[..i].iter().any(|o| o.local_port == d.local_port) {
            return Err(format!("tunnel {n}: la porta locale {} è già usata da un altro tunnel", d.local_port));
        }
    }
    Ok(())
}

/// Tunnel attivo come lo vede l'interfaccia.
#[derive(Clone, Serialize)]
pub struct TunnelInfo {
    pub id: String,
    pub item_id: String,
    pub title: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
}

/// Tunnel in esecuzione: togliendolo dalla mappa dello stato (drop di `_stop`) si chiude.
pub struct Tunnel {
    pub info: TunnelInfo,
    pub _stop: oneshot::Sender<()>,
}

pub async fn bind(port: u16) -> Result<TcpListener, String> {
    TcpListener::bind(("127.0.0.1", port)).await.map_err(|e| match e.kind() {
        std::io::ErrorKind::AddrInUse => format!("la porta locale {port} è già in uso"),
        std::io::ErrorKind::PermissionDenied => format!("permesso negato per la porta locale {port}: usa una porta sopra 1024"),
        _ => format!("impossibile ascoltare su 127.0.0.1:{port}: {e}"),
    })
}

/// Avvia l'inoltro; termina quando arriva lo stop o la sessione SSH cade, e allora chiama `on_end`.
pub fn run(conn: Conn, listener: TcpListener, def: TunnelDef, on_end: impl FnOnce() + Send + 'static) -> oneshot::Sender<()> {
    let (tx, mut stop) = oneshot::channel::<()>();
    let conn = std::sync::Arc::new(conn);
    tauri::async_runtime::spawn(async move {
        // le copie in corso vivono nel JoinSet: alla chiusura vengono interrotte con il tunnel
        let mut conns = JoinSet::new();
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = &mut stop => break,
                _ = tick.tick() => if conn.is_closed() { break },
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
                acc = listener.accept() => {
                    let Ok((mut tcp, peer)) = acc else {
                        // errori come troppi file aperti si ripetono subito: si evita il giro a vuoto
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        continue;
                    };
                    let (conn, host, port) = (conn.clone(), def.remote_host.trim().to_string(), def.remote_port);
                    conns.spawn(async move {
                        // se il server rifiuta (host irraggiungibile, inoltro vietato) si chiude solo questa connessione
                        let Ok(ch) = conn.channel_open_direct_tcpip(host, port.into(), peer.ip().to_string(), peer.port().into()).await else { return };
                        let mut remote = ch.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut remote).await;
                    });
                }
            }
        }
        conns.shutdown().await;
        drop(conn);
        on_end();
    });
    tx
}

#[cfg(test)]
mod tests {
    use super::*;

    fn def(local: u16, host: &str, remote: u16) -> TunnelDef {
        TunnelDef { local_port: local, remote_host: host.into(), remote_port: remote }
    }

    #[test]
    fn accepts_valid_definitions() {
        assert!(validate(&[]).is_ok());
        assert!(validate(&[def(5432, "localhost", 5432), def(8443, "10.0.0.5", 443)]).is_ok());
    }

    #[test]
    fn rejects_missing_fields() {
        assert!(validate(&[def(0, "localhost", 80)]).unwrap_err().contains("porta locale"));
        assert!(validate(&[def(8080, "localhost", 0)]).unwrap_err().contains("porta remota"));
        assert!(validate(&[def(8080, "  ", 80)]).unwrap_err().contains("host remoto"));
        assert!(validate(&[def(8080, "db host", 80)]).unwrap_err().contains("spazi"));
    }

    #[test]
    fn rejects_duplicate_local_ports() {
        let e = validate(&[def(8080, "a", 80), def(8080, "b", 81)]).unwrap_err();
        assert!(e.starts_with("tunnel 2:"), "{e}");
    }
}
