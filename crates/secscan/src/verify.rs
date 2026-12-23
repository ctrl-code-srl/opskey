//! Verifica puntuale di un riscontro di esposizione di porta: script di sola lettura,
//! interpretazione dell'uscita ed esito. Funzioni pure: SSH e prova TCP stanno nell'app.
//! L'uscita del server è dato non fidato: nell'evidenza finiscono solo frasi fisse e il
//! nome del processo ripulito.
//!
//! Principio: "risolto" solo con una prova positiva. Ciò che manca o non si capisce è
//! "non determinabile".

use std::collections::BTreeMap;

use opskey_vault::VerifyOutcome;

use crate::engine::wildcard;

/// Comandi di sola lettura; ogni sezione chiude con `rc=<codice>` (manca = uscita troncata).
pub const SCRIPT: &str = r####"PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
export LC_ALL=C
t() { if command -v timeout >/dev/null 2>&1; then timeout 3 "$@" </dev/null; else "$@" </dev/null; fi; }
r() { echo "### $1"; shift; if command -v "$1" >/dev/null 2>&1; then t "$@" 2>/dev/null; echo "rc=$?"; else echo "rc=127"; fi; }
if command -v ss >/dev/null 2>&1; then r tcp ss -ltnpH; r udp ss -ulnpH; else r tcp netstat -ltnp; r udp netstat -ulnp; fi
r ufw ufw status verbose
r firewalld firewall-cmd --list-all
r iptables iptables -S
r ip6tables ip6tables -S
r nft nft list ruleset
echo "### engine"; command -v docker podman 2>/dev/null; echo "rc=0"
"####;

/// Porta e protocollo di un riscontro di esposizione (`net.<regola>:3306`, `…:161/udp`);
/// `None` per gli altri riscontri, che non hanno un controllo automatico.
pub fn target(finding: &str) -> Option<(u16, bool)> {
    let (rule, subject) = finding.split_once(':')?;
    if !rule.starts_with("net.") {
        return None;
    }
    let (port, udp) = subject.strip_suffix("/udp").map_or((subject, false), |p| (p, true));
    Some((port.parse().ok()?, udp))
}

/// Risultato della prova di connessione dal PC dell'utente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    Open,
    Refused,
    Timeout,
    Failed,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    /// Id stabile del controllo che ha deciso: `port-bind:…` o `port-filtered:…`.
    pub check: String,
    pub outcome: VerifyOutcome,
    pub evidence: String,
}

/// Effetto di una sorgente di regole sulla porta, per una famiglia di indirizzi.
#[derive(Debug, Clone, PartialEq)]
enum Rules {
    /// Prova che il traffico in ingresso viene scartato.
    Blocked,
    /// Scartato, salvo da queste origini (elenco separato da virgole).
    Restricted(String),
    /// Regola che lo ammette esplicitamente.
    Allowed,
    /// Letta per intero: non filtra.
    NoFilter,
    /// Illeggibile o non interpretabile.
    Unknown,
}

/// Uscita di [`SCRIPT`]: per sezione, codice di uscita e righe.
fn sections(out: &str) -> BTreeMap<&str, (i32, Vec<&str>)> {
    let mut map = BTreeMap::new();
    let mut name = "";
    let mut lines = Vec::new();
    for l in out.lines() {
        if let Some(n) = l.strip_prefix("### ") {
            (name, lines) = (n.trim(), Vec::new());
        } else if let Some(rc) = l.strip_prefix("rc=").and_then(|c| c.trim().parse().ok()) {
            map.insert(name, (rc, std::mem::take(&mut lines)));
        } else {
            lines.push(l.trim());
        }
    }
    map
}

/// Riga di `ss` o `netstat` → (indirizzo, porta, processo).
fn listener(line: &str) -> Option<(&str, u16, String)> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let first = f.first()?;
    if !(matches!(*first, "LISTEN" | "UNCONN") || first.starts_with("tcp") || first.starts_with("udp")) {
        return None;
    }
    let (addr, port) = f.get(3)?.rsplit_once(':')?;
    let process = match line.split_once("((\"") {
        Some((_, r)) => r.split('"').next().unwrap_or(""),
        None => f.iter().skip(5).find_map(|x| x.split_once('/').filter(|(pid, _)| pid.parse::<u32>().is_ok()).map(|(_, p)| p)).unwrap_or(""),
    };
    let process = process.chars().filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).take(32).collect();
    Some((addr.trim_matches(['[', ']']), port.parse().ok()?, process))
}

/// `22`, `80,443`, `6000:6007` o `6000-6007`: la porta è compresa? `None` = non è un elenco di porte.
fn port_in(spec: &str, port: u16) -> Option<bool> {
    let mut found = false;
    for part in spec.split(',').map(str::trim) {
        let (a, b) = part.split_once([':', '-']).unwrap_or((part, part));
        found |= (a.parse::<u16>().ok()?..=b.parse::<u16>().ok()?).contains(&port);
    }
    Some(found)
}

fn ufw(lines: &[&str], port: u16, udp: bool, v6: bool) -> Rules {
    if !lines.iter().any(|l| *l == "Status: active") {
        return Rules::NoFilter;
    }
    let deny = lines.iter().any(|l| l.starts_with("Default: deny (incoming)") || l.starts_with("Default: reject (incoming)"));
    let mut verdict = if deny { Rules::Blocked } else { Rules::Unknown };
    // senza righe v6 non si sa se ufw gestisce anche IPv6
    if v6 && !lines.iter().any(|l| l.contains("(v6)")) {
        verdict = Rules::Unknown;
    }
    for l in lines {
        let Some((to, from)) = [" ALLOW ", " LIMIT "].iter().find_map(|a| l.split_once(a)) else { continue };
        let from = from.trim_start();
        if from.starts_with("OUT") || from.starts_with("FWD") {
            continue;
        }
        let from = from.trim_start_matches("IN").trim();
        let to = to.replace("(v6)", "");
        let to = to.trim();
        if to.ends_with(" on lo") {
            continue;
        }
        let (spec, proto) = to.split_once('/').map_or((to, None), |(s, p)| (s, Some(p)));
        if proto.is_some_and(|p| p != if udp { "udp" } else { "tcp" }) {
            continue;
        }
        match port_in(spec, port) {
            Some(false) => {}
            Some(true) if from.starts_with("Anywhere") => return Rules::Allowed,
            // limitata a un'origine, o profilo applicativo di cui non si conoscono le porte
            _ => verdict = Rules::Unknown,
        }
    }
    verdict
}

/// Solo un'ammissione esplicita: zone, servizi e rich rule non permettono di provare il blocco.
// shortcut: firewalld non dà mai "filtrata"; servirebbe leggere tutte le zone attive e le porte dei servizi.
fn firewalld(lines: &[&str], port: u16, udp: bool) -> Rules {
    let want = if udp { "udp" } else { "tcp" };
    let open = lines
        .iter()
        .filter_map(|l| l.strip_prefix("ports:"))
        .flat_map(str::split_whitespace)
        .any(|p| p.split_once('/').is_some_and(|(s, pr)| pr == want && port_in(s, port) == Some(true)));
    if open { Rules::Allowed } else { Rules::Unknown }
}

/// Regole di `iptables -S`, catena INPUT: il blocco vale solo se ogni regola è compresa.
fn iptables(lines: &[&str], port: u16, udp: bool) -> Rules {
    let proto = if udp { "udp" } else { "tcp" };
    let Some(policy) = lines.iter().find_map(|l| l.strip_prefix("-P INPUT ")) else { return Rules::Unknown };
    let rules: Vec<&str> = lines.iter().filter_map(|l| l.strip_prefix("-A INPUT ")).collect();
    let mut allowed_from: Vec<String> = Vec::new();
    let blocked = |from: &[String]| if from.is_empty() { Rules::Blocked } else { Rules::Restricted(from.join(", ")) };
    for rule in &rules {
        // il commento può contenere spazi e opzioni finte
        let rule = match rule.split_once("--comment \"") {
            Some((a, b)) => format!("{a}{}", b.split_once('"').map_or("", |x| x.1)),
            None => rule.to_string(),
        };
        let w: Vec<&str> = rule.split_whitespace().collect();
        let (mut jump, mut ports, mut p, mut lo, mut state, mut source, mut other) = ("", None, "", false, "", "", false);
        let mut i = 0;
        while i < w.len() {
            // negazione: condizione non interpretata, e senza questo le coppie si sfaserebbero
            if w[i] == "!" {
                other = true;
                i += 1;
                continue;
            }
            let v = w.get(i + 1).copied().unwrap_or("");
            match w[i] {
                "-j" => jump = v,
                "-p" => p = v,
                "-i" if v == "lo" => lo = true,
                "-s" => source = v,
                "--dport" | "--dports" => ports = Some(v),
                "--ctstate" | "--state" => state = v,
                "-m" if matches!(v, "tcp" | "udp" | "conntrack" | "state" | "multiport" | "comment" | "icmp" | "icmp6") => {}
                "--reject-with" | "--icmp-type" | "--icmpv6-type" | "--comment" => {}
                _ => other = true,
            }
            i += 2;
        }
        if lo || p.starts_with("icmp") || p.starts_with("ipv6-icmp") || (!p.is_empty() && p != "all" && p != proto) {
            continue;
        }
        if !state.is_empty() && !state.split(',').any(|s| s == "NEW") {
            continue;
        }
        let hit = match ports.map(|s| port_in(s, port)) {
            Some(Some(false)) => continue,
            Some(None) => None,
            _ => Some(()),
        };
        // il traffico da loopback non arriva dalla rete
        if source.starts_with("127.") || source == "::1/128" {
            continue;
        }
        let any_source = matches!(source, "" | "0.0.0.0/0" | "::/0");
        let simple = hit.is_some() && !other && state.is_empty();
        let plain = simple && any_source;
        match jump {
            // ammessa solo da un'origine precisa: la si annota e si guarda il resto della catena
            "ACCEPT" if simple && !any_source => {
                if !allowed_from.iter().any(|s| s.as_str() == source) {
                    allowed_from.push(source.to_string());
                }
            }
            "ACCEPT" => return if plain { Rules::Allowed } else { Rules::Unknown },
            "DROP" | "REJECT" if plain => return blocked(&allowed_from),
            "DROP" | "REJECT" | "LOG" | "" => {}
            _ => return Rules::Unknown,
        }
    }
    match policy {
        "DROP" | "REJECT" => blocked(&allowed_from),
        _ if rules.is_empty() => Rules::NoFilter,
        _ => Rules::Unknown,
    }
}

/// Catene `hook input` di `nft list ruleset` per la famiglia richiesta.
fn nft(lines: &[&str], port: u16, udp: bool, v6: bool) -> Rules {
    let proto = if udp { "udp" } else { "tcp" };
    let (mut family_ok, mut hook, mut done) = (false, false, false);
    let mut chains: Vec<Rules> = Vec::new();
    for l in lines {
        if let Some(t) = l.strip_prefix("table ") {
            let family = t.split_whitespace().next().unwrap_or("");
            family_ok = family == "inet" || family == if v6 { "ip6" } else { "ip" };
        } else if l.starts_with("chain ") {
            (hook, done) = (false, false);
        } else if family_ok && l.starts_with("type filter hook input ") {
            hook = true;
            chains.push(if l.contains("policy drop") { Rules::Blocked } else { Rules::NoFilter });
        } else if hook && !done && !l.is_empty() && *l != "}" {
            let chain = chains.last_mut().expect("aggiunta con l'hook");
            match nft_rule(l, port, proto) {
                None => {}
                Some(v) => (*chain, done) = (v, true),
            }
        }
    }
    if chains.contains(&Rules::Blocked) {
        Rules::Blocked
    } else if chains.contains(&Rules::Unknown) {
        Rules::Unknown
    } else if chains.contains(&Rules::Allowed) {
        Rules::Allowed
    } else {
        Rules::NoFilter
    }
}

/// `Some` se la regola decide la sorte della porta, `None` se non la riguarda.
fn nft_rule(line: &str, port: u16, proto: &str) -> Option<Rules> {
    let line = line.split(" comment \"").next().unwrap_or(line);
    let mut w: Vec<&str> = line.split_whitespace().collect();
    if let Some(i) = w.iter().position(|x| *x == "counter") {
        let n = if w.get(i + 1) == Some(&"packets") { 5 } else { 1 };
        w.drain(i..(i + n).min(w.len()));
    }
    let drops = w.iter().any(|x| matches!(*x, "drop" | "reject"));
    let accepts = w.last() == Some(&"accept");
    let text = w.join(" ");
    if text == "accept" {
        return Some(Rules::Allowed);
    }
    if text == "drop" || text == "reject" || text.starts_with("reject with ") {
        return Some(Rules::Blocked);
    }
    if text.starts_with("iif \"lo\" ") || text.starts_with("iifname \"lo\" ") || text.contains("icmp") || text.starts_with("log ") && !accepts && !drops {
        return None;
    }
    if text.starts_with("ct state ") && !text.contains("new") && !text.contains("jump") {
        return None;
    }
    if let Some((before, rest)) = text.split_once("dport ") {
        let (spec, verdict) = match rest.strip_prefix('{') {
            Some(r) => r.split_once('}').unwrap_or((r, "")),
            None => rest.split_once(' ').unwrap_or((rest, "")),
        };
        let spec: String = spec.split_whitespace().collect();
        let this = before.trim() == proto;
        let other = matches!(before.trim(), "tcp" | "udp") && !this;
        let known = verdict.trim() == "accept" || verdict.trim() == "drop" || verdict.trim().starts_with("reject");
        return match port_in(&spec, port) {
            _ if other => None,
            Some(false) if known => None,
            Some(true) if this && verdict.trim() == "accept" => Some(Rules::Allowed),
            Some(true) if this && known => Some(Rules::Blocked),
            _ => Some(Rules::Unknown),
        };
    }
    // uno scarto condizionato non ammette nulla; il resto (jump, vmap, accept condizionati) non si sa
    if drops && !accepts && !text.contains("jump") && !text.contains("vmap") {
        return None;
    }
    Some(Rules::Unknown)
}

/// Effetto complessivo: basta una sorgente che scarta per ogni famiglia in ascolto.
fn firewall(s: &BTreeMap<&str, (i32, Vec<&str>)>, port: u16, udp: bool, v6: bool) -> (Rules, &'static str) {
    let read = |name: &str| s.get(name).filter(|x| x.0 == 0).map(|x| x.1.as_slice());
    let mut found: Vec<(Rules, &'static str)> = Vec::new();
    let mut family = |v6: bool| {
        let table = if v6 { "ip6tables" } else { "iptables" };
        let got: Vec<(Rules, &'static str)> = [
            read("ufw").map(|l| (ufw(l, port, udp, v6), "ufw")),
            read("firewalld").map(|l| (firewalld(l, port, udp), "firewalld")),
            read(table).map(|l| (iptables(l, port, udp), "iptables")),
            read("nft").map(|l| (nft(l, port, udp, v6), "nftables")),
        ]
        .into_iter()
        .flatten()
        .collect();
        found.extend(got.iter().cloned());
        // la famiglia non filtra affatto: tabella letta e ogni sorgente senza filtro
        let open = read(table).is_some() && s.get("nft").is_some_and(|x| x.0 == 0 || x.0 == 127) && got.iter().all(|x| x.0 == Rules::NoFilter);
        (got.into_iter().find(|x| matches!(x.0, Rules::Blocked | Rules::Restricted(_))), open)
    };
    let (v4_block, v4_open) = family(false);
    let (v6_block, v6_open) = if v6 { family(true) } else { (v4_block.clone(), v4_open) };
    // una famiglia filtrata e l'altra no: la porta resta raggiungibile da quella aperta
    match (&v4_block, &v6_block) {
        (Some(_), None) if v6_open => return (Rules::NoFilter, "ip6tables (IPv6)"),
        (None, Some(_)) if v4_open => return (Rules::NoFilter, "iptables (IPv4)"),
        _ => {}
    }
    if let (Some((a, by)), Some((b, _))) = (v4_block, v6_block) {
        let mut from: Vec<String> = [a, b].into_iter().filter_map(|r| if let Rules::Restricted(s) = r { Some(s) } else { None }).collect();
        from.dedup();
        return (if from.is_empty() { Rules::Blocked } else { Rules::Restricted(from.join(", ")) }, by);
    }
    if let Some(x) = found.iter().find(|x| x.0 == Rules::Allowed) {
        return x.clone();
    }
    // "nessun filtro" solo se il quadro è completo: iptables letto, nft letto o assente, niente di ignoto
    let complete = read("iptables").is_some()
        && (!v6 || read("ip6tables").is_some())
        && s.get("nft").is_some_and(|x| x.0 == 0 || x.0 == 127)
        && found.iter().all(|x| x.0 == Rules::NoFilter);
    (if complete { Rules::NoFilter } else { Rules::Unknown }, "")
}

/// Esito del controllo dall'uscita di [`SCRIPT`] e dall'eventuale prova dal PC.
pub fn judge(out: &str, port: u16, udp: bool, probe: Option<Probe>) -> Verdict {
    let subject = if udp { format!("{port}/udp") } else { port.to_string() };
    let proto = if udp { "udp" } else { "tcp" };
    let s = sections(out);
    let mut check = "port-bind";
    let listeners: Option<Vec<_>> = s.get(proto).filter(|x| x.0 == 0).map(|x| x.1.iter().filter_map(|l| listener(l)).collect());
    // un elenco vuoto non è credibile: non prova che la porta sia chiusa
    let (mut outcome, mut evidence) = match listeners.filter(|l| !l.is_empty()) {
        None => (VerifyOutcome::Undetermined, "elenco delle porte in ascolto non leggibile".to_string()),
        Some(all) => {
            let here: Vec<_> = all.into_iter().filter(|l| l.1 == port).collect();
            let wide: Vec<_> = here.iter().filter(|l| wildcard(l.0)).collect();
            if here.is_empty() {
                (VerifyOutcome::Resolved, format!("nessun ascolto sulla porta {subject}"))
            } else if wide.is_empty() {
                let local = here.iter().all(|l| l.0.starts_with("127.") || l.0 == "::1");
                let scope = if local { "solo su loopback" } else { "solo su indirizzi specifici, non su tutte le interfacce" };
                (VerifyOutcome::Resolved, format!("porta {subject} in ascolto {scope}"))
            } else {
                let process = wide.iter().map(|l| l.2.as_str()).find(|p| !p.is_empty()).unwrap_or("");
                let name = if process.is_empty() { String::new() } else { format!(" ({process})") };
                let mut text = format!("porta {subject} in ascolto su tutte le interfacce{name}");
                let v6 = wide.iter().any(|l| matches!(l.0, "::" | "*" | ""));
                let (mut rules, by) = firewall(&s, port, udp, v6);
                // le porte pubblicate dai container scavalcano la catena INPUT
                let engine = s.get("engine").is_none_or(|x| !x.1.is_empty());
                let container = matches!(process, "docker-proxy" | "conmon") || (process.is_empty() && engine);
                if matches!(rules, Rules::Blocked | Rules::Restricted(_)) && container {
                    rules = Rules::Unknown;
                }
                let outcome = match rules {
                    Rules::Restricted(from) => {
                        check = "port-filtered";
                        text += &format!("; filtrata dal firewall ({by}), ammessa solo da: {from}; la scansione, che guarda il bind, continuerà a segnalarla");
                        VerifyOutcome::Resolved
                    }
                    Rules::Blocked => {
                        check = "port-filtered";
                        text += &format!("; filtrata dal firewall ({by}): la scansione, che guarda il bind, continuerà a segnalarla");
                        VerifyOutcome::Resolved
                    }
                    Rules::Allowed => {
                        text += &format!("; ammessa dal firewall ({by})");
                        VerifyOutcome::StillPresent
                    }
                    Rules::NoFilter if !by.is_empty() => {
                        text += &format!("; filtrata solo su una famiglia di indirizzi, {by} non la filtra");
                        VerifyOutcome::StillPresent
                    }
                    Rules::NoFilter => {
                        text += "; nessun filtro del firewall sul server";
                        VerifyOutcome::StillPresent
                    }
                    Rules::Unknown => {
                        // distingue "non letto" (permessi) da "letto ma non interpretato" (regole complesse)
                        let state = |rc: Option<i32>| match rc {
                            Some(0) => "letto, non interpretato",
                            Some(127) | None => "assente",
                            Some(_) => "non leggibile",
                        };
                        let what: Vec<String> = ["ufw", "firewalld", "iptables", "ip6tables", "nft"]
                            .iter()
                            .map(|n| (n, state(s.get(n).map(|x| x.0))))
                            .filter(|x| x.1 != "assente")
                            .map(|(n, st)| format!("{n}: {st}"))
                            .collect();
                        let what = if what.is_empty() { "nessun firewall trovato".to_string() } else { what.join(", ") };
                        text += &format!("; non si può stabilire se il firewall la filtra ({what})");
                        VerifyOutcome::Undetermined
                    }
                };
                (outcome, text)
            }
        }
    };
    if let Some(p) = probe {
        let result = match p {
            Probe::Open => "porta aperta",
            Probe::Refused => "connessione rifiutata",
            Probe::Timeout => "nessuna risposta (filtrata)",
            Probe::Failed => "non riuscita",
        };
        evidence += &format!(". Prova dal PC: {result}, vale solo per la rete da cui è stata fatta");
        // una connessione riuscita smentisce "risolto"; un insuccesso non lo prova mai
        if p == Probe::Open {
            outcome = if outcome == VerifyOutcome::Resolved && check == "port-bind" { VerifyOutcome::Undetermined } else { VerifyOutcome::StillPresent };
        }
    }
    Verdict { check: format!("{check}:{subject}"), outcome, evidence }
}

#[cfg(test)]
#[path = "verify_tests.rs"]
mod tests;
