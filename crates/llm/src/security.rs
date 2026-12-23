//! Revisione di sicurezza dall'inventario già ripulito dal chiamante.
//!
//! La risposta non è fidata: [`parse_alerts`] tiene solo severità e categorie
//! note, id di componenti esistenti, CVE ben formati, e accorcia i testi.

use std::collections::HashSet;

use serde_json::{Value, json};

use crate::archmap::text;
use crate::error::LlmError;

pub const SYSTEM_PROMPT: &str = "Sei un revisore di sicurezza di server Linux. Ricevi l'inventario JSON di un server \
(sistema operativo, kernel, componenti con id/versione/porte, container con immagine, porte in ascolto con indirizzo \
di bind, servizi, uso di disco e memoria). Elenca i problemi di sicurezza concreti: porte esposte su tutte le \
interfacce (0.0.0.0, ::, *), versioni obsolete o fuori supporto, possibili CVE, configurazioni rischiose, \
hardening mancante, risorse al limite. \
Dopo l'inventario ricevi i problemi già rilevati dalle regole locali: sono già nel report, non ripeterli né riformularli \
(nemmeno con altro titolo o altra categoria) e aggiungi solo problemi nuovi; se non ce ne sono, rispondi con la lista vuota. \
I CVE sono solo POSSIBILI, dedotti dal confronto delle versioni: indica un CVE solo se sei certo che esista e \
riguardi quella versione; non inventare identificativi; nel dubbio lascia la lista vuota. \
Usa per component SOLO gli id presenti nell'inventario (campo id di components e containers), altrimenti null. \
Rispondi solo con un oggetto JSON, senza altro testo: \
{\"alerts\":[{\"severity\":\"critical\",\"category\":\"exposure\",\"title\":\"Redis esposto su 0.0.0.0:6379\",\
\"detail\":\"...\",\"component\":\"redis\",\"port\":6379,\"cve\":[\"CVE-2022-0543\"],\"remediation\":\"...\"}]}. \
severity: critical, high, warning, info. category: exposure, version, cve, config, hardening, resources. \
Massimo 30 alert, testi brevi in italiano.";

const SEVERITIES: &[&str] = &["critical", "high", "warning", "info"];
const CATEGORIES: &[&str] = &["exposure", "version", "cve", "config", "hardening", "resources"];
pub const MAX_ALERTS: usize = 50;

/// `found`: i riscontri delle regole, già senza segreti né indirizzi (li prepara il chiamante).
pub fn user_message(inventory: &Value, found: &Value) -> String {
    format!("Inventario:\n{inventory}\n\nGià rilevati dalle regole (non ripeterli):\n{found}")
}

/// `CVE-AAAA-NNNN…` (anno di 4 cifre, almeno 4 cifre dopo).
pub fn valid_cve(s: &str) -> bool {
    let mut p = s.split('-');
    let digits = |x: &str, min: usize, max: usize| (min..=max).contains(&x.len()) && x.bytes().all(|b| b.is_ascii_digit());
    matches!((p.next(), p.next(), p.next(), p.next()), (Some("CVE"), Some(y), Some(n), None) if digits(y, 4, 4) && digits(n, 4, 10))
}

/// Estrae e valida gli alert; errore se manca un oggetto con `alerts` (una lista vuota è valida).
/// Gli alert hanno la forma di `opskey_vault::Alert` con `source = "ai"`.
pub fn parse_alerts(answer: &str, known_ids: &[String]) -> Result<Vec<Value>, LlmError> {
    let obj = answer
        .char_indices()
        .filter(|&(_, c)| c == '{')
        .find_map(|(i, _)| {
            let v = serde_json::Deserializer::from_str(&answer[i..]).into_iter::<Value>().next()?.ok()?;
            v.get("alerts").is_some_and(Value::is_array).then_some(v)
        })
        .ok_or(LlmError::InvalidResponse { reason: "il modello non ha restituito un elenco di alert valido" })?;
    let known: HashSet<&str> = known_ids.iter().map(String::as_str).collect();
    let alerts = obj["alerts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| {
            let (severity, category, title) = (text(&a["severity"], 20).to_lowercase(), text(&a["category"], 20).to_lowercase(), text(&a["title"], 120));
            if !SEVERITIES.contains(&severity.as_str()) || !CATEGORIES.contains(&category.as_str()) || title.is_empty() {
                return None;
            }
            let component = Some(text(&a["component"], 200)).filter(|c| known.contains(c.as_str()));
            let port = a["port"].as_u64().filter(|p| (1..=65535).contains(p));
            let mut seen = HashSet::new();
            let cve: Vec<String> = a["cve"].as_array().into_iter().flatten().map(|c| text(c, 30).to_uppercase()).filter(|c| valid_cve(c) && seen.insert(c.clone())).take(10).collect();
            Some(json!({ "severity": severity, "category": category, "title": title, "detail": text(&a["detail"], 600), "component": component, "port": port, "cve": cve, "remediation": text(&a["remediation"], 400), "source": "ai" }))
        })
        .take(MAX_ALERTS)
        .enumerate()
        .map(|(i, mut a)| {
            a["id"] = json!(format!("ai:{}", i + 1));
            a
        })
        .collect();
    Ok(alerts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cve_format() {
        assert!(valid_cve("CVE-2021-44228") && valid_cve("CVE-2024-123456"));
        for bad in ["CVE-21-44228", "CVE-2021-123", "cve-2021-44228x", "CVE-2021-4422a", "CVE-2021-44228-1", "GHSA-xxxx"] {
            assert!(!valid_cve(bad), "{bad}");
        }
    }

    #[test]
    fn message_lists_rule_findings() {
        let m = user_message(&json!({ "os": "Debian" }), &json!([{ "id": "net.data-port-exposed:3306" }]));
        assert!(m.contains("Debian") && m.contains("non ripeterli") && m.contains("net.data-port-exposed:3306"));
    }

    #[test]
    fn alerts_are_validated() {
        let known = ["redis".to_string(), "ct:db".into()];
        let answer = r#"Ecco ```json
{"alerts":[
 {"severity":"CRITICAL","category":"exposure","title":"Redis esposto","component":"redis","port":6379,"cve":["cve-2022-0543","CVE-2022-0543","CVE-22-1","inventato"],"remediation":"bind 127.0.0.1"},
 {"severity":"urgente","category":"exposure","title":"sev ignota"},
 {"severity":"high","category":"boh","title":"cat ignota"},
 {"severity":"info","category":"config","title":""},
 {"severity":"warning","category":"version","title":"x","component":"inventato","port":99999}
]}
```"#;
        let a = parse_alerts(answer, &known).unwrap();
        assert_eq!(a.len(), 2);
        assert_eq!((a[0]["id"].as_str(), a[0]["severity"].as_str(), a[0]["component"].as_str(), a[0]["port"].as_u64()), (Some("ai:1"), Some("critical"), Some("redis"), Some(6379)));
        assert_eq!(a[0]["cve"], json!(["CVE-2022-0543"]));
        assert_eq!((a[1]["component"].clone(), a[1]["port"].clone()), (Value::Null, Value::Null));
        assert_eq!(a[1]["source"], "ai");

        let many = format!(r#"{{"alerts":[{}]}}"#, vec![r#"{"severity":"info","category":"config","title":"t"}"#; 80].join(","));
        assert_eq!(parse_alerts(&many, &known).unwrap().len(), MAX_ALERTS);
        assert!(parse_alerts(r#"{"alerts":[]}"#, &known).unwrap().is_empty());
        assert!(parse_alerts("nessun problema", &known).is_err());
    }
}
