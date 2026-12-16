//! Mappa dell'architettura di un server proposta dal modello a partire
//! dall'inventario già ripulito dal chiamante (nomi, versioni, porte, immagini).
//!
//! La risposta non è fidata: [`parse_map`] tiene solo gli id noti
//! dell'inventario, accorcia le etichette e scarta gli archi orfani.

use std::collections::HashSet;

use serde_json::{Value, json};

use crate::error::LlmError;

pub const SYSTEM_PROMPT: &str = "Sei un architetto di sistemi. Ricevi l'inventario JSON di un server Linux \
(componenti con id, versioni e porte in ascolto, container, servizi). Ricostruisci l'architettura: \
raggruppa i componenti per ruolo e indica i flussi probabili (es. reverse proxy -> applicazione -> database). \
Usa SOLO gli id presenti nell'inventario (campo id di components e containers), non inventarne. \
Rispondi solo con un oggetto JSON, senza altro testo: \
{\"groups\":[{\"id\":\"g1\",\"label\":\"Ingress\",\"kind\":\"web\"}],\
\"nodes\":[{\"id\":\"nginx\",\"group\":\"g1\",\"role\":\"reverse proxy TLS\"}],\
\"edges\":[{\"source\":\"nginx\",\"target\":\"php-fpm\",\"label\":\"FastCGI :9000\"}],\
\"notes\":\"osservazioni brevi in italiano\"}. \
kind dei gruppi: web, app, runtime, data, container, network, security, system. \
Etichette brevi, note in italiano (massimo 5 frasi).";

const KINDS: &[&str] = &["web", "app", "runtime", "data", "container", "network", "security", "system"];

pub fn user_message(inventory: &Value) -> String {
    format!("Inventario:\n{inventory}")
}

pub(crate) fn text(v: &Value, max: usize) -> String {
    // id numerici ("id": 1) sono frequenti nei modelli piccoli: prima venivano scartati e i gruppi AI sparivano
    let num = v.as_number().map(ToString::to_string);
    v.as_str().or(num.as_deref()).unwrap_or_default().chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

/// Estrae e valida `{groups, nodes, edges}` e le note. Errore se non resta nessun nodo.
pub fn parse_map(answer: &str, known_ids: &[String]) -> Result<(Value, String), LlmError> {
    let bad = LlmError::InvalidResponse { reason: "il modello non ha restituito una mappa valida" };
    let obj = answer
        .char_indices()
        .filter(|&(_, c)| c == '{')
        .find_map(|(i, _)| {
            let v = serde_json::Deserializer::from_str(&answer[i..]).into_iter::<Value>().next()?.ok()?;
            v.get("nodes").is_some_and(Value::is_array).then_some(v)
        })
        .ok_or(bad.clone())?;
    let empty = vec![];
    let arr = |k: &str| obj[k].as_array().unwrap_or(&empty);

    let mut group_ids = HashSet::new();
    let groups: Vec<Value> = arr("groups")
        .iter()
        .filter_map(|g| {
            let id = text(&g["id"], 40);
            let kind = text(&g["kind"], 20);
            (!id.is_empty() && group_ids.insert(id.clone())).then(|| json!({ "id": id, "label": text(&g["label"], 60), "kind": if KINDS.contains(&kind.as_str()) { kind } else { "system".into() } }))
        })
        .take(16)
        .collect();
    let known: HashSet<&str> = known_ids.iter().map(String::as_str).collect();
    let mut node_ids = HashSet::new();
    let nodes: Vec<Value> = arr("nodes")
        .iter()
        .filter_map(|n| {
            let id = text(&n["id"], 200);
            if !known.contains(id.as_str()) || !node_ids.insert(id.clone()) {
                return None;
            }
            let group = Some(text(&n["group"], 40)).filter(|g| group_ids.contains(g));
            Some(json!({ "id": id, "group": group, "role": text(&n["role"], 80) }))
        })
        .collect();
    if nodes.is_empty() {
        return Err(bad);
    }
    let mut seen = HashSet::new();
    let edges: Vec<Value> = arr("edges")
        .iter()
        .filter_map(|e| {
            let (s, t) = (text(&e["source"], 200), text(&e["target"], 200));
            (s != t && node_ids.contains(&s) && node_ids.contains(&t) && seen.insert((s.clone(), t.clone()))).then(|| json!({ "source": s, "target": t, "label": text(&e["label"], 40) }))
        })
        .take(200)
        .collect();
    Ok((json!({ "groups": groups, "nodes": nodes, "edges": edges }), text(&obj["notes"], 2000)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_is_validated_against_known_ids() {
        let known = ["nginx".to_string(), "php-fpm".into(), "ct:db".into()];
        let answer = r#"Ecco: ```json
{"groups":[{"id":"g1","label":"Ingress","kind":"web"},{"id":"g1","label":"dup"},{"id":"g2","label":"Dati","kind":"boh"}],
 "nodes":[{"id":"nginx","group":"g1","role":"proxy"},{"id":"inventato","group":"g1"},{"id":"ct:db","group":"g9"},{"id":"nginx"}],
 "edges":[{"source":"nginx","target":"ct:db","label":"SQL"},{"source":"nginx","target":"inventato"},{"source":"nginx","target":"nginx"},{"source":"nginx","target":"ct:db"}],
 "notes":"ok\u0007"}
```"#;
        let (g, notes) = parse_map(answer, &known).unwrap();
        assert_eq!(notes, "ok");
        assert_eq!(g["groups"].as_array().unwrap().len(), 2);
        assert_eq!(g["groups"][1]["kind"], "system");
        let nodes = g["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[1]["group"], Value::Null, "gruppo sconosciuto rimosso");
        assert_eq!(g["edges"].as_array().unwrap().len(), 1);
        assert!(parse_map(r#"{"nodes":[{"id":"x"}]}"#, &known).is_err());
        assert!(parse_map("niente", &known).is_err());
        let (g, _) = parse_map(r#"{"groups":[{"id":1,"label":"Web"}],"nodes":[{"id":"nginx","group":1}]}"#, &known).unwrap();
        assert_eq!(g["nodes"][0]["group"], "1", "id numerici accettati");
    }
}
