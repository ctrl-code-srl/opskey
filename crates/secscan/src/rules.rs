//! Regole dichiarative (`rules/*.json`, incluse nel binario) e tabella di fine supporto
//! (`data/eol.json`). Formato in `docs/SECURITY-ANALYSIS-DESIGN.md`, sezione 2.2.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use opskey_vault::{AlertCategory, Severity};
use serde::Deserialize;
use serde_json::Value;

/// File delle regole incluse nell'app, per famiglia.
const BUILTIN: &[(&str, &str)] = &[
    ("ssh.json", include_str!("../rules/ssh.json")),
    ("net.json", include_str!("../rules/net.json")),
    ("system.json", include_str!("../rules/system.json")),
    ("containers.json", include_str!("../rules/containers.json")),
    ("versions.json", include_str!("../rules/versions.json")),
    ("resources.json", include_str!("../rules/resources.json")),
];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Stabile per sempre: è la chiave del registro dei riscontri.
    pub id: String,
    pub rev: u32,
    pub severity: Severity,
    pub category: AlertCategory,
    pub when: When,
    /// Testi con segnaposto `{nome}` (vedi [`crate::engine`]).
    pub title: String,
    pub detail: String,
    pub remediation: String,
    #[serde(default)]
    pub refs: Vec<String>,
    pub examples: Vec<Example>,
}

/// Condizione: insieme chiuso, nessun linguaggio di espressioni.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum When {
    All { all: Vec<When> },
    Any { any: Vec<When> },
    Port { port: PortCond },
    Container { container: ContainerCond },
    Eol { eol: EolCond },
    Resource { resource: ResourceCond },
    Fact(FactCond),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactCond {
    pub fact: String,
    pub op: Op,
    /// Stringa, numero o lista di stringhe, secondo `op`.
    #[serde(default)]
    pub value: Value,
    /// Valore predefinito del programma quando il fatto è "assente" (chiave non impostata).
    #[serde(default)]
    pub default: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Eq,
    Ne,
    In,
    Lt,
    Gt,
    Absent,
    /// Il fatto è una lista separata da virgole: vero se uno degli elementi è in `value`.
    AnyIn,
    /// Il fatto è un istante Unix: vero se più vecchio di `value` giorni rispetto alla data di valutazione.
    AgeGt,
}

/// Porta in ascolto su tutte le interfacce (0.0.0.0, ::, *).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortCond {
    /// Porta → nome del servizio, usato nei testi. Chiavi stringa: `untagged` non converte
    /// le chiavi JSON in numeri; la validazione controlla che siano porte.
    pub ports: BTreeMap<String, String>,
    #[serde(default)]
    pub proto: Proto,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    #[default]
    Tcp,
    Udp,
}

/// Proprietà di un container; tutte quelle indicate devono valere.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerCond {
    pub privileged: Option<bool>,
    /// Sorgenti sull'host, confrontate per uguaglianza esatta.
    pub mount: Option<Vec<String>>,
    pub network: Option<String>,
    /// Utente vuoto (predefinito dell'immagine), `root` o uid 0.
    pub user_root: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EolCond {
    /// Prodotti della tabella `eol.json`: `os:<id>` o id di componente.
    pub products: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceCond {
    pub disk_pct: Option<u32>,
    pub mem_pct: Option<u32>,
}

/// Caso di prova dentro la regola: lo esegue la suite del crate.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Example {
    /// Fatti: stringa = valore, `null` = assente; quelli non elencati restano sconosciuti.
    #[serde(default)]
    pub facts: BTreeMap<String, Option<String>>,
    /// Parte dell'inventario (`ServerInventory` in JSON).
    #[serde(default)]
    pub inventory: Value,
    /// Data di valutazione (Unix); se manca, [`EXAMPLE_NOW`].
    pub now: Option<u64>,
    pub expect: Outcome,
}

/// 1 dicembre 2026: data fissa degli esempi, così restano veri anche più avanti.
pub const EXAMPLE_NOW: u64 = 1_796_083_200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Pass,
    Fail,
    /// Non valutabile: mancano i fatti. Mai trattato come "superata".
    Unknown,
}

/// Riga della tabella di fine supporto.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EolProduct {
    pub product: String,
    pub name: String,
    /// Ciclo (`"12"`, `"8.1"`) → data di fine supporto `AAAA-MM-GG`.
    pub cycles: BTreeMap<String, String>,
}

/// Regole incluse, già validate (un errore qui è un difetto del rilascio, coperto dai test).
pub fn builtin() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| parse_files(BUILTIN).unwrap_or_else(|e| panic!("regole incluse non valide: {e}")))
}

/// Tabella di fine supporto inclusa.
pub fn eol_table() -> &'static [EolProduct] {
    static EOL: OnceLock<Vec<EolProduct>> = OnceLock::new();
    EOL.get_or_init(|| serde_json::from_str(include_str!("../data/eol.json")).expect("data/eol.json non valido"))
}

/// Carica e valida file di regole: id unici e ben formati, almeno un esempio `pass` e uno `fail`.
pub fn parse_files(files: &[(&str, &str)]) -> Result<Vec<Rule>, String> {
    let mut out: Vec<Rule> = Vec::new();
    for (name, text) in files {
        let rules: Vec<Rule> = serde_json::from_str(text).map_err(|e| format!("{name}: {e}"))?;
        for r in rules {
            validate(&r).map_err(|e| format!("{name}: {}: {e}", r.id))?;
            if out.iter().any(|o| o.id == r.id) {
                return Err(format!("{name}: id duplicato {}", r.id));
            }
            out.push(r);
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

fn validate(r: &Rule) -> Result<(), String> {
    let ok_id = r.id.split('.').count() >= 2 && r.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-');
    if !ok_id {
        return Err("id non valido: minuscole, cifre, '-' e almeno un '.'".into());
    }
    for want in [Outcome::Pass, Outcome::Fail] {
        if !r.examples.iter().any(|e| e.expect == want) {
            return Err(format!("manca un esempio {want:?}"));
        }
    }
    check_when(&r.when)
}

fn check_when(w: &When) -> Result<(), String> {
    match w {
        When::All { all: v } | When::Any { any: v } if v.is_empty() => Err("all/any vuoto".into()),
        When::All { all: v } | When::Any { any: v } => v.iter().try_for_each(check_when),
        When::Port { port } if port.ports.is_empty() => Err("port senza porte".into()),
        When::Port { port } if port.ports.keys().any(|k| k.parse::<u16>().is_err()) => Err("port: chiave che non è una porta".into()),
        When::Eol { eol } if eol.products.iter().any(|p| !eol_table().iter().any(|e| &e.product == p)) => Err("prodotto non in eol.json".into()),
        When::Resource { resource: ResourceCond { disk_pct: None, mem_pct: None } } => Err("resource senza soglia".into()),
        When::Resource { resource: ResourceCond { disk_pct: Some(_), mem_pct: Some(_) } } => Err("resource: una soglia per regola".into()),
        When::Fact(f) => match f.op {
            Op::Absent => Ok(()),
            Op::In | Op::AnyIn if !f.value.is_array() => Err(format!("{}: value deve essere una lista", f.fact)),
            Op::Lt | Op::Gt | Op::AgeGt if !f.value.is_number() => Err(format!("{}: value deve essere un numero", f.fact)),
            Op::Eq | Op::Ne if !f.value.is_string() => Err(format!("{}: value deve essere una stringa", f.fact)),
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}
