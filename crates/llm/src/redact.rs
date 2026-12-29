//! Maschera i segreti più comuni nell'output del terminale prima che entri nel
//! contesto mandato al provider. Filtro al meglio: non garantisce di trovarli tutti.

use regex::{Captures, Regex};
use std::sync::LazyLock;

const MASK: &str = "[segreto omesso]";

static PEM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)").unwrap());
static BEARER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(bearer|basic)([ \t]+)[A-Za-z0-9._~+/=-]{8,}").unwrap());
static PASSWORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(password|passwd|passphrase)([ \t]*:[ \t]*)\S+").unwrap());
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\b([A-Za-z][A-Za-z0-9_.-]*)=("[^"\n]*"|'[^'\n]*'|\S+)"#).unwrap());
static TOKENS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsk-[A-Za-z0-9_-]{16,}|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}").unwrap());
/// Password negli URL (`https://utente:password@host`) e nelle opzioni (`--password x`).
static URL_USER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(://[^\s/:@]*:)(?:[^\s/@]+|[^\s@"'<>]+)@(sha\d+:)?"#).unwrap());
static OPTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?im)((?:^|[\s'"])--?[a-z-]*(?:password|passwd|secret|token|api-?key)[ \t]+)("[^"\n]*"|'[^'\n]*'|[^\s-]\S*)"#).unwrap());
static MYSQL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)(\bmysql\w*\b[^\n]*?\s-p)\S+").unwrap());

/// Il nome di una variabile indica un segreto (PASSWORD, SECRET, TOKEN, KEY, API…).
fn secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const SUFFIXES: [&str; 8] = ["password", "passwd", "secret", "token", "apikey", "secretkey", "accesskey", "privatekey"];
    const WORDS: [&str; 5] = ["key", "api", "pwd", "credentials", "auth"];
    SUFFIXES.iter().any(|s| lower.ends_with(s)) || lower.split(|c: char| !c.is_ascii_alphanumeric()).any(|t| WORDS.contains(&t))
}

pub fn redact_secrets(text: &str) -> String {
    let s = PEM.replace_all(text, MASK);
    let s = BEARER.replace_all(&s, |c: &Captures| format!("{}{}{MASK}", &c[1], &c[2]));
    let s = PASSWORD.replace_all(&s, |c: &Captures| format!("{}{}{MASK}", &c[1], &c[2]));
    let s = ASSIGN.replace_all(&s, |c: &Captures| if secret_name(&c[1]) { format!("{}={MASK}", &c[1]) } else { c[0].to_owned() });
    // `docker://nginx:1.25@sha256:…`: tag e impronta di un'immagine, non credenziali
    let s = URL_USER.replace_all(&s, |c: &Captures| if c.get(2).is_some() { c[0].to_owned() } else { format!("{}{MASK}@", &c[1]) });
    let s = OPTION.replace_all(&s, |c: &Captures| format!("{}{MASK}", &c[1]));
    let s = TOKENS.replace_all(&s, MASK);
    MYSQL.replace_all(&s, |c: &Captures| format!("{}{MASK}", &c[1])).into_owned()
}

#[cfg(test)]
mod tests {
    use super::redact_secrets as r;

    #[test]
    fn masks_secrets() {
        assert_eq!(r("DB_PASSWORD=hunter2 ok"), "DB_PASSWORD=[segreto omesso] ok");
        assert_eq!(r("export GITHUB_TOKEN=\"a b c\""), "export GITHUB_TOKEN=[segreto omesso]");
        assert_eq!(r("apiKey=xyz"), "apiKey=[segreto omesso]");
        assert_eq!(r("git clone https://u:hunter2@x.test/r"), "git clone https://u:[segreto omesso]@x.test/r");
        assert_eq!(r("https://u:p/ss@host e https://u:p/s@h"), "https://u:[segreto omesso]@host e https://u:[segreto omesso]@h");
        assert_eq!(r("tool --password 'a b' --api-key x1 --token-file f"), "tool --password [segreto omesso] --api-key [segreto omesso] --token-file f");
        assert_eq!(r("http://127.0.0.1:1430/a"), "http://127.0.0.1:1430/a");
        assert_eq!(r("Password: hunter2"), "Password: [segreto omesso]");
        assert_eq!(r("Authorization: Bearer abcdef123456.xyz"), "Authorization: Bearer [segreto omesso]");
        assert_eq!(r("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY-----\nfine"), "[segreto omesso]\nfine");
        assert_eq!(r("-----BEGIN RSA PRIVATE KEY-----\nAAAA"), "[segreto omesso]");
        assert_eq!(r("k sk-abcdefghijklmnop1234 e AKIAABCDEFGHIJKLMNOP e ghp_abcdefghijklmnopqrstuv"), "k [segreto omesso] e [segreto omesso] e [segreto omesso]");
        assert_eq!(r("$ mysql -u root -phunter2 db"), "$ mysql -u root -p[segreto omesso] db");
    }

    #[test]
    fn keeps_normal_text() {
        for t in ["ls -la\ntotal 4", "PATH=/usr/bin", "Password: \nnext", "mysql -u root -p mydb", "monkey=1 keyboard=us", "the bearer of news", "task sk-short", "mysql --port 3306", "csi-secret store", "docker://nginx:1.25@sha256:0a1b", "[\"http://h:80/a\",\"b@c\"]", "kube-token rotator 1.2", "access-token expired", "secrets-store-csi-driver", "-----BEGIN CERTIFICATE-----"] {
            assert_eq!(r(t), t);
        }
    }
}
