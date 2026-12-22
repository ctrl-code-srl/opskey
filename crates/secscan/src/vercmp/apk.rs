//! Versioni di Alpine: `numero{.numero}{lettera}{_suffisso{numero}}{~hash}{-rN}`.
//!
//! Scritto dal comportamento di `apk version -t` (i sorgenti e i test di apk-tools sono
//! GPL-2.0-only e non si copiano) e controllato con apk-tools 3.0.12; la 2.14 di Alpine 3.20
//! differisce solo su casi limite con componenti che iniziano per zero (16 coppie casuali su
//! circa 5000). La versione diventa una sequenza di pezzi e l'ordine di
//! [`Part`] dice tutto: si confrontano le due sequenze in ordine lessicografico.

use super::{take, trim_zeros};
use std::cmp::Ordering;

/// Dal più piccolo al più grande, a parità dei pezzi precedenti.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Part<'a> {
    /// `_alpha`, `_beta`, `_pre`, `_rc`: precedono la versione senza suffisso.
    Pre(usize),
    End,
    /// Coda fuori grammatica: confrontata come testo, per avere comunque un ordine totale.
    Invalid(&'a [u8]),
    Revision(Number<'a>),
    Hash(&'a [u8]),
    SuffixNumber(Number<'a>),
    /// `_cvs`, `_svn`, `_git`, `_hg`, `_p`: seguono la versione senza suffisso.
    Post(usize),
    Letter(u8),
    /// Componente dopo un punto che inizia con `0`: vale come decimali, confrontati come testo.
    Fraction(&'a [u8]),
    Number(Number<'a>),
}

/// Numero senza zeri iniziali: (lunghezza, cifre) ordina per valore.
type Number<'a> = (usize, &'a [u8]);

const PRE: [&str; 4] = ["alpha", "beta", "pre", "rc"];
const POST: [&str; 5] = ["cvs", "svn", "git", "hg", "p"];

pub fn compare(a: &str, b: &str) -> Ordering {
    parts(a.trim().as_bytes()).cmp(&parts(b.trim().as_bytes()))
}

fn number(digits: &[u8]) -> Number<'_> {
    let d = trim_zeros(digits);
    (d.len(), d)
}

fn parts(mut s: &[u8]) -> Vec<Part<'_>> {
    let mut out = Vec::new();
    let first = take(&mut s, u8::is_ascii_digit);
    if !first.is_empty() {
        out.push(Part::Number(number(first)));
        while s.first() == Some(&b'.') && s.get(1).is_some_and(u8::is_ascii_digit) {
            s = &s[1..];
            let d = take(&mut s, u8::is_ascii_digit);
            out.push(if d[0] == b'0' { Part::Fraction(d) } else { Part::Number(number(d)) });
        }
        if let Some(&c) = s.first().filter(|c| c.is_ascii_lowercase()) {
            out.push(Part::Letter(c));
            s = &s[1..];
        }
        while let Some(mut rest) = s.strip_prefix(b"_") {
            let name = take(&mut rest, u8::is_ascii_lowercase);
            let find = |list: &[&str]| list.iter().position(|x| x.as_bytes() == name);
            let Some(suffix) = find(&PRE).map(Part::Pre).or_else(|| find(&POST).map(Part::Post)) else { break };
            out.push(suffix);
            s = rest;
            let d = take(&mut s, u8::is_ascii_digit);
            if !d.is_empty() {
                out.push(Part::SuffixNumber(number(d)));
            }
        }
        if let Some(mut rest) = s.strip_prefix(b"~") {
            let hash = take(&mut rest, u8::is_ascii_hexdigit);
            if !hash.is_empty() {
                out.push(Part::Hash(hash));
                s = rest;
            }
        }
        if let Some(mut rest) = s.strip_prefix(b"-r") {
            let d = take(&mut rest, u8::is_ascii_digit);
            if !d.is_empty() {
                out.push(Part::Revision(number(d)));
                s = rest;
            }
        }
    }
    if !s.is_empty() {
        out.push(Part::Invalid(s));
    }
    out.push(Part::End);
    out
}
