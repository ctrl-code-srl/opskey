//! Confronto delle versioni dei pacchetti, come fanno dpkg, rpm e apk. Le funzioni accettano
//! qualunque stringa (i dati arrivano dal server, non sono fidati): niente panic, e le cifre si
//! confrontano come testo, senza limiti di grandezza.

mod apk;
mod dpkg;
mod rpm;

pub use apk::compare as apk;
pub use dpkg::compare as dpkg;
pub use rpm::compare as rpm;

use std::cmp::Ordering;

/// Confronta due sequenze di cifre ASCII per valore.
fn num(a: &[u8], b: &[u8]) -> Ordering {
    let (a, b) = (trim_zeros(a), trim_zeros(b));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn trim_zeros(d: &[u8]) -> &[u8] {
    &d[d.iter().take_while(|&&c| c == b'0').count()..]
}

/// Toglie e restituisce il prefisso i cui byte soddisfano `f`.
fn take<'a>(s: &mut &'a [u8], f: impl Fn(&u8) -> bool) -> &'a [u8] {
    let (head, tail) = s.split_at(s.iter().take_while(|&c| f(c)).count());
    *s = tail;
    head
}

/// Scompone `[epoca:]versione[-rilascio]`. L'epoca vale solo se è fatta di cifre (assente = 0);
/// il rilascio è ciò che segue l'ultimo `-`.
fn split_evr(v: &str) -> (&[u8], &str, Option<&str>) {
    let v = v.trim();
    let (epoch, rest) = match v.split_once(':') {
        Some((e, rest)) if e.bytes().all(|c| c.is_ascii_digit()) => (e, rest),
        _ => ("", v),
    };
    match rest.rsplit_once('-') {
        Some((ver, rel)) => (epoch.as_bytes(), ver, Some(rel)),
        None => (epoch.as_bytes(), rest, None),
    }
}
