//! `epoca:upstream-revisione`, con le regole di `dpkg --compare-versions`: `~` viene prima di
//! tutto (anche della fine), le lettere prima degli altri simboli.

use super::{num, split_evr, take};
use std::cmp::Ordering;

pub fn compare(a: &str, b: &str) -> Ordering {
    let ((ea, va, ra), (eb, vb, rb)) = (split_evr(a), split_evr(b));
    num(ea, eb)
        .then_with(|| part(va.as_bytes(), vb.as_bytes()))
        .then_with(|| part(ra.unwrap_or("").as_bytes(), rb.unwrap_or("").as_bytes()))
}

/// Peso di un carattere nei tratti non numerici; la cifra e la fine valgono zero.
fn order(c: Option<&u8>) -> i32 {
    match c {
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(b'~') => -1,
        Some(&c) if c.is_ascii_alphabetic() => c.into(),
        Some(&c) => i32::from(c) + 256,
    }
}

/// Alterna un tratto di non cifre (carattere per carattere) e un tratto di cifre (per valore).
fn part(mut a: &[u8], mut b: &[u8]) -> Ordering {
    let text = |s: &[u8]| s.first().is_some_and(|c| !c.is_ascii_digit());
    while !a.is_empty() || !b.is_empty() {
        while text(a) || text(b) {
            match order(a.first()).cmp(&order(b.first())) {
                // stesso peso non nullo: entrambi hanno lo stesso carattere
                Ordering::Equal => (a, b) = (&a[1..], &b[1..]),
                other => return other,
            }
        }
        let digits = num(take(&mut a, u8::is_ascii_digit), take(&mut b, u8::is_ascii_digit));
        if digits.is_ne() {
            return digits;
        }
    }
    Ordering::Equal
}
