//! `epoca:versione-rilascio`, con `rpmvercmp`: si confrontano i tratti di sole cifre o sole
//! lettere, i separatori non contano, `~` viene prima di tutto e `^` subito dopo la fine.

use super::{num, split_evr, take};
use std::cmp::Ordering;

/// Come `labelCompare` di rpm: a parità di versione, chi non ha il rilascio viene prima.
pub fn compare(a: &str, b: &str) -> Ordering {
    let ((ea, va, ra), (eb, vb, rb)) = (split_evr(a), split_evr(b));
    num(ea, eb).then_with(|| vercmp(va.as_bytes(), vb.as_bytes())).then_with(|| match (ra, rb) {
        (Some(x), Some(y)) => vercmp(x.as_bytes(), y.as_bytes()),
        _ => ra.is_some().cmp(&rb.is_some()),
    })
}

fn vercmp(mut a: &[u8], mut b: &[u8]) -> Ordering {
    let separator = |c: &u8| !c.is_ascii_alphanumeric() && *c != b'~' && *c != b'^';
    loop {
        take(&mut a, separator);
        take(&mut b, separator);
        let (x, y) = (a.first().copied(), b.first().copied());
        if x == Some(b'~') || y == Some(b'~') {
            if x != y {
                return if x == Some(b'~') { Ordering::Less } else { Ordering::Greater };
            }
        } else if x == Some(b'^') || y == Some(b'^') {
            if x != y {
                return match (x, y) {
                    (None, _) => Ordering::Less,
                    (_, None) => Ordering::Greater,
                    (Some(b'^'), _) => Ordering::Less,
                    _ => Ordering::Greater,
                };
            }
        } else {
            let (Some(x), Some(y)) = (x, y) else {
                // vince chi ha ancora qualcosa
                return x.is_some().cmp(&y.is_some());
            };
            // un tratto numerico batte sempre uno alfabetico
            let digits = x.is_ascii_digit();
            if digits != y.is_ascii_digit() {
                return digits.cmp(&!digits);
            }
            let ordering = if digits {
                num(take(&mut a, u8::is_ascii_digit), take(&mut b, u8::is_ascii_digit))
            } else {
                take(&mut a, u8::is_ascii_alphabetic).cmp(take(&mut b, u8::is_ascii_alphabetic))
            };
            if ordering.is_ne() {
                return ordering;
            }
            continue;
        }
        // stesso `~` o `^` da entrambe le parti
        (a, b) = (&a[1..], &b[1..]);
    }
}
