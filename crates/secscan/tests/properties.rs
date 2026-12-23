//! Proprietà su versioni casuali: stesso ordinamento di `debversion` e `rpm-version` (solo
//! dev-dependency) e, su input qualunque, nessun panic e un ordine coerente.

use opskey_secscan::vercmp;
use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use std::cmp::Ordering;

/// Versioni valide e dense di casi limite (zeri, `~`, epoche, revisioni).
const DPKG: &str = "([0-3]:)?[0-9]([0-9]|a|z|A|\\.|\\+|~){0,8}(-([0-9]|a|\\.|\\+|~){1,4})?";
/// Il rilascio comincia con una cifra o una lettera: sui rilasci vuoti o di soli separatori
/// `rpm-version` non distingue "assente" da "vuoto", rpm sì.
const RPM: &str = "([0-3]:)?(0|1|9|10|a|b|Z|\\.|_|\\+|~|\\^){1,8}(-(0|1|10|a)(0|1|a|\\.|~|\\^){0,3})?";
/// Stringhe qualunque, più alfabeti che entrano nei rami dei tre algoritmi.
const ANY: &str = "\\PC{0,24}|[0-9a-z:._~^+-]{0,16}|[0-9]{1,3}(\\.[0-9]{1,3}){0,2}[a-z]?(_(rc|p|git|alpha)[0-9]{0,2}){0,2}(-r[0-9])?";

/// L'ordine secondo `debversion`, che mette un tratto numerico vuoto prima di `0` (`8+` < `8+0`);
/// per dpkg valgono uguale. Lo `0` aggiunto in coda a versione e revisione che finiscono senza
/// cifre non cambia l'ordine di dpkg e toglie quel caso all'oracolo.
fn oracle(a: &str, b: &str) -> Ordering {
    let parse = |s: &str| {
        let parts: Vec<String> = s
            .split('-')
            .map(|p| {
                if p.ends_with(|c: char| c.is_ascii_digit()) {
                    p.to_owned()
                } else {
                    format!("{p}0")
                }
            })
            .collect();
        parts.join("-").parse::<debversion::Version>().unwrap()
    };
    parse(a).cmp(&parse(b))
}

proptest! {
    // Seme fisso: la verifica dà lo stesso esito a ogni lancio.
    #![proptest_config(ProptestConfig { rng_seed: RngSeed::Fixed(1), ..ProptestConfig::with_cases(4000) })]

    #[test]
    fn same_order_as_debversion(a in DPKG, b in DPKG) {
        prop_assert_eq!(vercmp::dpkg(&a, &b), oracle(&a, &b));
    }

    /// Coppie vicine (una prolunga l'altra): due versioni indipendenti differiscono quasi subito.
    #[test]
    fn same_order_as_debversion_on_extensions(a in DPKG, tail in "(0|1|a|\\.|\\+|~){1,4}") {
        let b = format!("{a}{tail}");
        prop_assert_eq!(vercmp::dpkg(&a, &b), oracle(&a, &b));
    }

    #[test]
    fn same_order_as_rpm_version(a in RPM, b in RPM) {
        let (x, y) = (rpm_version::Evr::parse(&a), rpm_version::Evr::parse(&b));
        prop_assert_eq!(vercmp::rpm(&a, &b), x.cmp(&y));
    }

    #[test]
    fn total_order_on_any_input(a in ANY, b in ANY, c in ANY) {
        for compare in [vercmp::dpkg, vercmp::rpm, vercmp::apk] {
            prop_assert!(compare(&a, &a).is_eq());
            prop_assert_eq!(compare(&a, &b), compare(&b, &a).reverse());
            let mut sorted = [&a, &b, &c];
            sorted.sort_by(|x, y| compare(x, y));
            prop_assert!(compare(sorted[0], sorted[2]).is_le());
        }
    }
}
