//! Proprietà su versioni casuali: stesso ordinamento di `debversion` e `rpm-version` (solo
//! dev-dependency) e, su input qualunque, nessun panic e un ordine coerente.

use opskey_secscan::vercmp;
use proptest::prelude::*;

/// Versioni valide e dense di casi limite (zeri, `~`, epoche, revisioni).
const DPKG: &str = "([0-3]:)?[0-9]([0-9]|a|z|A|\\.|\\+|~){0,8}(-([0-9]|a|\\.|\\+|~){1,4})?";
/// Il rilascio comincia con una cifra o una lettera: sui rilasci vuoti o di soli separatori
/// `rpm-version` non distingue "assente" da "vuoto", rpm sì.
const RPM: &str = "([0-3]:)?(0|1|9|10|a|b|Z|\\.|_|\\+|~|\\^){1,8}(-(0|1|10|a)(0|1|a|\\.|~|\\^){0,3})?";
/// Stringhe qualunque, più alfabeti che entrano nei rami dei tre algoritmi.
const ANY: &str = "\\PC{0,24}|[0-9a-z:._~^+-]{0,16}|[0-9]{1,3}(\\.[0-9]{1,3}){0,2}[a-z]?(_(rc|p|git|alpha)[0-9]{0,2}){0,2}(-r[0-9])?";

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn same_order_as_debversion(a in DPKG, b in DPKG) {
        let parse = |s: &str| s.parse::<debversion::Version>().unwrap();
        prop_assert_eq!(vercmp::dpkg(&a, &b), parse(&a).cmp(&parse(&b)));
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
