//! Vettori di confronto. Sono stati ricontrollati sugli strumenti originali: `dpkg
//! --compare-versions` (Debian trixie), `rpm.vercmp` (Rocky Linux 9) e `apk version -t`
//! (apk-tools 3.0.12).

use opskey_secscan::vercmp;
use std::cmp::Ordering;

fn check(compare: fn(&str, &str) -> Ordering, vectors: &[(&str, &str, &str)]) {
    for &(a, op, b) in vectors {
        let expected = match op {
            "<" => Ordering::Less,
            "=" => Ordering::Equal,
            ">" => Ordering::Greater,
            _ => panic!("operatore {op}"),
        };
        assert_eq!(compare(a, b), expected, "{a} {op} {b}");
        assert_eq!(compare(b, a), expected.reverse(), "{b} contro {a}");
    }
}

/// Fine della stringa, `0` e `~` dopo un simbolo, anche con revisione ed epoca. `debversion`
/// sbaglia quelli in cui un tratto numerico vuoto incontra uno `0`.
#[test]
fn dpkg_trailing_symbols() {
    check(vercmp::dpkg, &[
        ("8+", ">", "8+0~"),
        ("8+", ">", "8+~"),
        ("8+", "=", "8+0"),
        ("8+", ">", "8+00~"),
        ("8a", ">", "8a0~"),
        ("8.", ">", "8.0~"),
        ("8~", ">", "8~0~"),
        ("8", "<", "8+0~"),
        ("8", ">", "8~"),
        ("8", "=", "8-0"),
        ("8", ">", "8-0~"),
        ("1-a", ">", "1-a0~"),
        ("1-a.", ">", "1-a.0~"),
        ("8+-1", ">", "8+0~-1"),
        ("1:8+", ">", "1:8+0~"),
    ]);
}

/// Dalla suite di dpkg (`Dpkg_Version.t`, GPL-2+).
#[test]
fn dpkg() {
    check(vercmp::dpkg, &[
        ("1.0-1", "<", "2.0-2"),
        ("2.2~rc-4", "<", "2.2-1"),
        ("1.0000-1", "=", "1.0-1"),
        ("1", "=", "0:1"),
        ("0", "=", "0:0-0"),
        ("2:2.5", ">", "1:7.5"),
        ("1:0foo", ">", "0foo"),
        ("0foo", ">", "0fo"),
        ("0foo-0", "<", "0foo+"),
        ("0foo~1", "<", "0foo"),
        ("0foo~foo+Bar", "<", "0foo~foo+bar"),
        ("0foo~~", "<", "0foo~"),
        ("1~", "<", "1"),
        ("12345+that-really-is-some-ver-0", "<", "12345+that-really-is-some-ver-10"),
        ("0foo-0", "<", "0foo-01"),
        ("0foo.bar", ">", "0foobar"),
        ("0foo.bar", ">", "0foo1bar"),
        ("0foo1bar-1", "<", "0foobar-1"),
        ("0foo2.0", ">", "0foo2"),
        ("0foo2.0.0", "<", "0foo2.10.0"),
        ("0foo2.1", "<", "0foo2.10"),
        ("1.09", "=", "1.9"),
        ("1.0.8+nmu1", ">", "1.0.8"),
        ("3.11", ">", "3.10+nmu1"),
        ("0.9j-20080306-4", ">", "0.9i-20070324-2"),
        ("1.2.0~b7-1", ">", "1.2.0~b6-1"),
        ("1.011-1", ">", "1.06-2"),
        ("4.6.99+svn6582-1", ">", "4.6.99+svn6496-1"),
        ("2:2.3.2-2+lenny2", ">", "2:2.3.2-2"),
        ("1:3.8.1-1", ">", "3.8.GA-1"),
        ("1.0.1+gpl-1", ">", "1.0.1-2"),
    ]);
}

/// Dalla suite di rpm (`rpmvercmp.at`, GPL-2+); in coda epoca e rilascio.
#[test]
fn rpm() {
    check(vercmp::rpm, &[
        ("1.0", "=", "1.0"),
        ("1.0", "<", "2.0"),
        ("2.0", "<", "2.0.1"),
        ("2.0.1a", ">", "2.0.1"),
        ("5.5p1", "<", "5.5p2"),
        ("5.5p1", "<", "5.5p10"),
        ("10xyz", "<", "10.1xyz"),
        ("xyz10", "<", "xyz10.1"),
        ("xyz.4", "<", "8"),
        ("xyz.4", "<", "2"),
        ("5.6p1", "<", "6.5p1"),
        ("6.0.rc1", ">", "6.0"),
        ("10b2", ">", "10a1"),
        ("1.0a", "<", "1.0aa"),
        ("10.0001", "=", "10.1"),
        ("10.0001", "<", "10.0039"),
        ("4.999.9", "<", "5.0"),
        ("20101121", "<", "20101122"),
        ("2.0", "=", "2_0"),
        ("a+", "=", "a_"),
        ("_+", "=", "+_"),
        ("+", "=", "_"),
        ("1.0~rc1", "<", "1.0"),
        ("1.0~rc1", "<", "1.0~rc2"),
        ("1.0~rc1~git123", "<", "1.0~rc1"),
        ("1.0^", ">", "1.0"),
        ("1.0^git1", ">", "1.0"),
        ("1.0^git1", "<", "1.0^git2"),
        ("1.0^git1", "<", "1.01"),
        ("1.0^20160101", "<", "1.0.1"),
        ("1.0^20160102", ">", "1.0^20160101^git1"),
        ("1.0~rc1^git1", ">", "1.0~rc1"),
        ("1.0^git1~pre", "<", "1.0^git1"),
        ("1b.fc17", "<", "1.fc17"),
        ("1g.fc17", ">", "1.fc17"),
        ("1.1.α", "=", "1.1.β"),
        ("1:1.0-1", ">", "2.0-1"),
        ("0:1.0-1", "=", "1.0-1"),
        ("3.0.7-25.el9_3", ">", "3.0.7-24.el9"),
        ("1.0", "<", "1.0-1"),
    ]);
}

/// Scritti per questo progetto (i dati di test di apk-tools sono GPL-2.0-only).
#[test]
fn apk() {
    check(vercmp::apk, &[
        ("1.0", "=", "1.0"),
        ("1.2", "<", "1.10"),
        ("1.0", "<", "1.0.1"),
        ("2", ">", "1.9.9"),
        ("1.0", "<", "1.0a"),
        ("1.0a", "<", "1.0b"),
        ("1.0z", "<", "1.0.1"),
        ("1.0_alpha", "<", "1.0_beta"),
        ("1.0_beta", "<", "1.0_pre"),
        ("1.0_pre", "<", "1.0_rc"),
        ("1.0_rc", "<", "1.0"),
        ("1.0_rc", "<", "1.0_rc1"),
        ("1.0_rc2", "<", "1.0_rc10"),
        ("1.0", "<", "1.0_cvs"),
        ("1.0_cvs", "<", "1.0_svn"),
        ("1.0_svn", "<", "1.0_git"),
        ("1.0_git", "<", "1.0_hg"),
        ("1.0_hg", "<", "1.0_p"),
        ("1.0_p1", "<", "1.0.1"),
        ("1.0_rc1", "<", "1.0_rc1_p1"),
        ("1.0_p1_rc1", "<", "1.0_p1"),
        ("1.0", "<", "1.0-r0"),
        ("1.0-r1", "<", "1.0-r2"),
        ("1.0-r9", "<", "1.0-r10"),
        ("1.0-r5", "<", "1.0_p1-r0"),
        ("1.0_rc1-r9", "<", "1.0-r0"),
        ("3.1.4-r5", "<", "3.1.4-r6"),
        // componenti che iniziano con zero: confronto come decimali
        ("1.01", "<", "1.1"),
        ("1.02", ">", "1.011"),
        ("1.0", "<", "1.00"),
        ("01.0", "=", "1.0"),
    ]);
}

/// Numeri più grandi di qualunque intero: niente overflow.
#[test]
fn huge_numbers() {
    let (small, big) = ("9".repeat(100), format!("1{}", "0".repeat(100)));
    for (compare, release) in [(vercmp::dpkg as fn(&str, &str) -> Ordering, "-"), (vercmp::rpm, "-"), (vercmp::apk, "-r")] {
        assert_eq!(compare(&small, &big), Ordering::Less);
        assert_eq!(compare(&format!("1.0{release}{small}"), &format!("1.0{release}{big}")), Ordering::Less);
    }
    assert_eq!(vercmp::dpkg(&format!("{big}:1"), &format!("{small}:2")), Ordering::Greater);
}
