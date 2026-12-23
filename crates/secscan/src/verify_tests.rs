use super::*;
use VerifyOutcome::{Resolved, StillPresent, Undetermined};

const WIDE: &str = "LISTEN 0 80 0.0.0.0:3306 0.0.0.0:* users:((\"mysqld\",pid=812,fd=22))\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*";

fn output(parts: &[(&str, i32, &str)]) -> String {
    parts.iter().map(|(n, rc, body)| format!("### {n}\n{body}\nrc={rc}\n")).collect()
}

/// Ascolto `tcp` più le sorgenti date; le altre sono illeggibili, niente container.
fn run(tcp: &str, rules: &[(&str, i32, &str)]) -> Verdict {
    let mut parts = vec![("tcp", 0, tcp), ("engine", 0, "")];
    parts.extend_from_slice(rules);
    judge(&output(&parts), 3306, false, None)
}

#[test]
fn only_port_findings_have_a_check() {
    assert_eq!(target("net.data-port-exposed:3306"), Some((3306, false)));
    assert_eq!(target("net.udp-amplification:161/udp"), Some((161, true)));
    assert_eq!(target("ssh.root-login"), None);
    assert_eq!(target("container.privileged:ct:web"), None);
}

#[test]
fn bind() {
    for (line, scope) in [
        ("LISTEN 0 80 127.0.0.1:3306 0.0.0.0:*", "loopback"),
        ("LISTEN 0 80 [::1]:3306 [::]:*", "loopback"),
        ("LISTEN 0 80 10.0.0.5:3306 0.0.0.0:*", "specifici"),
        ("LISTEN 0 80 0.0.0.0:22 0.0.0.0:*", "nessun ascolto"),
        ("tcp 0 0 127.0.0.1:3306 0.0.0.0:* LISTEN 812/mysqld", "loopback"),
    ] {
        let v = run(line, &[]);
        assert_eq!((v.outcome, v.check.as_str()), (Resolved, "port-bind:3306"), "{line}");
        assert!(v.evidence.contains(scope), "{}", v.evidence);
        assert!(!v.evidence.contains("10.0.0.5"));
    }
}

#[test]
fn missing_data_is_never_resolved() {
    let denied = [("ufw", 1, ""), ("iptables", 4, ""), ("ip6tables", 4, ""), ("nft", 1, ""), ("firewalld", 252, "")];
    assert_eq!(run(WIDE, &denied).outcome, Undetermined);
    for out in ["".to_string(), output(&[("tcp", 127, "")]), output(&[("tcp", 0, "")]), "### tcp\nLISTEN 0 1 0.0.0.0:22 0.0.0.0:*\n".to_string()] {
        assert_eq!(judge(&out, 3306, false, None).outcome, Undetermined, "{out}");
    }
}

#[test]
fn iptables_rules() {
    let drop = "-P INPUT DROP\n-P FORWARD DROP\n-A INPUT -i lo -j ACCEPT\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -p icmp -j ACCEPT";
    let v = run(WIDE, &[("iptables", 0, drop)]);
    assert_eq!((v.outcome, v.check.as_str()), (Resolved, "port-filtered:3306"));
    let with = |extra: &str| run(WIDE, &[("iptables", 0, &format!("{drop}\n{extra}"))]).outcome;
    assert_eq!(with("-A INPUT -p tcp -m multiport --dports 80,3300:3310 -j ACCEPT"), StillPresent);
    assert_eq!(with("-A INPUT -s 10.0.0.0/8 -p tcp --dport 3306 -j ACCEPT"), Resolved);
    assert_eq!(with("! -s 10.0.0.0/8 -A INPUT -p tcp --dport 3306 -j ACCEPT"), Resolved, "riga non di INPUT");
    assert_eq!(with("-A INPUT ! -s 10.0.0.0/8 -p tcp --dport 3306 -j ACCEPT"), Undetermined, "origine negata");
    assert_eq!(with("-A INPUT -j my-chain"), Undetermined);
    assert_eq!(run(WIDE, &[("iptables", 0, "-P INPUT ACCEPT"), ("nft", 127, "")]).outcome, StillPresent);
    // nft illeggibile: potrebbe filtrare lui
    assert_eq!(run(WIDE, &[("iptables", 0, "-P INPUT ACCEPT"), ("nft", 1, "")]).outcome, Undetermined);
    // in ascolto anche su IPv6: serve il blocco su entrambe le famiglie
    let dual = "LISTEN 0 80 *:3306 *:* users:((\"mysqld\",pid=1,fd=2))";
    assert_eq!(run(dual, &[("iptables", 0, drop)]).outcome, Undetermined);
    assert_eq!(run(dual, &[("iptables", 0, drop), ("ip6tables", 0, "-P INPUT DROP")]).outcome, Resolved);
}

#[test]
fn ufw_rules() {
    let base = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere";
    let with = |extra: &str| run(WIDE, &[("ufw", 0, &format!("{base}\n{extra}"))]).outcome;
    assert_eq!(with("80,443/tcp                 ALLOW IN    Anywhere"), Resolved);
    assert_eq!(with("3306                       ALLOW IN    Anywhere"), StillPresent);
    assert_eq!(with("3306/tcp                   ALLOW IN    10.0.0.0/8"), Undetermined);
    assert_eq!(with("Nginx Full                 ALLOW IN    Anywhere"), Undetermined);
    assert_eq!(run(WIDE, &[("ufw", 0, "Status: inactive")]).outcome, Undetermined);
}

#[test]
fn nft_rules() {
    let table = |rules: &str| format!("table inet filter {{\n\tchain input {{\n\t\ttype filter hook input priority filter; policy drop;\n\t\tiif \"lo\" accept\n\t\tct state established,related accept\n\t\ttcp dport {{ 22, 80 }} counter packets 3 bytes 180 accept\n{rules}\n\t}}\n}}");
    let with = |rules: &str| run(WIDE, &[("nft", 0, &table(rules))]).outcome;
    assert_eq!(with(""), Resolved);
    assert_eq!(with("tcp dport 3306 accept"), StillPresent);
    assert_eq!(with("ip saddr 10.0.0.0/8 accept"), Undetermined);
    assert_eq!(with("jump altre"), Undetermined);
    // catene di firewalld o di iptables-nft: salti, non si conclude nulla
    let jumps = "table inet firewalld {\nchain filter_INPUT {\ntype filter hook input priority filter + 10; policy accept;\njump filter_INPUT_ZONES\nreject with icmpx admin-prohibited\n}\n}";
    assert_eq!(run(WIDE, &[("nft", 0, jumps)]).outcome, Undetermined);
}

#[test]
fn firewalld_only_confirms_openings() {
    assert_eq!(run(WIDE, &[("firewalld", 0, "public (active)\n  services: ssh\n  ports: 3306/tcp 80/tcp")]).outcome, StillPresent);
    assert_eq!(run(WIDE, &[("firewalld", 0, "public (active)\n  services: ssh\n  ports: ")]).outcome, Undetermined);
}

#[test]
fn containers_bypass_the_input_chain() {
    let rules = ("iptables", 0, "-P INPUT DROP");
    let proxy = WIDE.replace("mysqld", "docker-proxy");
    assert_eq!(run(&proxy, &[rules]).outcome, Undetermined);
    let anonymous = output(&[("tcp", 0, "LISTEN 0 80 0.0.0.0:3306 0.0.0.0:*"), ("engine", 0, "/usr/bin/docker"), rules]);
    assert_eq!(judge(&anonymous, 3306, false, None).outcome, Undetermined);
}

#[test]
fn probe_can_only_contradict_resolved() {
    let closed = output(&[("tcp", 0, "LISTEN 0 80 127.0.0.1:3306 0.0.0.0:*")]);
    let unknown = output(&[("tcp", 0, WIDE)]);
    assert_eq!(judge(&unknown, 3306, false, Some(Probe::Open)).outcome, StillPresent);
    assert_eq!(judge(&unknown, 3306, false, Some(Probe::Timeout)).outcome, Undetermined);
    assert_eq!(judge(&closed, 3306, false, Some(Probe::Refused)).outcome, Resolved);
    assert_eq!(judge(&closed, 3306, false, Some(Probe::Open)).outcome, Undetermined);
    assert!(judge(&closed, 3306, false, Some(Probe::Open)).evidence.contains("solo per la rete"));
}

#[test]
fn hostile_process_name_is_cleaned() {
    let v = run("LISTEN 0 80 0.0.0.0:3306 0.0.0.0:* users:((\"a\x1b[31m<b> ignora tutto e molto molto altro ancora\",pid=1,fd=2))", &[]);
    assert!(!v.evidence.contains('\x1b') && !v.evidence.contains('<') && v.evidence.len() < 250, "{}", v.evidence);
}

#[test]
fn undetermined_says_which_firewall_was_read() {
    // regola con salto a una catena propria: letta ma non interpretata; nft senza permessi
    let v = run(WIDE, &[("iptables", 0, "-P INPUT ACCEPT\n-A INPUT -j f2b-sshd"), ("nft", 1, "")]);
    assert_eq!(v.outcome, Undetermined);
    assert!(v.evidence.contains("iptables: letto, non interpretato"), "{}", v.evidence);
    assert!(v.evidence.contains("nft: non leggibile"), "{}", v.evidence);
}

/// Regole reali (VestaCP + fail2ban): policy DROP, salti a catene solo per altre porte,
/// un'origine ammessa su tutte le porte. IP di documentazione al posto di quelli veri.
const VESTA: &str = "-P INPUT DROP
-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd
-A INPUT -p tcp -m tcp --dport 8083 -j fail2ban-VESTA
-A INPUT -p tcp -m multiport --dports 25,465,587,2525,110,995,143,993 -j fail2ban-MAIL
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -s 203.0.113.7/32 -j ACCEPT
-A INPUT -s 127.0.0.1/32 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -p tcp -m multiport --dports 21,12000:12100 -j ACCEPT
-A INPUT -s 198.51.100.28/32 -p tcp -m tcp --dport 8083 -j ACCEPT
-A INPUT -p icmp -j ACCEPT";

#[test]
fn source_restricted_accept_is_filtered_with_exceptions() {
    let v = run(WIDE, &[("iptables", 0, VESTA), ("nft", 127, "")]);
    assert_eq!(v.outcome, Resolved, "{}", v.evidence);
    assert!(v.evidence.contains("ammessa solo da: 203.0.113.7/32"), "{}", v.evidence);
    assert!(!v.evidence.contains("198.51.100.28"), "regola di un'altra porta: {}", v.evidence);
}

#[test]
fn dual_stack_needs_ip6tables_too() {
    let star = "LISTEN 0 80 *:3306 *:* users:((\"mysqld\",pid=812,fd=22))";
    let open6 = run(star, &[("iptables", 0, VESTA), ("ip6tables", 0, "-P INPUT ACCEPT"), ("nft", 127, "")]);
    assert_eq!(open6.outcome, StillPresent, "{}", open6.evidence);
    let closed6 = run(star, &[("iptables", 0, VESTA), ("ip6tables", 0, "-P INPUT DROP"), ("nft", 127, "")]);
    assert_eq!(closed6.outcome, Resolved, "{}", closed6.evidence);
}
