//! Scansione in sola lettura di un server per la mappa dell'architettura.
//!
//! Un solo script fisso ([`SCRIPT`], mostrato all'utente prima della prima
//! esecuzione) passato a `sh -s` su un canale exec: niente sudo, niente
//! scritture, ogni sonda limitata da `timeout 3`. Non legge variabili d'ambiente,
//! file di configurazione né righe di comando dei processi (possono contenere
//! segreti): solo nomi, versioni, porte e risorse. L'uscita viene dal server e
//! non è fidata: [`parse`] la ripulisce e la accorcia.

use std::collections::{BTreeMap, BTreeSet};

use termadv_vault::{Component, Container, Disk, ListenPort, NetAddr, ServerInventory};

/// Script eseguito sul server. Le sezioni iniziano con `### termadv:<nome>`.
pub const SCRIPT: &str = r####"PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
t() { if command -v timeout >/dev/null 2>&1; then timeout 3 "$@"; else "$@"; fi; }
s() { echo "### termadv:$1"; }
v() { n=$1; shift; command -v "$1" >/dev/null 2>&1 || return 0; printf '%s\t' "$n"; t "$@" 2>&1 | head -n 2 | tr '\n\t' '  '; echo; }
s hostname; t hostname 2>/dev/null
s uname; t uname -srm 2>/dev/null
s os; cat /etc/os-release 2>/dev/null
s uptime; t uptime -p 2>/dev/null || t uptime 2>/dev/null
s cpu; t nproc 2>/dev/null
s cpuinfo; t env LC_ALL=C lscpu 2>/dev/null || grep -m1 'model name' /proc/cpuinfo 2>/dev/null
s load; cat /proc/loadavg 2>/dev/null
s virt; t systemd-detect-virt 2>/dev/null
s boot; t uptime -s 2>/dev/null
s mem; t free -m 2>/dev/null
s disk; t df -hPTl -x tmpfs -x devtmpfs -x overlay -x squashfs 2>/dev/null
s ip; t ip -br addr 2>/dev/null
s ports; t ss -tlnpH 2>/dev/null || t netstat -tlnp 2>/dev/null
s services; t systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null
s docker; t docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Status}}\t{{.Label "com.docker.compose.project"}}' 2>/dev/null
s podman; t podman ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Status}}\t{{index .Labels "com.docker.compose.project"}}' 2>/dev/null
s pkg
t dpkg-query -W -f='${Package}\t${Version}\t${db:Status-Abbrev}\n' nginx nginx-core apache2 haproxy caddy 'php*-fpm' 'php*-cli' 'mysql-server*' 'mariadb-server*' 'postgresql-1*' redis-server 'mongodb*-server' rabbitmq-server elasticsearch docker-ce docker.io containerd containerd.io podman netbird wireguard-tools openssh-server certbot fail2ban 2>/dev/null
t rpm -q --qf '%{NAME}\t%{VERSION}\tii\n' nginx httpd haproxy caddy php-fpm php-cli mysql-server mariadb-server postgresql-server redis mongodb-org-server rabbitmq-server elasticsearch docker-ce containerd.io podman netbird wireguard-tools openssh-server certbot fail2ban 2>/dev/null
s bin
v nginx nginx -v
v apache apache2 -v
v apache httpd -v
v haproxy haproxy -v
v traefik traefik version
v caddy caddy version
v php php -v
v node node -v
v python python3 --version
v java java -version
v dotnet dotnet --version
v go go version
v mysql mysqld --version
v mysql mariadb --version
v mysql mysql --version
v postgres psql --version
v redis redis-server --version
v mongod mongod --version
v docker docker --version
v containerd containerd --version
v podman podman --version
v k3s k3s --version
v kubectl kubectl version --client
v netbird netbird version
v wireguard wg --version
v openssh ssh -V
v certbot certbot --version
"####;

/// Uscita massima letta dal server.
pub const MAX_OUTPUT: usize = 1024 * 1024;

/// Componente noto: come riconoscerlo da pacchetti, processi in ascolto,
/// servizi attivi e porte standard. `*` nei pattern vale "qualsiasi sequenza".
struct Def {
    id: &'static str,
    name: &'static str,
    kind: &'static str,
    pkgs: &'static [&'static str],
    procs: &'static [&'static str],
    services: &'static [&'static str],
    ports: &'static [u16],
}

#[rustfmt::skip]
const DEFS: &[Def] = &[
    Def { id: "nginx", name: "nginx", kind: "web", pkgs: &["nginx", "nginx-core"], procs: &["nginx"], services: &["nginx"], ports: &[] },
    Def { id: "apache", name: "Apache httpd", kind: "web", pkgs: &["apache2", "httpd"], procs: &["apache2", "httpd"], services: &["apache2", "httpd"], ports: &[] },
    Def { id: "haproxy", name: "HAProxy", kind: "web", pkgs: &["haproxy"], procs: &["haproxy"], services: &["haproxy"], ports: &[] },
    Def { id: "traefik", name: "Traefik", kind: "web", pkgs: &[], procs: &["traefik"], services: &["traefik"], ports: &[] },
    Def { id: "caddy", name: "Caddy", kind: "web", pkgs: &["caddy"], procs: &["caddy"], services: &["caddy"], ports: &[] },
    Def { id: "php-fpm", name: "PHP-FPM", kind: "app", pkgs: &["php*-fpm", "php-fpm"], procs: &["php-fpm*"], services: &["php*-fpm"], ports: &[9000] },
    Def { id: "php", name: "PHP", kind: "runtime", pkgs: &["php*-cli", "php-cli"], procs: &[], services: &[], ports: &[] },
    Def { id: "node", name: "Node.js", kind: "runtime", pkgs: &[], procs: &["node", "nodejs"], services: &[], ports: &[] },
    Def { id: "python", name: "Python", kind: "runtime", pkgs: &[], procs: &["python*", "gunicorn", "uvicorn"], services: &[], ports: &[] },
    Def { id: "java", name: "Java", kind: "runtime", pkgs: &[], procs: &["java"], services: &[], ports: &[] },
    Def { id: "dotnet", name: ".NET", kind: "runtime", pkgs: &[], procs: &["dotnet"], services: &[], ports: &[] },
    Def { id: "go", name: "Go", kind: "runtime", pkgs: &[], procs: &[], services: &[], ports: &[] },
    Def { id: "mysql", name: "MySQL / MariaDB", kind: "data", pkgs: &["mysql-server*", "mariadb-server*"], procs: &["mysqld", "mariadbd"], services: &["mysql", "mysqld", "mariadb"], ports: &[3306] },
    Def { id: "postgres", name: "PostgreSQL", kind: "data", pkgs: &["postgresql-1*", "postgresql-server"], procs: &["postgres*"], services: &["postgresql*"], ports: &[5432] },
    Def { id: "redis", name: "Redis", kind: "data", pkgs: &["redis-server", "redis"], procs: &["redis-server*"], services: &["redis*"], ports: &[6379] },
    Def { id: "mongod", name: "MongoDB", kind: "data", pkgs: &["mongodb*-server"], procs: &["mongod"], services: &["mongod"], ports: &[27017] },
    Def { id: "rabbitmq", name: "RabbitMQ", kind: "data", pkgs: &["rabbitmq-server"], procs: &["beam.smp"], services: &["rabbitmq-server"], ports: &[5672] },
    Def { id: "elasticsearch", name: "Elasticsearch", kind: "data", pkgs: &["elasticsearch"], procs: &[], services: &["elasticsearch"], ports: &[9200] },
    Def { id: "docker", name: "Docker", kind: "container", pkgs: &["docker-ce", "docker.io"], procs: &["dockerd"], services: &["docker"], ports: &[] },
    Def { id: "containerd", name: "containerd", kind: "container", pkgs: &["containerd", "containerd.io"], procs: &["containerd"], services: &["containerd"], ports: &[] },
    Def { id: "podman", name: "Podman", kind: "container", pkgs: &["podman"], procs: &[], services: &[], ports: &[] },
    Def { id: "k3s", name: "k3s", kind: "container", pkgs: &[], procs: &["k3s-server", "k3s-agent", "k3s"], services: &["k3s*"], ports: &[6443] },
    Def { id: "kubectl", name: "kubectl", kind: "container", pkgs: &[], procs: &[], services: &[], ports: &[] },
    Def { id: "netbird", name: "NetBird", kind: "network", pkgs: &["netbird"], procs: &["netbird"], services: &["netbird"], ports: &[] },
    Def { id: "wireguard", name: "WireGuard", kind: "network", pkgs: &["wireguard-tools"], procs: &[], services: &["wg-quick@*"], ports: &[] },
    Def { id: "openssh", name: "OpenSSH", kind: "security", pkgs: &["openssh-server"], procs: &["sshd"], services: &["ssh", "sshd"], ports: &[22] },
    Def { id: "certbot", name: "Certbot", kind: "security", pkgs: &["certbot"], procs: &[], services: &[], ports: &[] },
    Def { id: "fail2ban", name: "Fail2ban", kind: "security", pkgs: &["fail2ban"], procs: &["fail2ban-server"], services: &["fail2ban"], ports: &[] },
];

/// `*` = qualsiasi sequenza (anche vuota); il resto è letterale.
fn glob(pat: &str, s: &str) -> bool {
    match pat.split_once('*') {
        None => pat == s,
        Some((head, tail)) => s.strip_prefix(head).is_some_and(|rest| (0..=rest.len()).filter(|&i| rest.is_char_boundary(i)).any(|i| glob(tail, &rest[i..]))),
    }
}

/// Testo dal server: senza caratteri di controllo e accorciato.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

/// Prima sequenza `cifre.cifre[.cifre…]` (anche con suffisso tipo `p1`) nel testo.
fn first_version(s: &str) -> String {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let start = i;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
                i += 1;
            }
            let num = s[start..i].trim_end_matches('.');
            if num.contains('.') {
                // suffisso breve tipo OpenSSH `9.2p1`
                let mut end = start + num.len();
                if end < b.len() && b[end] == b'p' {
                    let digits = b[end + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
                    if digits > 0 {
                        end += 1 + digits;
                    }
                }
                return s[start..end].to_string();
            }
        }
        i += 1;
    }
    String::new()
}

fn sections(out: &str) -> BTreeMap<&str, Vec<&str>> {
    let mut map: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut cur = "";
    for line in out.lines() {
        if let Some(name) = line.trim().strip_prefix("### termadv:") {
            cur = name.trim();
            map.entry(cur).or_default();
        } else if !cur.is_empty() && !line.trim().is_empty() {
            map.entry(cur).or_default().push(line);
        }
    }
    map
}

/// Riga di `ss -tlnpH` o `netstat -tlnp` → porta in ascolto (solo nome del processo).
fn parse_port(line: &str) -> Option<ListenPort> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let (local, process) = match f.first()? {
        &"LISTEN" => (*f.get(3)?, line.split_once("((\"").and_then(|(_, r)| r.split_once('"')).map(|(p, _)| p).unwrap_or("")),
        t if t.starts_with("tcp") => (*f.get(3)?, f.get(6).and_then(|p| p.split_once('/')).map(|(_, n)| n.trim_end_matches(':')).unwrap_or("")),
        _ => return None,
    };
    let (addr, port) = local.rsplit_once(':')?;
    Some(ListenPort { port: port.parse().ok()?, addr: clean(addr.trim_matches(['[', ']']), 64), process: clean(process, 64) })
}

/// Interpreta l'uscita di [`SCRIPT`] (anche parziale).
pub fn parse(out: &str) -> ServerInventory {
    let sec = sections(out);
    let lines = |name: &str| sec.get(name).cloned().unwrap_or_default();
    let first = |name: &str| lines(name).first().map(|l| clean(l, 200)).unwrap_or_default();
    let mut inv = ServerInventory { hostname: first("hostname"), kernel: first("uname"), uptime: first("uptime"), ..Default::default() };
    let os_text = format!("{}\n{}", inv.kernel, lines("os").join("\n"));
    inv.os = crate::ssh::parse_os(&os_text).map(|o| o.pretty_name).unwrap_or_default();
    inv.cpus = first("cpu").parse().unwrap_or(0);
    // `free -m`: colonne totale e usata delle righe `Mem:` e `Swap:`
    let free = |row: &str| {
        let l = lines("mem").into_iter().find(|l| l.starts_with(row)).unwrap_or_default();
        let f: Vec<u64> = l.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
        (f.first().copied().unwrap_or(0), f.get(1).copied().unwrap_or(0))
    };
    (inv.mem_total_mb, inv.mem_used_mb) = free("Mem:");
    (inv.swap_total_mb, inv.swap_used_mb) = free("Swap:");
    // `lscpu` (locale C) o, in mancanza, la riga `model name` di /proc/cpuinfo
    let cpu: BTreeMap<String, String> = lines("cpuinfo").iter().filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.split_whitespace().collect::<Vec<_>>().join(" "))).collect();
    let num = |k: &str| cpu.get(k).and_then(|v| v.parse::<u32>().ok());
    inv.cpu_model = clean(cpu.get("model name").map(String::as_str).unwrap_or(""), 120);
    inv.cpu_cores = num("core(s) per socket").zip(num("socket(s)")).map(|(c, s)| c * s).unwrap_or(0);
    inv.arch = clean(cpu.get("architecture").map(String::as_str).or_else(|| inv.kernel.split_whitespace().nth(2)).unwrap_or(""), 30);
    inv.load = clean(&first("load").split_whitespace().take(3).collect::<Vec<_>>().join(" "), 40);
    inv.virt = clean(&first("virt"), 40);
    inv.boot = clean(&first("boot"), 40);
    for l in lines("disk").iter().skip(1).take(50) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 7 {
            inv.disks.push(Disk { fs_type: clean(f[1], 20), size: clean(f[2], 20), used: clean(f[3], 20), use_pct: clean(f[5], 8), mount: clean(&f[6..].join(" "), 200) });
        }
    }
    for l in lines("ip").iter().take(50) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 2 && f[0] != "lo" {
            inv.addresses.push(NetAddr { iface: clean(f[0], 40), state: clean(f[1], 20), addrs: f[2..].iter().take(8).map(|a| clean(a, 64)).collect() });
        }
    }
    let mut seen = BTreeSet::new();
    for p in lines("ports").iter().filter_map(|l| parse_port(l)) {
        if seen.insert((p.port, p.process.clone())) && inv.ports.len() < 200 {
            inv.ports.push(p);
        }
    }
    inv.ports.sort_by_key(|p| p.port);
    inv.services = lines("services").iter().filter_map(|l| l.split_whitespace().next()).map(|s| clean(s.trim_end_matches(".service"), 100)).take(300).collect();

    for (engine, sec_name) in [("docker", "docker"), ("podman", "podman")] {
        for l in lines(sec_name).iter().take(200) {
            // campi scelti nello script: niente comando né altre etichette (possono contenere segreti)
            let f: Vec<&str> = l.split('\t').collect();
            let field = |i: usize, max: usize| f.get(i).map(|x| clean(x, max)).unwrap_or_default();
            let (name, project) = (field(0, 200), field(4, 100));
            if f.len() >= 4 && !name.is_empty() {
                let project = if project == "<no value>" { String::new() } else { project };
                inv.containers.push(Container { id: format!("ct:{name}"), image: field(1, 200), ports: field(2, 300), status: field(3, 60), project, engine: engine.into(), name });
            }
        }
    }

    // versioni: binari prima, poi pacchetti
    let mut versions: BTreeMap<&str, (String, &str)> = BTreeMap::new();
    for l in lines("bin") {
        if let Some((id, text)) = l.split_once('\t') {
            let ver = first_version(text);
            if let Some(d) = DEFS.iter().find(|d| d.id == id.trim())
                && !ver.is_empty()
            {
                versions.entry(d.id).or_insert((ver, "binary"));
            }
        }
    }
    for l in lines("pkg") {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() < 3 || !f[2].trim().starts_with("ii") || f[1].trim().is_empty() {
            continue;
        }
        if let Some(d) = DEFS.iter().find(|d| d.pkgs.iter().any(|p| glob(p, f[0].trim()))) {
            versions.entry(d.id).or_insert_with(|| (first_version(f[1]), "package"));
        }
    }

    let mut comps: Vec<Component> = Vec::new();
    // porte pubblicate dai container (`0.0.0.0:5432->5432/tcp`): non sono servizi dell'host
    let mut claimed: BTreeSet<u16> = inv.containers.iter().flat_map(|c| c.ports.split(", ")).filter_map(|p| p.split("->").next()?.rsplit(':').next()?.parse().ok()).collect();
    for d in DEFS {
        let mut ports: Vec<u16> = inv.ports.iter().filter(|p| d.procs.iter().any(|pat| glob(pat, &p.process))).map(|p| p.port).collect();
        // senza root `ss` non mostra i processi: porta standard come indizio
        ports.extend(inv.ports.iter().filter(|p| p.process.is_empty() && d.ports.contains(&p.port) && !claimed.contains(&p.port)).map(|p| p.port));
        ports.sort_unstable();
        ports.dedup();
        let running = inv.services.iter().any(|s| d.services.iter().any(|pat| glob(pat, s)));
        let ver = versions.get(d.id);
        if ver.is_none() && ports.is_empty() && !running {
            continue;
        }
        claimed.extend(ports.iter().copied());
        let (version, source) = ver.cloned().unwrap_or_else(|| (String::new(), if ports.is_empty() { "service" } else { "port" }));
        comps.push(Component { id: d.id.into(), name: d.name.into(), version, kind: d.kind.into(), ports, source: source.into() });
    }
    // processi in ascolto non riconosciuti (esclusi quelli dei container)
    let mut other: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    for p in inv.ports.iter().filter(|p| !p.process.is_empty() && !claimed.contains(&p.port) && !p.process.starts_with("docker-proxy") && !p.process.starts_with("rootlessport") && !p.process.starts_with("conmon")) {
        other.entry(p.process.clone()).or_default().push(p.port);
    }
    for (name, mut ports) in other.into_iter().take(40) {
        ports.dedup();
        comps.push(Component { id: format!("proc:{name}"), name, version: String::new(), kind: "app".into(), ports, source: "port".into() });
    }
    inv.components = comps;
    inv
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "### termadv:hostname
web1
### termadv:uname
Linux 6.1.0-18-amd64 x86_64
### termadv:os
PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"
### termadv:uptime
up 3 weeks, 2 days
### termadv:cpu
4
### termadv:cpuinfo
Architecture:                       x86_64
CPU(s):                             4
Model name:                         Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz
Thread(s) per core:                 2
Core(s) per socket:                 1
Socket(s):                          2
### termadv:load
0.12 0.30 0.25 1/234 5678
### termadv:virt
kvm
### termadv:boot
2024-01-15 08:30:12
### termadv:mem
               total        used        free      shared  buff/cache   available
Mem:            7951        2100        1200          50        4650        5500
Swap:           1023           0        1023
### termadv:disk
Filesystem     Type  Size  Used Avail Use% Mounted on
/dev/sda1      ext4   78G   21G   53G  29% /
### termadv:ip
lo               UNKNOWN        127.0.0.1/8 ::1/128
eth0             UP             10.0.0.5/24 fe80::1/64
### termadv:ports
LISTEN 0      511          0.0.0.0:80        0.0.0.0:*    users:((\"nginx\",pid=812,fd=6),(\"nginx\",pid=811,fd=6))
LISTEN 0      511             [::]:80           [::]:*    users:((\"nginx\",pid=812,fd=7))
LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:((\"sshd\",pid=600,fd=3))
LISTEN 0      80         127.0.0.1:3306      0.0.0.0:*    users:((\"mariadbd\",pid=900,fd=20))
LISTEN 0      4096       0.0.0.0:5432      0.0.0.0:*    users:((\"docker-proxy\",pid=1200,fd=4))
LISTEN 0      511        127.0.0.1:3000      0.0.0.0:*    users:((\"node\",pid=1500,fd=18))
LISTEN 0      511        127.0.0.1:8081      0.0.0.0:*    users:((\"myapp\",pid=1600,fd=3))
LISTEN 0      511        0.0.0.0:6379      0.0.0.0:*
### termadv:services
nginx.service loaded active running A high performance web server
php8.2-fpm.service loaded active running The PHP 8.2 FastCGI Process Manager
docker.service loaded active running Docker Application Container Engine
### termadv:docker
shop-db-1\tpostgres:16\t0.0.0.0:5432->5432/tcp\tUp 2 days\tshop
riga sbagliata
### termadv:podman
solo\tredis:7\t\tUp 1 hour\t<no value>
### termadv:pkg
nginx\t1.22.1-9\tii
php8.2-fpm\t8.2.7-1~deb12u1\tii
mariadb-server\t1:10.11.4-1~deb12u1\tii
apache2\t\tun
openssh-server\t1:9.2p1-2+deb12u1\tii
### termadv:bin
nginx\tnginx version: nginx/1.22.1
node\tv20.11.0
openssh\tOpenSSH_9.2p1 Debian-2+deb12u1, OpenSSL 3.0.11 19 Sep 2023
docker\tDocker version 24.0.7, build afdd53b
java\tbash: java: comando non trovato
";

    #[test]
    fn sample_output_is_parsed() {
        let inv = parse(SAMPLE);
        assert_eq!((inv.hostname.as_str(), inv.os.as_str(), inv.cpus), ("web1", "Debian GNU/Linux 12 (bookworm)", 4));
        assert_eq!((inv.mem_total_mb, inv.mem_used_mb, inv.swap_total_mb, inv.swap_used_mb), (7951, 2100, 1023, 0));
        assert_eq!((inv.cpu_model.as_str(), inv.cpu_cores, inv.arch.as_str()), ("Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz", 2, "x86_64"));
        assert_eq!((inv.load.as_str(), inv.virt.as_str(), inv.boot.as_str()), ("0.12 0.30 0.25", "kvm", "2024-01-15 08:30:12"));
        assert_eq!(inv.disks.len(), 1);
        assert_eq!((inv.disks[0].mount.as_str(), inv.disks[0].use_pct.as_str()), ("/", "29%"));
        assert_eq!(inv.addresses.len(), 1, "lo escluso");
        assert_eq!(inv.ports.iter().filter(|p| p.port == 80).count(), 1, "v4/v6 dello stesso processo uniti");
        assert_eq!(inv.services, ["nginx", "php8.2-fpm", "docker"]);
        assert_eq!(inv.containers.len(), 2);
        assert_eq!((inv.containers[1].engine.as_str(), inv.containers[1].project.as_str()), ("podman", ""));
        let c = &inv.containers[0];
        assert_eq!((c.id.as_str(), c.image.as_str(), c.project.as_str()), ("ct:shop-db-1", "postgres:16", "shop"));

        let comp = |id: &str| inv.components.iter().find(|c| c.id == id).unwrap_or_else(|| panic!("manca {id}"));
        assert_eq!((comp("nginx").version.as_str(), comp("nginx").ports.as_slice(), comp("nginx").source.as_str()), ("1.22.1", &[80][..], "binary"));
        assert_eq!((comp("php-fpm").version.as_str(), comp("php-fpm").kind.as_str()), ("8.2.7", "app"));
        assert_eq!((comp("mysql").version.as_str(), comp("mysql").ports.as_slice()), ("10.11.4", &[3306][..]));
        assert_eq!(comp("openssh").version, "9.2p1");
        assert_eq!(comp("node").version, "20.11.0");
        assert_eq!(comp("docker").version, "24.0.7");
        assert_eq!(comp("redis").ports, [6379], "porta standard senza processo");
        assert_eq!(comp("proc:myapp").ports, [8081]);
        assert!(inv.components.iter().all(|c| c.id != "apache" && c.id != "java" && c.id != "postgres" && !c.id.contains("docker-proxy")));
    }

    #[test]
    fn helpers() {
        assert!(glob("php*-fpm", "php8.2-fpm") && glob("wg-quick@*", "wg-quick@wg0") && glob("nginx", "nginx"));
        assert!(!glob("php*-fpm", "php8.2-cli") && !glob("nginx", "nginx-core"));
        assert_eq!(first_version("go version go1.21.5 linux/amd64"), "1.21.5");
        assert_eq!(first_version("openjdk version \"17.0.9\" 2023-10-17"), "17.0.9");
        assert_eq!(first_version("Server version: Apache/2.4.57 (Debian)"), "2.4.57");
        assert_eq!(first_version("1:2.4.57-2"), "2.4.57");
        assert_eq!(first_version("non trovato"), "");
        let p = parse_port("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      600/sshd: /usr/sbin").unwrap();
        assert_eq!((p.port, p.process.as_str()), (22, "sshd"));
    }

    #[test]
    fn hostile_or_empty_output() {
        assert_eq!(parse(""), ServerInventory::default());
        // senza lscpu: modello da /proc/cpuinfo, architettura da uname
        let inv = parse("### termadv:uname\nLinux 6.1.0 aarch64\n### termadv:cpuinfo\nmodel name\t: ARM  Cortex-A72\n### termadv:mem\nMem: 100 50\n");
        assert_eq!((inv.cpu_model.as_str(), inv.cpu_cores, inv.arch.as_str(), inv.swap_total_mb), ("ARM Cortex-A72", 0, "aarch64", 0));
        // scansioni salvate prima dei nuovi campi
        let old: ServerInventory = serde_json::from_str(r#"{"hostname":"x","cpus":2,"mem_total_mb":10}"#).unwrap();
        assert_eq!((old.cpus, old.cpu_model.as_str(), old.swap_total_mb), (2, "", 0));
        // senza root: la porta 5432 senza processo è del container, non un PostgreSQL dell'host
        let inv = parse("### termadv:ports\nLISTEN 0 1 0.0.0.0:5432 0.0.0.0:*\nLISTEN 0 1 0.0.0.0:6379 0.0.0.0:*\n### termadv:docker\ndb\tpostgres:16\t0.0.0.0:5432->5432/tcp, [::]:5432->5432/tcp\tUp\t\n");
        assert_eq!(inv.components.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), ["redis"]);
        let inv = parse("### termadv:hostname\nx\u{1b}[31my\n### termadv:bin\nnginx\tnginx/1.2\u{7}\n### termadv:ports\nLISTEN 0 1 0.0.0.0:99999 x\n");
        assert_eq!(inv.hostname, "x[31my");
        assert!(inv.ports.is_empty(), "porta fuori intervallo scartata");
        assert_eq!(inv.components[0].version, "1.2");
    }
}
