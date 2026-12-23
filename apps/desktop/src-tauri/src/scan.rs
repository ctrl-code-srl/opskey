//! Scansione in sola lettura di un server: mappa dell'architettura e inventario di sicurezza.
//!
//! Un solo script fisso ([`SCRIPT`], mostrato all'utente prima della prima
//! esecuzione) passato a `sh -s` su un canale exec: niente sudo, niente
//! scritture, ogni sonda limitata da `timeout`. Non legge variabili d'ambiente
//! né righe di comando dei processi e non riporta contenuti di file: dai file di
//! configurazione estrae solo le chiavi di una lista fissa (possono contenere
//! segreti). L'uscita viene dal server e non è fidata: [`parse`] la ripulisce e
//! la accorcia. Un fatto non letto resta sconosciuto, mai "assente".

use std::collections::{BTreeMap, BTreeSet};

use opskey_vault::{Component, Container, ContainerSecurity, Disk, Fact, KernelInfo, ListenPort, NetAddr, OsRelease, Package, ServerInventory};

/// Script eseguito sul server. Le sezioni iniziano con `### opskey:<nome>`.
pub const SCRIPT: &str = r####"PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
t() { if command -v timeout >/dev/null 2>&1; then timeout 3 "$@"; else "$@"; fi; }
tl() { if command -v timeout >/dev/null 2>&1; then timeout 30 "$@"; else "$@"; fi; }
h() { command -v "$1" >/dev/null 2>&1; }
# fatto: chiave, esito (v valore, a assente, u sconosciuto), valore
f() { printf '%s\t%s\t%s\n' "$1" "$2" "$3"; }
s() { echo "### opskey:$1"; }
v() { n=$1; shift; h "$1" || return 0; o=$(t "$@" 2>&1 | head -n 2 | tr '\n\t' '  ' | cut -c 1-300); printf '%s\t%s\n' "$n" "$o"; }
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
s bin
# sonde in parallelo (ognuna stampa una riga sola); stesso componente = stesso gruppo, in ordine
v nginx nginx -v &
{ v apache apache2 -v; v apache httpd -v; } &
v haproxy haproxy -v &
v traefik traefik version &
v caddy caddy version &
v php php -v &
v node node -v &
v python python3 --version &
v java java -version &
v dotnet dotnet --version &
v go go version &
{ v mysql mysqld --version; v mysql mariadb --version; v mysql mysql --version; } &
v postgres psql --version &
v redis redis-server --version &
v mongod mongod --version &
v docker docker --version &
v containerd containerd --version &
v podman podman --version &
v k3s k3s --version &
v kubectl kubectl version --client &
v netbird netbird version &
v wireguard wg --version &
v openssh ssh -V &
v certbot certbot --version &
wait
s udp; t ss -ulnpH 2>/dev/null || t netstat -ulnp 2>/dev/null
s facts
uid=$(id -u 2>/dev/null)
if [ -n "$uid" ]; then f user.uid v "$uid"; else f user.uid u; fi
if h ss || h netstat; then f ports v ok; f udp v ok; else f ports u; f udp u; fi
if h systemctl && t systemctl list-units --no-legend >/dev/null 2>&1; then f services v ok; else f services u; fi
f kernel.running v "$(uname -r 2>/dev/null)"
f kernel.build v "$(uname -v 2>/dev/null)"
if [ -r /proc/version_signature ]; then f kernel.signature v "$(cat /proc/version_signature 2>/dev/null)"; fi
if [ -e /var/run/reboot-required ]; then f kernel.reboot_required v yes
elif h apt-get; then f kernel.reboot_required a
else f kernel.reboot_required u; fi
for k in kernel.randomize_va_space net.ipv4.ip_forward net.ipv4.conf.all.rp_filter kernel.unprivileged_bpf_disabled; do
  p=/proc/sys/$(echo "$k" | tr . /)
  if [ ! -d /proc/sys ]; then f "sysctl.$k" u
  elif [ ! -e "$p" ]; then f "sysctl.$k" a
  elif x=$(cat "$p" 2>/dev/null); then f "sysctl.$k" v "$x"
  else f "sysctl.$k" u; fi
done
# account: solo da /etc/passwd, mai /etc/shadow
if [ -r /etc/passwd ]; then
  f accounts.uid0 v "$(awk -F: '$1!~/^#/ && $3=="0"{n++} END{print n+0}' /etc/passwd)"
  f accounts.login v "$(awk -F: '$1!~/^#/ && NF>=7 && $7!~/(nologin|false|sync|shutdown|halt)$/{printf "%s%s",s,$1; s=","}' /etc/passwd)"
else f accounts.uid0 u; f accounts.login u; fi
# firewall: stato dei servizi; le regole solo se leggibili (di norma serve root)
fw() {
  if ! h "$1"; then f "firewall.$2" a; return; fi
  x=; h systemctl && x=$(t systemctl is-active "$2" 2>/dev/null)
  case $x in active) f "firewall.$2" v active;; inactive|failed) f "firewall.$2" v inactive;; *) f "firewall.$2" u;; esac
}
fw ufw ufw; fw firewall-cmd firewalld; fw nft nftables
if ! h ufw; then f firewall.ufw.enabled a
elif [ ! -r /etc/ufw/ufw.conf ]; then f firewall.ufw.enabled u
elif grep -qi '^ENABLED=yes' /etc/ufw/ufw.conf; then f firewall.ufw.enabled v yes
else f firewall.ufw.enabled v no; fi
if [ "$uid" = 0 ]; then
  ok=; bad=
  n=; if h nft; then if n=$(t nft list ruleset 2>/dev/null); then ok=1; else bad=1; fi; fi
  i=; if h iptables; then if i=$(t iptables -S INPUT 2>/dev/null); then ok=1; else bad=1; fi; fi
  if printf '%s\n%s\n' "$n" "$i" | grep -Eq 'hook input|^-A INPUT|^-P INPUT (DROP|REJECT)'; then f firewall.rules v yes
  elif [ -n "$ok" ] && [ -z "$bad" ]; then f firewall.rules v no
  else f firewall.rules u; fi
else f firewall.rules u; fi
# aggiornamenti automatici e data degli indici
if h apt-config; then
  if ! h unattended-upgrade; then f updates.auto a
  else case $(t apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null) in ''|*'"0"'*) f updates.auto v no;; *) f updates.auto v yes;; esac; fi
elif h dnf; then
  if ! h dnf-automatic; then f updates.auto a
  elif ! h systemctl; then f updates.auto u
  else case $(t systemctl is-active dnf-automatic.timer dnf-automatic-install.timer 2>/dev/null) in *inactive*active*|active*|*"
active"*) f updates.auto v yes;; *inactive*) f updates.auto v no;; *) f updates.auto u;; esac; fi
elif h apk; then f updates.auto a
else f updates.auto u; fi
x=$(stat -c %Y /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists/*Release /var/cache/dnf/*/repodata/repomd.xml /var/cache/apk/APKINDEX* 2>/dev/null | sort -n | tail -n 1)
if [ -n "$x" ]; then f updates.index_time v "$x"; else f updates.index_time u; fi
# sshd: configurazione effettiva se permessa, altrimenti le sole chiavi della lista dai file
sshd_keys='^(permitrootlogin|passwordauthentication|permitemptypasswords|pubkeyauthentication|x11forwarding|maxauthtries|protocol|kbdinteractiveauthentication|challengeresponseauthentication)$'
sc() {
  [ -r "$1" ] || { f sshd.unreadable v 1; return; }
  [ "$2" -lt 5 ] || return
  awk -v keys="$sshd_keys" '{sub(/^[ \t]+/,""); sub(/\r$/,"")} /^#/||/^$/{next}
    {k=$0; sub(/[ \t=].*$/,"",k); k=tolower(k); x=$0; sub(/^[^ \t=]+[ \t=]+/,"",x); sub(/[ \t]+#.*$/,"",x); gsub(/"/,"",x)}
    k=="match"{exit}
    k=="include"{print k, x; next}
    k~keys{split(x,a,/[ \t]+/); print k, a[1]}' "$1" |
  while read -r k x; do
    if [ "$k" != include ]; then f "sshd.$k" v "$x"; continue; fi
    set -f
    for p in $x; do
      set +f
      case $p in /*) ;; *) p=/etc/ssh/$p;; esac
      d=${p%/*}
      if [ -d "$d" ] && { [ ! -r "$d" ] || [ ! -x "$d" ]; }; then f sshd.unreadable v 1; fi
      for g in $p; do if [ -e "$g" ]; then (sc "$g" $(($2 + 1))); fi; done
    done
    set +f
  done
}
sshd=$(command -v sshd)
if [ -n "$sshd" ] && x=$(t "$sshd" -T 2>/dev/null) && [ -n "$x" ]; then
  f sshd.source v effective
  printf '%s\n' "$x" | awk -v keys="$sshd_keys" '$1~keys{printf "sshd.%s\tv\t%s\n",$1,$2}'
elif [ -e /etc/ssh/sshd_config ]; then f sshd.source v config; sc /etc/ssh/sshd_config 0
elif [ -n "$sshd" ]; then f sshd.source u
else f sshd.source a; fi
# container: del modello fisso di `inspect` niente ambiente, comando o etichette
for e in docker podman; do
  if ! h "$e"; then f "$e" a
  elif ! t "$e" ps -q >/dev/null 2>&1; then f "$e" u
  elif [ "$e" = podman ] && [ "$uid" != 0 ]; then f "$e" v rootless
  else f "$e" v ok; fi
done
for e in docker podman; do
  h "$e" || continue
  ids=$(t "$e" ps -q 2>/dev/null)
  [ -n "$ids" ] || continue
  s "$e-inspect"; tl "$e" inspect --format '{{.Name}}{{"\t"}}{{.HostConfig.Privileged}}{{"\t"}}{{.HostConfig.NetworkMode}}{{"\t"}}{{.Config.User}}{{"\t"}}{{range .Mounts}}{{.Source}}|{{end}}' $ids 2>/dev/null
done
# tutti i pacchetti; `#rc` in coda dice se l'elenco è completo
s pkgs
if [ -s /var/lib/dpkg/status ] && h dpkg-query; then
  echo '#manager dpkg'
  tl dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n' 2>/dev/null; echo "#rc $?"
elif [ -e /lib/apk/db/installed ]; then
  echo '#manager apk'
  tl awk '/^P:/{p=substr($0,3)} /^V:/{v=substr($0,3)} /^o:/{o=substr($0,3)} /^A:/{a=substr($0,3)} /^$/{if(p!="")print p"\t"v"\t"o"\t"a; p=v=o=a=""} END{if(p!="")print p"\t"v"\t"o"\t"a}' /lib/apk/db/installed 2>/dev/null; echo "#rc $?"
elif h rpm; then
  echo '#manager rpm'
  tl rpm -qa --qf '%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{VENDOR}\n' 2>/dev/null; echo "#rc $?"
else echo '#manager none'; fi
# origine apt dei pacchetti dei componenti: sorgenti con la loro origine (`o=`), poi la policy di ognuno
if [ -s /var/lib/dpkg/status ] && h apt-cache && h dpkg-query; then
  s aptorigin
  t apt-cache policy 2>/dev/null | grep -E '^ *-?[0-9]+ [^ ]+/|^ +release ' | head -n 300
  for p in $(t dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' nginx nginx-core apache2 haproxy caddy 'php*-fpm' 'php*-cli' 'php*-common' nodejs python3 'python3.*-minimal' 'openjdk*-jre-headless' 'mariadb-server*' 'mysql*-server*' 'postgresql-1*' postgresql redis-server 'mongodb*-server' mongodb-org-server rabbitmq-server elasticsearch docker-ce docker.io containerd.io containerd podman openssh-server openssl certbot fail2ban netbird wireguard-tools "linux-image-$(uname -r)" 2>/dev/null | awk '$1=="ii"{print $2}' | head -n 40); do
    echo "#pkg $p"; t apt-cache policy "$p" 2>/dev/null | head -n 30
  done
fi
"####;

/// Uscita massima letta dal server.
pub const MAX_OUTPUT: usize = 2 * 1024 * 1024;

/// Spazio massimo dell'elenco pacchetti nella voce salvata (JSON): la busta del
/// sync accetta 256 KiB di testo cifrato per tutta la voce. Oltre, l'elenco non
/// si salva e `packages` resta sconosciuto: mai un elenco parziale.
const MAX_PACKAGES_JSON: usize = 180 * 1024;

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
        if let Some(name) = line.trim().strip_prefix("### opskey:") {
            cur = name.trim();
            map.entry(cur).or_default();
        } else if !cur.is_empty() && !line.trim().is_empty() {
            map.entry(cur).or_default().push(line);
        }
    }
    map
}

/// `/etc/os-release`: solo i campi che servono a scegliere gli avvisi.
fn os_release(lines: &[&str]) -> OsRelease {
    let get = |key: &str| lines.iter().find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('=')).map(|v| clean(v.trim().trim_matches(['"', '\'']), 100)).unwrap_or_default();
    OsRelease { id: get("ID"), id_like: get("ID_LIKE"), version_id: get("VERSION_ID"), codename: get("VERSION_CODENAME") }
}

/// Righe `chiave\tesito\tvalore` della sezione `facts`. Per sshd vale la prima
/// occorrenza; dopo un file illeggibile le chiavi mancanti restano sconosciute.
fn facts(lines: &[&str]) -> BTreeMap<String, Fact> {
    let mut map = BTreeMap::new();
    if lines.is_empty() {
        return map; // sezione non arrivata: tutto resta sconosciuto
    }
    let mut unreadable = false;
    for l in lines.iter().take(500) {
        let mut f = l.splitn(3, '\t');
        let (Some(key), Some(state)) = (f.next(), f.next()) else { continue };
        let mut key = clean(key, 80);
        if key == "sshd.unreadable" {
            unreadable = true;
            continue;
        }
        if unreadable && key.starts_with("sshd.") && key != "sshd.source" {
            continue;
        }
        if key == "sshd.challengeresponseauthentication" {
            key = "sshd.kbdinteractiveauthentication".into();
        }
        let fact = match state {
            "v" => Fact::Value(clean(f.next().unwrap_or(""), 2000)),
            "a" => Fact::Absent,
            _ => Fact::Unknown,
        };
        map.entry(key).or_insert(fact);
    }
    let source = map.get("sshd.source").cloned();
    for k in SSHD_KEYS {
        let missing = match source {
            Some(Fact::Value(_)) if !unreadable => Fact::Absent,
            Some(Fact::Absent) => Fact::Absent,
            _ => Fact::Unknown,
        };
        map.entry(format!("sshd.{k}")).or_insert(missing);
    }
    // "no" solo se le regole sono state lette e nessun firewall è attivo
    let is = |k: &str, v: &str| map.get(k) == Some(&Fact::Value(v.into()));
    let active = if is("firewall.firewalld", "active") || is("firewall.nftables", "active") || is("firewall.ufw.enabled", "yes") || is("firewall.rules", "yes") {
        Fact::Value("yes".into())
    } else if is("firewall.rules", "no") {
        Fact::Value("no".into())
    } else {
        Fact::Unknown
    };
    map.insert("firewall.active".into(), active);
    map
}

const SSHD_KEYS: &[&str] = &["permitrootlogin", "passwordauthentication", "permitemptypasswords", "pubkeyauthentication", "x11forwarding", "maxauthtries", "protocol", "kbdinteractiveauthentication"];

/// Sezione `pkgs` → (gestore, pacchetti ordinati). `None` = elenco non
/// attendibile: comando fallito, scaduto o uscita troncata.
fn packages(lines: &[&str]) -> Option<(&'static str, Vec<Package>)> {
    let manager = match lines.first()?.strip_prefix("#manager ")?.trim() {
        "dpkg" => "dpkg",
        "rpm" => "rpm",
        "apk" => "apk",
        "none" => return Some(("", Vec::new())),
        _ => return None,
    };
    if lines.last()?.trim() != "#rc 0" {
        return None;
    }
    // il sorgente si salva solo se diverso dal binario
    let differs = |a: String, b: &str| if a == b { String::new() } else { a };
    let mut list: Vec<Package> = lines[1..lines.len() - 1]
        .iter()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').map(str::trim).collect();
            let field = |i: usize| f.get(i).map(|x| clean(x, 200)).filter(|x| x != "(none)").unwrap_or_default();
            let mut p = Package { name: field(0), ..Default::default() };
            match manager {
                // `ii`, `hi` (bloccato)…: conta lo stato "installato", seconda lettera
                "dpkg" if f.get(4)?.chars().nth(1) == Some('i') => {
                    if let Some((name, arch)) = p.name.split_once(':') {
                        (p.name, p.arch) = (name.to_string(), arch.to_string());
                    }
                    p.version = field(1);
                    p.source = differs(field(2), &p.name);
                    p.source_version = differs(field(3), &p.version);
                }
                "apk" if f.len() >= 4 => {
                    p.version = field(1);
                    p.source = differs(field(2), &p.name);
                    p.arch = field(3);
                }
                "rpm" if f.len() >= 7 && p.name != "gpg-pubkey" => {
                    let (epoch, version, release) = (field(1), field(2), field(3));
                    let vr = format!("{version}-{release}");
                    p.version = if epoch.is_empty() || epoch == "0" { vr.clone() } else { format!("{epoch}:{vr}") };
                    p.arch = field(4);
                    // `bash-5.1.8-9.el9.src.rpm` → sorgente `bash`, versione `5.1.8-9.el9`
                    let src = field(5);
                    let mut parts = src.strip_suffix(".src.rpm").unwrap_or("").rsplitn(3, '-');
                    if let (Some(r), Some(v), Some(name)) = (parts.next(), parts.next(), parts.next()) {
                        p.source = differs(name.to_string(), &p.name);
                        p.source_version = differs(format!("{v}-{r}"), &vr);
                    }
                    p.vendor = field(6);
                }
                _ => return None,
            }
            (!p.name.is_empty() && !p.version.is_empty()).then_some(p)
        })
        .collect();
    list.sort_by(|a, b| (&a.name, &a.arch, &a.version).cmp(&(&b.name, &b.arch, &b.version)));
    Some((manager, list))
}

/// Versione del pacchetto del kernel in esecuzione, se fra gli installati.
fn kernel_package(running: &str, manager: &str, list: &[Package]) -> String {
    let found = list.iter().find(|p| match manager {
        "dpkg" => p.name.strip_prefix("linux-image-").is_some_and(|r| r.strip_prefix("unsigned-").unwrap_or(r) == running),
        "rpm" => matches!(p.name.as_str(), "kernel" | "kernel-core" | "kernel-uek" | "kernel-uek-core") && format!("{}.{}", p.version.rsplit(':').next().unwrap_or(""), p.arch) == running,
        // `6.6.30-0-lts` in esecuzione = pacchetto `linux-lts` `6.6.30-r0`
        "apk" => running.rsplit_once('-').is_some_and(|(_, flavor)| p.name.strip_prefix("linux-") == Some(flavor) && format!("{}-{flavor}", p.version.replace("-r", "-")) == running),
        _ => false,
    });
    found.map(|p| p.version.clone()).unwrap_or_default()
}

/// Riga di `ss -tlnpH` o `netstat -tlnp` → porta in ascolto (solo nome del processo).
fn parse_port(line: &str) -> Option<ListenPort> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let (local, process) = match f.first()? {
        &"LISTEN" | &"UNCONN" => (*f.get(3)?, line.split_once("((\"").and_then(|(_, r)| r.split_once('"')).map(|(p, _)| p).unwrap_or("")),
        // netstat: per UDP manca la colonna dello stato
        t if t.starts_with("tcp") || t.starts_with("udp") => (*f.get(3)?, f.iter().skip(5).find_map(|p| p.split_once('/')).map(|(_, n)| n.trim_end_matches(':')).unwrap_or("")),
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
    inv.os_release = os_release(&lines("os"));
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
    let mut seen = BTreeSet::new();
    inv.udp_ports = lines("udp").iter().filter_map(|l| parse_port(l)).filter(|p| seen.insert((p.port, p.process.clone()))).take(200).collect();
    inv.udp_ports.sort_by_key(|p| p.port);
    inv.services = lines("services").iter().filter_map(|l| l.split_whitespace().next()).map(|s| clean(s.trim_end_matches(".service"), 100)).take(300).collect();

    for (engine, sec_name) in [("docker", "docker"), ("podman", "podman")] {
        for l in lines(sec_name).iter().take(200) {
            // campi scelti nello script: niente comando né altre etichette (possono contenere segreti)
            let f: Vec<&str> = l.split('\t').collect();
            let field = |i: usize, max: usize| f.get(i).map(|x| clean(x, max)).unwrap_or_default();
            let (name, project) = (field(0, 200), field(4, 100));
            if f.len() >= 4 && !name.is_empty() {
                let project = if project == "<no value>" { String::new() } else { project };
                inv.containers.push(Container { id: format!("ct:{name}"), image: field(1, 200), ports: field(2, 300), status: field(3, 60), project, engine: engine.into(), name, security: None });
            }
        }
    }

    for engine in ["docker", "podman"] {
        for l in lines(&format!("{engine}-inspect")).iter().take(200) {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() < 5 || !matches!(f[1], "true" | "false") {
                continue;
            }
            let name = clean(f[0].trim_start_matches('/'), 200);
            if let Some(c) = inv.containers.iter_mut().find(|c| c.engine == engine && c.name == name) {
                let mounts = f[4].split('|').map(|m| clean(m, 200)).filter(|m| !m.is_empty()).take(20).collect();
                c.security = Some(ContainerSecurity { privileged: f[1] == "true", network_mode: clean(f[2], 100), user: clean(f[3], 100), mounts });
            }
        }
    }

    inv.facts = facts(&lines("facts"));
    let pkgs = packages(&lines("pkgs"));
    let (manager, list) = pkgs.clone().unwrap_or_default();
    let fact = |k: &str| match inv.fact(k) {
        Fact::Value(v) => v,
        _ => String::new(),
    };
    inv.kernel_info = KernelInfo {
        running: clean(&fact("kernel.running"), 100),
        build: clean(&fact("kernel.build"), 200),
        signature: clean(&fact("kernel.signature"), 200),
        package_version: kernel_package(&fact("kernel.running"), manager, &list),
        reboot_required: inv.fact("kernel.reboot_required"),
    };
    inv.facts.retain(|k, _| !k.starts_with("kernel."));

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
    for p in &list {
        if let Some(d) = DEFS.iter().find(|d| d.pkgs.iter().any(|pat| glob(pat, &p.name))) {
            versions.entry(d.id).or_insert_with(|| (first_version(&p.version), "package"));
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
    let fits = serde_json::to_string(&list).is_ok_and(|j| j.len() <= MAX_PACKAGES_JSON);
    let outcome = match pkgs {
        Some(("", _)) => Fact::Absent,
        Some(_) if fits && !list.is_empty() => Fact::Value(manager.into()),
        _ => Fact::Unknown,
    };
    if !list.is_empty() {
        inv.facts.insert("packages.count".into(), Fact::Value(list.len().to_string()));
    }
    if matches!(outcome, Fact::Value(_)) {
        inv.packages = list;
    }
    if sec.contains_key("pkgs") {
        inv.facts.insert("packages".into(), outcome);
    }
    inv.facts.extend(apt_origins(&lines("aptorigin")));
    inv
}

/// Fatti `origin.<pacchetto>` (`opskey_secscan::component::ORIGIN_FACT`) dalla sezione
/// `aptorigin`: origini (`o=` del Release) dei repository che offrono la versione installata.
/// Nessun repository = assente; una sorgente di cui non si conosce l'origine = sconosciuto.
fn apt_origins(lines: &[&str]) -> BTreeMap<String, Fact> {
    // "500 http://deb.debian.org/debian bookworm/main amd64 Packages" → origine della riga `release` seguente
    let mut table: BTreeMap<&str, String> = BTreeMap::new();
    let mut last: Option<&str> = None;
    let mut out = BTreeMap::new();
    let mut pkg: Option<(String, bool, Vec<Option<String>>)> = None;
    fn source(l: &str) -> Option<&str> {
        let (prio, rest) = l.trim().split_once(' ')?;
        (prio.parse::<i32>().is_ok() && rest.split_whitespace().next()?.contains('/')).then(|| rest.trim())
    }
    let finish = |p: Option<(String, bool, Vec<Option<String>>)>, out: &mut BTreeMap<String, Fact>| {
        let Some((name, _, list)) = p else { return };
        let fact = if list.is_empty() {
            Fact::Absent
        } else if list.iter().any(Option::is_none) {
            Fact::Unknown
        } else {
            let set: BTreeSet<String> = list.into_iter().flatten().collect();
            Fact::Value(clean(&set.into_iter().collect::<Vec<_>>().join(","), 200))
        };
        out.insert(format!("{}{}", opskey_secscan::component::ORIGIN_FACT, clean(&name, 100)), fact);
    };
    for l in lines {
        if let Some(name) = l.strip_prefix("#pkg ") {
            finish(pkg.take(), &mut out);
            pkg = Some((name.trim().to_string(), false, Vec::new()));
        } else if let Some((_, in_installed, list)) = pkg.as_mut() {
            let t = l.trim();
            if let Some(rest) = t.strip_prefix("*** ") {
                *in_installed = !rest.is_empty();
            } else if let Some(src) = source(l) {
                if *in_installed && src != "/var/lib/dpkg/status" {
                    list.push(table.get(src).cloned());
                }
            } else if t.split_whitespace().count() == 2 {
                // un'altra versione della tabella
                *in_installed = false;
            }
        } else if let Some(rel) = l.trim().strip_prefix("release ") {
            if let (Some(src), Some(o)) = (last, rel.split(',').find_map(|kv| kv.strip_prefix("o="))) {
                table.insert(src, o.to_string());
            }
        } else {
            last = source(l);
        }
    }
    finish(pkg, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "### opskey:hostname
web1
### opskey:uname
Linux 6.1.0-18-amd64 x86_64
### opskey:os
PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"
### opskey:uptime
up 3 weeks, 2 days
### opskey:cpu
4
### opskey:cpuinfo
Architecture:                       x86_64
CPU(s):                             4
Model name:                         Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz
Thread(s) per core:                 2
Core(s) per socket:                 1
Socket(s):                          2
### opskey:load
0.12 0.30 0.25 1/234 5678
### opskey:virt
kvm
### opskey:boot
2024-01-15 08:30:12
### opskey:mem
               total        used        free      shared  buff/cache   available
Mem:            7951        2100        1200          50        4650        5500
Swap:           1023           0        1023
### opskey:disk
Filesystem     Type  Size  Used Avail Use% Mounted on
/dev/sda1      ext4   78G   21G   53G  29% /
### opskey:ip
lo               UNKNOWN        127.0.0.1/8 ::1/128
eth0             UP             10.0.0.5/24 fe80::1/64
### opskey:ports
LISTEN 0      511          0.0.0.0:80        0.0.0.0:*    users:((\"nginx\",pid=812,fd=6),(\"nginx\",pid=811,fd=6))
LISTEN 0      511             [::]:80           [::]:*    users:((\"nginx\",pid=812,fd=7))
LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:((\"sshd\",pid=600,fd=3))
LISTEN 0      80         127.0.0.1:3306      0.0.0.0:*    users:((\"mariadbd\",pid=900,fd=20))
LISTEN 0      4096       0.0.0.0:5432      0.0.0.0:*    users:((\"docker-proxy\",pid=1200,fd=4))
LISTEN 0      511        127.0.0.1:3000      0.0.0.0:*    users:((\"node\",pid=1500,fd=18))
LISTEN 0      511        127.0.0.1:8081      0.0.0.0:*    users:((\"myapp\",pid=1600,fd=3))
LISTEN 0      511        0.0.0.0:6379      0.0.0.0:*
### opskey:services
nginx.service loaded active running A high performance web server
php8.2-fpm.service loaded active running The PHP 8.2 FastCGI Process Manager
docker.service loaded active running Docker Application Container Engine
### opskey:docker
shop-db-1\tpostgres:16\t0.0.0.0:5432->5432/tcp\tUp 2 days\tshop
riga sbagliata
### opskey:podman
solo\tredis:7\t\tUp 1 hour\t<no value>
### opskey:pkgs
#manager dpkg
nginx\t1.22.1-9\tnginx\t1.22.1-9\tii 
php8.2-fpm\t8.2.7-1~deb12u1\tphp8.2\t8.2.7-1~deb12u1\thi 
mariadb-server\t1:10.11.4-1~deb12u1\tmariadb\t1:10.11.4-1~deb12u1\tii 
apache2\t\tapache2\t\tun 
openssh-server\t1:9.2p1-2+deb12u1\topenssh\t1:9.2p1-2+deb12u1\tii 
#rc 0
### opskey:bin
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
        let inv = parse("### opskey:uname\nLinux 6.1.0 aarch64\n### opskey:cpuinfo\nmodel name\t: ARM  Cortex-A72\n### opskey:mem\nMem: 100 50\n");
        assert_eq!((inv.cpu_model.as_str(), inv.cpu_cores, inv.arch.as_str(), inv.swap_total_mb), ("ARM Cortex-A72", 0, "aarch64", 0));
        // scansioni salvate prima dei nuovi campi
        let old: ServerInventory = serde_json::from_str(r#"{"hostname":"x","cpus":2,"mem_total_mb":10}"#).unwrap();
        assert_eq!((old.cpus, old.cpu_model.as_str(), old.swap_total_mb), (2, "", 0));
        // senza root: la porta 5432 senza processo è del container, non un PostgreSQL dell'host
        let inv = parse("### opskey:ports\nLISTEN 0 1 0.0.0.0:5432 0.0.0.0:*\nLISTEN 0 1 0.0.0.0:6379 0.0.0.0:*\n### opskey:docker\ndb\tpostgres:16\t0.0.0.0:5432->5432/tcp, [::]:5432->5432/tcp\tUp\t\n");
        assert_eq!(inv.components.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), ["redis"]);
        let inv = parse("### opskey:hostname\nx\u{1b}[31my\n### opskey:bin\nnginx\tnginx/1.2\u{7}\n### opskey:ports\nLISTEN 0 1 0.0.0.0:99999 x\n");
        assert_eq!(inv.hostname, "x[31my");
        assert!(inv.ports.is_empty(), "porta fuori intervallo scartata");
        assert_eq!(inv.components[0].version, "1.2");
    }
}

/// Uscite reali dello script, catturate in container (Docker) delle distribuzioni.
#[cfg(test)]
mod golden {
    use super::*;

    fn value(v: &str) -> Fact {
        Fact::Value(v.into())
    }

    fn pkg<'a>(inv: &'a ServerInventory, name: &str) -> &'a Package {
        inv.packages.iter().find(|p| p.name == name).unwrap_or_else(|| panic!("manca {name}"))
    }

    fn check(out: &str, os: (&str, &str, &str), manager: &str) -> ServerInventory {
        let inv = parse(out);
        assert_eq!((inv.os_release.id.as_str(), inv.os_release.version_id.as_str(), inv.os_release.codename.as_str()), os);
        assert_eq!(inv.fact("packages"), value(manager));
        assert_eq!(inv.fact("packages.count"), value(&inv.packages.len().to_string()));
        assert!(inv.packages.len() > 10 && inv.packages.windows(2).all(|w| w[0].name <= w[1].name), "ordinati per nome");
        assert!(!inv.kernel_info.running.is_empty() && !inv.kernel_info.build.is_empty());
        assert_eq!(inv.fact("accounts.uid0"), value("1"));
        assert_eq!(inv.fact("sysctl.kernel.randomize_va_space"), value("2"));
        inv
    }

    #[test]
    fn debian_and_ubuntu() {
        let inv = check(include_str!("../testdata/scan/debian12.txt"), ("debian", "12", "bookworm"), "dpkg");
        let ssh = pkg(&inv, "openssh-server");
        assert_eq!((ssh.source.as_str(), ssh.source_version.as_str()), ("openssh", ""), "stessa versione del binario");
        assert_eq!(inv.fact("sshd.source"), value("effective"));
        assert_eq!(inv.fact("sshd.permitrootlogin"), value("without-password"));
        assert_eq!(inv.fact("sshd.protocol"), Fact::Absent);
        assert_eq!(inv.fact("kernel.running"), Fact::Unknown, "i fatti del kernel stanno in kernel_info");
        assert_eq!(inv.kernel_info.reboot_required, Fact::Absent);
        assert_eq!(inv.fact("services"), Fact::Unknown, "nel container non c'è systemd");
        assert_eq!(inv.fact("firewall.active"), Fact::Unknown, "root senza NET_ADMIN: regole illeggibili");
        assert_eq!(inv.components.iter().find(|c| c.id == "nginx").map(|c| c.ports.as_slice()), Some(&[80][..]));

        let inv = check(include_str!("../testdata/scan/ubuntu2204.txt"), ("ubuntu", "22.04", "jammy"), "dpkg");
        assert_eq!(inv.fact("sshd.source"), value("effective"));
        let inv = check(include_str!("../testdata/scan/ubuntu2404.txt"), ("ubuntu", "24.04", "noble"), "dpkg");
        assert_eq!(inv.fact("firewall.ufw.enabled"), value("no"));
        assert_eq!(inv.fact("firewall.ufw"), Fact::Unknown);
        assert_eq!(inv.fact("updates.auto"), value("yes"));
    }

    #[test]
    fn rpm_and_apk() {
        let inv = check(include_str!("../testdata/scan/alma9.txt"), ("almalinux", "9.9", ""), "rpm");
        let p = pkg(&inv, "python3-setuptools-wheel");
        assert_eq!((p.version.as_str(), p.source.as_str(), p.source_version.as_str(), p.arch.as_str(), p.vendor.as_str()), ("53.0.0-15.el9", "python-setuptools", "", "noarch", "AlmaLinux"));
        assert!(inv.packages.iter().all(|p| p.name != "gpg-pubkey"));
        assert_eq!(inv.fact("sshd.source"), value("effective"));

        let inv = check(include_str!("../testdata/scan/alpine320.txt"), ("alpine", "3.20.10", ""), "apk");
        let p = pkg(&inv, "alpine-baselayout-data");
        assert_eq!((p.source.as_str(), p.arch.as_str()), ("alpine-baselayout", "x86_64"));
    }

    #[test]
    fn without_permissions_is_unknown_not_passed() {
        // utente `nobody`, `sshd_config` con permessi 600, niente `ss`
        let inv = parse(include_str!("../testdata/scan/noperm.txt"));
        assert_eq!(inv.fact("sshd.source"), value("config"));
        for k in SSHD_KEYS {
            assert_eq!(inv.fact(&format!("sshd.{k}")), Fact::Unknown, "{k}");
        }
        for k in ["ports", "udp", "services", "firewall.rules", "firewall.active"] {
            assert_eq!(inv.fact(k), Fact::Unknown, "{k}");
        }
        assert_eq!(inv.fact("docker"), Fact::Absent);

        // utente `nobody`, configurazione leggibile: Include in testa, Match ignorato
        let inv = parse(include_str!("../testdata/scan/debian12utente.txt"));
        assert_eq!(inv.fact("sshd.source"), value("config"));
        assert_eq!(inv.fact("sshd.passwordauthentication"), value("no"));
        assert_eq!(inv.fact("sshd.permitrootlogin"), value("no"));
        assert_eq!(inv.fact("sshd.x11forwarding"), Fact::Absent);
        assert_eq!(inv.fact("firewall.rules"), Fact::Unknown);
    }

    #[test]
    fn script_has_no_sudo_and_fixed_inspect() {
        assert!(SCRIPT.lines().filter(|l| !l.trim_start().starts_with('#')).all(|l| !l.contains("sudo ") && !l.contains("shadow")));
        for field in [".Config.Env", ".Config.Cmd", ".Config.Labels", ".Args"] {
            assert!(!SCRIPT.contains(field), "{field}");
        }
    }

    #[test]
    fn containers_udp_kernel_and_truncation() {
        let inv = parse("### opskey:docker\ndb\tpostgres:16\t\tUp\t\nweb\tnginx\t\tUp\t\n### opskey:docker-inspect\n/db\ttrue\thost\t\t/var/run/docker.sock|/srv/db|\n### opskey:udp\nUNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:((\"dhclient\",pid=1,fd=6))\nudp 0 0 127.0.0.1:323 0.0.0.0:* 77/chronyd\n");
        let sec = inv.containers[0].security.as_ref().unwrap();
        assert!(sec.privileged && sec.network_mode == "host" && sec.mounts == ["/var/run/docker.sock", "/srv/db"]);
        assert_eq!(inv.containers[1].security, None, "non ispezionato = sconosciuto");
        assert_eq!(inv.udp_ports.iter().map(|p| (p.port, p.process.as_str())).collect::<Vec<_>>(), [(68, "dhclient"), (323, "chronyd")]);
        assert!(inv.ports.is_empty() && inv.components.is_empty(), "UDP non entra nella mappa");

        let dpkg = "### opskey:facts\nkernel.running\tv\t6.1.0-18-amd64\n### opskey:pkgs\n#manager dpkg\nlinux-image-6.1.0-18-amd64\t6.1.76-1\tlinux-signed-amd64\t6.1.76+1\tii \nlibc6:i386\t2.36-9\tglibc\t2.36-9\tii \n#rc 0\n";
        let inv = parse(dpkg);
        assert_eq!(inv.kernel_info.package_version, "6.1.76-1");
        assert_eq!((pkg(&inv, "libc6").arch.as_str(), pkg(&inv, "libc6").source.as_str()), ("i386", "glibc"));
        // comando scaduto o uscita troncata: mai un elenco parziale
        for bad in [dpkg.replace("#rc 0", "#rc 124"), dpkg.replace("#rc 0\n", "")] {
            let inv = parse(&bad);
            assert_eq!((inv.packages.len(), inv.fact("packages")), (0, Fact::Unknown));
        }
        let list: Vec<Package> = ["kernel-core"].iter().map(|n| Package { name: n.to_string(), version: "5.14.0-427.el9".into(), arch: "x86_64".into(), ..Default::default() }).collect();
        assert_eq!(kernel_package("5.14.0-427.el9.x86_64", "rpm", &list), "5.14.0-427.el9");
        let list = [Package { name: "linux-lts".into(), version: "6.6.30-r0".into(), ..Default::default() }];
        assert_eq!(kernel_package("6.6.30-0-lts", "apk", &list), "6.6.30-r0");
        assert_eq!(kernel_package("6.6.31-0-lts", "apk", &list), "");

        // oltre il limite di spazio: elenco non salvato, resta sconosciuto
        let big: String = (0..5000).map(|i| format!("libpacchetto-lungo-{i}\t1.2.3-4ubuntu5\tsorgente-{i}\t1.2.3-4ubuntu5\tii \n")).collect();
        let inv = parse(&format!("### opskey:pkgs\n#manager dpkg\n{big}#rc 0\n"));
        assert_eq!((inv.packages.len(), inv.fact("packages"), inv.fact("packages.count")), (0, Fact::Unknown, value("5000")));
    }

    #[test]
    fn old_saved_scan_still_loads() {
        let old: ServerInventory = serde_json::from_str(r#"{"hostname":"x","containers":[{"id":"ct:a","name":"a"}]}"#).unwrap();
        assert_eq!(old.containers[0].security, None);
        assert_eq!(old.fact("sshd.permitrootlogin"), Fact::Unknown);
        let new = parse(include_str!("../testdata/scan/debian12.txt"));
        assert_eq!(serde_json::from_str::<ServerInventory>(&serde_json::to_string(&new).unwrap()).unwrap(), new);
    }

    /// Uscita grezza dello script → inventario → regole, confrontata byte per byte con
    /// `testdata/scan/findings/<caso>.json`. Per rigenerare: `OPSKEY_BLESS=1 cargo test golden_findings`.
    #[test]
    fn golden_findings() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/scan");
        for name in ["debian12", "debian12utente", "ubuntu2204", "ubuntu2404", "alma9", "alpine320", "noperm"] {
            let out = std::fs::read_to_string(format!("{dir}/{name}.txt")).unwrap();
            let ev = opskey_secscan::engine::scan(&parse(&out), opskey_secscan::rules::EXAMPLE_NOW);
            let got = serde_json::to_string_pretty(&ev).unwrap() + "\n";
            let path = format!("{dir}/findings/{name}.json");
            if std::env::var_os("OPSKEY_BLESS").is_some() {
                std::fs::create_dir_all(format!("{dir}/findings")).unwrap();
                std::fs::write(&path, &got).unwrap();
            }
            let want = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
            assert_eq!(got, want, "{name}: riscontri diversi dal golden");
        }
    }

    /// Stampa le dimensioni degli inventari (`cargo test dimensioni -- --nocapture`).
    #[test]
    fn dimensioni() {
        for (name, out) in [("debian12", include_str!("../testdata/scan/debian12.txt")), ("ubuntu2404", include_str!("../testdata/scan/ubuntu2404.txt")), ("alma9", include_str!("../testdata/scan/alma9.txt")), ("alpine320", include_str!("../testdata/scan/alpine320.txt"))] {
            let inv = parse(out);
            let json = serde_json::to_vec(&inv).unwrap().len();
            println!("{name}: {} pacchetti, {} byte di uscita, {json} byte di inventario", inv.packages.len(), out.len());
            assert!(json < MAX_PACKAGES_JSON);
        }
    }

    #[test]
    fn origine_apt() {
        let out = "### opskey:aptorigin
 500 http://deb.debian.org/debian bookworm/main amd64 Packages
     release v=12.8,o=Debian,a=stable,n=bookworm,l=Debian,c=main,b=amd64
 500 https://packages.sury.org/php bookworm/main amd64 Packages
     release o=deb.sury.org,a=bookworm,n=bookworm,l=deb.sury.org,c=main,b=amd64
 500 http://mirror.example/debian-security bookworm-security/main amd64 Packages
#pkg php8.3-fpm
php8.3-fpm:
  Installed: 8.3.14-1+0~20241122.43+debian12~1.gbp2bdb1c
  Candidate: 8.3.14-1+0~20241122.43+debian12~1.gbp2bdb1c
  Version table:
 *** 8.3.14-1+0~20241122.43+debian12~1.gbp2bdb1c 500
        500 https://packages.sury.org/php bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
#pkg nginx
nginx:
  Installed: 1.22.1-9
  Candidate: 1.22.1-9+deb12u1
  Version table:
     1.22.1-9+deb12u1 500
        500 https://packages.sury.org/php bookworm/main amd64 Packages
 *** 1.22.1-9 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
#pkg myapp
myapp:
  Installed: 1.0
  Candidate: 1.0
  Version table:
 *** 1.0 100
        100 /var/lib/dpkg/status
#pkg openssl
openssl:
  Installed: 3.0.15-1~deb12u1
  Version table:
 *** 3.0.15-1~deb12u1 500
        500 http://mirror.example/debian-security bookworm-security/main amd64 Packages
        100 /var/lib/dpkg/status
";
        let inv = parse(out);
        let o = |p: &str| inv.fact(&format!("origin.{p}"));
        assert_eq!(o("php8.3-fpm"), Fact::Value("deb.sury.org".into()));
        assert_eq!(o("nginx"), Fact::Value("Debian".into()));
        assert_eq!(o("myapp"), Fact::Absent);
        assert_eq!(o("openssl"), Fact::Unknown, "sorgente senza riga release");
        // ogni componente con pacchetti dpkg è nella sonda
        let probe = SCRIPT.lines().find(|l| l.contains("for p in $(t dpkg-query")).unwrap();
        for (id, pats) in opskey_secscan::component::PACKAGES {
            assert!(pats.iter().any(|p| probe.contains(&format!(" {p} ")) || probe.contains(&format!(" '{p}' "))), "{id} manca nella sonda aptorigin");
        }
    }
}
