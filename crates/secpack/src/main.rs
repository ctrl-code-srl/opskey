//! `opskey-secpack`: compila e firma il pacchetto dati di sicurezza da una cartella di dump.
//!
//! ```text
//! opskey-secpack build --input <cartella> --out <cartella> [--seq N] [--now SECONDI]
//!                      [--release debian-12 --release ubuntu-24.04] [--key <file>]
//! opskey-secpack keygen <file>
//! ```
//!
//! La chiave di firma (64 cifre esadecimali, il seme Ed25519) viene da `--key <file>` o dalla
//! variabile d'ambiente `OPSKEY_SECPACK_KEY`. `keygen` crea solo chiavi di prova: la chiave di
//! produzione la crea l'utente (`docs/SECPACK-FORMAT.md`).

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use opskey_secpack::{Options, build, signing_key_from_hex};

const USAGE: &str = "uso:
  opskey-secpack build --input <cartella> --out <cartella> [--seq N] [--now SECONDI] [--release CHIAVE]... [--key FILE]
  opskey-secpack keygen <file>

chiave di firma: --key FILE oppure OPSKEY_SECPACK_KEY (64 cifre esadecimali)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("build") => cmd_build(&args[1..]),
        Some("keygen") if args.len() == 2 => cmd_keygen(&args[1]),
        _ => Err(USAGE.into()),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("errore: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_build(args: &[String]) -> Result<(), String> {
    let (mut input, mut out, mut key_file) = (None, None, None);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs();
    let mut opts = Options { now, ..Default::default() };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| format!("{a}: manca il valore\n{USAGE}"));
        match a.as_str() {
            "--input" => input = Some(PathBuf::from(val()?)),
            "--out" => out = Some(PathBuf::from(val()?)),
            "--key" => key_file = Some(PathBuf::from(val()?)),
            "--seq" => opts.seq = Some(val()?.parse().map_err(|_| "--seq: numero non valido")?),
            "--now" => opts.now = val()?.parse().map_err(|_| "--now: numero non valido")?,
            "--release" => opts.releases.push(val()?),
            _ => return Err(format!("opzione sconosciuta {a}\n{USAGE}")),
        }
    }
    let (Some(input), Some(out)) = (input, out) else { return Err(USAGE.into()) };
    let hex = match key_file {
        Some(f) => zeroize::Zeroizing::new(std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?),
        None => zeroize::Zeroizing::new(std::env::var("OPSKEY_SECPACK_KEY").map_err(|_| format!("manca la chiave di firma\n{USAGE}"))?),
    };
    let key = signing_key_from_hex(&hex)?;

    let t = Instant::now();
    let (m, written) = build(&input, &out, &key, &opts)?;
    println!("manifest seq {} generato {} scade {}, chiave pubblica {}", m.seq, m.generated_at, m.expires_at, opskey_secscan::pack::hex(key.verifying_key().as_bytes()));
    for w in &written {
        println!("{}: {} pacchetti, {} voci, {} CVE, {} byte JSON, {} byte gzip", w.release, w.packages, w.entries, w.cves, w.json_bytes, w.gz_bytes);
    }
    println!("tempo: {:.1} s", t.elapsed().as_secs_f64());
    Ok(())
}

/// Chiave di prova nuova: seme in `file` (creato, mai sovrascritto), chiave pubblica a schermo.
fn cmd_keygen(file: &str) -> Result<(), String> {
    use std::io::Write;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|e| e.to_string())?;
    let hex = zeroize::Zeroizing::new(opskey_secscan::pack::hex(seed.as_ref()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(file).map_err(|e| format!("{file}: {e}"))?;
    f.write_all(hex.as_bytes()).map_err(|e| e.to_string())?;
    let key = signing_key_from_hex(&hex)?;
    println!("{}", opskey_secscan::pack::hex(key.verifying_key().as_bytes()));
    Ok(())
}
