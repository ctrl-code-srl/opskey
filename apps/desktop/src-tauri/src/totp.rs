//! Codici 2FA a tempo (TOTP, RFC 6238). La chiave resta nel backend: all'interfaccia vanno
//! solo il codice corrente e i parametri. Chiavi, link e immagini sono input non fidato:
//! limiti prima di decodificare, e nessun messaggio d'errore cita il contenuto.

use std::cell::Cell;
use std::hash::{BuildHasher, RandomState};
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use opskey_vault::{Item, Secret, Totp, TotpAlgorithm};
use percent_encoding::percent_decode_str;
use serde::Serialize;
use tauri::{State, WebviewWindow};
use zeroize::Zeroizing;

use crate::{AppState, Res, ai::main_only, err, with_vault};

const MAX_TEXT: usize = 4096;
const MAX_KEY: usize = 1024;
const MAX_LABEL: usize = 200;
const MAX_FILE: u64 = 10 * 1024 * 1024;
const MAX_SIDE: u32 = 8192;
const MAX_PIXELS: u64 = 25_000_000;
/// Memoria del decodificatore dell'immagine.
const MAX_ALLOC: u64 = 128 * 1024 * 1024;
/// Lato massimo di ogni ricerca del QR. Tempo e memoria della ricerca crescono con
/// il quadrato dei mirini, non con i pixel: qui dentro ce ne stanno al più qualche decina di migliaia.
const SEARCH_SIDE: u32 = 1280;
/// Quanto può durare la ricerca, che poi si interrompe da sola.
const SEARCH_BUDGET: Duration = Duration::from_secs(3);
/// Quanto aspetta l'interfaccia, attesa di una lettura precedente compresa.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Sotto gli 80 bit (minimo pratico degli emittenti) la chiave si accetta con un avviso.
const WEAK_KEY_BYTES: usize = 10;

#[derive(Debug, Serialize)]
pub struct Code {
    code: String,
    seconds_left: u64,
    period: u32,
}

/// Codice corrente della voce. Solo per la finestra principale e a vault aperto.
#[tauri::command]
pub fn totp_code(window: WebviewWindow, state: State<AppState>, id: String) -> Res<Code> {
    code_for(window.label(), &state, &id, opskey_vault::now())
}

fn code_for(label: &str, state: &AppState, id: &str, now: u64) -> Res<Code> {
    main_only(label)?;
    let t = with_vault(state, |v| v.item(id)?.totp.clone().ok_or(opskey_vault::Error::Invalid("la voce non è un codice 2FA".into())))?;
    let code = code_at(&t, now)?;
    let period = u64::from(t.period);
    Ok(Code { code, seconds_left: period - now % period, period: t.period })
}

/// Anteprima di una chiave non ancora salvata: mai la chiave.
#[derive(Debug, Serialize)]
pub struct Inspected {
    /// Parametri del link o del QR; `None` se è una chiave da sola.
    link: Option<Totp>,
    weak: bool,
}

/// Letture dei QR: una alla volta, e il salvataggio usa solo l'immagine vista in anteprima.
#[derive(Default)]
pub struct QrReader {
    gate: Arc<tokio::sync::Mutex<()>>,
    hasher: RandomState,
    /// Percorso e hash con chiave casuale del processo dell'ultimo QR in anteprima.
    seen: Mutex<Option<(String, u64)>>,
}

impl QrReader {
    async fn read(&self, path: &str) -> Res<Zeroizing<String>> {
        let path = path.to_string();
        one_at_a_time(&self.gate, READ_TIMEOUT, move || read_qr(Path::new(&path), SEARCH_BUDGET)).await
    }
}

/// Esegue `f` fuori dai thread del runtime, una alla volta. Allo scadere del tempo si smette di
/// aspettare, ma il permesso torna solo quando `f` è finita davvero: chiamate ripetute non
/// accumulano thread.
async fn one_at_a_time<T: Send + 'static>(gate: &Arc<tokio::sync::Mutex<()>>, timeout: Duration, f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    let work = async {
        let permit = gate.clone().lock_owned().await;
        tauri::async_runtime::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .map_err(err)?
    };
    tokio::time::timeout(timeout, work).await.unwrap_or_else(|_| Err(TOO_SLOW.into()))
}

const TOO_SLOW: &str = "la lettura del QR richiede troppo tempo: ritaglia l'immagine intorno al codice e riprova";

/// Controlla ciò che l'utente ha inserito (testo o immagine di un QR), senza salvare nulla.
#[tauri::command]
pub async fn totp_inspect(window: WebviewWindow, state: State<'_, AppState>, text: String, qr_path: Option<String>) -> Res<Inspected> {
    let text = Zeroizing::new(text);
    inspect(window.label(), &state, &text, qr_path).await
}

async fn inspect(label: &str, state: &AppState, text: &str, qr_path: Option<String>) -> Res<Inspected> {
    main_only(label)?;
    with_vault(state, |_| Ok(()))?;
    let qr = match &qr_path {
        Some(p) => Some(state.qr.read(p).await?),
        None => None,
    };
    let (mut t, link) = read_source(text, qr.as_ref().map(|q| q.as_str()))?;
    if let (Some(p), Some(q)) = (qr_path, &qr) {
        *state.qr.seen.lock().unwrap() = Some((p, state.qr.hasher.hash_one(q.as_str())));
    }
    let weak = decode_key(&t.secret).len() < WEAK_KEY_BYTES;
    t.secret.clear();
    Ok(Inspected { link: link.then_some(t), weak })
}

/// Rilegge per il salvataggio il QR visto in anteprima; se nel frattempo il file è cambiato rifiuta.
pub async fn qr_for_save(label: &str, state: &AppState, path: &str) -> Res<Zeroizing<String>> {
    main_only(label)?;
    with_vault(state, |_| Ok(()))?;
    let text = state.qr.read(path).await?;
    let hash = state.qr.hasher.hash_one(text.as_str());
    match &*state.qr.seen.lock().unwrap() {
        Some((p, h)) if p == path && *h == hash => Ok(text),
        _ => Err("l'immagine del QR è cambiata dopo l'anteprima: leggila di nuovo prima di salvare".into()),
    }
}

/// Prepara una voce da salvare: `secret` può contenere una chiave nuova o un link, `qr` il testo
/// di un QR. Senza nessuno dei due il vault tiene la chiave salvata.
pub fn prepare(item: &mut Item, qr: Option<&str>) -> Res<()> {
    let Some(t) = item.totp.as_mut() else { return Ok(()) };
    if qr.is_some() || !t.secret.trim().is_empty() {
        let (src, link) = read_source(&t.secret, qr)?;
        t.secret = src.secret;
        if link {
            // i parametri del codice sono quelli del link; emittente e account si possono correggere
            (t.algorithm, t.digits, t.period) = (src.algorithm, src.digits, src.period);
            if t.issuer.trim().is_empty() {
                t.issuer = src.issuer;
            }
            if t.account.trim().is_empty() {
                t.account = src.account;
            }
        }
    } else {
        t.secret.clear();
    }
    check_params(t)
}

fn check_params(t: &Totp) -> Res<()> {
    if !(6..=8).contains(&t.digits) {
        return Err("il codice 2FA deve avere da 6 a 8 cifre".into());
    }
    if !(10..=300).contains(&t.period) {
        return Err("il periodo del codice 2FA deve stare fra 10 e 300 secondi".into());
    }
    Ok(())
}

fn code_at(t: &Totp, unix: u64) -> Res<String> {
    // anche qui: la voce può arrivare da un altro dispositivo
    check_params(t)?;
    let key = decode_key(&normalize_key(&t.secret)?);
    let counter = (unix / u64::from(t.period)).to_be_bytes();
    let mac = match t.algorithm {
        TotpAlgorithm::Sha1 => mac::<Hmac<sha1::Sha1>>(&key, &counter),
        TotpAlgorithm::Sha256 => mac::<Hmac<sha2::Sha256>>(&key, &counter),
        TotpAlgorithm::Sha512 => mac::<Hmac<sha2::Sha512>>(&key, &counter),
    }?;
    // troncamento dinamico (RFC 4226, 5.3): l'offset è al più 15 e il MAC ha almeno 20 byte
    let o = usize::from(mac[mac.len() - 1] & 0xf);
    let n = u32::from_be_bytes([mac[o] & 0x7f, mac[o + 1], mac[o + 2], mac[o + 3]]) % 10u32.pow(u32::from(t.digits));
    Ok(format!("{n:0width$}", width = usize::from(t.digits)))
}

fn mac<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Res<Zeroizing<Vec<u8>>> {
    let mut m = <M as KeyInit>::new_from_slice(key).map_err(err)?;
    m.update(msg);
    Ok(Zeroizing::new(m.finalize().into_bytes().to_vec()))
}

/// Base32 (RFC 4648) in maiuscolo, senza spazi, trattini e padding.
fn normalize_key(text: &str) -> Res<Secret> {
    // capacità piena da subito: una riallocazione lascerebbe in memoria un pezzo di chiave
    let mut key = Secret::from(String::with_capacity(text.len()));
    for c in text.trim_end_matches(|c: char| c == '=' || c.is_whitespace()).chars() {
        match c.to_ascii_uppercase() {
            c @ ('A'..='Z' | '2'..='7') => key.push(c),
            c if c == '-' || c.is_whitespace() => {}
            _ => return Err("la chiave 2FA non è valida: contiene solo lettere dalla A alla Z e cifre da 2 a 7".into()),
        }
    }
    if key.is_empty() {
        return Err("manca la chiave del codice 2FA".into());
    }
    if key.len() > MAX_KEY {
        return Err("la chiave 2FA è troppo lunga".into());
    }
    if matches!(key.len() % 8, 1 | 3 | 6) {
        return Err("la chiave 2FA è incompleta: ricontrolla di averla copiata tutta".into());
    }
    Ok(key)
}

/// `key` è già normalizzata; i bit che avanzano in fondo si scartano.
fn decode_key(key: &str) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(key.len() * 5 / 8));
    let (mut acc, mut bits) = (0u32, 0);
    for b in key.bytes() {
        acc = (acc << 5) | u32::from(if b >= b'A' { b - b'A' } else { b - b'2' + 26 });
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// Chiave e parametri da un QR o dal testo; `true` se vengono da un link.
fn read_source(text: &str, qr: Option<&str>) -> Res<(Totp, bool)> {
    if let Some(link) = qr {
        return Ok((parse_link(link)?, true));
    }
    let text = text.trim();
    if text.len() > MAX_TEXT {
        return Err("il testo è troppo lungo per essere una chiave 2FA".into());
    }
    if text.contains(':') {
        return Ok((parse_link(text)?, true));
    }
    Ok((Totp { secret: normalize_key(text)?, ..Default::default() }, false))
}

/// `otpauth://totp/Emittente:account?secret=…&issuer=…&algorithm=…&digits=…&period=…`
fn parse_link(link: &str) -> Res<Totp> {
    const SCHEME: &str = "otpauth://";
    if !link.get(..SCHEME.len()).is_some_and(|s| s.eq_ignore_ascii_case(SCHEME)) {
        return Err("non è un link di un codice 2FA (otpauth://totp/…)".into());
    }
    let (path, query) = link[SCHEME.len()..].split_once('?').ok_or("nel link manca la chiave del codice 2FA")?;
    let (kind, label) = path.split_once('/').unwrap_or((path, ""));
    if kind.eq_ignore_ascii_case("hotp") {
        return Err("i codici 2FA a contatore (HOTP) non sono supportati: servono quelli a tempo (TOTP)".into());
    }
    if !kind.eq_ignore_ascii_case("totp") {
        return Err("tipo di codice 2FA non supportato: servono quelli a tempo (TOTP)".into());
    }
    let label = percent_decode_str(label).decode_utf8_lossy();
    let (issuer, account) = label.split_once(':').unwrap_or(("", &label));
    let mut t = Totp { issuer: clean(issuer), account: clean(account), ..Default::default() };
    for (name, value) in query.split('#').next().unwrap_or_default().split('&').filter_map(|p| p.split_once('=')) {
        let raw = Zeroizing::new(value.replace('+', " "));
        let value = Zeroizing::new(percent_decode_str(&raw).decode_utf8_lossy().into_owned());
        match name.to_ascii_lowercase().as_str() {
            "secret" => t.secret = normalize_key(&value)?,
            "issuer" if !value.trim().is_empty() => t.issuer = clean(&value),
            "algorithm" => {
                t.algorithm = match value.to_ascii_uppercase().replace('-', "").as_str() {
                    "SHA1" => TotpAlgorithm::Sha1,
                    "SHA256" => TotpAlgorithm::Sha256,
                    "SHA512" => TotpAlgorithm::Sha512,
                    _ => return Err("algoritmo del codice 2FA non supportato: servono SHA1, SHA256 o SHA512".into()),
                }
            }
            "digits" => t.digits = value.parse().map_err(|_| "numero di cifre non valido nel link")?,
            "period" => t.period = value.parse().map_err(|_| "periodo non valido nel link")?,
            _ => {}
        }
    }
    if t.secret.is_empty() {
        return Err("nel link manca la chiave del codice 2FA".into());
    }
    check_params(&t)?;
    Ok(t)
}

fn clean(s: &str) -> String {
    s.trim().chars().filter(|c| !c.is_control()).take(MAX_LABEL).collect()
}

/// Testo del QR otpauth nell'immagine PNG o JPEG.
fn read_qr(path: &Path, budget: Duration) -> Res<Zeroizing<String>> {
    let deadline = Instant::now() + budget;
    if !std::fs::metadata(path).map_err(err)?.is_file() {
        return Err("il percorso non è un file".into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    std::fs::File::open(path).map_err(err)?.take(MAX_FILE + 1).read_to_end(&mut bytes).map_err(err)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err("l'immagine è troppo grande (massimo 10 MB)".into());
    }
    // un'immagine costruita apposta non deve far cadere l'app per un difetto delle librerie
    std::panic::catch_unwind(|| decode_qr(&bytes, deadline))
        .unwrap_or_else(|p| Err(if p.is::<OutOfTime>() { TOO_SLOW } else { "immagine non leggibile" }.into()))
}

struct OutOfTime;

/// Immagine per `rqrr` che ne interrompe la ricerca alla scadenza: la libreria non ha un modo
/// per farlo, ma legge e copia l'immagine di continuo. `resume_unwind` non passa dal panic hook.
struct Timed {
    img: image::GrayImage,
    deadline: Instant,
    reads: Cell<u32>,
}

impl Timed {
    fn check(&self) {
        if Instant::now() > self.deadline {
            std::panic::resume_unwind(Box::new(OutOfTime));
        }
    }
}

impl Clone for Timed {
    fn clone(&self) -> Self {
        self.check();
        Self { img: self.img.clone(), deadline: self.deadline, reads: Cell::new(0) }
    }
}

impl image::GenericImageView for Timed {
    type Pixel = image::Luma<u8>;
    fn dimensions(&self) -> (u32, u32) {
        self.img.dimensions()
    }
    fn get_pixel(&self, x: u32, y: u32) -> image::Luma<u8> {
        // l'orologio costa più della lettura: si guarda una volta ogni 4096
        let n = self.reads.get().wrapping_add(1);
        self.reads.set(n);
        if n % 4096 == 0 {
            self.check();
        }
        *self.img.get_pixel(x, y)
    }
}

impl image::GenericImage for Timed {
    fn get_pixel_mut(&mut self, x: u32, y: u32) -> &mut image::Luma<u8> {
        self.img.get_pixel_mut(x, y)
    }
    fn put_pixel(&mut self, x: u32, y: u32, pixel: image::Luma<u8>) {
        self.img.put_pixel(x, y, pixel);
    }
    fn blend_pixel(&mut self, x: u32, y: u32, pixel: image::Luma<u8>) {
        self.img.put_pixel(x, y, pixel);
    }
}

fn decode_qr(bytes: &[u8], deadline: Instant) -> Res<Zeroizing<String>> {
    let bad = |_| "immagine non leggibile: servono file PNG o JPEG".to_string();
    let reader = || image::ImageReader::new(Cursor::new(bytes)).with_guessed_format().map_err(err);
    let (w, h) = reader()?.into_dimensions().map_err(bad)?;
    if w.max(h) > MAX_SIDE || u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err("l'immagine ha troppi pixel: ritagliala intorno al QR".into());
    }
    let mut reader = reader()?;
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(MAX_ALLOC);
    reader.limits(limits);
    let img = reader.decode().map_err(bad)?.into_luma_alpha8();
    // sfondo trasparente = bianco
    let img = image::GrayImage::from_fn(w, h, |x, y| {
        let [l, a] = img.get_pixel(x, y).0.map(u16::from);
        image::Luma([((l * a + 255 * (255 - a)) / 255) as u8])
    });
    let side = w.max(h);
    if side <= SEARCH_SIDE {
        return search(img, deadline);
    }
    // prima l'immagine ridotta (QR grande), poi riquadri a piena risoluzione sovrapposti per
    // metà (QR piccolo in una schermata grande)
    let fit = |n: u32| (n * SEARCH_SIDE / side).max(1);
    let mut found = search(image::imageops::thumbnail(&img, fit(w), fit(h)), deadline);
    let half = SEARCH_SIDE / 2;
    for y in (0..h.saturating_sub(half).max(1)).step_by(half as usize) {
        for x in (0..w.saturating_sub(half).max(1)).step_by(half as usize) {
            if found.is_ok() {
                return found;
            }
            let tile = image::imageops::crop_imm(&img, x, y, SEARCH_SIDE, SEARCH_SIDE).to_image();
            // l'errore da mostrare è il più preciso: «non è di un codice 2FA» batte «nessun QR»
            found = search(tile, deadline).map_err(|e| if e == NO_QR { found.unwrap_err() } else { e });
        }
    }
    found
}

const NO_QR: &str = "nessun QR leggibile nell'immagine: se c'è, ritagliala intorno al codice";

fn search(img: image::GrayImage, deadline: Instant) -> Res<Zeroizing<String>> {
    let mut grid = rqrr::PreparedImage::prepare(Timed { img, deadline, reads: Cell::new(0) });
    let texts: Vec<_> = grid.detect_grids().iter().filter_map(|g| g.decode().ok()).map(|(_, t)| Zeroizing::new(t)).collect();
    if texts.is_empty() {
        return Err(NO_QR.into());
    }
    texts
        .into_iter()
        .find(|t| t.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("otpauth:")))
        .ok_or_else(|| "il QR nell'immagine non è di un codice 2FA".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890", RFC 6238
    const LINK: &str = "otpauth://totp/Acme%20Srl:mario%2B1@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme+Srl&algorithm=SHA256&digits=8&period=60";

    fn qr_file(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/totp").join(name)
    }

    fn base32(bytes: &[u8]) -> String {
        let bits: String = bytes.iter().map(|b| format!("{b:08b}")).collect();
        bits.as_bytes()
            .chunks(5)
            .map(|c| {
                let v = u8::from_str_radix(&format!("{:0<5}", std::str::from_utf8(c).unwrap()), 2).unwrap();
                char::from(if v < 26 { b'A' + v } else { b'2' + v - 26 })
            })
            .collect()
    }

    #[test]
    fn rfc_6238_vectors() {
        let times = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000];
        let seed: Vec<u8> = b"1234567890".iter().copied().cycle().take(64).collect();
        for (algorithm, len, codes) in [
            (TotpAlgorithm::Sha1, 20, ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"]),
            (TotpAlgorithm::Sha256, 32, ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"]),
            (TotpAlgorithm::Sha512, 64, ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"]),
        ] {
            let t = Totp { secret: base32(&seed[..len]).into(), algorithm, digits: 8, ..Default::default() };
            for (at, code) in times.into_iter().zip(codes) {
                assert_eq!(code_at(&t, at).unwrap(), code, "{algorithm:?} {at}");
            }
        }
        // le cifre in meno sono quelle finali, e lo zero iniziale resta
        let t = Totp { secret: KEY.into(), ..Default::default() };
        assert_eq!((code_at(&t, 59).unwrap().as_str(), code_at(&t, 1111111109).unwrap().as_str()), ("287082", "081804"));
    }

    #[test]
    fn keys_are_tolerant_and_errors_do_not_quote_them() {
        for k in ["jbsw y3dp-ehpk 3pxp", "JBSWY3DPEHPK3PXP", " JBSWY3DPEHPK3PXP==== \n"] {
            assert_eq!(normalize_key(k).unwrap(), "JBSWY3DPEHPK3PXP");
        }
        assert_eq!(*decode_key("JBSWY3DP"), *b"Hello");
        assert_eq!(*decode_key("MY"), *b"f");
        for k in ["", "  -", "====", "SEGRETO1", "SEGR=ETO", "SEGRETÒÒ", "SEGRET", &"A".repeat(MAX_KEY + 8)] {
            let e = normalize_key(k).unwrap_err();
            assert!(!e.contains("SEGR"), "{e}");
        }
    }

    #[test]
    fn links_are_parsed_and_bad_ones_refused() {
        let t = parse_link(LINK).unwrap();
        assert_eq!((t.secret.as_str(), t.algorithm, t.digits, t.period), (KEY, TotpAlgorithm::Sha256, 8, 60));
        assert_eq!((t.issuer.as_str(), t.account.as_str()), ("Acme Srl", "mario+1@example.com"));
        let min = parse_link(&format!("OTPAUTH://TOTP/solo?Secret={}", KEY.to_lowercase())).unwrap();
        assert_eq!((min.secret.as_str(), min.digits, min.period, min.issuer.as_str(), min.account.as_str()), (KEY, 6, 30, "", "solo"));

        assert!(parse_link(&LINK.replace("totp", "hotp")).unwrap_err().contains("HOTP"));
        for (from, to) in [
            ("totp", "steam"),
            ("otpauth", "https"),
            ("SHA256", "MD5"),
            ("digits=8", "digits=9"),
            ("digits=8", "digits=-1"),
            ("period=60", "period=0"),
            ("period=60", "period=99999999999"),
            ("secret=", "secret=%FF%00"),
            ("secret=", "segreto="),
            ("?", ""),
        ] {
            let e = parse_link(&LINK.replacen(from, to, 1)).unwrap_err();
            assert!(!e.contains(&KEY[..6]), "{e}");
        }
        for l in ["", "otpauth://", "otpauth://totp", "otpauth://totp/?", "otpauth:/è/è", "otpauth-migration://offline?data=AAAA"] {
            assert!(parse_link(l).is_err(), "{l}");
        }
    }

    fn voce(secret: &str) -> Item {
        serde_json::from_value(serde_json::json!({ "id": "", "node_id": null, "kind": "totp", "title": "t", "totp": { "secret": secret, "account": "mio" } })).unwrap()
    }

    #[test]
    fn prepare_takes_key_link_or_qr() {
        let mut it = voce("jbsw y3dp ehpk 3pxp");
        prepare(&mut it, None).unwrap();
        assert_eq!(it.totp.unwrap().secret, "JBSWY3DPEHPK3PXP");
        let mut it = voce(LINK);
        prepare(&mut it, None).unwrap();
        let t = it.totp.unwrap();
        assert_eq!((t.secret.as_str(), t.digits, t.issuer.as_str(), t.account.as_str()), (KEY, 8, "Acme Srl", "mio"));
        let mut it = voce("");
        prepare(&mut it, Some(LINK)).unwrap();
        assert_eq!(it.totp.unwrap().secret, KEY);
        // nessuna chiave nuova: la mette il vault
        let mut it = voce("  ");
        prepare(&mut it, None).unwrap();
        assert!(it.totp.as_mut().unwrap().secret.is_empty());
        it.totp.as_mut().unwrap().digits = 5;
        assert!(prepare(&mut it, None).is_err());
    }

    #[test]
    fn qr_images() {
        for f in ["qr.png", "qr-trasparente.png", "qr.jpg"] {
            assert_eq!(*read_qr(&qr_file(f), SEARCH_BUDGET).unwrap(), LINK, "{f}");
        }
        assert!(read_qr(&qr_file("qr-altro.png"), SEARCH_BUDGET).unwrap_err().contains("non è di un codice 2FA"));

        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.png");
        let good = std::fs::read(qr_file("qr.png")).unwrap();
        let refused = |bytes: &[u8]| {
            std::fs::write(&p, bytes).unwrap();
            read_qr(&p, SEARCH_BUDGET).unwrap_err()
        };
        refused(b"");
        refused(b"non sono un'immagine");
        refused(&good[..good.len() / 2]);
        assert!(refused(&vec![0; MAX_FILE as usize + 1]).contains("troppo grande"));
        // dimensioni dichiarate enormi: rifiutate dall'intestazione, prima di decodificare
        let mut huge = good.clone();
        huge[16..24].copy_from_slice(&[0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff]);
        let crc = crc32(&huge[12..29]);
        huge[29..33].copy_from_slice(&crc.to_be_bytes());
        assert!(refused(&huge).contains("troppi pixel"));
        let mut white = Vec::new();
        image::GrayImage::from_pixel(64, 64, image::Luma([255])).write_to(&mut Cursor::new(&mut white), image::ImageFormat::Png).unwrap();
        assert!(refused(&white).contains("nessun QR"));
        assert!(read_qr(dir.path(), SEARCH_BUDGET).is_err() && read_qr(&dir.path().join("manca.png"), SEARCH_BUDGET).is_err());
    }

    /// Schermata grande con il QR in un angolo: dopo la riduzione non si leggerebbe, a piena risoluzione sì.
    #[test]
    fn qr_in_a_large_screenshot() {
        let qr = image::open(qr_file("qr.png")).unwrap().into_luma8();
        let mut shot = image::GrayImage::from_pixel(2560, 1440, image::Luma([230]));
        image::imageops::replace(&mut shot, &qr, 1900, 700);
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("s.png");
        shot.save(&p).unwrap();
        assert_eq!(*read_qr(&p, Duration::from_secs(60)).unwrap(), LINK);
    }

    /// Migliaia di mirini senza un QR: senza limiti la ricerca dura minuti. Il tempo a
    /// disposizione è corto apposta: si misura che il lavoro si fermi, non che l'attesa scada.
    #[test]
    fn hostile_finder_patterns_stop_the_work() {
        let finder = |x: u32, y: u32| {
            let (x, y) = (x / 3 % 8, y / 3 % 8);
            let ring = x.max(y) == 6 || x.min(y) == 0;
            x < 7 && y < 7 && (ring || ((2..5).contains(&x) && (2..5).contains(&y)))
        };
        let img = image::GrayImage::from_fn(1000, 1000, |x, y| image::Luma([if finder(x, y) { 0 } else { 255 }]));
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("m.png");
        img.save(&p).unwrap();
        let start = Instant::now();
        assert_eq!(read_qr(&p, Duration::from_secs(1)).unwrap_err(), TOO_SLOW);
        assert!(start.elapsed() < Duration::from_secs(8), "{:?}", start.elapsed());
    }

    /// Scaduta l'attesa, il permesso resta al lavoro ancora in corso finché non finisce.
    #[tokio::test]
    async fn timed_out_work_keeps_its_permit() {
        let gate = Arc::default();
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let short = Duration::from_millis(50);
        assert!(one_at_a_time(&gate, short, move || wait.recv().map_err(err)).await.is_err());
        assert!(gate.try_lock().is_err());
        assert!(one_at_a_time(&gate, short, || -> Res<()> { panic!("non deve partire") }).await.is_err());
        done.send(()).unwrap();
        assert_eq!(one_at_a_time(&gate, Duration::from_secs(10), || Ok(7)).await, Ok(7));
    }

    #[tokio::test]
    async fn saving_uses_only_the_previewed_qr() {
        let state = AppState::default();
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("qr.png");
        std::fs::copy(qr_file("qr.png"), &p).unwrap();
        let path = p.to_str().unwrap();
        // finestra e vault si controllano prima di toccare il file
        assert_eq!(qr_for_save("main", &state, "non-esiste").await.unwrap_err(), "vault bloccato");
        assert!(qr_for_save("term-0190", &state, "non-esiste").await.unwrap_err().contains("finestra principale"));
        *state.vault.lock().unwrap() = Some(opskey_vault::Vault::create(&dir.path().join("v"), "password di prova lunga").unwrap());

        assert!(qr_for_save("main", &state, path).await.unwrap_err().contains("leggila di nuovo"), "mai visto in anteprima");
        let shown = inspect("main", &state, "", Some(path.into())).await.unwrap();
        assert!(!shown.weak && !serde_json::to_string(&shown).unwrap().contains(&KEY[..8]));
        assert_eq!(shown.link.unwrap().digits, 8);
        assert_eq!(*qr_for_save("main", &state, path).await.unwrap(), LINK);

        // stessa posizione, altro contenuto
        state.qr.seen.lock().unwrap().as_mut().unwrap().1 ^= 1;
        assert!(qr_for_save("main", &state, path).await.unwrap_err().contains("leggila di nuovo"));

        // chiavi corte: avviso, non rifiuto
        assert!(inspect("main", &state, "JBSWY3DP", None).await.unwrap().weak);
        assert!(!inspect("main", &state, "JBSWY3DPEHPK3PXP", None).await.unwrap().weak);
        prepare(&mut voce("JBSWY3DP"), None).unwrap();
    }

    fn crc32(data: &[u8]) -> u32 {
        !data.iter().fold(!0u32, |c, b| (0..8).fold(c ^ u32::from(*b), |c, _| (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg())))
    }

    #[test]
    fn code_only_from_the_main_window_and_an_open_vault() {
        let state = AppState::default();
        assert_eq!(code_for("main", &state, "x", 59).unwrap_err(), "vault bloccato");
        let dir = tempfile::tempdir().unwrap();
        let mut v = opskey_vault::Vault::create(dir.path(), "password di prova lunga").unwrap();
        let id = v.save_item(voce(KEY)).unwrap().id;
        // parametri rovinati arrivati da fuori: un errore, non un panic
        let bad = v.save_item(voce(KEY)).unwrap().id;
        v.data.items.iter_mut().find(|i| i.id == bad).unwrap().totp.as_mut().unwrap().period = 0;
        let doc = v.save_item(serde_json::from_value(serde_json::json!({ "id": "", "node_id": null, "kind": "document", "title": "d" })).unwrap()).unwrap().id;
        *state.vault.lock().unwrap() = Some(v);
        let c = code_for("main", &state, &id, 59).unwrap();
        assert_eq!((c.code.as_str(), c.seconds_left, c.period), ("287082", 1, 30));
        assert_eq!(code_for("main", &state, &id, 60).unwrap().seconds_left, 30);
        assert!(code_for("term-0190", &state, &id, 59).is_err());
        assert!(code_for("main", &state, &bad, 59).is_err() && code_for("main", &state, &doc, 59).is_err() && code_for("main", &state, "x", 59).is_err());
        state.vault.lock().unwrap().take();
        assert!(code_for("main", &state, &id, 59).is_err());
    }
}
