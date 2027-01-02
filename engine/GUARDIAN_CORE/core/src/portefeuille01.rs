//! Phase 1, first brick of the minimal wallet: seed, keys, addresses, backup text. No file, no network, no consensus rule.
//! seed (32 random bytes) -> HKDF-SHA-256 -> one Ed25519 secret and one ML-DSA-65 secret per (account, index).
//! Texts use Bech32m (BIP 350): any error of up to 4 characters is always detected. Not audited: laboratory only.
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;
use crate::{hybride01::Cle, transaction_intent::{Id, GENRE_SIMPLE, NETWORK}};

/// Laboratory prefixes. A real network must have its own: an address can then never be read on the wrong network.
pub const PREFIXE_ADRESSE: &str = "novlab";
pub const PREFIXE_GRAINE: &str = "novlabseed";
const SEL: &[u8] = b"NOVBIT-PORTEFEUILLE01";

pub struct Graine(Zeroizing<[u8; 32]>);
impl Graine {
    pub fn nouvelle() -> Result<Self, &'static str> { let mut g = Zeroizing::new([0; 32]); OsRng.try_fill_bytes(&mut g[..]).map_err(|_| "system random generator failed")?; if *g == [0; 32] { return Err("system random generator failed"); } Ok(Self(g)) }
    /// F-03: after a restoration, use a NEW account instead of guessing the last index given out.
    pub fn cle(&self, compte: u32, indice: u32) -> Cle {
        let k = Hkdf::<Sha256>::new(Some(SEL), &self.0[..]);
        let tirer = |usage: &[u8]| { let mut o = Zeroizing::new([0; 32]); k.expand_multi_info(&[&(NETWORK.len() as u32).to_le_bytes(), NETWORK, &compte.to_le_bytes(), &indice.to_le_bytes(), usage], &mut o[..]).expect("32 bytes"); o };
        Cle::depuis_secrets(&tirer(b"ed25519"), &tirer(b"ml-dsa-65"))
    }
    /// The WHOLE wallet: whoever reads this text can spend everything.
    pub fn sauvegarde(&self) -> Zeroizing<String> { let mut d = Zeroizing::new(vec![1u8]); d.extend_from_slice(&self.0[..]); Zeroizing::new(encoder(PREFIXE_GRAINE, &d)) }
    pub fn restaurer(texte: &str) -> Result<Self, &'static str> { let d = Zeroizing::new(decoder(PREFIXE_GRAINE, texte)?); if d.len() != 33 || d[0] != 1 { return Err("unknown backup version"); } let mut g = Zeroizing::new([0; 32]); g.copy_from_slice(&d[1..]); Ok(Self(g)) }
}
/// Encrypted wallet file: "NOVBWLT1" | salt 16 | nonce 12 | AES-256-GCM(version 1 | seed 32 | account u32 | next index u32).
/// The key comes from the password through Argon2id (64 MiB, 3 passes): each guess is slow. A weak password stays weak.
pub struct Coffre { pub graine: Graine, pub compte: u32, pub prochain: u32 }
const MAGIE: &[u8; 8] = b"NOVBWLT1";
pub const MOT_DE_PASSE_MIN: usize = 10;
fn cle_du_mot_de_passe(mot: &str, sel: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> { let p = argon2::Params::new(64 * 1024, 3, 1, Some(32)).map_err(|_| "argon2")?; let mut k = Zeroizing::new([0; 32]); argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p).hash_password_into(mot.as_bytes(), sel, &mut k[..]).map_err(|_| "argon2")?; Ok(k) }
impl Coffre {
    pub fn cle(&self, indice: u32) -> Cle { self.graine.cle(self.compte, indice) }
    pub fn chiffrer(&self, mot: &str) -> Result<Vec<u8>, &'static str> {
        use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
        if mot.chars().count() < MOT_DE_PASSE_MIN { return Err("password too short: 10 characters at least"); }
        let mut t = MAGIE.to_vec(); let mut a = [0u8; 28]; OsRng.try_fill_bytes(&mut a).map_err(|_| "system random generator failed")?; t.extend(a);
        let mut c = Zeroizing::new(vec![1u8]); c.extend_from_slice(&self.graine.0[..]); c.extend_from_slice(&self.compte.to_le_bytes()); c.extend_from_slice(&self.prochain.to_le_bytes());
        let k = cle_du_mot_de_passe(mot, &t[8..24])?; let x = Aes256Gcm::new_from_slice(&k[..]).map_err(|_| "aes")?.encrypt(Nonce::from_slice(&t[24..36]), Payload { msg: &c, aad: &t[..24] }).map_err(|_| "aes")?; t.extend(x); Ok(t)
    }
    pub fn dechiffrer(b: &[u8], mot: &str) -> Result<Self, &'static str> {
        use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
        if b.len() != 36 + 41 + 16 || !b.starts_with(MAGIE) { return Err("not a NOVBIT wallet file"); }
        let k = cle_du_mot_de_passe(mot, &b[8..24])?; let c = Zeroizing::new(Aes256Gcm::new_from_slice(&k[..]).map_err(|_| "aes")?.decrypt(Nonce::from_slice(&b[24..36]), Payload { msg: &b[36..], aad: &b[..24] }).map_err(|_| "wrong password or damaged file")?);
        if c[0] != 1 { return Err("unknown wallet version"); } let mut g = Zeroizing::new([0; 32]); g.copy_from_slice(&c[1..33]); let n = |i: usize| u32::from_le_bytes([c[i], c[i + 1], c[i + 2], c[i + 3]]); Ok(Self { graine: Graine(g), compte: n(33), prochain: n(37) })
    }
}
/// "12.5" -> 1 250 000 000 units. No floating point; at most 8 decimals; no sign, space or exponent.
pub fn lire_montant(t: &str) -> Result<u64, &'static str> {
    const E: &str = "invalid amount: digits, a dot, at most 8 decimals"; let (e, d) = t.split_once('.').unwrap_or((t, "")); if e.is_empty() || e.len() > 8 || d.len() > 8 || (t.contains('.') && d.is_empty()) || !e.bytes().chain(d.bytes()).all(|b| b.is_ascii_digit()) { return Err(E); }
    let v = e.parse::<u64>().map_err(|_| E)? * crate::money::UNIT + format!("{d:0<8}").parse::<u64>().map_err(|_| E)?; if !crate::money::valid_amount(v) { return Err("amount out of range"); } Ok(v)
}
pub fn ecrire_montant(v: u64) -> String { format!("{}.{:08}", v / crate::money::UNIT, v % crate::money::UNIT) }

pub fn adresse(proprietaire: &Id) -> String { let mut d = vec![GENRE_SIMPLE]; d.extend_from_slice(proprietaire); encoder(PREFIXE_ADRESSE, &d) }
pub fn lire_adresse(texte: &str) -> Result<Id, &'static str> { let d = decoder(PREFIXE_ADRESSE, texte)?; if d.len() != 33 { return Err("address length"); } if d[0] != GENRE_SIMPLE { return Err("unknown address type"); } let o: Id = d[1..].try_into().map_err(|_| "address length")?; if o == [0; 32] { return Err("null owner"); } Ok(o) }

const ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
fn controle(v: impl Iterator<Item = u8>) -> u32 { v.fold(1, |c, x| { let h = c >> 25; let mut c = (c & 0x1ff_ffff) << 5 ^ u32::from(x); for (i, g) in [0x3b6a57b2u32, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].iter().enumerate() { if h >> i & 1 == 1 { c ^= g; } } c }) }
fn etendre(p: &str) -> Vec<u8> { p.bytes().map(|b| b >> 5).chain([0]).chain(p.bytes().map(|b| b & 31)).collect() }
fn encoder(p: &str, d: &[u8]) -> String {
    let (mut v, mut a, mut n) = (Vec::with_capacity(60), 0u32, 0); for b in d { a = (a & 0xff) << 8 | u32::from(*b); n += 8; while n >= 5 { n -= 5; v.push((a >> n & 31) as u8); } } if n > 0 { v.push((a << (5 - n) & 31) as u8); }
    let c = controle(etendre(p).into_iter().chain(v.iter().copied()).chain([0; 6])) ^ 0x2bc8_30a3; v.extend((0..6).map(|i| (c >> (5 * (5 - i)) & 31) as u8));
    format!("{p}1{}", v.iter().map(|x| ALPHABET[*x as usize] as char).collect::<String>())
}
fn decoder(p: &str, t: &str) -> Result<Vec<u8>, &'static str> {
    if t.len() > 90 || !t.is_ascii() || (t.bytes().any(|b| b.is_ascii_lowercase()) && t.bytes().any(|b| b.is_ascii_uppercase())) { return Err("invalid text"); }
    let t = Zeroizing::new(t.to_ascii_lowercase()); let (q, r) = t.rsplit_once('1').ok_or("invalid text")?; if q != p { return Err("text of another network or another kind"); }
    let v = r.bytes().map(|b| ALPHABET.iter().position(|x| *x == b).map(|i| i as u8)).collect::<Option<Vec<u8>>>().ok_or("invalid character")?; if v.len() < 6 || controle(etendre(p).into_iter().chain(v.iter().copied())) != 0x2bc8_30a3 { return Err("typing error detected"); }
    let (mut o, mut a, mut n) = (vec![], 0u32, 0); for x in &v[..v.len() - 6] { a = (a & 0x7f) << 5 | u32::from(*x); n += 5; if n >= 8 { n -= 8; o.push((a >> n) as u8); } } if n >= 5 || a & ((1 << n) - 1) != 0 { return Err("non canonical text"); } Ok(o)
}
#[cfg(test)] mod tests {
    use super::*;
    fn hx(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
    /// Recomputed outside Rust by ORACLE/verifier_portefeuille.py (HMAC, OpenSSL ML-DSA, own Bech32m).
    #[test] fn vecteurs_portefeuille() { let g = Graine(Zeroizing::new(std::array::from_fn(|i| i as u8))); println!("VECTEUR sauvegarde = {}", *g.sauvegarde()); for (c, i) in [(0u32, 0u32), (0, 1), (1, 0), (7, 4_000_000_000)] { let k = g.cle(c, i); println!("VECTEUR {c}/{i} = {} {} {}", hx(&k.public.classical), hx(&crate::crypto::sha256(&k.public.quantum)), adresse(&k.proprietaire())); } }
    #[test] fn sauvegarde_et_restauration() { let g = Graine::nouvelle().unwrap(); let t = g.sauvegarde(); let r = Graine::restaurer(&t).unwrap(); for (c, i) in [(0, 0), (0, 9), (3, 1)] { assert!(g.cle(c, i).public == r.cle(c, i).public); } assert!(g.cle(0, 0).public != g.cle(0, 1).public && g.cle(0, 0).public != g.cle(1, 0).public); assert!(Graine::restaurer(&t.to_ascii_uppercase()).is_ok()); assert!(*Graine::nouvelle().unwrap().sauvegarde() != *t); assert!(lire_adresse(&t).is_err()); assert!(Graine::restaurer(&adresse(&g.cle(0, 0).proprietaire())).is_err()); }
    /// Every single wrong character, every swap of neighbours, and 200 000 random errors of 2 to 4 characters.
    #[test] fn fautes_de_frappe_detectees() { let o: Id = std::array::from_fn(|i| (i * 7 + 1) as u8); let t = adresse(&o); assert_eq!(lire_adresse(&t), Ok(o)); let b = t.as_bytes(); let essai = |v: Vec<u8>| lire_adresse(std::str::from_utf8(&v).unwrap()); let d = PREFIXE_ADRESSE.len() + 1; let mut n = 0u32;
        for i in d..b.len() { for c in ALPHABET { if *c != b[i] { let mut v = b.to_vec(); v[i] = *c; assert!(essai(v).is_err()); n += 1; } } if i + 1 < b.len() && b[i] != b[i + 1] { let mut v = b.to_vec(); v.swap(i, i + 1); assert!(essai(v).is_err()); n += 1; } let mut v = b.to_vec(); v.remove(i); assert!(essai(v).is_err()); }
        for _ in 0..200_000 { let mut v = b.to_vec(); for _ in 0..2 + OsRng.next_u32() % 3 { let i = d + OsRng.next_u32() as usize % (b.len() - d); v[i] = ALPHABET[OsRng.next_u32() as usize % 32]; } if v != b { assert!(essai(v).is_err()); n += 1; } } println!("FAUTES detectees : {n}");
        for (p, x) in [(PREFIXE_ADRESSE, vec![2u8; 33]), (PREFIXE_ADRESSE, vec![1; 32]), ("nov", [vec![1], o.to_vec()].concat()), (PREFIXE_ADRESSE, [vec![1], vec![0; 32]].concat())] { assert!(lire_adresse(&encoder(p, &x)).is_err()); } let mut m = t.clone(); m.replace_range(9..10, &t[9..10].to_uppercase()); if m != t { assert!(lire_adresse(&m).is_err()); } }
    /// Published BIP 350 vectors.
    #[test] fn vecteurs_bip350() { for t in ["A1LQFN3A", "a1lqfn3a", "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx", "?1v759aa"] { let p = t.to_ascii_lowercase(); let p = p.rsplit_once('1').unwrap().0.to_string(); assert!(matches!(decoder(&p, t), Ok(_) | Err("non canonical text")), "{t}"); } for t in ["a1lqfn3q", "M1VUXWEZ", "in1muywd"] { let p = t.to_ascii_lowercase(); let p = p.rsplit_once('1').unwrap().0.to_string(); assert_eq!(decoder(&p, t), Err("typing error detected"), "{t}"); } }
    #[test] fn coffre_chiffre() { let c = Coffre { graine: Graine::nouvelle().unwrap(), compte: 3, prochain: 9 }; let m = "correct cheval pile"; let b = c.chiffrer(m).unwrap(); let r = Coffre::dechiffrer(&b, m).unwrap(); assert!((r.compte, r.prochain) == (3, 9) && r.cle(1).public == c.cle(1).public); assert!(c.chiffrer(m).unwrap() != b); assert!(c.chiffrer("court").is_err()); assert!(Coffre::dechiffrer(&b, "correct cheval pilE").is_err()); for i in [8, 23, 24, 35, 36, 60, b.len() - 1] { let mut x = b.clone(); x[i] ^= 1; assert!(Coffre::dechiffrer(&x, m).is_err(), "{i}"); } assert!(Coffre::dechiffrer(&b[..b.len() - 1], m).is_err()); let g = c.graine.0; assert!(!b.windows(8).any(|w| w == &g[..8])); }
    #[test] fn montants_sans_flottant() { for (t, v) in [("1", 100_000_000u64), ("0.00000001", 1), ("12.5", 1_250_000_000), ("21000000", 2_100_000_000_000_000), ("0.1", 10_000_000)] { assert_eq!(lire_montant(t), Ok(v)); assert_eq!(lire_montant(&ecrire_montant(v)), Ok(v)); } for t in ["", ".", "1.", ".5", "0", "0.0", "-1", "+1", "1e3", "1,5", " 1", "1 000", "0.000000001", "21000000.00000001", "99999999999", "1.2.3", "\u{661}"] { assert!(lire_montant(t).is_err(), "{t}"); } }
}
