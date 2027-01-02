#![cfg(feature = "hybride01")]
//! Vectors made outside this code (Python, OpenSSL). Both halves must verify.
use novbit_quantum_shield::quantum::{self, HybridPublicKey, HybridSignature};
fn hx(s: &str) -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() }
#[test] fn hybrid_negative_vectors() { let t = include_str!("data/hybrid_negative_vectors.json"); let (mut n, mut oui) = (0, 0);
    for v in t.split("\"id\":").skip(1) { let c = |k: &str| v.split(&format!("\"{k}\": \"")).nth(1).unwrap().split('"').next().unwrap().to_string(); let h = |k: &str| hx(&c(k));
        let p = HybridPublicKey { classical: h("ed25519_public").try_into().unwrap(), quantum: h("mldsa65_public").try_into().unwrap() }; let s = HybridSignature { classical: h("ed25519_signature").try_into().unwrap(), quantum: h("mldsa65_signature").try_into().unwrap() };
        let r = quantum::verify(&p, &h("message"), &s); println!("{} -> {}", c("name"), if r { "accept" } else { "reject" }); assert_eq!(r, c("expected") == "accept", "{}", c("name")); n += 1; oui += u32::from(r); } assert_eq!((n, oui), (20, 2)); }
