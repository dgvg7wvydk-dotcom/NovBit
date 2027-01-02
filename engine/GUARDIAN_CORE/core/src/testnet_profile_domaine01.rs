//! DOMAINE01 integre (profil A) : descripteur de genesis de test, chain ID, reseau.
//! Compile uniquement avec la feature `testnet_prive`. Aucun lien avec les 93 blocs historiques.
use sha2::{Digest, Sha256};
use crate::money::{UNIT, MAX_SUPPLY, INITIAL_REWARD, HALVING_INTERVAL, COINBASE_MATURITY};
use crate::difficulty::INITIAL_COMPACT;

pub const GENESIS_TIMESTAMP: u64 = 1798416000; // 28/12/2026 00:00 UTC
pub const INSTANCE_A: u32 = 1;
/// AGREG01 etape 2b : profil n. 3 (2 = profil B, reserve). Genese, chain ID et reseau propres.
pub const INSTANCE_AGREG01: u32 = 3;
/// Profil compile dans ce binaire : consensus, handshake P2P, marqueur disque et genese en derivent tous.
#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
pub const INSTANCE_ACTIVE: u32 = INSTANCE_A;
/// HYBRIDE01 : profil n. 4, signatures Ed25519 + ML-DSA-65 et montants publics.
pub const INSTANCE_HYBRIDE01: u32 = 4;
#[cfg(feature = "hybride01")]
pub const INSTANCE_ACTIVE: u32 = INSTANCE_HYBRIDE01;
#[cfg(feature = "preuves_agregees")]
pub const INSTANCE_ACTIVE: u32 = INSTANCE_AGREG01;

fn lp(v: &mut Vec<u8>, d: &[u8]) { v.extend_from_slice(&(d.len() as u64).to_le_bytes()); v.extend_from_slice(d); }

pub fn descriptor(instance: u32) -> Vec<u8> {
    let mut v = Vec::new();
    lp(&mut v, b"NOVBIT-TEST-GENESIS-DESCRIPTOR-V1");
    v.extend_from_slice(&1u32.to_le_bytes());
    lp(&mut v, b"NOVBIT-PRIVATE-TESTNET");
    v.extend_from_slice(&instance.to_le_bytes());
    v.extend_from_slice(&GENESIS_TIMESTAMP.to_le_bytes());
    v.extend_from_slice(&INITIAL_COMPACT.to_le_bytes());
    v.extend_from_slice(&0u64.to_le_bytes());
    v.extend_from_slice(&0u64.to_le_bytes());
    v.extend_from_slice(&[0; 32]);
    v.extend_from_slice(&0u64.to_le_bytes());
    for n in [UNIT, MAX_SUPPLY, INITIAL_REWARD, HALVING_INTERVAL, COINBASE_MATURITY] { v.extend_from_slice(&n.to_le_bytes()); }
    v
}
pub fn genesis(instance: u32) -> [u8; 32] { Sha256::digest(descriptor(instance)).into() }
pub fn chain_id(instance: u32) -> [u8; 32] {
    let mut v = Vec::new(); lp(&mut v, b"NOVBIT-TEST-CHAIN-ID-V1"); v.extend_from_slice(&genesis(instance));
    Sha256::digest(v).into()
}
pub fn wire_network(instance: u32) -> Vec<u8> {
    let mut v = b"NOVBIT-TESTNET-V1/".to_vec();
    for b in chain_id(instance) { v.extend_from_slice(format!("{b:02x}").as_bytes()); }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
    #[test]
    fn domaine01_vecteurs_or_profil_a() {
        assert_eq!(hex(&genesis(INSTANCE_A)), "c8dda4a836dc9823a4b6c688a0876691ad230430f94ed2073bf1ee2160650d94");
        assert_eq!(hex(&chain_id(INSTANCE_A)), "43afe26f2c46103e23889e063254d0dd317e9cac0d4e64885345ab9ce30571e0");
        assert_eq!(hex(&crate::block::network_id(&wire_network(INSTANCE_A))),
                   "b6f8709b8e207e71e25d5096ef5adb666a5e70007a68902613e73e8e2a0a8ba3");
    }
    // Vecteurs recalcules independamment en Python (struct + hashlib) avant d'etre epingles ici.
    #[test]
    fn agreg01_vecteurs_or_profil_3_et_reseaux_distincts() {
        assert_eq!(hex(&genesis(INSTANCE_AGREG01)), "65fd82784a8f1f5e541692f7676fe1c54ccab46d5f3d924181c54ce55d012fe3");
        assert_eq!(hex(&chain_id(INSTANCE_AGREG01)), "cc7c383e153bb8adaf7e37b1060ad4e649c08494e383ec4094af218aaa9f5a42");
        assert_eq!(hex(&crate::block::network_id(&wire_network(INSTANCE_AGREG01))),
                   "6c3c3be25076141c434ca51171cc2be9e746b7b984a213f2786e0dfc28a3e813");
        for (x, y) in [(1u32, 2u32), (1, 3), (2, 3)] {
            assert_ne!(genesis(x), genesis(y)); assert_ne!(chain_id(x), chain_id(y));
            assert_ne!(wire_network(x), wire_network(y));
        }
    }
    #[test]
    fn reseau_compile_egal_au_profil_calcule() {
        assert_eq!(crate::transaction_intent::NETWORK, wire_network(INSTANCE_ACTIVE).as_slice());
        assert_ne!(wire_network(INSTANCE_A), wire_network(2));
    }
}
