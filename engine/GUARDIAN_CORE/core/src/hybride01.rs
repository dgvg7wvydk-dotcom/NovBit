//! HYBRIDE01, etude non fusionnee. Autorisation de depense du profil : Ed25519 ET ML-DSA-65, toujours les deux.
//! Il n'existe aucun autre moyen de depenser dans ce profil : le champ `signatures` a un seul type possible.
use std::collections::HashMap;
use novbit_quantum_shield::quantum::{self, HybridPublicKey, HybridSecretKey, HybridSignature, PUBLIC_KEY_SIZE, QUANTUM_SIGNATURE_SIZE};
use sha2::{Digest, Sha256};
use crate::{block::{Block, Coinbase, HEADER_SIZE, MAX_BLOCK_ANCHORS, MAX_TRANSACTIONS}, transaction::{ResolvedInput, SignedTransaction},
    transaction_intent::{Id, IntentOutput, GENRE_SIMPLE, MAX_INPUTS, MAX_OUTPUTS, NETWORK, VERSION}};

/// Une autorisation : cle publique (32 + 1 952), puis signatures (64 + 3 309).
pub const TAILLE_AUTORISATION: usize = 32 + PUBLIC_KEY_SIZE + 64 + QUANTUM_SIGNATURE_SIZE;
/// Regle de consensus : borne le calcul et les octets d'un bloc. Valeur PROPOSEE, a confirmer par le fondateur.
pub const MAX_AUTORISATIONS_BLOC: usize = 512;
const RESEAU: usize = 4 + NETWORK.len();
/// 64 transactions de 64 entrees et 64 sorties, 512 autorisations, 64 ancres, recompense.
pub const TAILLE_BLOC_MAX: usize = 9 + HEADER_SIZE + RESEAU + 4
    + MAX_TRANSACTIONS * (RESEAU + 4 + 4 + 32 * MAX_INPUTS + 4 + 41 * MAX_OUTPUTS + 8 + 4 + 32 * MAX_OUTPUTS + 4)
    + MAX_AUTORISATIONS_BLOC * TAILLE_AUTORISATION + 4 + 32 * MAX_BLOCK_ANCHORS + 1 + 32 + 41;
const _: () = assert!(TAILLE_BLOC_MAX < crate::block::MAX_BLOCK_BYTES && TAILLE_BLOC_MAX + 4 <= 4 * 1024 * 1024);

fn h(domaine: &[u8], champs: &[&[u8]]) -> Id { let mut s = Sha256::new(); for c in std::iter::once(domaine).chain(champs.iter().copied()) { s.update((c.len() as u64).to_le_bytes()); s.update(c); } s.finalize().into() }
/// Proprietaire inscrit dans une sortie : lie au reseau, au type de sortie et aux DEUX cles publiques.
pub fn proprietaire(p: &HybridPublicKey) -> Id { h(b"NOVBIT-HYBRIDE01-PROPRIETAIRE", &[NETWORK, &[GENRE_SIMPLE], &quantum::key_id(p)]) }

#[derive(Clone)]
pub struct Autorisation { pub public: HybridPublicKey, pub signature: HybridSignature }
impl std::fmt::Debug for Autorisation { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "Autorisation({:02x?})", &quantum::key_id(&self.public)[..4]) } }
impl Autorisation {
    pub fn ecrire(&self, v: &mut Vec<u8>) { v.extend_from_slice(&self.public.classical); v.extend_from_slice(&self.public.quantum); v.extend_from_slice(&self.signature.classical); v.extend_from_slice(&self.signature.quantum); }
    pub fn lire(b: &[u8]) -> Option<Self> {
        if b.len() != TAILLE_AUTORISATION { return None; }
        let (p, s) = b.split_at(32 + PUBLIC_KEY_SIZE);
        Some(Self { public: HybridPublicKey { classical: p[..32].try_into().ok()?, quantum: p[32..].try_into().ok()? }, signature: HybridSignature { classical: s[..64].try_into().ok()?, quantum: s[64..].try_into().ok()? } })
    }
}
/// Un groupe par proprietaire distinct, dans l'ordre de sa premiere entree, avec TOUTES ses entrees. Calcule, jamais choisi.
fn groupes(proprietaires: impl Iterator<Item = Id>) -> Vec<(Id, Vec<u32>)> { let mut g: Vec<(Id, Vec<u32>)> = vec![]; let mut rang = HashMap::new(); for (i, p) in proprietaires.enumerate() { let k = *rang.entry(p).or_insert_with(|| { g.push((p, vec![])); g.len() - 1 }); g[k].1.push(i as u32); } g }
fn message(tx: &SignedTransaction, intent: &Id, qui: &Id, positions: &[u32]) -> Id {
    let mut l = Vec::with_capacity(36 * positions.len()); for i in positions { l.extend_from_slice(&i.to_le_bytes()); l.extend_from_slice(&tx.intent.inputs[*i as usize]); }
    h(b"NOVBIT-HYBRIDE01-DEPENSE", &[NETWORK, &VERSION.to_le_bytes(), &[GENRE_SIMPLE], qui, &(positions.len() as u32).to_le_bytes(), &l, intent])
}
/// Appelee par `SignedTransaction::verify`, donc par `Ledger::apply` et `ConsensusState::apply_block`. Controles sans calcul d'abord.
pub(crate) fn verifier(tx: &SignedTransaction, entrees: &[ResolvedInput]) -> Result<(), &'static str> {
    if entrees.len() != tx.intent.inputs.len() { return Err("incorrect resolved input count"); }
    if entrees.iter().zip(&tx.intent.inputs).any(|(e, i)| e.id != *i) { return Err("incorrect resolved input"); }
    let g = groupes(entrees.iter().map(|e| e.owner));
    if tx.signatures.len() != g.len() { return Err("incorrect signature count"); }
    if g.iter().zip(&tx.signatures).any(|((p, _), a)| proprietaire(&a.public) != *p) { return Err("owner mismatch"); }
    let intent = tx.intent.intent_id()?;
    for ((p, positions), a) in g.iter().zip(&tx.signatures) { if !quantum::verify(&a.public, &message(tx, &intent, p, positions), &a.signature) { return Err("invalid hybrid signature"); } }
    Ok(())
}
// ---------- cote portefeuille ----------
pub struct Cle { pub public: HybridPublicKey, secret: HybridSecretKey }
impl Cle { pub fn generer() -> Result<Self, &'static str> { let (public, secret) = quantum::generate_keys()?; Ok(Self { public, secret }) } pub fn proprietaire(&self) -> Id { proprietaire(&self.public) }
    pub fn depuis_secrets(classique: &[u8; 32], quantique: &[u8; 32]) -> Self { let (public, secret) = quantum::keys_from_secrets(classique, quantique); Self { public, secret } } }
pub fn sortie(owner: Id, amount: u64) -> IntentOutput { IntentOutput { genre: GENRE_SIMPLE, owner, amount } }
/// `par_entree` : la cle de chaque entree, dans l'ordre des entrees.
pub fn signer(tx: &mut SignedTransaction, par_entree: &[&Cle]) -> Result<(), &'static str> {
    if par_entree.len() != tx.intent.inputs.len() { return Err("incorrect signing key count"); }
    let intent = tx.intent.intent_id()?; let mut v = vec![];
    for (p, positions) in groupes(par_entree.iter().map(|c| c.proprietaire())) { let c = par_entree[positions[0] as usize]; v.push(Autorisation { public: c.public.clone(), signature: quantum::sign(&c.public, &c.secret, &message(tx, &intent, &p, &positions))? }); }
    tx.signatures = v; Ok(())
}
/// Rien a verser (emission terminee et aucun frais) : le consensus exige alors l'ABSENCE de recompense.
pub fn recompense(b: &mut Block, owner: Id, montant: u64) { b.coinbase = (montant > 0).then(|| Coinbase { id: [0; 32], output: sortie(owner, montant), range_proof: Vec::new() }); }
