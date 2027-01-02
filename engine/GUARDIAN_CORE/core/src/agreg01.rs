//! AGREG01 — etape 1 (Claude, developpeur ; audit independant : ChatGPT).
//! Une seule preuve Bulletproofs agregee pour toutes les sorties d'une transaction.
//! Compile uniquement avec la feature `preuves_agregees` (qui exige `testnet_prive`).
//!
//! Pour chaque sortie i (engagement C_i) on prouve, sur 64 bits :
//!   v_i                    avec C_i
//!   MAX_SUPPLY - v_i       avec C'_i = MAX_SUPPLY*B - C_i   (recalcule par le verificateur)
//! Les valeurs sont completees jusqu'a une puissance de 2 par des engagements de bourrage
//! FIXES par le verificateur (point neutre : valeur 0, masque 0), jamais lus dans la transaction.
//! Le transcript lie le domaine, le contexte (reseau / chain ID fourni par l'appelant),
//! le nombre de sorties et tous les engagements dans l'ordre.
use std::sync::OnceLock;

use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek::{ristretto::CompressedRistretto, scalar::Scalar, traits::Identity, RistrettoPoint};
use merlin::Transcript;

use crate::money::MAX_SUPPLY;

pub const DOMAIN: &[u8] = b"NOVBIT-AGG-RANGE-V1";
pub const RANGE_BITS: usize = 64;
pub const MAX_OUTPUTS: usize = 64;
const MAX_VALUES: usize = 2 * MAX_OUTPUTS; // 128, puissance de 2

fn gens() -> &'static BulletproofGens {
    static G: OnceLock<BulletproofGens> = OnceLock::new();
    G.get_or_init(|| BulletproofGens::new(RANGE_BITS, MAX_VALUES))
}

/// Nombre de valeurs prouvees (puissance de 2) pour k sorties.
pub fn party_count(k: usize) -> Result<usize, &'static str> {
    if k == 0 || k > MAX_OUTPUTS { return Err("invalid output count"); }
    Ok((2 * k).next_power_of_two())
}

/// Taille exacte attendue d'une preuve agregee pour k sorties : 32*(2*log2(64*m) + 9).
pub fn proof_size(k: usize) -> Result<usize, &'static str> {
    let m = party_count(k)?;
    let lg = (RANGE_BITS * m).trailing_zeros() as usize;
    Ok(32 * (2 * lg + 9))
}

fn transcript(context: &[u8], commitments: &[[u8; 32]]) -> Transcript {
    let mut t = Transcript::new(DOMAIN);
    t.append_message(b"context", context);
    t.append_u64(b"outputs", commitments.len() as u64);
    for c in commitments { t.append_message(b"C", c); }
    t
}

/// Engagements complets dans l'ordre : C_0, C'_0, C_1, C'_1, ..., puis bourrage neutre.
fn full_commitments(commitments: &[[u8; 32]]) -> Result<Vec<CompressedRistretto>, &'static str> {
    let m = party_count(commitments.len())?;
    let pc = PedersenGens::default();
    let cap = pc.commit(Scalar::from(MAX_SUPPLY), Scalar::ZERO);
    let neutral = RistrettoPoint::identity();
    let mut out = Vec::with_capacity(m);
    for c in commitments {
        let point = CompressedRistretto(*c).decompress().ok_or("invalid commitment")?;
        if point == neutral { return Err("neutral commitment forbidden"); }
        out.push(point.compress());
        out.push((cap - point).compress());
    }
    while out.len() < m { out.push(neutral.compress()); }
    Ok(out)
}

/// Cote portefeuille : prouve toutes les sorties d'une transaction en une preuve.
pub fn prove(amounts: &[u64], blinds: &[Scalar], context: &[u8]) -> Result<(Vec<u8>, Vec<[u8; 32]>), &'static str> {
    if amounts.len() != blinds.len() { return Err("amount/blinding count mismatch"); }
    let m = party_count(amounts.len())?;
    let mut values = Vec::with_capacity(m);
    let mut masks = Vec::with_capacity(m);
    for (a, b) in amounts.iter().zip(blinds) {
        if *a > MAX_SUPPLY { return Err("amount exceeds monetary cap"); }
        if *b == Scalar::ZERO { return Err("zero blinding forbidden"); }
        values.push(*a); masks.push(*b);
        values.push(MAX_SUPPLY - *a); masks.push(-*b);
    }
    while values.len() < m { values.push(0); masks.push(Scalar::ZERO); }
    let pc = PedersenGens::default();
    let commitments: Vec<[u8; 32]> = amounts.iter().zip(blinds)
        .map(|(a, b)| pc.commit(Scalar::from(*a), *b).compress().to_bytes()).collect();
    let mut t = transcript(context, &commitments);
    let (proof, produced) = RangeProof::prove_multiple(gens(), &pc, &mut t, &values, &masks, RANGE_BITS)
        .map_err(|_| "aggregated proof creation failed")?;
    // Defense en profondeur : ce que le prouveur a engage doit etre exactement ce que le verificateur recalculera.
    if produced != full_commitments(&commitments)? { return Err("internal commitment mismatch"); }
    Ok((proof.to_bytes(), commitments))
}

/// Cote consensus : verifie la preuve agregee d'une transaction (echec ferme).
pub fn verify(commitments: &[[u8; 32]], proof: &[u8], context: &[u8]) -> Result<(), &'static str> {
    let expected = proof_size(commitments.len())?;
    if proof.len() != expected { return Err("invalid aggregated proof length"); }
    let full = full_commitments(commitments)?;
    let proof = RangeProof::from_bytes(proof).map_err(|_| "invalid aggregated proof encoding")?;
    let mut t = transcript(context, commitments);
    proof.verify_multiple(gens(), &PedersenGens::default(), &mut t, &full, RANGE_BITS)
        .map_err(|_| "aggregated proof rejected")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    const CTX: &[u8] = crate::transaction_intent::NETWORK;
    fn blinds(n: usize) -> Vec<Scalar> { (0..n).map(|_| Scalar::random(&mut OsRng)).collect() }

    #[test]
    fn valide_de_1_a_9_sorties_et_tailles_exactes() {
        for k in 1..=9usize {
            let a: Vec<u64> = (0..k as u64).map(|i| 1_000 + i).collect();
            let (p, c) = prove(&a, &blinds(k), CTX).unwrap();
            assert_eq!(p.len(), proof_size(k).unwrap());
            verify(&c, &p, CTX).unwrap();
        }
        assert_eq!(proof_size(1).unwrap(), 736);
        assert_eq!(proof_size(2).unwrap(), 800);
        assert_eq!(proof_size(64).unwrap(), 32 * (2 * 13 + 9));
    }
    #[test]
    fn bornes_extremes_0_et_max_supply_acceptees() {
        let (p, c) = prove(&[0, MAX_SUPPLY], &blinds(2), CTX).unwrap();
        verify(&c, &p, CTX).unwrap();
    }
    #[test]
    fn montant_au_dela_du_plafond_refuse_par_le_prouveur() {
        assert!(prove(&[MAX_SUPPLY + 1], &blinds(1), CTX).is_err());
    }
    #[test]
    fn gonflement_engagement_substitue_refuse() {
        // Preuve honnete pour 10, puis on remplace l'engagement par un engagement a MAX_SUPPLY+1.
        let b = blinds(1);
        let (p, _) = prove(&[10], &b, CTX).unwrap();
        let pc = PedersenGens::default();
        let forged = pc.commit(Scalar::from(MAX_SUPPLY + 1), b[0]).compress().to_bytes();
        assert!(verify(&[forged], &p, CTX).is_err());
    }
    #[test]
    fn reordonnancement_ajout_retrait_refuses() {
        let (p, c) = prove(&[1, 2, 3], &blinds(3), CTX).unwrap();
        assert!(verify(&[c[1], c[0], c[2]], &p, CTX).is_err());
        assert!(verify(&c[..2], &p, CTX).is_err());
        let mut plus = c.clone(); plus.push(c[0]);
        assert!(verify(&plus, &p, CTX).is_err());
    }
    #[test]
    fn substitution_de_preuve_entre_transactions_refusee() {
        let (p1, c1) = prove(&[5, 6], &blinds(2), CTX).unwrap();
        let (p2, c2) = prove(&[5, 6], &blinds(2), CTX).unwrap();
        assert!(verify(&c1, &p2, CTX).is_err());
        assert!(verify(&c2, &p1, CTX).is_err());
    }
    #[test]
    fn autre_reseau_refuse() {
        let (p, c) = prove(&[7], &blinds(1), CTX).unwrap();
        assert!(verify(&c, &p, b"NOVBIT-V3.1-EXPERIMENTAL-AUTRE").is_err());
    }
    #[test]
    fn preuve_tronquee_rallongee_alteree_refusee() {
        let (p, c) = prove(&[8, 9], &blinds(2), CTX).unwrap();
        assert!(verify(&c, &p[..p.len() - 32], CTX).is_err());
        let mut long = p.clone(); long.extend_from_slice(&[0; 32]);
        assert!(verify(&c, &long, CTX).is_err());
        for i in [0usize, 100, 400, p.len() - 1] {
            let mut bad = p.clone(); bad[i] ^= 1;
            assert!(verify(&c, &bad, CTX).is_err(), "octet {i}");
        }
    }
    #[test]
    fn preuve_calculee_pour_un_autre_nombre_de_sorties_refusee() {
        // 3 sorties -> m=8 ; 4 sorties -> m=8 aussi : meme taille, mais transcript/engagements differents.
        let (p3, c3) = prove(&[1, 2, 3], &blinds(3), CTX).unwrap();
        let (_, c4) = prove(&[1, 2, 3, 4], &blinds(4), CTX).unwrap();
        assert!(verify(&c4, &p3, CTX).is_err());
        assert!(verify(&c3[..1], &p3, CTX).is_err());
    }
    #[test]
    fn engagement_neutre_ou_invalide_refuse() {
        let (p, _) = prove(&[1], &blinds(1), CTX).unwrap();
        assert!(verify(&[RistrettoPoint::identity().compress().to_bytes()], &p, CTX).is_err());
        assert!(verify(&[[0xff; 32]], &p, CTX).is_err());
        assert!(verify(&[], &p, CTX).is_err());
        assert!(verify(&vec![[1; 32]; 65], &p, CTX).is_err());
    }
    #[test]
    fn motifs_de_refus_exacts_avant_calcul() {
        let (p, c) = prove(&[1, 2], &blinds(2), CTX).unwrap();
        assert_eq!(verify(&c, &p[..p.len() - 32], CTX), Err("invalid aggregated proof length"));
        let pc = PedersenGens::default();
        let many: Vec<[u8; 32]> = (0..65u64).map(|i| pc.commit(Scalar::from(i + 1), Scalar::ONE).compress().to_bytes()).collect();
        assert_eq!(verify(&many, &p, CTX), Err("invalid output count"));
        assert_eq!(prove(&[MAX_SUPPLY + 1], &blinds(1), CTX), Err("amount exceeds monetary cap"));
    }
    #[test]
    fn engagement_neutre_avec_preuve_forgee_valide_refuse() {
        // Un attaquant contourne prove() et fabrique une preuve valide pour v=0, masque 0 (engagement = point neutre).
        let pc = PedersenGens::default();
        let neutral = RistrettoPoint::identity().compress().to_bytes();
        let mut t = transcript(CTX, &[neutral]);
        let vals = [0u64, MAX_SUPPLY]; let masks = [Scalar::ZERO, Scalar::ZERO];
        let (proof, _) = RangeProof::prove_multiple(gens(), &pc, &mut t, &vals, &masks, RANGE_BITS).unwrap();
        assert_eq!(verify(&[neutral], &proof.to_bytes(), CTX), Err("neutral commitment forbidden"));
    }
    #[test]
    fn masque_nul_et_comptes_incoherents_refuses() {
        assert_eq!(prove(&[1], &[Scalar::ZERO], CTX), Err("zero blinding forbidden"));
        assert!(prove(&[1, 2], &blinds(1), CTX).is_err());
        assert!(prove(&[], &[], CTX).is_err());
    }
}
