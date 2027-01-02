
#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
use bulletproofs::{
    BulletproofGens,
    PedersenGens,
    RangeProof,
};

#[cfg(not(feature = "hybride01"))]
use curve25519_dalek::ristretto::CompressedRistretto;
#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
use curve25519_dalek::scalar::Scalar;

#[cfg(not(feature = "hybride01"))]
use ed25519_dalek::{
    Signature,
    SigningKey,
    VerifyingKey,
    Signer,
};

#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
use merlin::Transcript;

use crate::transaction_intent::{
    Id,
    IntentOutput,
    TransactionIntent,
};
#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
use crate::transaction_intent::MAX_SUPPLY;

#[cfg(not(feature = "hybride01"))]
const SIGN_DOMAIN: &[u8] =
    b"NOVBIT-SIGNED-TRANSACTION-V1";

#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
const LOWER_DOMAIN: &[u8] =
    b"NOVBIT-LOWER-V1";

#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
const UPPER_DOMAIN: &[u8] =
    b"NOVBIT-UPPER-V1";

#[derive(Clone, Debug)]
pub struct SignedTransaction {

    pub intent: TransactionIntent,

    pub output_ids: Vec<Id>,

    #[cfg(not(feature = "hybride01"))]
    pub signatures: Vec<Signature>,
    /// HYBRIDE01 : une autorisation Ed25519 ET ML-DSA-65 par proprietaire distinct, dans l'ordre de sa premiere entree.
    #[cfg(feature = "hybride01")]
    pub signatures: Vec<crate::hybride01::Autorisation>,
}

#[derive(Clone, Debug)]
pub struct ResolvedInput {

    pub id: Id,

    pub owner: Id,
}

/// AGREG01 etape 2b : controle d'une sortie ISOLEE (cle proprietaire, engagement, aucun octet de preuve).
/// Ce n'est PAS une preuve de montant : celle-ci porte sur toutes les sorties de la transaction,
/// voir `verify_outputs`. Aucune fonction du mode agrege ne pretend verifier une sortie seule.
#[cfg(feature = "preuves_agregees")]
pub fn verify_output_shape(
    output: &IntentOutput
) -> Result<(), &'static str> {

    if !output.lower_proof.is_empty() || !output.upper_proof.is_empty() {
        return Err("invalid proof length");
    }

    let owner = VerifyingKey::from_bytes(&output.owner)
        .map_err(|_| "invalid owner key")?;

    if owner.is_weak() {
        return Err("weak owner key");
    }

    let point = CompressedRistretto(output.commitment)
        .decompress()
        .ok_or("invalid commitment")?;

    if point == curve25519_dalek::RistrettoPoint::default() {
        return Err("neutral commitment forbidden");
    }

    Ok(())
}

// Compteur de test (B-04) : nombre de sorties de chaque appel, sur ce fil d'execution.
#[cfg(test)]
thread_local! {
    pub(crate) static VERIFY_CALLS: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Preuves de montant d'une liste complete de sorties (transaction ou coinbase).
/// Defaut : deux preuves par sortie, `range_proof` vide (comportement V3 inchange).
#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
pub fn verify_outputs(
    outputs: &[IntentOutput],
    range_proof: &[u8]
) -> Result<(), &'static str> {

    #[cfg(test)]
    VERIFY_CALLS.with(|c| c.borrow_mut().push(outputs.len()));

    if !range_proof.is_empty() {
        return Err("invalid range proof size");
    }

    for output in outputs {
        verify_output_proofs(output)?;
    }

    Ok(())
}

/// AGREG01 : cles et formes d'abord (peu couteux), puis UNE verification sur les vrais
/// engagements dans l'ordre, liee au reseau local.
#[cfg(feature = "preuves_agregees")]
pub fn verify_outputs(
    outputs: &[IntentOutput],
    range_proof: &[u8]
) -> Result<(), &'static str> {

    #[cfg(test)]
    VERIFY_CALLS.with(|c| c.borrow_mut().push(outputs.len()));

    if range_proof.len() != crate::transaction_intent::range_proof_len(outputs.len())? {
        return Err("invalid range proof size");
    }

    for output in outputs {
        verify_output_shape(output)?;
    }

    let commitments: Vec<Id> = outputs.iter().map(|o| o.commitment).collect();

    crate::agreg01::verify(&commitments, range_proof, crate::transaction_intent::NETWORK)
}

#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
pub fn verify_output_proofs(
    output: &IntentOutput
) -> Result<(), &'static str> {

    if output.lower_proof.len() != crate::transaction_intent::LOWER_PROOF_LEN
        || output.upper_proof.len() != crate::transaction_intent::UPPER_PROOF_LEN
    {
        return Err("invalid proof length");
    }

    let owner = VerifyingKey::from_bytes(
        &output.owner
    ).map_err(|_| "invalid owner key")?;

    if owner.is_weak() {
        return Err("weak owner key");
    }

    let commitment =
        CompressedRistretto(output.commitment);

    let point = commitment
        .decompress()
        .ok_or("invalid commitment")?;

    let lower = RangeProof::from_bytes(
        &output.lower_proof
    ).map_err(|_| "invalid lower proof")?;

    let upper = RangeProof::from_bytes(
        &output.upper_proof
    ).map_err(|_| "invalid upper proof")?;

    let bp = BulletproofGens::new(64, 1);

    let pc = PedersenGens::default();

    let mut lower_transcript =
        Transcript::new(LOWER_DOMAIN);

    lower.verify_single(
        &bp,
        &pc,
        &mut lower_transcript,
        &commitment,
        64
    ).map_err(|_| "lower proof rejected")?;

    let complement = (
        pc.commit(
            Scalar::from(MAX_SUPPLY),
            Scalar::ZERO
        ) - point
    ).compress();

    let mut upper_transcript =
        Transcript::new(UPPER_DOMAIN);

    upper.verify_single(
        &bp,
        &pc,
        &mut upper_transcript,
        &complement,
        64
    ).map_err(|_| "upper proof rejected")?;

    Ok(())
}

impl SignedTransaction {

    pub fn new(
        intent: TransactionIntent
    ) -> Result<Self, &'static str> {

        let output_ids = intent.output_ids()?;

        Ok(Self {
            intent,
            output_ids,
            signatures: Vec::new(),
        })
    }

    #[cfg(not(feature = "hybride01"))]
    pub fn signing_bytes(
        &self
    ) -> Result<Vec<u8>, &'static str> {

        self.intent.verify_output_ids(
            &self.output_ids
        )?;

        let intent_id = self.intent.intent_id()?;

        let mut data = Vec::new();

        data.extend_from_slice(
            &(SIGN_DOMAIN.len() as u64)
                .to_le_bytes()
        );

        data.extend_from_slice(SIGN_DOMAIN);

        data.extend_from_slice(&intent_id);

        data.extend_from_slice(
            &(self.output_ids.len() as u64)
                .to_le_bytes()
        );

        for id in &self.output_ids {
            data.extend_from_slice(id);
        }

        Ok(data)
    }

    #[cfg(not(feature = "hybride01"))]
    pub fn sign(
        &mut self,
        keys: &[&SigningKey]
    ) -> Result<(), &'static str> {

        if keys.len() != self.intent.inputs.len() {
            return Err("incorrect signing key count");
        }

        let payload = self.signing_bytes()?;

        let signatures = keys.iter()
            .map(|key| key.sign(&payload))
            .collect();

        self.signatures = signatures;

        Ok(())
    }

    #[cfg(feature = "hybride01")]
    pub fn verify(
        &self,
        resolved_inputs: &[ResolvedInput]
    ) -> Result<(), &'static str> {
        self.intent.validate_structure()?;
        self.intent.verify_output_ids(&self.output_ids)?;
        crate::hybride01::verifier(self, resolved_inputs)
    }

    #[cfg(not(feature = "hybride01"))]
pub fn verify(
        &self,
        resolved_inputs: &[ResolvedInput]
    ) -> Result<(), &'static str> {

        self.intent.validate_structure()?;

        self.intent.verify_output_ids(
            &self.output_ids
        )?;

        if resolved_inputs.len()
            != self.intent.inputs.len()
        {
            return Err("incorrect resolved input count");
        }

        if self.signatures.len()
            != self.intent.inputs.len()
        {
            return Err("incorrect signature count");
        }

        let payload = self.signing_bytes()?;

        for (index, input) in
            resolved_inputs.iter().enumerate()
        {
            if input.id != self.intent.inputs[index] {
                return Err("incorrect resolved input");
            }

            let key = VerifyingKey::from_bytes(
                &input.owner
            ).map_err(|_| "invalid input owner")?;

            if key.is_weak() {
                return Err("weak input owner");
            }

            key.verify_strict(
                &payload,
                &self.signatures[index]
            ).map_err(|_| "invalid signature")?;
        }

        verify_outputs(&self.intent.outputs, &self.intent.range_proof)
    }
}

#[cfg(all(test, not(feature = "hybride01")))]
mod tests {

    use super::*;

    use crate::transaction_intent::{
        NETWORK,
        VERSION,
    };

    #[cfg(feature = "preuves_agregees")]
    use {bulletproofs::PedersenGens, curve25519_dalek::scalar::Scalar, crate::money::MAX_SUPPLY};

    use rand::rngs::OsRng;

    fn make_output(
        owner: Id,
        amount: u64,
        blind: Scalar
    ) -> IntentOutput {

        assert!(amount <= MAX_SUPPLY);

        // Port AGREG01 : en mode agrege, la sortie est construite au format en vigueur.
        #[cfg(feature = "preuves_agregees")]
        { crate::crypto::create_output(owner, amount, &blind).unwrap() }

        #[cfg(not(feature = "preuves_agregees"))]
        {
        let bp = BulletproofGens::new(64, 1);

        let pc = PedersenGens::default();

        let mut lower_transcript =
            Transcript::new(LOWER_DOMAIN);

        let (lower, commitment) =
            RangeProof::prove_single(
                &bp,
                &pc,
                &mut lower_transcript,
                amount,
                &blind,
                64
            ).unwrap();

        let mut upper_transcript =
            Transcript::new(UPPER_DOMAIN);

        let (upper, _) =
            RangeProof::prove_single(
                &bp,
                &pc,
                &mut upper_transcript,
                MAX_SUPPLY - amount,
                &(-blind),
                64
            ).unwrap();

        IntentOutput {
            owner,
            commitment: commitment.to_bytes(),
            lower_proof: lower.to_bytes(),
            upper_proof: upper.to_bytes(),
        }
        }
    }

    fn fixture() -> (
        SignedTransaction,
        Vec<ResolvedInput>,
        SigningKey
    ) {

        let alice =
            SigningKey::generate(&mut OsRng);

        let bob =
            SigningKey::generate(&mut OsRng);

        let blind = Scalar::random(&mut OsRng);

        let output = make_output(
            bob.verifying_key().to_bytes(),
            30 * 100_000_000,
            blind
        );

        let intent = TransactionIntent {
            network: NETWORK.to_vec(),
            version: VERSION,
            inputs: vec![[1; 32]],
            outputs: vec![output],
            range_proof: crate::crypto::prove_range(&[(30 * 100_000_000, &blind)]).unwrap(),
            fee: 100,
        };

        let mut tx =
            SignedTransaction::new(intent).unwrap();

        tx.sign(&[&alice]).unwrap();

        let resolved = vec![
            ResolvedInput {
                id: [1; 32],
                owner: alice.verifying_key().to_bytes(),
            }
        ];

        (tx, resolved, alice)
    }

    fn regenerate_ids(
        tx: &mut SignedTransaction,
        key: &SigningKey
    ) {

        tx.output_ids =
            tx.intent.output_ids().unwrap();

        tx.sign(&[key]).unwrap();
    }

    #[test]
    fn valid_signed_transaction() {

        let (tx, inputs, _) = fixture();

        assert!(tx.verify(&inputs).is_ok());
    }

    #[test]
    fn deterministic_signing_payload() {

        let (tx, _, _) = fixture();

        assert_eq!(
            tx.signing_bytes().unwrap(),
            tx.clone().signing_bytes().unwrap()
        );
    }

    #[test]
    fn missing_signature() {

        let (mut tx, inputs, _) = fixture();

        tx.signatures.clear();

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn excessive_signatures() {

        let (mut tx, inputs, _) = fixture();

        tx.signatures.push(tx.signatures[0]);

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn incorrect_signing_key_count() {

        let (mut tx, _, _) = fixture();

        assert!(tx.sign(&[]).is_err());
    }

    #[test]
    fn unauthorized_signer() {

        let (mut tx, inputs, _) = fixture();

        let attacker =
            SigningKey::generate(&mut OsRng);

        tx.sign(&[&attacker]).unwrap();

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn wrong_resolved_owner() {

        let (tx, mut inputs, _) = fixture();

        let attacker =
            SigningKey::generate(&mut OsRng);

        inputs[0].owner =
            attacker.verifying_key().to_bytes();

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn missing_resolved_input() {

        let (tx, _, _) = fixture();

        assert!(tx.verify(&[]).is_err());
    }

    #[test]
    fn wrong_resolved_input_id() {

        let (tx, mut inputs, _) = fixture();

        inputs[0].id = [9; 32];

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn forged_output_identifier() {

        let (mut tx, inputs, _) = fixture();

        tx.output_ids[0][0] ^= 1;

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn missing_output_identifier() {

        let (mut tx, inputs, _) = fixture();

        tx.output_ids.clear();

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn changed_fee_old_signature() {

        let (mut tx, inputs, _) = fixture();

        tx.intent.fee += 1;

        tx.output_ids =
            tx.intent.output_ids().unwrap();

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn changed_recipient_old_signature() {

        let (mut tx, inputs, _) = fixture();

        let attacker =
            SigningKey::generate(&mut OsRng);

        tx.intent.outputs[0].owner =
            attacker.verifying_key().to_bytes();

        tx.output_ids =
            tx.intent.output_ids().unwrap();

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn invalid_network() {

        let (mut tx, inputs, _) = fixture();

        tx.intent.network = b"OTHER".to_vec();

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn invalid_version() {

        let (mut tx, inputs, _) = fixture();

        tx.intent.version = 999;

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn resigned_invalid_lower_proof() {

        let (mut tx, inputs, alice) = fixture();

        #[cfg(not(feature = "preuves_agregees"))]
        { tx.intent.outputs[0].lower_proof[100] ^= 1; }
        #[cfg(feature = "preuves_agregees")]
        { tx.intent.range_proof[100] ^= 1; }

        regenerate_ids(&mut tx, &alice);

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn resigned_invalid_upper_proof() {

        let (mut tx, inputs, alice) = fixture();

        #[cfg(not(feature = "preuves_agregees"))]
        { tx.intent.outputs[0].upper_proof[100] ^= 1; }
        #[cfg(feature = "preuves_agregees")]
        { let n = tx.intent.range_proof.len(); tx.intent.range_proof[n - 1] ^= 1; }

        regenerate_ids(&mut tx, &alice);

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn resigned_invalid_commitment() {

        let (mut tx, inputs, alice) = fixture();

        tx.intent.outputs[0].commitment = [255; 32];

        regenerate_ids(&mut tx, &alice);

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn resigned_wrong_commitment() {

        let (mut tx, inputs, alice) = fixture();

        let pc = PedersenGens::default();

        tx.intent.outputs[0].commitment =
            pc.commit(
                Scalar::from(1u64),
                Scalar::random(&mut OsRng)
            ).compress().to_bytes();

        regenerate_ids(&mut tx, &alice);

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn weak_output_owner_rejected() {

        let (mut tx, inputs, alice) = fixture();

        let mut weak = [0u8; 32];

        weak[0] = 1;

        tx.intent.outputs[0].owner = weak;

        regenerate_ids(&mut tx, &alice);

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn maximum_amount_proof() {

        let owner =
            SigningKey::generate(&mut OsRng);

        let blind = Scalar::random(&mut OsRng);

        let output = make_output(
            owner.verifying_key().to_bytes(),
            MAX_SUPPLY,
            blind
        );

        let proof = crate::crypto::prove_range(&[(MAX_SUPPLY, &blind)]).unwrap();

        assert!(verify_outputs(&[output], &proof).is_ok());
    }

    #[test]
    fn multiple_input_signatures() {

        let (mut tx, mut inputs, alice) = fixture();

        let bob =
            SigningKey::generate(&mut OsRng);

        tx.intent.inputs.push([2; 32]);

        inputs.push(
            ResolvedInput {
                id: [2; 32],
                owner: bob.verifying_key().to_bytes(),
            }
        );

        tx.output_ids =
            tx.intent.output_ids().unwrap();

        tx.sign(&[&alice, &bob]).unwrap();

        assert!(tx.verify(&inputs).is_ok());

        tx.signatures.swap(0, 1);

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn proof_from_other_output_rejected() {

        let (mut tx, inputs, alice) = fixture();

        let (other, _, _) = fixture();

        // Port AGREG01 : en mode agrege la preuve d'une autre sortie est la preuve unique.
        #[cfg(not(feature = "preuves_agregees"))]
        { tx.intent.outputs[0].upper_proof = other.intent.outputs[0].upper_proof.clone(); }
        #[cfg(feature = "preuves_agregees")]
        { tx.intent.range_proof = other.intent.range_proof.clone(); }

        regenerate_ids(&mut tx, &alice);

        assert!(tx.verify(&inputs).is_err());
    }

    #[test]
    fn transaction_verification_report() {

        let (tx, inputs, _) = fixture();

        let start = std::time::Instant::now();

        assert!(tx.verify(&inputs).is_ok());

        println!(
            "Signed transaction verification: {:?}",
            start.elapsed()
        );

        println!(
            "Canonical output identifiers: {}",
            tx.output_ids.len()
        );

        println!(
            "Real cryptographic proofs: OK"
        );

        println!(
            "Ed25519 authorization: OK"
        );

        println!(
            "Ledger conservation: NOT TESTED HERE"
        );
    }
}

