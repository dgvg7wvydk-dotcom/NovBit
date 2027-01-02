
use std::collections::{HashMap, HashSet};

use bulletproofs::PedersenGens;

use curve25519_dalek::{
    ristretto::{
        CompressedRistretto,
        RistrettoPoint,
    },
    scalar::Scalar,
    traits::Identity,
};

use crate::transaction_intent::{
    Id,
    IntentOutput,
};

use crate::transaction::{
    SignedTransaction,
    ResolvedInput,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOutput {

    pub id: Id,

    pub output: IntentOutput,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ledger {

    unspent: HashMap<Id, StoredOutput>,

    /// M-10. HYBRIDE01 keeps no list of spent identifiers. Every identifier commits to its transaction, hence to its inputs,
    /// each spendable once, or to its block height for a reward: a repeat would need a SHA-256 collision.
    #[cfg(not(feature = "hybride01"))]
    known: HashSet<Id>,
}

impl Ledger {

    pub fn new() -> Self {

        Self::default()
    }

    /// Read-only views for an independently checked local index. No insertion or restore.
    pub fn unspent_outputs(&self) -> impl Iterator<Item = &StoredOutput> {
        self.unspent.values()
    }

    /// Includes spent identifiers: a spent output is still a known identifier.
    #[cfg(not(feature = "hybride01"))]
    pub fn known_output_ids(&self) -> impl Iterator<Item = &Id> {
        self.known.iter()
    }

    pub fn unspent_count(&self) -> usize {

        self.unspent.len()
    }

    #[cfg(not(feature = "hybride01"))]
    pub fn known_count(&self) -> usize {

        self.known.len()
    }

    pub fn contains(
        &self,
        id: &Id
    ) -> bool {

        self.unspent.contains_key(id)
    }

    #[cfg(not(feature = "hybride01"))]
    pub fn was_created(
        &self,
        id: &Id
    ) -> bool {

        self.known.contains(id)
    }

    pub fn get(
        &self,
        id: &Id
    ) -> Option<&StoredOutput> {

        self.unspent.get(id)
    }

    pub fn apply(
        &mut self,
        tx: &SignedTransaction
    ) -> Result<(), &'static str> {

        tx.intent.validate_structure()?;

        tx.intent.verify_output_ids(
            &tx.output_ids
        )?;

        let mut resolved = Vec::new();

        #[cfg(not(feature = "hybride01"))]
        let mut balance =
            RistrettoPoint::identity();
        // 64 entrees et 64 sorties de 2,1e15 unites au plus : aucun depassement possible en u128.
        #[cfg(feature = "hybride01")]
        let mut entrees = 0u128;

        for id in &tx.intent.inputs {

            let stored = self.unspent
                .get(id)
                .ok_or("missing or spent input")?;

            resolved.push(
                ResolvedInput {
                    id: *id,
                    owner: stored.output.owner,
                }
            );

            #[cfg(not(feature = "hybride01"))]
            {
            let point = CompressedRistretto(
                stored.output.commitment
            ).decompress()
                .ok_or("invalid stored commitment")?;

            balance += point;
            }
            #[cfg(feature = "hybride01")]
            {
                entrees += u128::from(stored.output.amount);
            }
        }

        let mut new_ids = HashSet::new();

        for id in &tx.output_ids {

            if *id == [0u8; 32] {
                return Err("zero output identifier");
            }

            #[cfg(feature = "hybride01")]
            let known = self.unspent.contains_key(id);
            #[cfg(not(feature = "hybride01"))]
            let known = self.known.contains(id);

            if known {
                return Err("output identifier already known");
            }

            if !new_ids.insert(*id) {
                return Err("duplicate output identifier");
            }
        }

        tx.verify(&resolved)?;

        #[cfg(feature = "hybride01")]
        {
            let sorties: u128 = tx.intent.outputs.iter().map(|o| u128::from(o.amount)).sum();
            if entrees != sorties + u128::from(tx.intent.fee) {
                return Err("monetary conservation failed");
            }
        }

        #[cfg(not(feature = "hybride01"))]
        {
        for output in &tx.intent.outputs {

            let point = CompressedRistretto(
                output.commitment
            ).decompress()
                .ok_or("invalid output commitment")?;

            balance -= point;
        }

        let pc = PedersenGens::default();

        balance -= pc.commit(
            Scalar::from(tx.intent.fee),
            Scalar::ZERO
        );

        if balance != RistrettoPoint::identity() {

            return Err("monetary conservation failed");
        }
        }

        // All validation must finish before mutation.

        for id in &tx.intent.inputs {

            self.unspent.remove(id);
        }

        for (id, output) in tx.output_ids.iter()
            .zip(tx.intent.outputs.iter())
        {

            #[cfg(not(feature = "hybride01"))]
            self.known.insert(*id);

            self.unspent.insert(
                *id,
                StoredOutput {
                    id: *id,
                    output: output.clone(),
                }
            );
        }

        Ok(())
    }

    // PHASE1 M-08: exact inverses, called only by ConsensusState with what it recorded itself.
    pub(crate) fn undo_create(&mut self, id: &Id) { self.unspent.remove(id); 
        #[cfg(not(feature = "hybride01"))]
        self.known.remove(id); }
    pub(crate) fn undo_spend(&mut self, stored: StoredOutput) { self.unspent.insert(stored.id, stored); }
    pub(crate) fn redo_create(&mut self, stored: StoredOutput) { 
        #[cfg(not(feature = "hybride01"))]
        self.known.insert(stored.id); self.unspent.insert(stored.id, stored); }
    pub(crate) fn redo_spend(&mut self, id: &Id) { self.unspent.remove(id); }

    /// PHASE1, mempool only. Runs the consensus function `apply`, unchanged, on a throwaway ledger that holds
    /// only what this transaction reads. `parents` are outputs of transactions already admitted but not yet mined.
    /// Never changes `self`; no rule is written twice.
    pub fn check_pending(
        &self,
        tx: &SignedTransaction,
        parents: &HashMap<Id, IntentOutput>
    ) -> Result<(), &'static str> {
        if tx.intent.inputs.len() > crate::transaction_intent::MAX_INPUTS
            || tx.output_ids.len() > crate::transaction_intent::MAX_OUTPUTS
        {
            return Err("pending transaction limit");
        }
        let mut small = Self::new();
        for id in &tx.intent.inputs {
            let found = self.unspent.get(id).cloned().or_else(|| {
                parents.get(id).map(|output| StoredOutput { id: *id, output: output.clone() })
            });
            if let Some(stored) = found {
                #[cfg(not(feature = "hybride01"))]
                small.known.insert(*id);
                small.unspent.insert(*id, stored);
            }
        }
        #[cfg(feature = "hybride01")]
        if tx.output_ids.iter().any(|id| self.unspent.contains_key(id) || parents.contains_key(id)) {
            return Err("output identifier already known");
        }
        #[cfg(not(feature = "hybride01"))]
        for id in &tx.output_ids {
            if self.known.contains(id) || parents.contains_key(id) {
                small.known.insert(*id);
            }
        }
        small.apply(tx)
    }

    // Synthetic initialization is restricted to tests.
    // Production issuance must use validated consensus.

    #[cfg(all(test, not(feature = "hybride01")))]
    fn insert_test_output(
        &mut self,
        stored: StoredOutput
    ) -> Result<(), &'static str> {

        if stored.id == [0; 32] {
            return Err("zero test identifier");
        }

        if self.known.contains(&stored.id) {
            return Err("duplicate test identifier");
        }

        #[cfg(not(feature = "preuves_agregees"))]
        crate::transaction::verify_output_proofs(
            &stored.output
        )?;
        #[cfg(feature = "preuves_agregees")]
        crate::transaction::verify_output_shape(
            &stored.output
        )?;

        self.known.insert(stored.id);

        self.unspent.insert(
            stored.id,
            stored
        );

        Ok(())
    }
}

#[cfg(all(test, not(feature = "hybride01")))]
mod tests {

    use super::*;

    #[cfg(not(feature = "preuves_agregees"))]
    use bulletproofs::{
        BulletproofGens,
        RangeProof,
    };

    use ed25519_dalek::SigningKey;

    #[cfg(not(feature = "preuves_agregees"))]
    use merlin::Transcript;

    use rand::rngs::OsRng;

    use crate::transaction_intent::{
        TransactionIntent,
        NETWORK,
        VERSION,
        MAX_SUPPLY,
    };

    const UNIT: u64 = 100_000_000;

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
            Transcript::new(b"NOVBIT-LOWER-V1");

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
            Transcript::new(b"NOVBIT-UPPER-V1");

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

    // Port AGREG01 2b : la preuve unique est refaite pour les ouvertures reelles, afin que les
    // refus monetaires testes ci-dessous ne soient pas masques par une preuve de montant perimee.
    fn proof(openings: &[(u64, Scalar)]) -> Vec<u8> {
        let refs: Vec<(u64, &Scalar)> = openings.iter().map(|(a, b)| (*a, b)).collect();
        crate::crypto::prove_range(&refs).unwrap()
    }

    struct Fixture {

        ledger: Ledger,

        tx: SignedTransaction,

        alice: SigningKey,

        bob: SigningKey,

        a: Scalar,

        b: Scalar,
    }

    fn fixture() -> Fixture {

        let alice =
            SigningKey::generate(&mut OsRng);

        let bob =
            SigningKey::generate(&mut OsRng);

        let a = Scalar::random(&mut OsRng);

        let b = Scalar::random(&mut OsRng);

        let mut ledger = Ledger::new();

        ledger.insert_test_output(
            StoredOutput {
                id: [1; 32],
                output: make_output(
                    alice.verifying_key().to_bytes(),
                    100 * UNIT,
                    a
                ),
            }
        ).unwrap();

        let intent = TransactionIntent {
            network: NETWORK.to_vec(),
            version: VERSION,
            inputs: vec![[1; 32]],
            outputs: vec![
                make_output(
                    bob.verifying_key().to_bytes(),
                    30 * UNIT,
                    b
                ),
                make_output(
                    alice.verifying_key().to_bytes(),
                    69 * UNIT,
                    a - b
                ),
            ],
            range_proof: proof(&[(30 * UNIT, b), (69 * UNIT, a - b)]),
            fee: UNIT,
        };

        let mut tx =
            SignedTransaction::new(intent).unwrap();

        tx.sign(&[&alice]).unwrap();

        Fixture {
            ledger,
            tx,
            alice,
            bob,
            a,
            b,
        }
    }

    fn resign(
        tx: &mut SignedTransaction,
        key: &SigningKey
    ) {

        tx.output_ids =
            tx.intent.output_ids().unwrap();

        tx.sign(&[key]).unwrap();
    }

    fn rejected_unchanged(
        ledger: &mut Ledger,
        tx: &SignedTransaction
    ) {

        let before = ledger.clone();

        assert!(ledger.apply(tx).is_err());

        assert_eq!(*ledger, before);
    }

    #[test]
    fn empty_ledger() {

        let ledger = Ledger::new();

        assert_eq!(ledger.unspent_count(), 0);

        assert_eq!(ledger.known_count(), 0);
    }

    #[test]
    fn valid_confidential_payment() {

        let mut f = fixture();

        assert!(f.ledger.apply(&f.tx).is_ok());
    }

    #[test]
    fn spent_input_removed() {

        let mut f = fixture();

        f.ledger.apply(&f.tx).unwrap();

        assert!(!f.ledger.contains(&[1; 32]));
    }

    #[test]
    fn spent_identifier_remembered() {

        let mut f = fixture();

        f.ledger.apply(&f.tx).unwrap();

        assert!(f.ledger.was_created(&[1; 32]));
    }

    #[test]
    fn recipient_output_created() {

        let mut f = fixture();

        f.ledger.apply(&f.tx).unwrap();

        let stored = f.ledger.get(
            &f.tx.output_ids[0]
        ).unwrap();

        assert_eq!(
            stored.output.owner,
            f.bob.verifying_key().to_bytes()
        );
    }

    #[test]
    fn change_output_created() {

        let mut f = fixture();

        f.ledger.apply(&f.tx).unwrap();

        let stored = f.ledger.get(
            &f.tx.output_ids[1]
        ).unwrap();

        assert_eq!(
            stored.output.owner,
            f.alice.verifying_key().to_bytes()
        );
    }

    #[test]
    fn correct_output_counts() {

        let mut f = fixture();

        f.ledger.apply(&f.tx).unwrap();

        assert_eq!(f.ledger.unspent_count(), 2);

        assert_eq!(f.ledger.known_count(), 3);
    }

    #[test]
    fn replay_rejected() {

        let mut f = fixture();

        f.ledger.apply(&f.tx).unwrap();

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn missing_input_rejected() {

        let mut f = fixture();

        f.tx.intent.inputs[0] = [99; 32];

        resign(&mut f.tx, &f.alice);

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn unauthorized_owner_rejected() {

        let mut f = fixture();

        f.tx.sign(&[&f.bob]).unwrap();

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn missing_signature_rejected() {

        let mut f = fixture();

        f.tx.signatures.clear();

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn forged_identifier_rejected() {

        let mut f = fixture();

        f.tx.output_ids[0][0] ^= 1;

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn duplicate_input_rejected() {

        let mut f = fixture();

        f.tx.intent.inputs.push([1; 32]);

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn duplicate_output_id_rejected() {

        let mut f = fixture();

        f.tx.output_ids[1] =
            f.tx.output_ids[0];

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn inflation_rejected() {

        let mut f = fixture();

        f.tx.intent.outputs[0] = make_output(
            f.bob.verifying_key().to_bytes(),
            31 * UNIT,
            f.b
        );
        f.tx.intent.range_proof = proof(&[(31 * UNIT, f.b), (69 * UNIT, f.a - f.b)]);

        resign(&mut f.tx, &f.alice);

        assert_eq!(
            f.ledger.apply(&f.tx),
            Err("monetary conservation failed")
        );
    }

    #[test]
    fn inflation_atomic_rejection() {

        let mut f = fixture();

        f.tx.intent.outputs[0] = make_output(
            f.bob.verifying_key().to_bytes(),
            101 * UNIT,
            f.b
        );
        f.tx.intent.range_proof = proof(&[(101 * UNIT, f.b), (69 * UNIT, f.a - f.b)]);

        resign(&mut f.tx, &f.alice);

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn unexplained_burn_rejected() {

        let mut f = fixture();

        f.tx.intent.outputs[0] = make_output(
            f.bob.verifying_key().to_bytes(),
            29 * UNIT,
            f.b
        );
        f.tx.intent.range_proof = proof(&[(29 * UNIT, f.b), (69 * UNIT, f.a - f.b)]);

        resign(&mut f.tx, &f.alice);

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn incorrect_fee_rejected() {

        let mut f = fixture();

        f.tx.intent.fee += 1;

        resign(&mut f.tx, &f.alice);

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn wrong_blinding_balance_rejected() {

        let mut f = fixture();

        f.tx.intent.outputs[1] = make_output(
            f.alice.verifying_key().to_bytes(),
            69 * UNIT,
            f.a - f.b + Scalar::ONE
        );
        f.tx.intent.range_proof = proof(&[(30 * UNIT, f.b), (69 * UNIT, f.a - f.b + Scalar::ONE)]);

        resign(&mut f.tx, &f.alice);

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn invalid_proof_rejected() {

        let mut f = fixture();

        #[cfg(not(feature = "preuves_agregees"))]
        { f.tx.intent.outputs[0].lower_proof[100] ^= 1; }
        #[cfg(feature = "preuves_agregees")]
        { f.tx.intent.range_proof[100] ^= 1; }

        resign(&mut f.tx, &f.alice);

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn invalid_upper_proof_rejected() {

        let mut f = fixture();

        // Port AGREG01 : en mode agrege on altere la fin de la preuve unique (champ haut vide).
        #[cfg(not(feature = "preuves_agregees"))]
        { f.tx.intent.outputs[0].upper_proof[100] ^= 1; }
        #[cfg(feature = "preuves_agregees")]
        { let n = f.tx.intent.range_proof.len(); f.tx.intent.range_proof[n - 1] ^= 1; }

        resign(&mut f.tx, &f.alice);

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    // Ajout 2b : les refus monetaires viennent bien de la conservation, pas d'une preuve invalide.
    #[test]
    fn monetary_rejections_report_conservation() {
        for (first, second, delta) in [(31u64, 69u64, Scalar::ZERO), (101, 69, Scalar::ZERO),
                                       (29, 69, Scalar::ZERO), (30, 69, Scalar::ONE), (30, 70, Scalar::ZERO)] {
            let mut f = fixture();
            let (b1, b2) = (f.b, f.a - f.b + delta);
            f.tx.intent.outputs[0] = make_output(f.bob.verifying_key().to_bytes(), first * UNIT, b1);
            f.tx.intent.outputs[1] = make_output(f.alice.verifying_key().to_bytes(), second * UNIT, b2);
            f.tx.intent.range_proof = proof(&[(first * UNIT, b1), (second * UNIT, b2)]);
            resign(&mut f.tx, &f.alice);
            let before = f.ledger.clone();
            assert_eq!(f.ledger.apply(&f.tx), Err("monetary conservation failed"));
            assert_eq!(f.ledger, before);
        }
    }

    #[test]
    fn zero_fee_payment() {

        let mut f = fixture();

        f.tx.intent.fee = 0;

        f.tx.intent.outputs[1] = make_output(
            f.alice.verifying_key().to_bytes(),
            70 * UNIT,
            f.a - f.b
        );
        f.tx.intent.range_proof = proof(&[(30 * UNIT, f.b), (70 * UNIT, f.a - f.b)]);

        resign(&mut f.tx, &f.alice);

        assert!(f.ledger.apply(&f.tx).is_ok());
    }

    #[test]
    fn conflicting_spend_rejected() {

        let mut f = fixture();

        let mut conflict = f.tx.clone();

        conflict.intent.outputs[0] = make_output(
            f.bob.verifying_key().to_bytes(),
            40 * UNIT,
            f.b
        );

        conflict.intent.outputs[1] = make_output(
            f.alice.verifying_key().to_bytes(),
            59 * UNIT,
            f.a - f.b
        );
        conflict.intent.range_proof = proof(&[(40 * UNIT, f.b), (59 * UNIT, f.a - f.b)]);

        resign(&mut conflict, &f.alice);

        f.ledger.apply(&f.tx).unwrap();

        rejected_unchanged(
            &mut f.ledger,
            &conflict
        );
    }

    #[test]
    fn dependent_payment_valid() {

        let mut f = fixture();

        f.ledger.apply(&f.tx).unwrap();

        let charles =
            SigningKey::generate(&mut OsRng);

        let c = Scalar::random(&mut OsRng);

        let intent = TransactionIntent {
            network: NETWORK.to_vec(),
            version: VERSION,
            inputs: vec![f.tx.output_ids[0]],
            outputs: vec![
                make_output(
                    charles.verifying_key().to_bytes(),
                    20 * UNIT,
                    c
                ),
                make_output(
                    f.bob.verifying_key().to_bytes(),
                    9 * UNIT,
                    f.b - c
                ),
            ],
            range_proof: proof(&[(20 * UNIT, c), (9 * UNIT, f.b - c)]),
            fee: UNIT,
        };

        let mut child =
            SignedTransaction::new(intent).unwrap();

        child.sign(&[&f.bob]).unwrap();

        assert!(f.ledger.apply(&child).is_ok());

        assert_eq!(f.ledger.unspent_count(), 3);

        assert_eq!(f.ledger.known_count(), 5);
    }

    #[test]
    fn multiple_input_payment() {

        let mut f = fixture();

        let c = Scalar::random(&mut OsRng);

        f.ledger.insert_test_output(
            StoredOutput {
                id: [2; 32],
                output: make_output(
                    f.bob.verifying_key().to_bytes(),
                    20 * UNIT,
                    c
                ),
            }
        ).unwrap();

        let intent = TransactionIntent {
            network: NETWORK.to_vec(),
            version: VERSION,
            inputs: vec![[1; 32], [2; 32]],
            outputs: vec![
                make_output(
                    f.alice.verifying_key().to_bytes(),
                    119 * UNIT,
                    f.a + c
                ),
            ],
            range_proof: proof(&[(119 * UNIT, f.a + c)]),
            fee: UNIT,
        };

        let mut tx =
            SignedTransaction::new(intent).unwrap();

        tx.sign(&[&f.alice, &f.bob]).unwrap();

        assert!(f.ledger.apply(&tx).is_ok());

        assert_eq!(f.ledger.unspent_count(), 1);
    }

    #[test]
    fn historical_identifier_cannot_be_reused() {

        let mut f = fixture();

        let original = f.ledger
            .get(&[1; 32])
            .unwrap()
            .clone();

        f.ledger.apply(&f.tx).unwrap();

        let before = f.ledger.clone();

        assert!(
            f.ledger.insert_test_output(original)
                .is_err()
        );

        assert_eq!(f.ledger, before);
    }

    #[test]
    fn known_output_collision_rejected() {

        let mut f = fixture();

        f.ledger.insert_test_output(
            StoredOutput {
                id: f.tx.output_ids[0],
                output: f.tx.intent.outputs[0].clone(),
            }
        ).unwrap();

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn wrong_network_rejected() {

        let mut f = fixture();

        f.tx.intent.network =
            b"OTHER-NETWORK".to_vec();

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn wrong_version_rejected() {

        let mut f = fixture();

        f.tx.intent.version = 999;

        rejected_unchanged(
            &mut f.ledger,
            &f.tx
        );
    }

    #[test]
    fn ledger_verification_report() {

        let mut f = fixture();

        let start = std::time::Instant::now();

        f.ledger.apply(&f.tx).unwrap();

        println!(
            "Ledger validation: {:?}",
            start.elapsed()
        );

        println!("Synthetic input: 100 NOVBIT");

        println!("Recipient: 30 NOVBIT");

        println!("Change: 69 NOVBIT");

        println!("Fee: 1 NOVBIT");

        println!("Monetary conservation: OK");

        println!("Unspent outputs: {}",
            f.ledger.unspent_count()
        );

        println!("Known identifiers: {}",
            f.ledger.known_count()
        );

        assert_eq!(f.ledger.unspent_count(), 2);

        assert_eq!(f.ledger.known_count(), 3);
    }
}


impl Ledger {

    // Internal issuance path.
    // Called only after consensus validation.

    pub(crate) fn insert_validated_coinbase(
        &mut self,
        verified: crate::block::VerifiedCoinbase
    ) -> Result<(), &'static str> {

        // Preuve et ouverture deja verifiees : seul `Block::verified_coinbase` cree ce jeton.
        let stored = verified.into_stored();

        if stored.id == [0; 32] {
            return Err("zero coinbase identifier");
        }

        #[cfg(feature = "hybride01")]
        let known = self.unspent.contains_key(&stored.id);
        #[cfg(not(feature = "hybride01"))]
        let known = self.known.contains(&stored.id);

        if known {
            return Err("coinbase already known");
        }

        #[cfg(not(feature = "hybride01"))]
        self.known.insert(stored.id);

        self.unspent.insert(
            stored.id,
            stored
        );

        Ok(())
    }
}


// Test-only constructor: intentionally absent from the shipped library.
#[cfg(all(test, not(feature = "hybride01")))]
impl Ledger {
    pub(crate) fn restart_lab_from_parts(
        known: HashSet<Id>, unspent: HashMap<Id, StoredOutput>,
    ) -> Result<Self, &'static str> {
        if known.contains(&[0; 32]) {
            return Err("zero known identifier");
        }
        for (id, stored) in &unspent {
            if *id != stored.id || !known.contains(id) {
                return Err("invalid unspent identifier");
            }
            #[cfg(not(feature = "preuves_agregees"))]
            crate::transaction::verify_output_proofs(&stored.output)?;
            // Aucune preuve individuelle n'existe : la forme seule est controlee ici.
            // L'autorite vient de l'ancre signee ou du rejeu, jamais de ce constructeur.
            #[cfg(feature = "preuves_agregees")]
            crate::transaction::verify_output_shape(&stored.output)?;
        }
        Ok(Self { unspent, known })
    }
}
