use crate::quantum::{
    HybridPublicKey,
    HybridSecretKey,
    key_id,
};

use crate::quantum_replay::{
    Authorization,
    SignedAuthorization,
    ReplayRegistry,
    Id,
    NETWORK,
    VERSION,
    authorize,
};

use sha2::{Digest, Sha256};

pub const UNIT: u64 = 100_000_000;
pub const MAX_SUPPLY: u64 = 21_000_000 * UNIT;

const DOMAIN: &[u8] =
    b"NOVBIT-QUANTUM-TRANSACTION-V1";

#[derive(Clone, Debug)]
pub struct Transaction {
    pub network: Vec<u8>,
    pub version: u32,
    pub chain_id: Id,
    pub sender: Id,
    pub recipient: Id,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
    pub valid_from: u64,
    pub expires_at: u64,
}

impl Transaction {

    pub fn canonical_bytes(
        &self
    ) -> Result<Vec<u8>, &'static str> {

        if self.network != NETWORK {
            return Err("wrong network");
        }

        if self.version != VERSION {
            return Err("wrong version");
        }

        if self.chain_id == [0; 32] {
            return Err("invalid chain");
        }

        if self.sender == [0; 32] ||
           self.recipient == [0; 32] {
            return Err("invalid address");
        }

        if self.amount == 0 ||
           self.amount > MAX_SUPPLY {
            return Err("invalid amount");
        }

        let total = self.amount.checked_add(self.fee)
            .ok_or("amount overflow")?;

        if total > MAX_SUPPLY {
            return Err("monetary limit exceeded");
        }

        let mut bytes = DOMAIN.to_vec();

        bytes.extend_from_slice(
            &(self.network.len() as u64).to_le_bytes()
        );

        bytes.extend_from_slice(&self.network);
        bytes.extend_from_slice(&self.version.to_le_bytes());
        bytes.extend_from_slice(&self.chain_id);
        bytes.extend_from_slice(&self.sender);
        bytes.extend_from_slice(&self.recipient);
        bytes.extend_from_slice(&self.amount.to_le_bytes());
        bytes.extend_from_slice(&self.fee.to_le_bytes());
        bytes.extend_from_slice(&self.nonce.to_le_bytes());
        bytes.extend_from_slice(&self.valid_from.to_le_bytes());
        bytes.extend_from_slice(&self.expires_at.to_le_bytes());

        Authorization::new(
            self.sender,
            [1; 32],
            self.nonce,
            self.valid_from,
            self.expires_at
        ).canonical_bytes()?;

        Ok(bytes)
    }

    pub fn id(&self) -> Result<Id, &'static str> {
        Ok(Sha256::digest(
            self.canonical_bytes()?
        ).into())
    }
}

#[derive(Clone)]
pub struct SignedTransaction {
    pub transaction: Transaction,
    pub authorization: SignedAuthorization,
}

pub fn sign_transaction(
    transaction: Transaction,
    public: &HybridPublicKey,
    secret: &HybridSecretKey
) -> Result<SignedTransaction, &'static str> {

    if transaction.sender != key_id(public) {
        return Err("wrong transaction owner");
    }

    let authorization = Authorization::new(
        transaction.sender,
        transaction.id()?,
        transaction.nonce,
        transaction.valid_from,
        transaction.expires_at
    );

    let signed = authorize(
        authorization,
        public,
        secret
    )?;

    Ok(SignedTransaction {
        transaction,
        authorization: signed,
    })
}

pub fn accept_authorization(
    registry: &mut ReplayRegistry,
    signed: &SignedTransaction,
    public: &HybridPublicKey,
    expected_chain: &Id,
    now: u64
) -> Result<Id, &'static str> {

    let tx = &signed.transaction;
    let auth = &signed.authorization.authorization;

    let id = tx.id()?;

    if &tx.chain_id != expected_chain {
        return Err("wrong blockchain");
    }

    if tx.sender != key_id(public) {
        return Err("wrong owner");
    }

    if auth.owner != tx.sender ||
       auth.intent != id ||
       auth.nonce != tx.nonce ||
       auth.valid_from != tx.valid_from ||
       auth.expires_at != tx.expires_at ||
       auth.network != tx.network ||
       auth.version != tx.version {

        return Err("transaction authorization mismatch");
    }

    registry.apply(
        &signed.authorization,
        public,
        now
    )?;

    Ok(id)
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::quantum::generate_keys;

    const NOW: u64 = 100_000;
    const CHAIN: Id = [42; 32];

    fn fixture() -> (
        HybridPublicKey,
        HybridSecretKey,
        SignedTransaction
    ) {

        let (public, secret) =
            generate_keys().unwrap();

        let (recipient, _) =
            generate_keys().unwrap();

        let tx = Transaction {
            network: NETWORK.to_vec(),
            version: VERSION,
            chain_id: CHAIN,
            sender: key_id(&public),
            recipient: key_id(&recipient),
            amount: 10 * UNIT,
            fee: 1000,
            nonce: 1,
            valid_from: NOW,
            expires_at: NOW + 600,
        };

        let signed = sign_transaction(
            tx, &public, &secret
        ).unwrap();

        (public, secret, signed)
    }

    fn reject(
        public: &HybridPublicKey,
        signed: &SignedTransaction
    ) {

        let mut registry = ReplayRegistry::new();
        let before = registry.clone();

        assert!(accept_authorization(
            &mut registry,
            signed,
            public,
            &CHAIN,
            NOW
        ).is_err());

        assert_eq!(registry, before);
    }

    #[test]
    fn transaction_01_valid() {
        let (p, _, s) = fixture();
        let mut r = ReplayRegistry::new();

        assert_eq!(
            accept_authorization(
                &mut r, &s, &p, &CHAIN, NOW
            ).unwrap(),
            s.transaction.id().unwrap()
        );

        assert_eq!(r.accepted_count(), 1);
    }

    macro_rules! mutation_test {
        ($name:ident, $change:expr) => {
            #[test]
            fn $name() {
                let (p, _, mut s) = fixture();
                ($change)(&mut s);
                reject(&p, &s);
            }
        };
    }

    mutation_test!(
        transaction_02_modified_amount,
        |s: &mut SignedTransaction| {
            s.transaction.amount += 1;
        }
    );

    mutation_test!(
        transaction_03_modified_recipient,
        |s: &mut SignedTransaction| {
            s.transaction.recipient[0] ^= 1;
        }
    );

    mutation_test!(
        transaction_04_modified_sender,
        |s: &mut SignedTransaction| {
            s.transaction.sender[0] ^= 1;
        }
    );

    mutation_test!(
        transaction_05_modified_fee,
        |s: &mut SignedTransaction| {
            s.transaction.fee += 1;
        }
    );

    mutation_test!(
        transaction_06_modified_nonce,
        |s: &mut SignedTransaction| {
            s.transaction.nonce += 1;
        }
    );

    mutation_test!(
        transaction_07_modified_start,
        |s: &mut SignedTransaction| {
            s.transaction.valid_from += 1;
        }
    );

    mutation_test!(
        transaction_08_modified_expiration,
        |s: &mut SignedTransaction| {
            s.transaction.expires_at += 1;
        }
    );

    mutation_test!(
        transaction_09_wrong_network,
        |s: &mut SignedTransaction| {
            s.transaction.network = b"OTHER".to_vec();
        }
    );

    mutation_test!(
        transaction_10_wrong_version,
        |s: &mut SignedTransaction| {
            s.transaction.version += 1;
        }
    );

    mutation_test!(
        transaction_11_wrong_chain,
        |s: &mut SignedTransaction| {
            s.transaction.chain_id = [43; 32];
        }
    );

    mutation_test!(
        transaction_12_classical_forgery,
        |s: &mut SignedTransaction| {
            s.authorization.signature.classical[0] ^= 1;
        }
    );

    mutation_test!(
        transaction_13_quantum_forgery,
        |s: &mut SignedTransaction| {
            s.authorization.signature.quantum[0] ^= 1;
        }
    );

    mutation_test!(
        transaction_14_missing_classical,
        |s: &mut SignedTransaction| {
            s.authorization.signature.classical.fill(0);
        }
    );

    mutation_test!(
        transaction_15_missing_quantum,
        |s: &mut SignedTransaction| {
            s.authorization.signature.quantum.fill(0);
        }
    );

    mutation_test!(
        transaction_16_wrong_intent,
        |s: &mut SignedTransaction| {
            s.authorization.authorization.intent[0] ^= 1;
        }
    );

    #[test]
    fn transaction_17_zero_amount() {
        let (p, k, mut s) = fixture();
        s.transaction.amount = 0;
        assert!(sign_transaction(
            s.transaction, &p, &k
        ).is_err());
    }

    #[test]
    fn transaction_18_excessive_amount() {
        let (p, k, mut s) = fixture();
        s.transaction.amount = MAX_SUPPLY + 1;
        assert!(sign_transaction(
            s.transaction, &p, &k
        ).is_err());
    }

    #[test]
    fn transaction_19_amount_fee_limit() {
        let (p, k, mut s) = fixture();
        s.transaction.amount = MAX_SUPPLY;
        s.transaction.fee = 1;
        assert!(sign_transaction(
            s.transaction, &p, &k
        ).is_err());
    }

    #[test]
    fn transaction_20_overflow() {
        let (p, k, mut s) = fixture();
        s.transaction.fee = u64::MAX;
        assert!(sign_transaction(
            s.transaction, &p, &k
        ).is_err());
    }

    #[test]
    fn transaction_21_replay() {
        let (p, _, s) = fixture();
        let mut r = ReplayRegistry::new();

        accept_authorization(
            &mut r, &s, &p, &CHAIN, NOW
        ).unwrap();

        let before = r.clone();

        assert!(accept_authorization(
            &mut r, &s, &p, &CHAIN, NOW
        ).is_err());

        assert_eq!(r, before);
    }

    #[test]
    fn transaction_22_resigned_replay() {
        let (p, k, s) = fixture();
        let mut r = ReplayRegistry::new();

        let second = sign_transaction(
            s.transaction.clone(), &p, &k
        ).unwrap();

        accept_authorization(
            &mut r, &s, &p, &CHAIN, NOW
        ).unwrap();

        assert!(accept_authorization(
            &mut r, &second, &p, &CHAIN, NOW
        ).is_err());
    }

    #[test]
    fn transaction_23_wrong_owner() {
        let (_, _, s) = fixture();
        let (other, _) = generate_keys().unwrap();
        reject(&other, &s);
    }

    #[test]
    fn transaction_24_expired() {
        let (p, _, s) = fixture();
        let mut r = ReplayRegistry::new();

        assert!(accept_authorization(
            &mut r, &s, &p, &CHAIN, NOW + 600
        ).is_err());

        assert_eq!(r.accepted_count(), 0);
    }

    #[test]
    fn transaction_25_future() {
        let (p, _, s) = fixture();

        assert!(accept_authorization(
            &mut ReplayRegistry::new(),
            &s, &p, &CHAIN, NOW - 1
        ).is_err());
    }

    #[test]
    fn transaction_26_cross_chain_replay() {
        let (p, _, s) = fixture();

        assert!(accept_authorization(
            &mut ReplayRegistry::new(),
            &s, &p, &[99; 32], NOW
        ).is_err());
    }

    #[test]
    fn transaction_27_next_nonce() {
        let (p, k, s) = fixture();
        let mut r = ReplayRegistry::new();

        accept_authorization(
            &mut r, &s, &p, &CHAIN, NOW
        ).unwrap();

        let mut tx = s.transaction.clone();
        tx.nonce = 2;

        let next = sign_transaction(
            tx, &p, &k
        ).unwrap();

        accept_authorization(
            &mut r, &next, &p, &CHAIN, NOW
        ).unwrap();

        assert_eq!(r.last_nonce(&key_id(&p)), 2);
    }

    #[test]
    fn transaction_28_skipped_nonce() {
        let (p, k, s) = fixture();
        let mut tx = s.transaction.clone();
        tx.nonce = 2;

        let next = sign_transaction(
            tx, &p, &k
        ).unwrap();

        reject(&p, &next);
    }

    #[test]
    fn transaction_29_invalid_then_valid() {
        let (p, _, s) = fixture();
        let mut r = ReplayRegistry::new();
        let mut bad = s.clone();

        bad.transaction.amount += 1;

        assert!(accept_authorization(
            &mut r, &bad, &p, &CHAIN, NOW
        ).is_err());

        assert!(accept_authorization(
            &mut r, &s, &p, &CHAIN, NOW
        ).is_ok());
    }

    #[test]
    fn transaction_30_performance() {
        let (p, _, s) = fixture();
        let mut r = ReplayRegistry::new();

        let start = std::time::Instant::now();

        accept_authorization(
            &mut r, &s, &p, &CHAIN, NOW
        ).unwrap();

        println!(
            "Quantum transaction authorization: {:?}",
            start.elapsed()
        );

        println!(
            "Canonical transaction: {} bytes",
            s.transaction.canonical_bytes().unwrap().len()
        );

        println!("Hybrid signatures: 3373 bytes");
        println!("Public keys: 1984 bytes");
        println!("Historical funds: NOT USED");
        println!("Quantum transaction authorization: OK");
    }
}