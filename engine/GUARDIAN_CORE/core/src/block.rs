
use std::collections::HashSet;

use crate::crypto::{
    sha256,
    verify_opening,
};

use crate::money::MAX_SUPPLY;

use crate::output_id::coinbase_output_id;

use crate::transaction::SignedTransaction;

use crate::transaction_intent::{
    Id,
    IntentOutput,
    NETWORK,
    VERSION,
};

#[cfg(not(feature = "hybride01"))]
use curve25519_dalek::scalar::Scalar;

pub const MAX_TRANSACTIONS: usize = 64;

pub const ANCHOR_BLOCK_VERSION: u32 = VERSION + 1;

/// Block version without anchors at this height; the anchored one is the next number.
#[cfg(not(feature = "hybride01"))]
fn base_version(_height: u64) -> u32 { VERSION }
/// HYBRIDE01: read in the upgrade calendar.
#[cfg(feature = "hybride01")]
fn base_version(height: u64) -> u32 { crate::mises_a_niveau::regles(height).version }

pub const MAX_BLOCK_ANCHORS: usize = 64;

const ANCHOR_DOMAIN: &[u8] =
    b"NOVBIT-CORE-BLOCK-ANCHORS-V4";

pub const MAX_BLOCK_BYTES: usize =
    8 * 1024 * 1024;

// Difficulty is a canonical positive compact target, not a leading-zero count.

const BLOCK_DOMAIN: &[u8] =
    b"NOVBIT-CORE-BLOCK-V1";

const COINBASE_DOMAIN: &[u8] =
    b"NOVBIT-CORE-COINBASE-CONTEXT-V1";

#[derive(Clone, Debug)]
pub struct Coinbase {

    pub id: Id,

    pub output: IntentOutput,

    /// AGREG01 : preuve (k = 1) de cette seule sortie. Vide et non encodee hors AGREG01.
    pub range_proof: Vec<u8>,

    #[cfg(not(feature = "hybride01"))]
    pub blinding: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct Block {

    pub network: Vec<u8>,

    pub version: u32,

    pub height: u64,

    pub previous: Id,

    pub timestamp: u64,

    pub bits: u32,

    pub nonce: u64,

    pub transactions: Vec<SignedTransaction>,

    pub anchors: Vec<Id>,

    pub coinbase: Option<Coinbase>,

    pub hash: Id,
}

fn append_field(
    data: &mut Vec<u8>,
    field: &[u8]
) {

    data.extend_from_slice(
        &(field.len() as u64).to_le_bytes()
    );

    data.extend_from_slice(field);
}

fn append_output(
    data: &mut Vec<u8>,
    output: &IntentOutput
) {

    data.extend_from_slice(&output.owner);

    data.extend_from_slice(&output.value_bytes());

    #[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
    append_field(data, &output.lower_proof);

    #[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
    append_field(data, &output.upper_proof);
}

// Corps du coinbase : sortie, puis (AGREG01 seulement) sa preuve, puis le masque public.
fn append_coinbase_body(
    data: &mut Vec<u8>,
    coinbase: &Coinbase
) {

    append_output(data, &coinbase.output);

    #[cfg(feature = "preuves_agregees")]
    append_field(data, &coinbase.range_proof);

    #[cfg(not(feature = "hybride01"))]
    data.extend_from_slice(&coinbase.blinding);
}

/// AGREG01 (B-04) : plafond du nombre de valeurs prouvees par bloc, coinbase compris.
/// 4 096 : confirme par le fondateur le 29/12/2026, a titre EXPERIMENTAL, pour le laboratoire.
/// Regle de consensus : toute autre valeur exige un NOUVEAU profil reseau, jamais une option locale.
/// `ConsensusState::apply_block` verifie exactement cette somme, coinbase compris, une seule fois.
#[cfg(feature = "preuves_agregees")]
pub const MAX_BLOCK_PROOF_PARTIES: usize = 4096;

/// Somme des paliers m = next_pow2(2k) de chaque transaction, +2 si un coinbase est present.
/// Ne lit que des nombres de sorties : aucun calcul de courbe, aucun hachage.
#[cfg(feature = "preuves_agregees")]
pub fn check_proof_budget(
    output_counts: impl IntoIterator<Item = usize>,
    has_coinbase: bool
) -> Result<usize, &'static str> {

    let mut total = if has_coinbase { crate::agreg01::party_count(1)? } else { 0 };

    for k in output_counts {

        total = total.checked_add(crate::agreg01::party_count(k)?)
            .ok_or("block proof budget exceeded")?;

        if total > MAX_BLOCK_PROOF_PARTIES {
            return Err("block proof budget exceeded");
        }
    }

    Ok(total)
}

// ----- Step 2: fixed header and Merkle tree -----

pub const HEADER_SIZE: usize = 128;

pub const HEADER_DOMAIN: &[u8] = b"NOVBIT-BLOCK-HEADER-V1";

const NETWORK_ID_DOMAIN: &[u8] = b"NOVBIT-NETWORK-ID-V1";

const MERKLE_ROOT_DOMAIN: &[u8] = b"NOVBIT-MERKLE-ROOT-V1";

pub const LEAF_COINBASE: u8 = b'C';
pub const LEAF_ANCHORS: u8 = b'A';
pub const LEAF_TRANSACTION: u8 = b'T';

pub fn network_id(network: &[u8]) -> Id {
    let mut data = Vec::with_capacity(NETWORK_ID_DOMAIN.len() + 8 + network.len());
    append_field(&mut data, NETWORK_ID_DOMAIN);
    append_field(&mut data, network);
    sha256(&data)
}

// Leaf and inner-node hashes are domain separated (0x00 / 0x01), so an inner
// node can never be presented as a leaf (second-preimage attack).
pub fn merkle_leaf(tag: u8, data: &[u8]) -> Id {
    let mut buf = Vec::with_capacity(2 + data.len());
    buf.push(0x00);
    buf.push(tag);
    buf.extend_from_slice(data);
    sha256(&buf)
}

fn merkle_node(left: &Id, right: &Id) -> Id {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..].copy_from_slice(right);
    sha256(&buf)
}

// An odd node is promoted unchanged, never duplicated: this avoids the
// Bitcoin CVE-2012-2459 ambiguity where [a, b, c] and [a, b, c, c] share a
// root. The number of leaves is also committed in the final root.
pub fn merkle_root_of(leaves: &[Id]) -> Id {
    let mut level: Vec<Id> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            match pair {
                [l, r] => next.push(merkle_node(l, r)),
                [only] => next.push(*only),
                _ => unreachable!(),
            }
        }
        level = next;
    }
    let top = level.first().copied().unwrap_or([0; 32]);
    let mut data = Vec::new();
    append_field(&mut data, MERKLE_ROOT_DOMAIN);
    data.extend_from_slice(&(leaves.len() as u64).to_le_bytes());
    data.extend_from_slice(&top);
    sha256(&data)
}

fn append_transaction(
    data: &mut Vec<u8>,
    tx: &SignedTransaction
) -> Result<(), &'static str> {

    let intent = tx.intent.canonical_bytes()?;
    append_field(data, &intent);
    data.extend_from_slice(&(tx.output_ids.len() as u64).to_le_bytes());
    for id in &tx.output_ids {
        data.extend_from_slice(id);
    }
    data.extend_from_slice(&(tx.signatures.len() as u64).to_le_bytes());
    for signature in &tx.signatures {
        #[cfg(not(feature = "hybride01"))]
        data.extend_from_slice(&signature.to_bytes());
        #[cfg(feature = "hybride01")]
        signature.ecrire(data);
    }
    if data.len() > MAX_BLOCK_BYTES {
        return Err("block too large");
    }
    Ok(())
}

// Fixed 128-byte header, little-endian integers:
//   0 version u32 | 4 network_id [32] | 36 height u64 | 44 previous [32]
//  76 merkle_root [32] | 108 timestamp u64 | 116 bits u32 | 120 nonce u64
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub version: u32,
    pub network_id: Id,
    pub height: u64,
    pub previous: Id,
    pub merkle_root: Id,
    pub timestamp: u64,
    pub bits: u32,
    pub nonce: u64,
}

impl BlockHeader {

    pub const NONCE_OFFSET: usize = 120;

    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut out = [0u8; HEADER_SIZE];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..36].copy_from_slice(&self.network_id);
        out[36..44].copy_from_slice(&self.height.to_le_bytes());
        out[44..76].copy_from_slice(&self.previous);
        out[76..108].copy_from_slice(&self.merkle_root);
        out[108..116].copy_from_slice(&self.timestamp.to_le_bytes());
        out[116..120].copy_from_slice(&self.bits.to_le_bytes());
        out[120..128].copy_from_slice(&self.nonce.to_le_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8; HEADER_SIZE]) -> Self {
        let u32_at = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
        let u64_at = |i: usize| u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
        let id_at = |i: usize| -> Id { bytes[i..i + 32].try_into().unwrap() };
        Self {
            version: u32_at(0),
            network_id: id_at(4),
            height: u64_at(36),
            previous: id_at(44),
            merkle_root: id_at(76),
            timestamp: u64_at(108),
            bits: u32_at(116),
            nonce: u64_at(120),
        }
    }

    pub fn hash(&self) -> Id {
        hash_header_bytes(&self.to_bytes())
    }
}

// Proof-of-work hash: domain || 128 header bytes (150 bytes, 3 SHA-256 blocks).
pub fn hash_header_bytes(bytes: &[u8; HEADER_SIZE]) -> Id {
    let mut buf = [0u8; HEADER_DOMAIN.len() + HEADER_SIZE];
    buf[..HEADER_DOMAIN.len()].copy_from_slice(HEADER_DOMAIN);
    buf[HEADER_DOMAIN.len()..].copy_from_slice(bytes);
    sha256(&buf)
}

impl Block {

    pub fn new(
        height: u64,
        previous: Id,
        timestamp: u64,
        bits: u32
    ) -> Self {

        Self {

            network: NETWORK.to_vec(),

            version: base_version(height),

            height,

            previous,

            timestamp,

            bits,

            nonce: 0,

            transactions: Vec::new(),

            anchors: Vec::new(),

            coinbase: None,

            hash: [0; 32],
        }
    }

    pub fn validate_structure(
        &self
    ) -> Result<(), &'static str> {

        if self.network.as_slice() != NETWORK {

            return Err("invalid block network");
        }

        #[cfg(feature = "hybride01")]
        crate::mises_a_niveau::controler_version(self.height, self.version)?;

        #[cfg(not(feature = "hybride01"))]
        if self.version != VERSION
            && self.version != ANCHOR_BLOCK_VERSION
        {
            return Err("invalid block version");
        }

        if self.version == base_version(self.height)
            && !self.anchors.is_empty()
        {
            return Err("anchors forbidden in legacy block");
        }

        if self.anchors.len() > MAX_BLOCK_ANCHORS {
            return Err("too many anchors");
        }

        let mut previous_anchor: Option<Id> = None;

        for anchor in &self.anchors {
            if *anchor == [0; 32] {
                return Err("zero anchor");
            }

            if let Some(previous) = previous_anchor {
                if previous >= *anchor {
                    return Err("non canonical anchors");
                }
            }

            previous_anchor = Some(*anchor);
        }

        if self.height == 0 {

            return Err("invalid block height");
        }

        if self.previous == [0; 32] {

            return Err("missing previous hash");
        }

        if self.timestamp == 0 {

            return Err("invalid timestamp");
        }

        if !crate::difficulty::valid_compact_bits(self.bits) {

            return Err("invalid difficulty");
        }

        if self.transactions.len() >
            MAX_TRANSACTIONS
        {

            return Err("too many transactions");
        }

        // Avant tout hachage d'intent et toute verification de preuve ou de signature.
        #[cfg(feature = "preuves_agregees")]
        check_proof_budget(
            self.transactions.iter().map(|tx| tx.intent.outputs.len()),
            self.coinbase.is_some()
        )?;

        #[cfg(feature = "hybride01")]
        let mut autorisations = 0usize;
        let mut seen = HashSet::new();

        for tx in &self.transactions {

            tx.intent.validate_structure()?;

            tx.intent.verify_output_ids(
                &tx.output_ids
            )?;

            #[cfg(not(feature = "hybride01"))]
            if tx.signatures.len() !=
                tx.intent.inputs.len()
            {

                return Err("invalid signature count");
            }
            #[cfg(feature = "hybride01")]
            {
                // Bornes avant tout calcul de signature ; le nombre exact depend des proprietaires, verifie au registre.
                autorisations += tx.signatures.len();
                if tx.signatures.is_empty() || tx.signatures.len() > tx.intent.inputs.len() {
                    return Err("invalid signature count");
                }
                if autorisations > crate::hybride01::MAX_AUTORISATIONS_BLOC {
                    return Err("block authorization budget exceeded");
                }
            }

            let id = tx.intent.intent_id()?;

            if !seen.insert(id) {

                return Err("duplicate transaction");
            }
        }

        if let Some(coinbase) = &self.coinbase {

            #[cfg(feature = "hybride01")]
            if coinbase.output.genre != crate::transaction_intent::GENRE_SIMPLE
                || !crate::money::valid_amount(coinbase.output.amount)
                || !coinbase.range_proof.is_empty()
            {
                return Err("invalid coinbase output");
            }
            #[cfg(not(feature = "hybride01"))]
            if coinbase.output.lower_proof.len()
                != crate::transaction_intent::LOWER_PROOF_LEN
                ||
                coinbase.output.upper_proof.len()
                != crate::transaction_intent::UPPER_PROOF_LEN
                ||
                coinbase.range_proof.len()
                != crate::transaction_intent::range_proof_len(1)?
            {

                return Err("invalid coinbase proof size");
            }

            if coinbase.output.owner == [0; 32] {

                return Err("invalid coinbase owner");
            }

            #[cfg(not(feature = "hybride01"))]
            if Option::<Scalar>::from(
                Scalar::from_canonical_bytes(
                    coinbase.blinding
                )
            ).is_none() {

                return Err("invalid coinbase blinding");
            }
        }

        Ok(())
    }

    pub fn enable_anchors(&mut self)
        -> Result<(), &'static str>
    {
        if self.version != base_version(self.height)
            || !self.anchors.is_empty()
        {
            return Err("invalid anchor upgrade");
        }

        self.version = base_version(self.height) + 1;
        self.hash = [0; 32];

        Ok(())
    }

    pub fn add_anchor(
        &mut self,
        anchor: Id
    ) -> Result<(), &'static str> {

        if self.version != base_version(self.height) + 1 {
            return Err("anchor version required");
        }

        self.validate_structure()?;

        if anchor == [0; 32] {
            return Err("zero anchor");
        }

        if self.anchors.len() >= MAX_BLOCK_ANCHORS {
            return Err("too many anchors");
        }

        match self.anchors.binary_search(&anchor) {
            Ok(_) => Err("duplicate anchor"),

            Err(position) => {
                self.anchors.insert(position, anchor);
                self.hash = [0; 32];
                Ok(())
            }
        }
    }

    pub fn contains_anchor(
        &self,
        anchor: &Id
    ) -> Result<bool, &'static str> {
        self.verify_integrity()?;

        Ok(
            self.anchors.binary_search(anchor).is_ok()
        )
    }

    fn append_anchors(&self, data: &mut Vec<u8>) {
        if self.version == base_version(self.height) + 1 {
            append_field(data, ANCHOR_DOMAIN);

            data.extend_from_slice(
                &(self.anchors.len() as u64).to_le_bytes()
            );

            for anchor in &self.anchors {
                data.extend_from_slice(anchor);
            }
        }
    }

    fn append_header(
        &self,
        data: &mut Vec<u8>
    ) {

        append_field(data, &self.network);

        data.extend_from_slice(
            &self.version.to_le_bytes()
        );

        data.extend_from_slice(
            &self.height.to_le_bytes()
        );

        data.extend_from_slice(
            &self.previous
        );

        data.extend_from_slice(
            &self.timestamp.to_le_bytes()
        );

        data.extend_from_slice(
            &self.bits.to_le_bytes()
        );
    }

    fn append_transactions(
        &self,
        data: &mut Vec<u8>
    ) -> Result<(), &'static str> {

        data.extend_from_slice(
            &(self.transactions.len() as u64)
                .to_le_bytes()
        );

        for tx in &self.transactions {

            append_transaction(data, tx)?;

            if data.len() > MAX_BLOCK_BYTES {

                return Err("block too large");
            }
        }

        Ok(())
    }

    pub fn coinbase_context(
        &self
    ) -> Result<Id, &'static str> {

        self.validate_structure()?;

        let mut data = Vec::new();

        append_field(
            &mut data,
            COINBASE_DOMAIN
        );

        self.append_header(&mut data);

        self.append_transactions(&mut data)?;

        self.append_anchors(&mut data);

        if let Some(coinbase) = &self.coinbase {

            append_coinbase_body(&mut data, coinbase);
        }

        if data.len() > MAX_BLOCK_BYTES {

            return Err("block too large");
        }

        Ok(sha256(&data))
    }

    pub fn expected_coinbase_id(
        &self
    ) -> Result<Id, &'static str> {

        let coinbase = self.coinbase
            .as_ref()
            .ok_or("missing coinbase")?;

        let context =
            self.coinbase_context()?;

        Ok(
            coinbase_output_id(
                &context,
                self.height,
                0,
                &coinbase.output.owner,
                &coinbase.output.value_bytes()
            )
        )
    }

    pub fn canonical_bytes(
        &self
    ) -> Result<Vec<u8>, &'static str> {

        self.validate_structure()?;

        let mut data = Vec::new();

        append_field(
            &mut data,
            BLOCK_DOMAIN
        );

        self.append_header(&mut data);

        data.extend_from_slice(
            &self.nonce.to_le_bytes()
        );

        self.append_transactions(&mut data)?;

        self.append_anchors(&mut data);

        match &self.coinbase {

            Some(coinbase) => {

                data.push(1);

                data.extend_from_slice(
                    &coinbase.id
                );

                append_coinbase_body(&mut data, coinbase);
            }

            None => data.push(0),
        }

        if data.len() > MAX_BLOCK_BYTES {

            return Err("block too large");
        }

        Ok(data)
    }

    // Step 2: the block hash is the hash of the fixed 128-byte header only.
    // The header commits to every body item through the Merkle root, so any
    // change to a transaction, signature, proof, anchor or reward after mining
    // changes the root, hence the hash, and the block is rejected.
    pub fn calculate_hash(
        &self
    ) -> Result<Id, &'static str> {

        Ok(self.header()?.hash())
    }

    pub fn network_id(&self) -> Id {
        network_id(&self.network)
    }

    // Leaves, in order: coinbase (always present, with a presence flag),
    // anchors, then each transaction. Each leaf is tagged, so a leaf of one
    // kind can never be read as another kind.
    pub fn merkle_leaves(
        &self
    ) -> Result<Vec<Id>, &'static str> {

        // Structure and total size (MAX_BLOCK_BYTES) are checked here.
        self.canonical_bytes()?;

        let mut leaves = Vec::with_capacity(self.transactions.len() + 2);

        let mut data = Vec::new();
        match &self.coinbase {
            Some(coinbase) => {
                data.push(1);
                data.extend_from_slice(&coinbase.id);
                append_coinbase_body(&mut data, coinbase);
            }
            None => data.push(0),
        }
        leaves.push(merkle_leaf(LEAF_COINBASE, &data));

        let mut data = Vec::new();
        data.extend_from_slice(&self.version.to_le_bytes());
        self.append_anchors(&mut data);
        leaves.push(merkle_leaf(LEAF_ANCHORS, &data));

        for tx in &self.transactions {
            let mut data = Vec::new();
            append_transaction(&mut data, tx)?;
            leaves.push(merkle_leaf(LEAF_TRANSACTION, &data));
        }

        Ok(leaves)
    }

    pub fn merkle_root(
        &self
    ) -> Result<Id, &'static str> {

        Ok(merkle_root_of(&self.merkle_leaves()?))
    }

    pub fn header(
        &self
    ) -> Result<BlockHeader, &'static str> {

        Ok(BlockHeader {
            version: self.version,
            network_id: self.network_id(),
            height: self.height,
            previous: self.previous,
            merkle_root: self.merkle_root()?,
            timestamp: self.timestamp,
            bits: self.bits,
            nonce: self.nonce,
        })
    }

    pub fn seal(
        &mut self
    ) -> Result<(), &'static str> {

        let mut candidate = self.clone();

        if candidate.coinbase.is_some() {

            let id =
                candidate.expected_coinbase_id()?;

            candidate.coinbase
                .as_mut()
                .unwrap()
                .id = id;
        }

        candidate.hash =
            candidate.calculate_hash()?;

        *self = candidate;

        Ok(())
    }

    pub fn verify_integrity(
        &self
    ) -> Result<(), &'static str> {

        if self.calculate_hash()? != self.hash {

            return Err("invalid block hash");
        }

        if let Some(coinbase) = &self.coinbase {

            if coinbase.id !=
                self.expected_coinbase_id()?
            {

                return Err("invalid coinbase identifier");
            }
        }

        Ok(())
    }

    pub fn declared_fees(
        &self
    ) -> Result<u64, &'static str> {

        self.validate_structure()?;

        let mut total = 0u64;

        for tx in &self.transactions {

            total = total.checked_add(
                tx.intent.fee
            ).ok_or("fee overflow")?;

            if total > MAX_SUPPLY {

                return Err("excessive total fees");
            }
        }

        Ok(total)
    }

    pub fn verify_coinbase(
        &self,
        expected_amount: u64
    ) -> Result<(), &'static str> {

        self.verified_coinbase(expected_amount).map(|_| ())
    }

    /// Meme controle, avec le jeton exige par le registre pour inscrire la sortie.
    pub(crate) fn verified_coinbase(
        &self,
        expected_amount: u64
    ) -> Result<Option<VerifiedCoinbase>, &'static str> {

        self.verify_integrity()?;

        if expected_amount > MAX_SUPPLY {

            return Err("excessive expected reward");
        }

        if expected_amount == 0 {

            if self.coinbase.is_some() {

                return Err("unexpected coinbase");
            }

            return Ok(None);
        }

        let coinbase = self.coinbase
            .as_ref()
            .ok_or("missing coinbase")?;

        #[cfg(feature = "hybride01")]
        if coinbase.output.amount != expected_amount {
            return Err("incorrect coinbase amount");
        }
        #[cfg(not(feature = "hybride01"))]
        {
        crate::transaction::verify_outputs(
            std::slice::from_ref(&coinbase.output),
            &coinbase.range_proof
        )?;

        let blind = Option::<Scalar>::from(
            Scalar::from_canonical_bytes(
                coinbase.blinding
            )
        ).ok_or("invalid coinbase blinding")?;

        if blind == Scalar::ZERO {

            return Err("zero coinbase blinding");
        }

        if !verify_opening(
            &coinbase.output.commitment,
            expected_amount,
            &blind
        ) {

            return Err("incorrect coinbase amount");
        }
        }

        Ok(Some(VerifiedCoinbase(crate::ledger::StoredOutput {
            id: coinbase.id,
            output: coinbase.output.clone(),
        })))
    }
}

/// B-04 : preuve PAR LE TYPE que la sortie du coinbase a passe `verified_coinbase` (integrite, preuve
/// de montant, ouverture exacte). Champ prive a ce module, ni Clone ni constructeur : le registre
/// ne peut donc pas inscrire un coinbase non verifie, et n'a pas a refaire le calcul.
#[derive(Debug)]
pub(crate) struct VerifiedCoinbase(crate::ledger::StoredOutput);

impl VerifiedCoinbase {
    pub(crate) fn into_stored(self) -> crate::ledger::StoredOutput {
        self.0
    }
}

#[cfg(all(test, not(feature = "hybride01")))]
mod tests {

    use super::*;

    use crate::crypto::{
        create_output,
        generate_key,
        public_key,
        random_blinding,
    };

    use crate::money::UNIT;

    use crate::transaction_intent::{
        TransactionIntent,
    };

    fn empty_block() -> Block {

        Block::new(
            94,
            [93; 32],
            100_600,
            crate::difficulty::INITIAL_COMPACT
        )
    }

    fn fixture() -> Block {

        let mut block = empty_block();

        let key = generate_key();

        let blind = random_blinding();

        block.coinbase = Some(
            Coinbase {

                id: [0; 32],

                output: create_output(
                    public_key(&key),
                    50 * UNIT,
                    &blind
                ).unwrap(),

                range_proof: crate::crypto::prove_range(&[(50 * UNIT, &blind)]).unwrap(),
                blinding: blind.to_bytes(),
            }
        );

        block.seal().unwrap();

        block
    }

    fn sample_transaction() -> SignedTransaction {

        let key = generate_key();

        let receiver = generate_key();

        let blind = random_blinding();

        let intent = TransactionIntent {

            network: NETWORK.to_vec(),

            version: VERSION,

            inputs: vec![[1; 32]],

            outputs: vec![
                create_output(
                    public_key(&receiver),
                    30 * UNIT,
                    &blind
                ).unwrap()
            ],

            range_proof: crate::crypto::prove_range(&[(30 * UNIT, &blind)]).unwrap(),
            fee: UNIT,
        };

        let mut tx =
            SignedTransaction::new(intent).unwrap();

        tx.sign(&[&key]).unwrap();

        tx
    }

    #[test]
    fn block_valid_structure() {

        assert!(
            fixture().validate_structure().is_ok()
        );
    }

    #[test]
    fn block_valid_integrity() {

        assert!(
            fixture().verify_integrity().is_ok()
        );
    }

    #[test]
    fn block_valid_coinbase() {

        assert!(
            fixture().verify_coinbase(
                50 * UNIT
            ).is_ok()
        );
    }

    #[test]
    fn block_deterministic_hash() {

        let block = fixture();

        assert_eq!(
            block.calculate_hash().unwrap(),
            block.calculate_hash().unwrap()
        );
    }

    #[test]
    fn block_deterministic_encoding() {

        let block = fixture();

        assert_eq!(
            block.canonical_bytes().unwrap(),
            block.canonical_bytes().unwrap()
        );
    }

    #[test]
    fn block_wrong_network() {

        let mut block = fixture();

        block.network = b"OTHER".to_vec();

        assert!(
            block.validate_structure().is_err()
        );
    }

    #[test]
    fn block_wrong_version() {

        let mut block = fixture();

        block.version = ANCHOR_BLOCK_VERSION + 1;

        assert!(
            block.validate_structure().is_err()
        );
    }

    #[test]
    fn block_zero_height() {

        let mut block = fixture();

        block.height = 0;

        assert!(
            block.validate_structure().is_err()
        );
    }

    #[test]
    fn block_missing_parent() {

        let mut block = fixture();

        block.previous = [0; 32];

        assert!(
            block.validate_structure().is_err()
        );
    }

    #[test]
    fn block_zero_timestamp() {

        let mut block = fixture();

        block.timestamp = 0;

        assert!(
            block.validate_structure().is_err()
        );
    }

    #[test]
    fn block_zero_difficulty() {

        let mut block = fixture();

        block.bits = 0;

        assert!(
            block.validate_structure().is_err()
        );
    }

    #[test]
    fn block_excessive_difficulty() {

        let mut block = fixture();

        block.bits = 257;

        assert!(
            block.validate_structure().is_err()
        );
    }

    #[test]
    fn block_modified_hash() {

        let mut block = fixture();

        block.hash[0] ^= 1;

        assert!(
            block.verify_integrity().is_err()
        );
    }

    #[test]
    fn block_modified_parent() {

        let mut block = fixture();

        block.previous[0] ^= 1;

        assert!(
            block.verify_integrity().is_err()
        );
    }

    #[test]
    fn block_modified_height() {

        let mut block = fixture();

        block.height += 1;

        assert!(
            block.verify_integrity().is_err()
        );
    }

    #[test]
    fn block_modified_timestamp() {

        let mut block = fixture();

        block.timestamp += 1;

        assert!(
            block.verify_integrity().is_err()
        );
    }

    #[test]
    fn block_modified_difficulty() {

        let mut block = fixture();

        block.bits += 1;

        assert!(
            block.verify_integrity().is_err()
        );
    }

    #[test]
    fn block_modified_nonce() {

        let mut block = fixture();

        block.nonce += 1;

        assert!(
            block.verify_integrity().is_err()
        );
    }

    #[test]
    fn block_nonce_preserves_coinbase_id() {

        let mut block = fixture();

        let id =
            block.coinbase.as_ref().unwrap().id;

        let old_hash = block.hash;

        block.nonce += 1;

        block.seal().unwrap();

        assert_eq!(
            block.coinbase.as_ref().unwrap().id,
            id
        );

        assert_ne!(block.hash, old_hash);
    }

    #[test]
    fn block_coinbase_parent_separation() {

        let mut block = fixture();

        let old =
            block.coinbase.as_ref().unwrap().id;

        block.previous = [92; 32];

        block.seal().unwrap();

        assert_ne!(
            block.coinbase.as_ref().unwrap().id,
            old
        );
    }

    #[test]
    fn block_coinbase_timestamp_separation() {

        let mut block = fixture();

        let old =
            block.coinbase.as_ref().unwrap().id;

        block.timestamp += 1;

        block.seal().unwrap();

        assert_ne!(
            block.coinbase.as_ref().unwrap().id,
            old
        );
    }

    #[test]
    fn block_forged_coinbase_id() {

        let mut block = fixture();

        block.coinbase.as_mut().unwrap().id =
            [7; 32];

        block.hash =
            block.calculate_hash().unwrap();

        assert!(
            block.verify_integrity().is_err()
        );
    }

    #[test]
    fn block_excessive_reward() {

        assert!(
            fixture().verify_coinbase(
                49 * UNIT
            ).is_err()
        );
    }

    #[test]
    fn block_insufficient_reward() {

        assert!(
            fixture().verify_coinbase(
                51 * UNIT
            ).is_err()
        );
    }

    #[test]
    fn block_missing_coinbase() {

        let mut block = empty_block();

        block.seal().unwrap();

        assert!(
            block.verify_coinbase(
                50 * UNIT
            ).is_err()
        );
    }

    #[test]
    fn block_zero_reward_without_coinbase() {

        let mut block = empty_block();

        block.seal().unwrap();

        assert!(
            block.verify_coinbase(0).is_ok()
        );
    }

    #[test]
    fn block_unexpected_coinbase() {

        assert!(
            fixture().verify_coinbase(0).is_err()
        );
    }

    #[test]
    fn block_invalid_coinbase_proof() {

        let mut block = fixture();

        #[cfg(not(feature = "preuves_agregees"))]
        { block.coinbase.as_mut().unwrap().output.lower_proof[100] ^= 1; }
        #[cfg(feature = "preuves_agregees")]
        { block.coinbase.as_mut().unwrap().range_proof[100] ^= 1; }

        block.seal().unwrap();

        assert!(
            block.verify_coinbase(
                50 * UNIT
            ).is_err()
        );
    }

    #[test]
    fn block_invalid_coinbase_blinding() {

        let mut block = fixture();

        block.coinbase.as_mut().unwrap()
            .blinding = [255; 32];

        assert!(
            block.validate_structure().is_err()
        );
    }

    #[test]
    fn block_wrong_coinbase_opening() {

        let mut block = fixture();

        block.coinbase.as_mut().unwrap()
            .blinding = random_blinding()
                .to_bytes();

        block.seal().unwrap();

        assert!(
            block.verify_coinbase(
                50 * UNIT
            ).is_err()
        );
    }

    #[test]
    fn block_transaction_changes_hash() {

        let mut block = fixture();

        block.transactions.push(
            sample_transaction()
        );

        assert!(
            block.verify_integrity().is_err()
        );
    }

    #[test]
    fn block_transaction_changes_coinbase_id() {

        let mut block = fixture();

        let old =
            block.coinbase.as_ref().unwrap().id;

        block.transactions.push(
            sample_transaction()
        );

        block.seal().unwrap();

        assert_ne!(
            block.coinbase.as_ref().unwrap().id,
            old
        );
    }

    #[test]
    fn block_duplicate_transaction() {

        let mut block = fixture();

        let tx = sample_transaction();

        block.transactions.push(tx.clone());

        block.transactions.push(tx);

        assert!(
            block.validate_structure().is_err()
        );
    }

    #[test]
    fn block_missing_signature() {

        let mut block = fixture();

        let mut tx = sample_transaction();

        tx.signatures.clear();

        block.transactions.push(tx);

        assert!(
            block.validate_structure().is_err()
        );
    }

    #[test]
    fn block_excessive_transaction_count() {

        let mut block = fixture();

        let tx = sample_transaction();

        block.transactions =
            vec![tx; MAX_TRANSACTIONS + 1];

        assert!(
            block.validate_structure().is_err()
        );
    }

    #[test]
    fn block_declared_fee_total() {

        let mut block = fixture();

        block.transactions.push(
            sample_transaction()
        );

        block.transactions.push(
            sample_transaction()
        );

        assert_eq!(
            block.declared_fees().unwrap(),
            2 * UNIT
        );
    }

    #[test]
    fn block_empty_fee_total() {

        assert_eq!(
            fixture().declared_fees().unwrap(),
            0
        );
    }

    #[test]
    fn block_atomic_sealing_failure() {

        let mut block = fixture();

        let old_hash = block.hash;

        let old_id =
            block.coinbase.as_ref().unwrap().id;

        block.bits = 0;

        assert!(block.seal().is_err());

        assert_eq!(block.hash, old_hash);

        assert_eq!(
            block.coinbase.as_ref().unwrap().id,
            old_id
        );
    }

    #[test]
    fn block_signature_bytes_committed() {

        let mut block = fixture();

        block.transactions.push(
            sample_transaction()
        );

        block.seal().unwrap();

        let mut bytes =
            block.transactions[0]
                .signatures[0].to_bytes();

        bytes[0] ^= 1;

        block.transactions[0].signatures[0] =
            ed25519_dalek::Signature::from_bytes(
                &bytes
            );

        assert!(
            block.verify_integrity().is_err()
        );
    }

    #[test]
    fn block_report() {

        let block = fixture();

        let start = std::time::Instant::now();

        block.verify_integrity().unwrap();

        block.verify_coinbase(
            50 * UNIT
        ).unwrap();

        println!(
            "Block verification: {:?}",
            start.elapsed()
        );

        println!(
            "Canonical block size: {} bytes",
            block.canonical_bytes().unwrap().len()
        );

        println!(
            "Block height: {}",
            block.height
        );

        println!("Block integrity: OK");

        println!("Coinbase opening: OK");

        println!("Proof of work: NOT TESTED HERE");

        println!("Ledger consensus: NOT TESTED HERE");
    }
}

