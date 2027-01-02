use crate::block::{Block, BlockHeader, Coinbase, HEADER_SIZE};
use crate::transaction::SignedTransaction;
use crate::transaction_intent::{
    IntentOutput,
    TransactionIntent,
};
#[cfg(not(feature = "hybride01"))]
use ed25519_dalek::Signature;

#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
const MAGIC: &[u8; 8] = b"NOVBCOD1";
// AGREG01 2b : format distinct, refuse des les 8 premiers octets par les deux autres profils (et reciproquement).
#[cfg(feature = "preuves_agregees")]
const MAGIC: &[u8; 8] = b"NOVBAGR1";
// Version 2 changes bits semantics from count to canonical compact target.
// Version 3 (step 2): the fixed 128-byte header, with its Merkle root, comes
// first, at a fixed offset, so headers can be read without the body. The
// block hash is no longer stored: it is the hash of that header.
#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
const FORMAT_VERSION: u8 = 3;
#[cfg(feature = "preuves_agregees")]
const FORMAT_VERSION: u8 = 4;

pub const HEADER_OFFSET: usize = 9;

pub const MAX_ENCODED_BLOCK: usize =
    16 * 1024 * 1024;

/// B-05 : taille EXACTE du plus grand bloc encode que les regles du profil AGREG01 rendent valide
/// (64 transactions de 64 entrees, somme des paliers <= 4 096 coinbase compris, 64 ancres).
/// Recalculee par `max_valid_encoded_block_is_exact`. Le transport du laboratoire l'utilise comme borne :
/// aucun bloc valide n'est donc trop gros pour etre relaye.
#[cfg(feature = "preuves_agregees")]
pub const MAX_VALID_ENCODED_BLOCK: usize = 667_468;

#[cfg(feature = "hybride01")]
const MAGIC: &[u8; 8] = b"NOVBHYB1";
#[cfg(feature = "hybride01")]
const FORMAT_VERSION: u8 = 5;
/// Borne exacte du plus grand bloc valide du profil, recalculee par un test.
#[cfg(feature = "hybride01")]
pub const MAX_VALID_ENCODED_BLOCK: usize = crate::hybride01::TAILLE_BLOC_MAX;

const MAX_ITEMS: usize = 1024;
const MAX_FIELD: usize = 65536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    Format,
    Version,
    Truncated,
    Limit,
    Trailing,
    Integrity,
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_count(
    out: &mut Vec<u8>,
    count: usize,
    limit: usize,
) -> Result<(), CodecError> {

    if count > limit {
        return Err(CodecError::Limit);
    }

    put_u32(out, count as u32);

    Ok(())
}

fn put_bytes(
    out: &mut Vec<u8>,
    bytes: &[u8],
) -> Result<(), CodecError> {

    put_count(out, bytes.len(), MAX_FIELD)?;
    out.extend_from_slice(bytes);

    Ok(())
}

fn put_ids(
    out: &mut Vec<u8>,
    ids: &[[u8; 32]],
) -> Result<(), CodecError> {

    put_count(out, ids.len(), MAX_ITEMS)?;

    for id in ids {
        out.extend_from_slice(id);
    }

    Ok(())
}

fn put_output(
    out: &mut Vec<u8>,
    value: &IntentOutput,
) -> Result<(), CodecError> {

    out.extend_from_slice(&value.owner);
    out.extend_from_slice(&value.value_bytes());

    #[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
    put_bytes(out, &value.lower_proof)?;
    #[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
    put_bytes(out, &value.upper_proof)?;

    Ok(())
}

fn put_transaction(
    out: &mut Vec<u8>,
    tx: &SignedTransaction,
) -> Result<(), CodecError> {

    let intent = &tx.intent;

    put_bytes(out, &intent.network)?;
    put_u32(out, intent.version);
    put_ids(out, &intent.inputs)?;

    put_count(
        out, intent.outputs.len(), MAX_ITEMS,
    )?;

    for output in &intent.outputs {
        put_output(out, output)?;
    }

    #[cfg(feature = "preuves_agregees")]
    put_bytes(out, &intent.range_proof)?;

    put_u64(out, intent.fee);

    put_ids(out, &tx.output_ids)?;

    put_count(
        out, tx.signatures.len(), MAX_ITEMS,
    )?;

    for signature in &tx.signatures {
        #[cfg(not(feature = "hybride01"))]
        out.extend_from_slice(
            &signature.to_bytes()
        );
        #[cfg(feature = "hybride01")]
        signature.ecrire(out);
    }

    if out.len() > MAX_ENCODED_BLOCK {
        return Err(CodecError::Limit);
    }

    Ok(())
}

pub fn encode_block(
    block: &Block,
) -> Result<Vec<u8>, CodecError> {

    block.verify_integrity()
        .map_err(|_| CodecError::Integrity)?;

    let mut out = Vec::new();

    out.extend_from_slice(MAGIC);
    out.push(FORMAT_VERSION);

    let header = block.header()
        .map_err(|_| CodecError::Integrity)?;
    out.extend_from_slice(&header.to_bytes());

    put_bytes(&mut out, &block.network)?;

    put_count(
        &mut out,
        block.transactions.len(),
        64,
    )?;

    for tx in &block.transactions {
        put_transaction(&mut out, tx)?;
    }

    put_ids(&mut out, &block.anchors)?;

    match &block.coinbase {

        None => out.push(0),

        Some(coinbase) => {

            out.push(1);

            out.extend_from_slice(&coinbase.id);

            put_output(
                &mut out, &coinbase.output,
            )?;

            #[cfg(feature = "preuves_agregees")]
            put_bytes(&mut out, &coinbase.range_proof)?;

            #[cfg(not(feature = "hybride01"))]
            out.extend_from_slice(
                &coinbase.blinding
            );
        }
    }

    if out.len() > MAX_ENCODED_BLOCK {
        return Err(CodecError::Limit);
    }

    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
    #[cfg(feature = "preuves_agregees")]
    proof_budget: usize,
}

impl<'a> Reader<'a> {

    fn take(
        &mut self,
        count: usize,
    ) -> Result<&'a [u8], CodecError> {

        let end = self.offset
            .checked_add(count)
            .ok_or(CodecError::Limit)?;

        let result = self.bytes
            .get(self.offset..end)
            .ok_or(CodecError::Truncated)?;

        self.offset = end;

        Ok(result)
    }

    fn array<const N: usize>(
        &mut self,
    ) -> Result<[u8; N], CodecError> {

        self.take(N)?
            .try_into()
            .map_err(|_| CodecError::Truncated)
    }

    fn byte(&mut self) -> Result<u8, CodecError> {
        Ok(self.array::<1>()?[0])
    }

    fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn count(
        &mut self,
        limit: usize,
    ) -> Result<usize, CodecError> {

        let count = self.u32()? as usize;

        if count > limit {
            return Err(CodecError::Limit);
        }

        Ok(count)
    }

    fn bytes(
        &mut self,
    ) -> Result<Vec<u8>, CodecError> {

        let count = self.count(MAX_FIELD)?;

        Ok(self.take(count)?.to_vec())
    }

    fn ids(
        &mut self,
    ) -> Result<Vec<[u8; 32]>, CodecError> {

        let count = self.count(MAX_ITEMS)?;
        let mut ids = Vec::with_capacity(count);

        for _ in 0..count {
            ids.push(self.array()?);
        }

        Ok(ids)
    }

    #[cfg(feature = "preuves_agregees")]
    fn debit_proof_budget(&mut self, outputs: usize) -> Result<(), CodecError> {
        let parties = crate::agreg01::party_count(outputs)
            .map_err(|_| CodecError::Limit)?;
        self.proof_budget = self.proof_budget
            .checked_sub(parties)
            .ok_or(CodecError::Limit)?;
        Ok(())
    }

    // Preuve unique pour `outputs` sorties : la longueur annoncee doit etre EXACTE,
    // elle est comparee avant toute allocation. Hors AGREG01 : aucun octet, champ vide.
    #[cfg(not(feature = "preuves_agregees"))]
    fn range_proof(&mut self, _outputs: usize) -> Result<Vec<u8>, CodecError> {
        Ok(Vec::new())
    }
    #[cfg(feature = "preuves_agregees")]
    fn range_proof(&mut self, outputs: usize) -> Result<Vec<u8>, CodecError> {
        let expected = crate::transaction_intent::range_proof_len(outputs)
            .map_err(|_| CodecError::Limit)?;
        if self.u32()? as usize != expected {
            return Err(CodecError::Format);
        }
        Ok(self.take(expected)?.to_vec())
    }

    fn output(
        &mut self,
    ) -> Result<IntentOutput, CodecError> {

        #[cfg(feature = "hybride01")]
        {
            // Ordre des octets : proprietaire, type, montant.
            let owner = self.array()?;
            let genre = self.byte()?;
            Ok(IntentOutput { genre, owner, amount: self.u64()? })
        }
        #[cfg(not(feature = "hybride01"))]
        Ok(IntentOutput {
            owner: self.array()?,
            commitment: self.array()?,
            #[cfg(not(feature = "preuves_agregees"))]
            lower_proof: self.bytes()?,
            #[cfg(not(feature = "preuves_agregees"))]
            upper_proof: self.bytes()?,
            #[cfg(feature = "preuves_agregees")]
            lower_proof: Vec::new(),
            #[cfg(feature = "preuves_agregees")]
            upper_proof: Vec::new(),
        })
    }

    fn transaction(
        &mut self,
    ) -> Result<SignedTransaction, CodecError> {

        let network = self.bytes()?;
        let version = self.u32()?;
        let inputs = self.ids()?;

        let count = self.count(MAX_ITEMS)?;

        // AGREG01 (B-04) : budget debite sur le seul nombre annonce, avant de lire les sorties.
        #[cfg(feature = "preuves_agregees")]
        self.debit_proof_budget(count)?;

        let mut outputs = Vec::with_capacity(count);

        for _ in 0..count {
            outputs.push(self.output()?);
        }

        let range_proof = self.range_proof(outputs.len())?;

        let fee = self.u64()?;
        let output_ids = self.ids()?;

        let count = self.count(MAX_ITEMS)?;

        let mut signatures =
            Vec::with_capacity(count);

        for _ in 0..count {

            #[cfg(feature = "hybride01")]
            signatures.push(crate::hybride01::Autorisation::lire(self.take(crate::hybride01::TAILLE_AUTORISATION)?).ok_or(CodecError::Format)?);
            #[cfg(not(feature = "hybride01"))]
            {
            let bytes = self.array::<64>()?;

            signatures.push(
                Signature::from_bytes(&bytes)
            );
            }
        }

        Ok(SignedTransaction {
            intent: TransactionIntent {
                network,
                version,
                inputs,
                outputs,
                range_proof,
                fee,
            },
            output_ids,
            signatures,
        })
    }
}

/// PHASE1. A single transaction, with exactly the bytes it has inside an encoded block. For the mempool and the relay only.
pub fn encode_transaction(
    tx: &SignedTransaction,
) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::new();
    put_transaction(&mut out, tx)?;
    Ok(out)
}

/// PHASE1. Same reader as `decode_block`: bounded, exact, no trailing byte. Decoding is not validation.
pub fn decode_transaction(
    bytes: &[u8],
) -> Result<SignedTransaction, CodecError> {
    if bytes.len() > MAX_ENCODED_BLOCK {
        return Err(CodecError::Limit);
    }
    let mut r = Reader {
        bytes,
        offset: 0,
        #[cfg(feature = "preuves_agregees")]
        proof_budget: crate::block::MAX_BLOCK_PROOF_PARTIES,
    };
    let tx = r.transaction()?;
    if r.offset != bytes.len() {
        return Err(CodecError::Trailing);
    }
    Ok(tx)
}

pub fn decode_block(
    bytes: &[u8],
) -> Result<Block, CodecError> {

    if bytes.len() > MAX_ENCODED_BLOCK {
        return Err(CodecError::Limit);
    }

    let mut r = Reader {
        bytes,
        offset: 0,
        #[cfg(feature = "preuves_agregees")]
        proof_budget: crate::block::MAX_BLOCK_PROOF_PARTIES,
    };

    if r.take(8)? != MAGIC {
        return Err(CodecError::Format);
    }

    if r.byte()? != FORMAT_VERSION {
        return Err(CodecError::Version);
    }

    let header_bytes: [u8; HEADER_SIZE] = r.array()?;
    let header = BlockHeader::from_bytes(&header_bytes);

    let network = r.bytes()?;
    let version = header.version;
    let height = header.height;
    let previous = header.previous;
    let timestamp = header.timestamp;
    let bits = header.bits;
    let nonce = header.nonce;

    let count = r.count(64)?;

    let mut transactions =
        Vec::with_capacity(count);

    for _ in 0..count {
        transactions.push(r.transaction()?);
    }

    let anchors = r.ids()?;

    let coinbase = match r.byte()? {

        0 => None,

        1 => {
            // B-04 : coinbase debite des l'octet de presence, avant de lire un seul de ses champs.
            #[cfg(feature = "preuves_agregees")]
            r.debit_proof_budget(1)?;
            Some(Coinbase {
                id: r.array()?,
                output: r.output()?,
                range_proof: r.range_proof(1)?,
                #[cfg(not(feature = "hybride01"))]
                blinding: r.array()?,
            })
        }

        _ => return Err(CodecError::Format),
    };

    if r.offset != bytes.len() {
        return Err(CodecError::Trailing);
    }

    let block = Block {
        network,
        version,
        height,
        previous,
        timestamp,
        bits,
        nonce,
        transactions,
        anchors,
        coinbase,
        hash: header.hash(),
    };

    // The transmitted header must be exactly the header rebuilt from the
    // body: network identifier and Merkle root included.
    if block.header().map_err(|_| CodecError::Integrity)? != header {
        return Err(CodecError::Integrity);
    }

    block.verify_integrity()
        .map_err(|_| CodecError::Integrity)?;

    // Cheap header check before any further use (like Bitcoin's
    // CheckBlockHeader): the header must meet its own announced target,
    // within the POW limit. Contextual difficulty stays in apply_block.
    if !crate::consensus::valid_work(&block.hash, block.bits) {
        return Err(CodecError::Integrity);
    }

    Ok(block)
}

#[cfg(all(test, not(feature = "hybride01")))]
mod tests {

    use super::*;

    // Programmation dynamique sur toutes les combinaisons de paliers : maximum exact, pas une estimation.
    #[cfg(feature = "preuves_agregees")]
    #[test]
    fn max_valid_encoded_block_is_exact() {
        use crate::{agreg01, block::{MAX_BLOCK_ANCHORS, MAX_BLOCK_PROOF_PARTIES, MAX_TRANSACTIONS},
                    transaction_intent::{MAX_INPUTS, NETWORK}};
        let net = 4 + NETWORK.len();
        let tx = |k: usize| net + 4 + 4 + 32 * MAX_INPUTS + 4 + 64 * k + 4 + agreg01::proof_size(k).unwrap()
            + 8 + 4 + 32 * k + 4 + 64 * MAX_INPUTS;
        let cap = MAX_BLOCK_PROOF_PARTIES - agreg01::party_count(1).unwrap();
        let mut best = vec![Some(0usize); cap + 1];
        for _ in 0..MAX_TRANSACTIONS {
            let mut next = best.clone(); // moins de transactions reste permis
            for k in 1..=64usize {
                let (m, s) = (agreg01::party_count(k).unwrap(), tx(k));
                for b in m..=cap {
                    if let Some(p) = best[b - m] { next[b] = next[b].max(Some(p + s)); }
                }
            }
            best = next;
        }
        let fixed = HEADER_OFFSET + HEADER_SIZE + net + 4 + 4 + 32 * MAX_BLOCK_ANCHORS
            + 1 + 32 + 64 + 4 + agreg01::proof_size(1).unwrap() + 32;
        assert_eq!(best[cap].unwrap() + fixed, MAX_VALID_ENCODED_BLOCK);
        assert!(MAX_VALID_ENCODED_BLOCK < crate::block::MAX_BLOCK_BYTES);
    }

    use crate::consensus::{
        ConsensusState,
        valid_work,
    };

    use crate::crypto::{
        create_output,
        generate_key,
        public_key,
        random_blinding,
    };

    use crate::money::{reward, UNIT};

    fn fixture(anchored: bool) -> Block {

        let state =
            ConsensusState::experimental_reference(
                [93; 32], 100_000,
            ).unwrap();

        let mut block = Block::new(
            state.height() + 1,
            state.tip(),
            state.timestamp() + 600,
            state.next_bits(),
        );

        let key = generate_key();
        let blind = random_blinding();

        block.coinbase = Some(Coinbase {
            id: [0; 32],
            output: create_output(
                public_key(&key),
                reward(block.height),
                &blind,
            ).unwrap(),
            range_proof: crate::crypto::prove_range(&[(reward(block.height), &blind)]).unwrap(),
            blinding: blind.to_bytes(),
        });

        if anchored {
            block.enable_anchors().unwrap();
            block.add_anchor([11; 32]).unwrap();
            block.add_anchor([22; 32]).unwrap();
        }

        block.seal().unwrap();

        for nonce in 0..1_000_000u64 {

            block.nonce = nonce;

            block.hash =
                block.calculate_hash().unwrap();

            if valid_work(&block.hash, block.bits) {
                return block;
            }
        }

        panic!("mining limit");
    }

    #[test]
    fn codec_01_legacy_roundtrip() {

        let block = fixture(false);

        let decoded = decode_block(
            &encode_block(&block).unwrap()
        ).unwrap();

        assert_eq!(
            decoded.canonical_bytes().unwrap(),
            block.canonical_bytes().unwrap()
        );

        assert_eq!(decoded.hash, block.hash);
    }

    #[test]
    fn codec_02_v4_roundtrip() {

        let block = fixture(true);

        let decoded = decode_block(
            &encode_block(&block).unwrap()
        ).unwrap();

        assert_eq!(decoded.anchors, block.anchors);

        assert_eq!(
            decoded.canonical_bytes().unwrap(),
            block.canonical_bytes().unwrap()
        );

        assert_eq!(decoded.hash, block.hash);
    }

    #[test]
    fn codec_03_deterministic_encoding() {

        let block = fixture(true);

        assert_eq!(
            encode_block(&block).unwrap(),
            encode_block(&block).unwrap()
        );
    }

    #[test]
    fn codec_04_exact_reencoding() {

        let bytes = encode_block(
            &fixture(true)
        ).unwrap();

        let decoded = decode_block(&bytes).unwrap();

        assert_eq!(
            encode_block(&decoded).unwrap(),
            bytes
        );
    }

    #[test]
    fn codec_05_wrong_magic() {

        let mut bytes = encode_block(
            &fixture(true)
        ).unwrap();

        bytes[0] ^= 1;

        assert!(matches!(
            decode_block(&bytes),
            Err(CodecError::Format)
        ));
    }

    #[test]
    fn codec_06_wrong_version() {

        let mut bytes = encode_block(
            &fixture(true)
        ).unwrap();

        bytes[8] = 255;

        assert!(matches!(
            decode_block(&bytes),
            Err(CodecError::Version)
        ));
    }

    #[test]
    fn codec_compact_only_and_legacy_version_rejected() {
        let block = fixture(false);
        let mut bytes = encode_block(&block).unwrap();
        // Step 2: format 3, fixed header at HEADER_OFFSET, bits at header offset 116.
        assert_eq!(bytes[8], FORMAT_VERSION);
        let bits_offset = HEADER_OFFSET + 116;
        assert_eq!(&bytes[bits_offset..bits_offset + 4], &block.bits.to_le_bytes());
        for old in (1u8..=4).filter(|v| *v != FORMAT_VERSION) {
            bytes[8] = old;
            assert!(matches!(decode_block(&bytes), Err(CodecError::Version)));
        }
        bytes[8] = FORMAT_VERSION;
        for bad in [8u32, 0, 0x2080ffff, 0x210000ff] {
            bytes[bits_offset..bits_offset + 4].copy_from_slice(&bad.to_le_bytes());
            assert!(matches!(decode_block(&bytes), Err(CodecError::Integrity)));
        }
    }

    #[test]
    fn codec_07_truncated() {

        let mut bytes = encode_block(
            &fixture(true)
        ).unwrap();

        bytes.pop();

        assert!(matches!(
            decode_block(&bytes),
            Err(CodecError::Truncated)
        ));
    }

    #[test]
    fn codec_08_trailing_data() {

        let mut bytes = encode_block(
            &fixture(true)
        ).unwrap();

        bytes.push(0);

        assert!(matches!(
            decode_block(&bytes),
            Err(CodecError::Trailing)
        ));
    }

    #[test]
    fn codec_09_hash_tampering() {

        let mut bytes = encode_block(
            &fixture(true)
        ).unwrap();

        let last = bytes.len() - 1;

        bytes[last] ^= 1;

        assert!(matches!(
            decode_block(&bytes),
            Err(CodecError::Integrity)
        ));
    }

    #[test]
    fn codec_10_length_overflow() {

        let mut bytes = encode_block(
            &fixture(true)
        ).unwrap();

        // Step 2: the network length now follows the fixed header.
        let at = HEADER_OFFSET + HEADER_SIZE;
        bytes[at..at + 4].copy_from_slice(
            &u32::MAX.to_le_bytes()
        );

        assert!(matches!(
            decode_block(&bytes),
            Err(CodecError::Limit)
        ));
    }

    #[test]
    fn codec_11_oversized_block() {

        let bytes = vec![
            0u8;
            MAX_ENCODED_BLOCK + 1
        ];

        assert!(matches!(
            decode_block(&bytes),
            Err(CodecError::Limit)
        ));
    }

    #[test]
    fn codec_12_empty_input() {

        assert!(matches!(
            decode_block(&[]),
            Err(CodecError::Truncated)
        ));
    }

    #[test]
    fn codec_13_invalid_source_block() {

        let mut block = fixture(true);

        block.hash[0] ^= 1;

        assert!(matches!(
            encode_block(&block),
            Err(CodecError::Integrity)
        ));
    }

    #[test]
    fn codec_14_consensus_after_decoding() {

        let original = fixture(true);

        let restored = decode_block(
            &encode_block(&original).unwrap()
        ).unwrap();

        let mut first =
            ConsensusState::experimental_reference(
                [93; 32], 100_000,
            ).unwrap();

        let mut second = first.clone();

        first.apply_block(
            &original, original.timestamp,
        ).unwrap();

        second.apply_block(
            &restored, restored.timestamp,
        ).unwrap();

        assert_eq!(first, second);

        assert_eq!(second.issued(), 4700 * UNIT);
    }

    #[test]
    fn codec_15_coinbase_preserved() {

        let block = fixture(true);

        let restored = decode_block(
            &encode_block(&block).unwrap()
        ).unwrap();

        let a = block.coinbase.unwrap();
        let b = restored.coinbase.unwrap();

        assert_eq!(a.id, b.id);
        assert_eq!(a.output, b.output);
        assert_eq!(a.blinding, b.blinding);
    }

    #[test]
    fn codec_16_all_truncated_prefixes() {

        let bytes = encode_block(
            &fixture(true)
        ).unwrap();

        for length in 0..bytes.len() {

            assert!(
                decode_block(
                    &bytes[..length]
                ).is_err()
            );
        }
    }
    // ----- Step 2: fixed header in the serialized format -----

    #[test]
    fn codec_step2_header_at_fixed_offset() {
        let block = fixture(true);
        let bytes = encode_block(&block).unwrap();
        let header: [u8; HEADER_SIZE] = bytes[HEADER_OFFSET..HEADER_OFFSET + HEADER_SIZE]
            .try_into().unwrap();
        assert_eq!(header, block.header().unwrap().to_bytes());
        assert_eq!(BlockHeader::from_bytes(&header).hash(), block.hash);
        assert_eq!(BlockHeader::from_bytes(&header).merkle_root, block.merkle_root().unwrap());
    }

    #[test]
    fn codec_step2_every_header_byte_is_checked() {
        let original = fixture(true);
        let bytes = encode_block(&original).unwrap();
        for i in HEADER_OFFSET..HEADER_OFFSET + HEADER_SIZE {
            let mut forged = bytes.clone();
            forged[i] ^= 1;
            match decode_block(&forged) {
                Err(_) => {}
                // Only a nonce change can still decode, and only if the new
                // header happens to meet the target: it is then a different
                // block with a different hash, never the original one.
                Ok(other) => {
                    assert!((HEADER_OFFSET + BlockHeader::NONCE_OFFSET..HEADER_OFFSET + HEADER_SIZE).contains(&i),
                            "header byte {i} not checked");
                    assert_ne!(other.hash, original.hash);
                }
            }
        }
    }

    #[test]
    fn codec_step2_every_body_byte_is_checked() {
        let bytes = encode_block(&fixture(true)).unwrap();
        for i in HEADER_OFFSET + HEADER_SIZE..bytes.len() {
            let mut forged = bytes.clone();
            forged[i] ^= 0x40;
            assert!(decode_block(&forged).is_err(), "body byte {i} not checked");
        }
    }
}