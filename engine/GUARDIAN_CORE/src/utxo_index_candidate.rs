//! Read-only UTXO cache, strictly separate from consensus validation.
//! It indexes public ledger metadata and every known output ID (including spent).
//! An authenticated external anchor from a real validated state is required for
//! recovery; this format cannot restore ConsensusState or authorize spends.
//! Keep it local: owner-to-output grouping must not be exposed as a network API.
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use novbit_bulletproofs::{
    consensus::ConsensusState,
    money::is_mature,
    transaction_intent::Id,
};
#[cfg(not(feature = "preuves_agregees"))]
use novbit_bulletproofs::transaction_intent::PROOF_SIZE;
use sha2::{Digest, Sha256};

// Un couple magic/domaine par profil reseau (B-02). Le format par defaut est inchange.
#[cfg(not(feature = "testnet_prive"))]
const MAGIC: &[u8; 8] = b"NOVBUTX1";
#[cfg(not(feature = "testnet_prive"))]
const DOMAIN: &[u8] = b"NOVBIT-LOCAL-UTXO-INDEX-V1\0";
#[cfg(all(feature = "testnet_prive", not(feature = "preuves_agregees")))]
const MAGIC: &[u8; 8] = b"NOVBUTD1";
#[cfg(all(feature = "testnet_prive", not(feature = "preuves_agregees")))]
const DOMAIN: &[u8] = b"NOVBIT-LOCAL-UTXO-INDEX-DOMAINE01-V1\0";
#[cfg(feature = "preuves_agregees")]
const MAGIC: &[u8; 8] = b"NOVBUTA1";
#[cfg(feature = "preuves_agregees")]
const DOMAIN: &[u8] = b"NOVBIT-LOCAL-UTXO-INDEX-AGREG01-V1\0";
#[cfg(not(feature = "preuves_agregees"))]
const PROOF_DOMAIN: &[u8] = b"NOVBIT-UTXO-PROOFS-V1\0";
const HEADER_SIZE: u64 = 8 + 32 + 8 + 32 + 8 + 40 + 8 + 4 + 8 + 8;
#[cfg(not(feature = "preuves_agregees"))]
const RECORD_SIZE: u64 = 32 + 32 + 32 + 32 + 1 + 8;
/// AGREG01 : aucune preuve ni empreinte de preuve par sortie. Une empreinte ne prouverait ni
/// l'appartenance ni l'emission ; l'index se reconstruit depuis l'etat rejoue (`from_state`).
#[cfg(feature = "preuves_agregees")]
const RECORD_SIZE: u64 = 32 + 32 + 32 + 1 + 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexError { Limit, Format, Identity, Invariant, Io, Allocation }

/// Caller supplies realistic local memory/disk budgets. No implicit unbounded counts.
#[derive(Clone, Copy, Debug)]
pub struct IndexLimits {
    pub known: u64,
    pub unspent: u64,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexContext {
    pub chain_id: Id, // independently configured experimental network/genesis identity
    pub height: u64,
    pub tip: Id,
    pub timestamp: u64,
    pub work: [u8; 40],
    pub issued: u64,
    pub next_bits: u32,
}
impl IndexContext {
    pub fn from_state(chain_id: Id, state: &ConsensusState) -> Self {
        Self {
            chain_id, height: state.height(), tip: state.tip(), timestamp: state.timestamp(),
            work: state.work().to_be_bytes(), issued: state.issued(), next_bits: state.next_bits(),
        }
    }
}

/// Trusted only if retained independently after canonical validation of this exact
/// chain state. Never derive the expected anchor from the untrusted index file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexAnchor {
    pub context: IndexContext,
    pub digest: Id,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    pub id: Id,
    pub owner: Id,
    pub commitment: Id,
    #[cfg(not(feature = "preuves_agregees"))]
    pub proofs_digest: Id,
    pub coinbase_height: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Maturity { NotCoinbase, Immature, Mature }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoIndex {
    context: IndexContext,
    known: BTreeSet<Id>,
    unspent: BTreeMap<Id, IndexEntry>,
    by_owner: BTreeMap<Id, Vec<Id>>,
}

fn encoded_len(known: u64, unspent: u64, limits: IndexLimits) -> Result<u64, IndexError> {
    if known > limits.known || unspent > limits.unspent { return Err(IndexError::Limit); }
    if unspent > known { return Err(IndexError::Invariant); }
    let size = HEADER_SIZE.checked_add(known.checked_mul(32).ok_or(IndexError::Limit)?)
        .and_then(|n| n.checked_add(unspent.checked_mul(RECORD_SIZE)?))
        .ok_or(IndexError::Limit)?;
    if size > limits.bytes { return Err(IndexError::Limit); }
    Ok(size)
}

fn digest(bytes: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(bytes);
    h.finalize().into()
}
#[cfg(not(feature = "preuves_agregees"))]
fn proofs_digest(lower: &[u8], upper: &[u8]) -> Result<Id, IndexError> {
    if lower.len() != PROOF_SIZE || upper.len() != PROOF_SIZE { return Err(IndexError::Invariant); }
    let mut h = Sha256::new();
    h.update(PROOF_DOMAIN);
    h.update(lower);
    h.update(upper);
    Ok(h.finalize().into())
}

fn valid_context(c: &IndexContext) -> bool {
    c.chain_id != [0; 32] && c.tip != [0; 32] && c.timestamp != 0
}

fn valid_entry(entry: &IndexEntry, height: u64) -> bool {
    entry.id != [0; 32] && entry.owner != [0; 32] &&
        entry.coinbase_height.map_or(true, |h| h > 0 && h <= height)
}

fn assemble(context: IndexContext, known: BTreeSet<Id>, unspent: BTreeMap<Id, IndexEntry>)
    -> Result<UtxoIndex, IndexError> {
    if !valid_context(&context) || known.contains(&[0; 32]) { return Err(IndexError::Invariant); }
    let mut by_owner: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
    // BTreeMap iteration yields deterministic ID order; owner lists are not serialized.
    for (id, entry) in &unspent {
        if id != &entry.id || !known.contains(id) || !valid_entry(entry, context.height) {
            return Err(IndexError::Invariant);
        }
        by_owner.entry(entry.owner).or_default().push(*id);
    }
    Ok(UtxoIndex { context, known, unspent, by_owner })
}

impl UtxoIndex {
    /// Build only from an already canonically replayed consensus state, not from disk claims.
    pub fn from_state(state: &ConsensusState, chain_id: Id, limits: IndexLimits) -> Result<Self, IndexError> {
        let known_count = u64::try_from(state.ledger().known_count()).map_err(|_| IndexError::Limit)?;
        let unspent_count = u64::try_from(state.ledger().unspent_count()).map_err(|_| IndexError::Limit)?;
        encoded_len(known_count, unspent_count, limits)?;
        let context = IndexContext::from_state(chain_id, state);
        if !valid_context(&context) { return Err(IndexError::Invariant); }
        let known: BTreeSet<Id> = state.ledger().known_output_ids().copied().collect();
        let mut unspent = BTreeMap::new();
        for output in state.ledger().unspent_outputs() {
            #[cfg(feature = "preuves_agregees")]
            if !output.output.lower_proof.is_empty() || !output.output.upper_proof.is_empty() {
                return Err(IndexError::Invariant);
            }
            let entry = IndexEntry {
                id: output.id, owner: output.output.owner, commitment: output.output.commitment,
                #[cfg(not(feature = "preuves_agregees"))]
                proofs_digest: proofs_digest(&output.output.lower_proof, &output.output.upper_proof)?,
                coinbase_height: state.coinbase_created_height(&output.id),
            };
            if unspent.insert(entry.id, entry).is_some() { return Err(IndexError::Invariant); }
        }
        if known.len() != state.ledger().known_count() || unspent.len() != state.ledger().unspent_count() {
            return Err(IndexError::Invariant);
        }
        assemble(context, known, unspent)
    }

    pub fn context(&self) -> &IndexContext { &self.context }
    pub fn known_count(&self) -> usize { self.known.len() }
    pub fn unspent_count(&self) -> usize { self.unspent.len() }
    pub fn was_created(&self, id: &Id) -> bool { self.known.contains(id) }
    pub fn get(&self, id: &Id) -> Option<&IndexEntry> { self.unspent.get(id) }
    /// Owner metadata is local. This does not reveal the confidential amount.
    pub fn ids_for_owner(&self, owner: &Id) -> &[Id] {
        self.by_owner.get(owner).map_or(&[] as &[Id], |ids| ids.as_slice())
    }
    /// A maturity hint only, not a proof of spendability or authorization.
    pub fn maturity_for_next_block(&self, id: &Id) -> Option<Maturity> {
        let entry = self.get(id)?;
        let next = self.context.height.checked_add(1)?;
        Some(match entry.coinbase_height {
            None => Maturity::NotCoinbase,
            Some(h) if is_mature(h, next) => Maturity::Mature,
            Some(_) => Maturity::Immature,
        })
    }

    /// Deterministic canonical format, with bounded counts and byte size.
    pub fn encode(&self, limits: IndexLimits) -> Result<Vec<u8>, IndexError> {
        let nk = u64::try_from(self.known.len()).map_err(|_| IndexError::Limit)?;
        let nu = u64::try_from(self.unspent.len()).map_err(|_| IndexError::Limit)?;
        let len = usize::try_from(encoded_len(nk, nu, limits)?).map_err(|_| IndexError::Limit)?;
        let mut out = Vec::new();
        out.try_reserve_exact(len).map_err(|_| IndexError::Allocation)?;
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.context.chain_id);
        out.extend_from_slice(&self.context.height.to_le_bytes());
        out.extend_from_slice(&self.context.tip);
        out.extend_from_slice(&self.context.timestamp.to_le_bytes());
        out.extend_from_slice(&self.context.work);
        out.extend_from_slice(&self.context.issued.to_le_bytes());
        out.extend_from_slice(&self.context.next_bits.to_le_bytes());
        out.extend_from_slice(&nk.to_le_bytes());
        out.extend_from_slice(&nu.to_le_bytes());
        for id in &self.known { out.extend_from_slice(id); }
        for entry in self.unspent.values() {
            out.extend_from_slice(&entry.id);
            out.extend_from_slice(&entry.owner);
            out.extend_from_slice(&entry.commitment);
            #[cfg(not(feature = "preuves_agregees"))]
            out.extend_from_slice(&entry.proofs_digest);
            match entry.coinbase_height {
                None => { out.push(0); out.extend_from_slice(&0u64.to_le_bytes()); }
                Some(h) => { out.push(1); out.extend_from_slice(&h.to_le_bytes()); }
            }
        }
        if out.len() != len { return Err(IndexError::Invariant); }
        Ok(out)
    }

    /// Call on index from a canonically verified state and retain outside the cached file.
    /// The digest is an integrity commitment, not an authentication mechanism by itself.
    pub fn anchor(&self, limits: IndexLimits) -> Result<IndexAnchor, IndexError> {
        Ok(IndexAnchor { context: self.context, digest: digest(&self.encode(limits)?) })
    }

    /// Bounded read-only recovery of index bytes. Does not restore ConsensusState.
    pub fn decode_anchored(bytes: &[u8], expected: &IndexAnchor, limits: IndexLimits) -> Result<Self, IndexError> {
        let len = u64::try_from(bytes.len()).map_err(|_| IndexError::Limit)?;
        if len > limits.bytes { return Err(IndexError::Limit); }
        if len < HEADER_SIZE { return Err(IndexError::Format); }
        if !valid_context(&expected.context) || digest(bytes) != expected.digest { return Err(IndexError::Identity); }
        let mut cur = Cursor(bytes);
        if &cur.take::<8>()? != MAGIC { return Err(IndexError::Format); }
        let context = IndexContext {
            chain_id: cur.take()?, height: cur.u64()?, tip: cur.take()?,
            timestamp: cur.u64()?, work: cur.take()?, issued: cur.u64()?,
            next_bits: u32::from_le_bytes(cur.take()?),
        };
        if context != expected.context { return Err(IndexError::Identity); }
        let nk = cur.u64()?;
        let nu = cur.u64()?;
        if encoded_len(nk, nu, limits)? != len { return Err(IndexError::Format); }
        let mut known = BTreeSet::new();
        let mut prev: Option<Id> = None;
        for _ in 0..nk {
            let id: Id = cur.take()?;
            if id == [0; 32] || prev.is_some_and(|p| p >= id) { return Err(IndexError::Format); }
            known.insert(id);
            prev = Some(id);
        }
        let mut unspent = BTreeMap::new();
        prev = None;
        for _ in 0..nu {
            let id: Id = cur.take()?;
            if prev.is_some_and(|p| p >= id) { return Err(IndexError::Format); }
            let owner = cur.take()?;
            let commitment = cur.take()?;
            #[cfg(not(feature = "preuves_agregees"))]
            let proofs_digest = cur.take()?;
            let flag = cur.take::<1>()?[0];
            let h = cur.u64()?;
            let coinbase_height = match (flag, h) {
                (0, 0) => None,
                (1, h) if h > 0 => Some(h),
                _ => return Err(IndexError::Format),
            };
            let entry = IndexEntry {
                id, owner, commitment,
                #[cfg(not(feature = "preuves_agregees"))]
                proofs_digest,
                coinbase_height,
            };
            unspent.insert(id, entry);
            prev = Some(id);
        }
        if !cur.0.is_empty() { return Err(IndexError::Format); }
        assemble(context, known, unspent)
    }

    /// Reads at most the configured byte budget plus one sentinel.
    /// Use a trusted directory/descriptor; this API does not publish files or follow paths.
    pub fn read_anchored(reader: impl Read, expected: &IndexAnchor, limits: IndexLimits) -> Result<Self, IndexError> {
        let budget = limits.bytes.checked_add(1).ok_or(IndexError::Limit)?;
        let mut bounded = reader.take(budget);
        let mut bytes = Vec::new();
        // Fallible fixed-size reads prevent a forged length from reserving a giant buffer.
        let mut chunk = [0u8; 8192];
        loop {
            let n = bounded.read(&mut chunk).map_err(|_| IndexError::Io)?;
            if n == 0 { break; }
            let total = bytes.len().checked_add(n).ok_or(IndexError::Limit)?;
            if u64::try_from(total).map_err(|_| IndexError::Limit)? > limits.bytes { return Err(IndexError::Limit); }
            bytes.try_reserve(n).map_err(|_| IndexError::Allocation)?;
            bytes.extend_from_slice(&chunk[..n]);
        }
        Self::decode_anchored(&bytes, expected, limits)
    }
}

struct Cursor<'a>(&'a [u8]);
impl Cursor<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], IndexError> {
        let head = self.0.get(..N).ok_or(IndexError::Format)?;
        let mut out = [0; N];
        out.copy_from_slice(head);
        self.0 = &self.0[N..];
        Ok(out)
    }
    fn u64(&mut self) -> Result<u64, IndexError> { Ok(u64::from_le_bytes(self.take()?)) }
}
