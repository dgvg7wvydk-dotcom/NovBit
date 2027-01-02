
use sha2::{Digest, Sha256};
use std::collections::HashSet;

use crate::output_id::transaction_output_id;

pub type Id = [u8; 32];

/// Network identifier bound into every transaction intent (and therefore into
/// every spend signature). Default builds keep the existing value unchanged.
#[cfg(not(feature = "testnet_prive"))]
pub const NETWORK: &[u8] =
    b"NOVBIT-V3.1-EXPERIMENTAL";

/// LAB02 (Claude): private-testnet builds use a distinct identifier, so a
/// signature made for one network can never be valid on the other.
#[cfg(all(feature = "testnet_prive", not(any(feature = "preuves_agregees", feature = "hybride01"))))]
pub const NETWORK: &[u8] =
    b"NOVBIT-TESTNET-V1/43afe26f2c46103e23889e063254d0dd317e9cac0d4e64885345ab9ce30571e0";

/// AGREG01 etape 2b : troisieme reseau (instance 3 du descripteur DOMAINE01), jamais celui de D01.
#[cfg(feature = "preuves_agregees")]
pub const NETWORK: &[u8] =
    b"NOVBIT-TESTNET-V1/cc7c383e153bb8adaf7e37b1060ad4e649c08494e383ec4094af218aaa9f5a42";

/// HYBRIDE01 : quatrieme reseau (instance 4). Aucune signature ni aucun bloc d'un autre profil n'y est valable.
#[cfg(feature = "hybride01")]
pub const NETWORK: &[u8] =
    b"NOVBIT-TESTNET-V1/2bfc17d2dbaf023cdb6effd470cd8d1e2ffef240edd690b5ec54e52872db31b1";
#[cfg(all(feature = "hybride01", feature = "preuves_agregees"))]
compile_error!("hybride01 et preuves_agregees sont deux profils de consensus differents");
/// 8 = transaction et bloc HYBRIDE01 ; 9 = bloc ancre. Numeros neufs.
#[cfg(feature = "hybride01")]
pub const VERSION: u32 = 8;
/// Seul type de sortie actif : une cle hybride. Tout autre numero est REFUSE a la creation, donc reserve sans ambiguite.
#[cfg(feature = "hybride01")]
pub const GENRE_SIMPLE: u8 = 1;
#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
pub const VERSION: u32 = 3;
/// AGREG01 etape 2b : une preuve par transaction. Numero neuf, aucun repli.
/// 3 = defaut/D01 ; 4 = bloc ancre D01 ET format 2a abandonne ; 5 = bloc ancre 2a. Aucun n'est reutilise.
#[cfg(feature = "preuves_agregees")]
pub const VERSION: u32 = 6;

pub const MAX_INPUTS: usize = 64;
pub const MAX_OUTPUTS: usize = 64;
pub const PROOF_SIZE: usize = 672;

/// Longueurs exigees des champs de preuve PAR SORTIE.
/// Defaut : deux preuves 64 bits separees (inchange).
/// AGREG01 etape 2b : aucune preuve dans la sortie, la preuve unique est dans `range_proof`.
#[cfg(not(feature = "preuves_agregees"))]
pub const LOWER_PROOF_LEN: usize = PROOF_SIZE;
#[cfg(not(feature = "preuves_agregees"))]
pub const UPPER_PROOF_LEN: usize = PROOF_SIZE;
#[cfg(feature = "preuves_agregees")]
pub const LOWER_PROOF_LEN: usize = 0;
#[cfg(feature = "preuves_agregees")]
pub const UPPER_PROOF_LEN: usize = 0;

/// Longueur exacte exigee de la preuve unique d'une transaction (ou d'un coinbase) a `outputs` sorties.
/// Defaut : 0, le champ `range_proof` doit rester vide et n'est jamais encode.
#[cfg(not(feature = "preuves_agregees"))]
pub fn range_proof_len(_outputs: usize) -> Result<usize, &'static str> { Ok(0) }
#[cfg(feature = "preuves_agregees")]
pub fn range_proof_len(outputs: usize) -> Result<usize, &'static str> {
    crate::agreg01::proof_size(outputs)
}

// Single source of truth for the cap (ChatGPT review of step 1E).
pub use crate::money::MAX_SUPPLY;

const DOMAIN: &[u8] =
    b"NOVBIT-TRANSACTION-INTENT-V1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentOutput {
    #[cfg(feature = "hybride01")]
    pub genre: u8,
    pub owner: Id,
    #[cfg(not(feature = "hybride01"))]
    pub commitment: Id,
    /// Montant PUBLIC, en unites entieres : la conservation ne depend d'aucune hypothese cryptographique.
    #[cfg(feature = "hybride01")]
    pub amount: u64,
    #[cfg(not(feature = "hybride01"))]
    pub lower_proof: Vec<u8>,
    #[cfg(not(feature = "hybride01"))]
    pub upper_proof: Vec<u8>,
}

impl IntentOutput {
    /// Octets de valeur couverts par l'identifiant de sortie, a la suite du proprietaire.
    #[cfg(not(feature = "hybride01"))]
    pub fn value_bytes(&self) -> [u8; 32] { self.commitment }
    #[cfg(feature = "hybride01")]
    pub fn value_bytes(&self) -> [u8; 9] {
        let mut b = [0; 9];
        b[0] = self.genre;
        b[1..].copy_from_slice(&self.amount.to_le_bytes());
        b
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionIntent {
    pub network: Vec<u8>,
    pub version: u32,
    pub inputs: Vec<Id>,
    pub outputs: Vec<IntentOutput>,
    /// AGREG01 : preuve unique de toutes les sorties, dans l'ordre. Vide et non encodee hors AGREG01.
    pub range_proof: Vec<u8>,
    pub fee: u64,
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

impl TransactionIntent {

    pub fn validate_structure(
        &self
    ) -> Result<(), &'static str> {

        if self.network.as_slice() != NETWORK {
            return Err("invalid network");
        }

        if self.version != VERSION {
            return Err("invalid version");
        }

        if self.inputs.is_empty()
            || self.inputs.len() > MAX_INPUTS
        {
            return Err("invalid input count");
        }

        if self.outputs.is_empty()
            || self.outputs.len() > MAX_OUTPUTS
        {
            return Err("invalid output count");
        }

        if self.fee > MAX_SUPPLY {
            return Err("invalid fee");
        }

        let mut seen = HashSet::new();

        for input in &self.inputs {

            if *input == [0u8; 32] {
                return Err("zero input identifier");
            }

            if !seen.insert(*input) {
                return Err("duplicate input");
            }
        }

        for output in &self.outputs {

            if output.owner == [0u8; 32] {
                return Err("zero owner");
            }

            #[cfg(feature = "hybride01")]
            if output.genre != GENRE_SIMPLE {
                return Err("unknown output type");
            }
            #[cfg(feature = "hybride01")]
            if !crate::money::valid_amount(output.amount) {
                return Err("invalid output amount");
            }

            #[cfg(not(feature = "hybride01"))]
            if output.lower_proof.len() != LOWER_PROOF_LEN {
                return Err("invalid lower proof size");
            }

            #[cfg(not(feature = "hybride01"))]
            if output.upper_proof.len() != UPPER_PROOF_LEN {
                return Err("invalid upper proof size");
            }
        }

        if self.range_proof.len() != range_proof_len(self.outputs.len())? {
            return Err("invalid range proof size");
        }

        Ok(())
    }

    pub fn canonical_bytes(
        &self
    ) -> Result<Vec<u8>, &'static str> {

        self.validate_structure()?;

        let mut data = Vec::new();

        append_field(&mut data, DOMAIN);
        append_field(&mut data, &self.network);

        data.extend_from_slice(
            &self.version.to_le_bytes()
        );

        data.extend_from_slice(
            &(self.inputs.len() as u64).to_le_bytes()
        );

        for input in &self.inputs {
            data.extend_from_slice(input);
        }

        data.extend_from_slice(
            &(self.outputs.len() as u64).to_le_bytes()
        );

        for output in &self.outputs {

            data.extend_from_slice(&output.owner);

            data.extend_from_slice(&output.value_bytes());

            #[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
            append_field(
                &mut data,
                &output.lower_proof
            );

            #[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
            append_field(
                &mut data,
                &output.upper_proof
            );
        }

        // Couvre par intent_id, donc par les output_ids et par toutes les signatures.
        #[cfg(feature = "preuves_agregees")]
        append_field(&mut data, &self.range_proof);

        data.extend_from_slice(
            &self.fee.to_le_bytes()
        );

        Ok(data)
    }

    pub fn intent_id(
        &self
    ) -> Result<Id, &'static str> {

        let bytes = self.canonical_bytes()?;

        Ok(Sha256::digest(&bytes).into())
    }

    pub fn output_ids(
        &self
    ) -> Result<Vec<Id>, &'static str> {

        let intent = self.intent_id()?;

        let mut ids = Vec::new();

        for (index, output) in
            self.outputs.iter().enumerate()
        {
            ids.push(
                transaction_output_id(
                    &intent,
                    index as u32,
                    &output.owner,
                    &output.value_bytes()
                )
            );
        }

        Ok(ids)
    }

    pub fn verify_output_ids(
        &self,
        claimed: &[Id]
    ) -> Result<(), &'static str> {

        let expected = self.output_ids()?;

        if expected.as_slice() != claimed {
            return Err("incorrect output identifiers");
        }

        Ok(())
    }
}

#[cfg(all(test, not(feature = "hybride01")))]
mod tests {

    use super::*;

    fn fixture() -> TransactionIntent {

        TransactionIntent {
            network: NETWORK.to_vec(),
            version: VERSION,
            inputs: vec![[1; 32], [2; 32]],
            outputs: vec![
                IntentOutput {
                    owner: [3; 32],
                    commitment: [4; 32],
                    lower_proof: vec![5; LOWER_PROOF_LEN],
                    upper_proof: vec![6; UPPER_PROOF_LEN],
                },
                IntentOutput {
                    owner: [7; 32],
                    commitment: [8; 32],
                    lower_proof: vec![9; LOWER_PROOF_LEN],
                    upper_proof: vec![10; UPPER_PROOF_LEN],
                },
            ],
            range_proof: vec![11; range_proof_len(2).unwrap()],
            fee: 100,
        }
    }

    #[test]
    fn valid_structure() {
        assert!(fixture().validate_structure().is_ok());
    }

    #[test]
    fn deterministic_encoding() {

        let tx = fixture();

        assert_eq!(
            tx.canonical_bytes().unwrap(),
            tx.clone().canonical_bytes().unwrap()
        );
    }

    #[test]
    fn deterministic_intent() {

        let tx = fixture();

        assert_eq!(
            tx.intent_id().unwrap(),
            tx.clone().intent_id().unwrap()
        );
    }

    #[test]
    fn lab02_network_domains_are_mutually_exclusive() {
        const DEFAULT: &[u8] = b"NOVBIT-V3.1-EXPERIMENTAL";
        const TESTNET: &[u8] = b"NOVBIT-TESTNET-V1/43afe26f2c46103e23889e063254d0dd317e9cac0d4e64885345ab9ce30571e0";
        const AGREG01: &[u8] = b"NOVBIT-TESTNET-V1/cc7c383e153bb8adaf7e37b1060ad4e649c08494e383ec4094af218aaa9f5a42";
        let own = if cfg!(feature = "preuves_agregees") { AGREG01 }
            else if cfg!(feature = "testnet_prive") { TESTNET } else { DEFAULT };
        assert_eq!(NETWORK, own);
        // Port 2b : trois profils, chacun refuse les deux autres.
        let others: Vec<&[u8]> = [DEFAULT, TESTNET, AGREG01].into_iter().filter(|n| *n != own).collect();
        assert_eq!(others.len(), 2);
        for other in others {
        let mut tx = fixture();
        tx.network = own.to_vec();
        assert!(tx.validate_structure().is_ok());
        let accepted = tx.intent_id().unwrap();
        tx.network = other.to_vec();
        assert!(tx.validate_structure().is_err());
        assert!(tx.intent_id().is_err());
        // The other network's intent cannot even be encoded or identified in this
        // build, so no signature over it (payload contains intent_id) can exist here.
        assert!(tx.canonical_bytes().is_err());
        tx.network = own.to_vec();
        assert_eq!(tx.intent_id().unwrap(), accepted);
        }
    }

    #[test]
    fn wrong_network() {

        let mut tx = fixture();

        tx.network = b"OTHER-NETWORK".to_vec();

        assert!(tx.intent_id().is_err());
    }

    #[test]
    fn wrong_version() {

        let mut tx = fixture();

        // Port AGREG01 : aucun repli entre 3 (defaut/D01), 4 et 5 (2a abandonnee, blocs ancres), 6 et 7 (2b).
        for version in (0..=8u32).filter(|v| *v != VERSION) {
            tx.version = version;
            assert!(tx.intent_id().is_err(), "version {version}");
        }
    }

    #[test]
    fn empty_inputs() {

        let mut tx = fixture();

        tx.inputs.clear();

        assert!(tx.intent_id().is_err());
    }

    #[test]
    fn excessive_inputs() {

        let mut tx = fixture();

        tx.inputs = vec![[1; 32]; 65];

        assert!(tx.intent_id().is_err());
    }

    #[test]
    fn empty_outputs() {

        let mut tx = fixture();

        tx.outputs.clear();

        assert!(tx.intent_id().is_err());
    }

    #[test]
    fn excessive_outputs() {

        let mut tx = fixture();

        tx.outputs = vec![tx.outputs[0].clone(); 65];

        assert!(tx.intent_id().is_err());
    }

    #[test]
    fn duplicate_input() {

        let mut tx = fixture();

        tx.inputs[1] = tx.inputs[0];

        assert!(tx.intent_id().is_err());
    }

    #[test]
    fn zero_input() {

        let mut tx = fixture();

        tx.inputs[0] = [0; 32];

        assert!(tx.intent_id().is_err());
    }

    #[test]
    fn zero_owner() {

        let mut tx = fixture();

        tx.outputs[0].owner = [0; 32];

        assert!(tx.intent_id().is_err());
    }

    #[test]
    fn excessive_fee() {

        let mut tx = fixture();

        tx.fee = MAX_SUPPLY + 1;

        assert!(tx.intent_id().is_err());
    }

    #[test]
    fn zero_fee() {

        let mut tx = fixture();

        tx.fee = 0;

        assert!(tx.intent_id().is_ok());
    }

    #[test]
    fn modified_fee_changes_intent() {

        let tx = fixture();

        let mut other = tx.clone();

        other.fee += 1;

        assert_ne!(
            tx.intent_id().unwrap(),
            other.intent_id().unwrap()
        );
    }

    #[test]
    fn modified_input_changes_intent() {

        let tx = fixture();

        let mut other = tx.clone();

        other.inputs[0] = [20; 32];

        assert_ne!(
            tx.intent_id().unwrap(),
            other.intent_id().unwrap()
        );
    }

    #[test]
    fn input_order_changes_intent() {

        let tx = fixture();

        let mut other = tx.clone();

        other.inputs.swap(0, 1);

        assert_ne!(
            tx.intent_id().unwrap(),
            other.intent_id().unwrap()
        );
    }

    #[test]
    fn output_order_changes_intent() {

        let tx = fixture();

        let mut other = tx.clone();

        other.outputs.swap(0, 1);

        assert_ne!(
            tx.intent_id().unwrap(),
            other.intent_id().unwrap()
        );
    }

    #[test]
    fn modified_owner_changes_intent() {

        let tx = fixture();

        let mut other = tx.clone();

        other.outputs[0].owner = [21; 32];

        assert_ne!(
            tx.intent_id().unwrap(),
            other.intent_id().unwrap()
        );
    }

    #[test]
    fn modified_commitment_changes_intent() {

        let tx = fixture();

        let mut other = tx.clone();

        other.outputs[0].commitment = [22; 32];

        assert_ne!(
            tx.intent_id().unwrap(),
            other.intent_id().unwrap()
        );
    }

    #[test]
    fn modified_lower_proof_changes_intent() {

        let tx = fixture();

        let mut other = tx.clone();

        #[cfg(not(feature = "preuves_agregees"))]
        { other.outputs[0].lower_proof[0] ^= 1; }
        #[cfg(feature = "preuves_agregees")]
        { other.range_proof[0] ^= 1; }

        assert_ne!(
            tx.intent_id().unwrap(),
            other.intent_id().unwrap()
        );
    }

    #[test]
    fn modified_upper_proof_changes_intent() {

        let tx = fixture();

        let mut other = tx.clone();

        // Port AGREG01 : en mode agrege le champ haut est vide ; on altere la preuve unique.
        #[cfg(not(feature = "preuves_agregees"))]
        { other.outputs[0].upper_proof[0] ^= 1; }
        #[cfg(feature = "preuves_agregees")]
        { let n = other.range_proof.len(); other.range_proof[n - 1] ^= 1; }

        assert_ne!(
            tx.intent_id().unwrap(),
            other.intent_id().unwrap()
        );
    }

    // Ajout 2b : le champ unique a une longueur exacte dans chaque mode, et aucun ancien champ n'est tolere.
    #[test]
    fn range_proof_field_length_is_exact() {
        let good = fixture();
        for delta in [0usize, 1, 32, 64] {
            let mut tx = good.clone();
            tx.range_proof.extend(std::iter::repeat(0).take(delta));
            assert_eq!(tx.intent_id().is_ok(), delta == 0, "ajout {delta}");
        }
        #[cfg(feature = "preuves_agregees")]
        {
            assert_eq!(good.range_proof.len(), 800);
            for n in [0usize, 672, 736, 799, 864] {
                let mut tx = good.clone(); tx.range_proof = vec![0; n];
                assert_eq!(tx.intent_id(), Err("invalid range proof size"));
            }
            // Formats V3 (672/672) et 2a (736/0) dans une sortie : refuses, meme avec le numero 2b.
            for (lo, up) in [(672usize, 672usize), (736, 0), (0, 1), (1, 0)] {
                let mut tx = good.clone();
                tx.outputs[1].lower_proof = vec![0; lo]; tx.outputs[1].upper_proof = vec![0; up];
                assert!(tx.canonical_bytes().is_err(), "{lo}/{up}");
            }
        }
    }

    #[test]
    fn missing_lower_proof() {

        let mut tx = fixture();

        #[cfg(not(feature = "preuves_agregees"))]
        tx.outputs[0].lower_proof.clear();
        #[cfg(feature = "preuves_agregees")]
        tx.range_proof.clear();

        assert!(tx.intent_id().is_err());
    }

    #[test]
    fn oversized_upper_proof() {

        let mut tx = fixture();

        tx.outputs[0].upper_proof.push(0);

        assert!(tx.intent_id().is_err());
    }

    #[test]
    fn generated_output_ids_distinct() {

        let tx = fixture();

        let ids = tx.output_ids().unwrap();

        assert_eq!(ids.len(), 2);

        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn identical_outputs_distinct_indexes() {

        let mut tx = fixture();

        tx.outputs[1] = tx.outputs[0].clone();

        let ids = tx.output_ids().unwrap();

        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn correct_output_ids_verified() {

        let tx = fixture();

        let ids = tx.output_ids().unwrap();

        assert!(tx.verify_output_ids(&ids).is_ok());
    }

    #[test]
    fn forged_output_id_rejected() {

        let tx = fixture();

        let mut ids = tx.output_ids().unwrap();

        ids[0][0] ^= 1;

        assert!(tx.verify_output_ids(&ids).is_err());
    }

    #[test]
    fn missing_output_id_rejected() {

        let tx = fixture();

        let mut ids = tx.output_ids().unwrap();

        ids.pop();

        assert!(tx.verify_output_ids(&ids).is_err());
    }

    #[test]
    fn swapped_output_ids_rejected() {

        let tx = fixture();

        let mut ids = tx.output_ids().unwrap();

        ids.swap(0, 1);

        assert!(tx.verify_output_ids(&ids).is_err());
    }

    #[test]
    fn old_ids_invalid_after_fee_change() {

        let mut tx = fixture();

        let ids = tx.output_ids().unwrap();

        tx.fee += 1;

        assert!(tx.verify_output_ids(&ids).is_err());
    }

    #[test]
    fn intent_report() {

        let tx = fixture();

        let bytes = tx.canonical_bytes().unwrap();

        let id = tx.intent_id().unwrap();

        let outputs = tx.output_ids().unwrap();

        println!(
            "Canonical transaction bytes: {}",
            bytes.len()
        );

        println!("Transaction intent: {:02x?}", id);

        println!("Generated output IDs: {}", outputs.len());

        println!("Canonical intent verification: OK");

        assert!(tx.verify_output_ids(&outputs).is_ok());
    }
}

