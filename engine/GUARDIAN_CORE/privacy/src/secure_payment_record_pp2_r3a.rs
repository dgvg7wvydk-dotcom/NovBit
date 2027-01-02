use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"NOVBPR03";
const VERSION: u8 = 1;
const HEADER: usize = 21;
const PLAIN: usize = 64;
const TAG: usize = 16;

pub const RECORD_SIZE: usize = HEADER + PLAIN + TAG;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    InvalidKey,
    InvalidContext,
    InvalidIdentity,
    InvalidFormat,
    Authentication,
    Randomness,
}

pub struct RegistryKey(Zeroizing<[u8; 32]>);

impl RegistryKey {
    pub fn generate() -> Result<Self, RecordError> {
        let mut key = Zeroizing::new([0u8; 32]);

        OsRng.try_fill_bytes(&mut key[..])
            .map_err(|_| RecordError::Randomness)?;

        if key.iter().all(|x| *x == 0) {
            return Err(RecordError::InvalidKey);
        }

        Ok(Self(key))
    }

    pub fn from_bytes(
        bytes: Zeroizing<[u8; 32]>,
    ) -> Result<Self, RecordError> {
        if bytes.iter().all(|x| *x == 0) {
            return Err(RecordError::InvalidKey);
        }

        Ok(Self(bytes))
    }

    fn cipher(&self) -> Result<Aes256Gcm, RecordError> {
        Aes256Gcm::new_from_slice(&self.0[..])
            .map_err(|_| RecordError::InvalidKey)
    }
}

#[derive(Clone, Copy)]
pub struct RecordContext {
    pub network: [u8; 32],
    pub registry: [u8; 32],
    pub generation: u64,
    pub previous: [u8; 32],
}

fn valid_context(
    context: &RecordContext,
) -> Result<(), RecordError> {
    if context.network == [0; 32]
        || context.registry == [0; 32]
        || context.generation == 0
    {
        return Err(RecordError::InvalidContext);
    }

    if (context.generation == 1)
        != (context.previous == [0; 32])
    {
        return Err(RecordError::InvalidContext);
    }

    Ok(())
}

fn associated_data(
    context: &RecordContext,
    header: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(160);

    aad.extend_from_slice(b"NOVBIT/PAYMENT/REGISTRY/R3A");
    aad.extend_from_slice(&context.network);
    aad.extend_from_slice(&context.registry);
    aad.extend_from_slice(&context.generation.to_le_bytes());
    aad.extend_from_slice(&context.previous);
    aad.extend_from_slice(header);

    aad
}

pub fn seal_record(
    key: &RegistryKey,
    context: &RecordContext,
    output_id: &[u8; 32],
    recipient: &[u8; 32],
) -> Result<Vec<u8>, RecordError> {
    valid_context(context)?;

    if *output_id == [0; 32]
        || *recipient == [0; 32]
    {
        return Err(RecordError::InvalidIdentity);
    }

    let mut nonce = [0u8; 12];

    OsRng.try_fill_bytes(&mut nonce)
        .map_err(|_| RecordError::Randomness)?;

    let mut header = [0u8; HEADER];

    header[..8].copy_from_slice(MAGIC);
    header[8] = VERSION;
    header[9..].copy_from_slice(&nonce);

    let mut plain = Zeroizing::new([0u8; PLAIN]);

    plain[..32].copy_from_slice(output_id);
    plain[32..].copy_from_slice(recipient);

    let aad = associated_data(context, &header);

    let encrypted = key.cipher()?.encrypt(
        Nonce::from_slice(&nonce),
        Payload {
            msg: &plain[..],
            aad: &aad,
        },
    ).map_err(|_| RecordError::Authentication)?;

    let mut record = Vec::with_capacity(RECORD_SIZE);

    record.extend_from_slice(&header);
    record.extend_from_slice(&encrypted);

    Ok(record)
}

pub fn open_record(
    key: &RegistryKey,
    context: &RecordContext,
    record: &[u8],
) -> Result<Zeroizing<[u8; PLAIN]>, RecordError> {
    valid_context(context)?;

    if record.len() != RECORD_SIZE
        || &record[..8] != MAGIC
        || record[8] != VERSION
    {
        return Err(RecordError::InvalidFormat);
    }

    let aad = associated_data(
        context,
        &record[..HEADER],
    );

    let plain = Zeroizing::new(
        key.cipher()?.decrypt(
            Nonce::from_slice(&record[9..HEADER]),
            Payload {
                msg: &record[HEADER..],
                aad: &aad,
            },
        ).map_err(|_| RecordError::Authentication)?
    );

    if plain.len() != PLAIN {
        return Err(RecordError::InvalidFormat);
    }

    if plain[..32].iter().all(|x| *x == 0)
        || plain[32..].iter().all(|x| *x == 0)
    {
        return Err(RecordError::InvalidIdentity);
    }

    let mut result = Zeroizing::new([0u8; PLAIN]);
    result.copy_from_slice(&plain[..]);

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> RegistryKey {
        RegistryKey::from_bytes(
            Zeroizing::new([7; 32])
        ).unwrap()
    }

    fn context() -> RecordContext {
        RecordContext {
            network: [1; 32],
            registry: [2; 32],
            generation: 1,
            previous: [0; 32],
        }
    }

    fn record() -> Vec<u8> {
        seal_record(
            &key(), &context(), &[3; 32], &[4; 32]
        ).unwrap()
    }

    #[test]
    fn r3a_01_roundtrip() {
        let plain = open_record(
            &key(), &context(), &record()
        ).unwrap();

        assert_eq!(&plain[..32], &[3; 32]);
        assert_eq!(&plain[32..], &[4; 32]);
    }

    #[test]
    fn r3a_02_fixed_size() {
        assert_eq!(record().len(), 101);
    }

    #[test]
    fn r3a_03_randomized_encryption() {
        assert_ne!(record(), record());
    }

    #[test]
    fn r3a_04_wrong_key() {
        let wrong = RegistryKey::from_bytes(
            Zeroizing::new([8; 32])
        ).unwrap();

        assert!(open_record(
            &wrong, &context(), &record()
        ).is_err());
    }

    #[test]
    fn r3a_05_wrong_network() {
        let mut c = context();
        c.network = [9; 32];

        assert!(open_record(
            &key(), &c, &record()
        ).is_err());
    }

    #[test]
    fn r3a_06_wrong_registry() {
        let mut c = context();
        c.registry = [9; 32];

        assert!(open_record(
            &key(), &c, &record()
        ).is_err());
    }

    #[test]
    fn r3a_07_wrong_generation() {
        let mut c = context();
        c.generation = 2;
        c.previous = [9; 32];

        assert!(open_record(
            &key(), &c, &record()
        ).is_err());
    }

    #[test]
    fn r3a_08_wrong_previous() {
        let mut c = context();
        c.generation = 2;
        c.previous = [5; 32];

        let r = seal_record(
            &key(), &c, &[3; 32], &[4; 32]
        ).unwrap();

        c.previous = [6; 32];

        assert!(open_record(
            &key(), &c, &r
        ).is_err());
    }

    #[test]
    fn r3a_09_every_byte_modified() {
        let original = record();

        for i in 0..original.len() {
            let mut r = original.clone();
            r[i] ^= 1;

            assert!(open_record(
                &key(), &context(), &r
            ).is_err());
        }
    }

    #[test]
    fn r3a_10_all_truncations() {
        let r = record();

        for i in 0..r.len() {
            assert!(open_record(
                &key(), &context(), &r[..i]
            ).is_err());
        }
    }

    #[test]
    fn r3a_11_trailing_data() {
        let mut r = record();
        r.push(0);

        assert!(open_record(
            &key(), &context(), &r
        ).is_err());
    }

    #[test]
    fn r3a_12_zero_key() {
        assert!(RegistryKey::from_bytes(
            Zeroizing::new([0; 32])
        ).is_err());
    }

    #[test]
    fn r3a_13_zero_network() {
        let mut c = context();
        c.network = [0; 32];

        assert!(seal_record(
            &key(), &c, &[3; 32], &[4; 32]
        ).is_err());
    }

    #[test]
    fn r3a_14_zero_registry() {
        let mut c = context();
        c.registry = [0; 32];

        assert!(seal_record(
            &key(), &c, &[3; 32], &[4; 32]
        ).is_err());
    }

    #[test]
    fn r3a_15_zero_generation() {
        let mut c = context();
        c.generation = 0;

        assert!(seal_record(
            &key(), &c, &[3; 32], &[4; 32]
        ).is_err());
    }

    #[test]
    fn r3a_16_invalid_initial_previous() {
        let mut c = context();
        c.previous = [5; 32];

        assert!(seal_record(
            &key(), &c, &[3; 32], &[4; 32]
        ).is_err());
    }

    #[test]
    fn r3a_17_missing_previous() {
        let mut c = context();
        c.generation = 2;

        assert!(seal_record(
            &key(), &c, &[3; 32], &[4; 32]
        ).is_err());
    }

    #[test]
    fn r3a_18_zero_output() {
        assert!(seal_record(
            &key(), &context(), &[0; 32], &[4; 32]
        ).is_err());
    }

    #[test]
    fn r3a_19_zero_recipient() {
        assert!(seal_record(
            &key(), &context(), &[3; 32], &[0; 32]
        ).is_err());
    }

    #[test]
    fn r3a_20_generated_keys() {
        let a = RegistryKey::generate().unwrap();
        let b = RegistryKey::generate().unwrap();

        let r = seal_record(
            &a, &context(), &[3; 32], &[4; 32]
        ).unwrap();

        assert!(open_record(
            &a, &context(), &r
        ).is_ok());

        assert!(open_record(
            &b, &context(), &r
        ).is_err());
    }

    #[test]
    fn r3a_21_no_visible_identity() {
        let r = record();

        assert!(!r.windows(32).any(
            |w| w == &[3; 32]
        ));

        assert!(!r.windows(32).any(
            |w| w == &[4; 32]
        ));
    }

    #[test]
    fn r3a_22_successor_roundtrip() {
        let mut c = context();
        c.generation = 2;
        c.previous = [5; 32];

        let r = seal_record(
            &key(), &c, &[3; 32], &[4; 32]
        ).unwrap();

        assert!(open_record(
            &key(), &c, &r
        ).is_ok());
    }

    #[test]
    fn r3a_23_recovery_with_same_key() {
        let r = record();

        let restored = RegistryKey::from_bytes(
            Zeroizing::new([7; 32])
        ).unwrap();

        assert!(open_record(
            &restored, &context(), &r
        ).is_ok());
    }

    #[test]
    fn r3a_24_failed_open_then_valid() {
        let original = record();
        let mut modified = original.clone();

        modified[RECORD_SIZE - 1] ^= 1;

        assert!(open_record(
            &key(), &context(), &modified
        ).is_err());

        assert!(open_record(
            &key(), &context(), &original
        ).is_ok());
    }
}

impl RegistryKey {
    pub fn read_binary_key<R: std::io::Read>(
        reader: &mut R,
    ) -> Result<Self, RecordError> {
        let mut bytes = Zeroizing::new([0u8; 32]);

        reader.read_exact(&mut bytes[..])
            .map_err(|_| RecordError::InvalidKey)?;

        Self::from_bytes(bytes)
    }
}
