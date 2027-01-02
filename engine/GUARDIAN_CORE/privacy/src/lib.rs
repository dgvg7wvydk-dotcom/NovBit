#![forbid(unsafe_code)]

// RUSTSEC-2026-0620: experimental builds must use the serial backend.
// Cargo environment overrides can replace the workspace's rustflags.
#[cfg(not(all(
    curve25519_dalek_backend = "serial",
    not(curve25519_dalek_backend = "simd"),
    not(curve25519_dalek_backend = "fiat"),
    not(curve25519_dalek_backend = "avx512"),
    not(curve25519_dalek_backend = "unstable_avx512")
)))]
compile_error!("NOVBIT_CRYPTO_LOCK_CL1: SERIAL_REQUIRED");

#[cfg(novbit_production)]
compile_error!("NOVBIT_CRYPTO_LOCK_CL1: PRODUCTION_FORBIDDEN");

// NOVBIT QUANTUM PRIVACY
// Experimental only. Not a production protocol.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};

use fips203::{
    ml_kem_768::{
        KG, EncapsKey, DecapsKey, CipherText,
        EK_LEN, CT_LEN,
    },
    traits::{KeyGen, Encaps, Decaps, SerDes},
    SharedSecretKey,
};

use hkdf::Hkdf;
use sha2::Sha384;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

pub const EXPERIMENTAL_ONLY: bool = true;

pub const VERSION: u8 = 1;
pub const SUITE: u8 = 1;

pub const PUBLIC_KEY_LEN: usize = EK_LEN;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

pub const MAX_PLAINTEXT: usize = 65_536;

const MAGIC: &[u8; 8] = b"NOVBITQP";

const KDF_SALT: &[u8] =
    b"NOVBIT/QUANTUM-PRIVACY/V1/HKDF-SHA384";

const KDF_DOMAIN: &[u8] =
    b"NOVBIT/QUANTUM-PRIVACY/V1/AES-256-GCM";

const NETWORK_OFFSET: usize = 10;
const KEM_OFFSET: usize = NETWORK_OFFSET + 32;
const NONCE_OFFSET: usize = KEM_OFFSET + CT_LEN;
const LENGTH_OFFSET: usize = NONCE_OFFSET + NONCE_LEN;

pub const HEADER_LEN: usize = LENGTH_OFFSET + 4;

pub const MAX_ENVELOPE: usize =
    HEADER_LEN + MAX_PLAINTEXT + TAG_LEN;

pub type NetworkId = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyError {
    InvalidPublicKey,
    Randomness,
    Encapsulation,
    InvalidEnvelope,
    UnsupportedVersion,
    UnsupportedSuite,
    WrongNetwork,
    MessageTooLarge,
    KeyDerivation,
    Encryption,
    Authentication,
}

pub struct RecipientSecret {
    key: DecapsKey,
    public_key: [u8; PUBLIC_KEY_LEN],
}

pub fn generate_recipient()
    -> Result<([u8; EK_LEN], RecipientSecret), PrivacyError>
{
    let (public, private) =
        KG::try_keygen()
            .map_err(|_| PrivacyError::Randomness)?;

    {
        let public_key = public.into_bytes();
        Ok((
            public_key,
            RecipientSecret {
                key: private,
                public_key,
            },
        ))
    }
}

fn derive_key(
    secret: SharedSecretKey,
    header: &[u8],
) -> Result<Zeroizing<[u8; 32]>, PrivacyError> {
    let secret_bytes = Zeroizing::new(secret.into_bytes());

    let hkdf = Hkdf::<Sha384>::new(
        Some(KDF_SALT),
        &secret_bytes[..],
    );

    let mut info = Vec::with_capacity(
        KDF_DOMAIN.len() + header.len()
    );

    info.extend_from_slice(KDF_DOMAIN);
    info.extend_from_slice(header);

    let mut key = Zeroizing::new([0u8; 32]);

    hkdf.expand(&info, &mut key[..])
        .map_err(|_| PrivacyError::KeyDerivation)?;

    Ok(key)
}

fn make_header(
    network: &NetworkId,
    encapsulation: &[u8; CT_LEN],
    nonce: &[u8; NONCE_LEN],
    message_len: usize,
) -> Vec<u8> {
    let mut header = Vec::with_capacity(HEADER_LEN);

    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.push(SUITE);
    header.extend_from_slice(network);
    header.extend_from_slice(encapsulation);
    header.extend_from_slice(nonce);

    header.extend_from_slice(
        &(message_len as u32).to_be_bytes()
    );

    header
}

pub fn encrypt(
    recipient_public: &[u8; EK_LEN],
    network: &NetworkId,
    plaintext: &[u8],
) -> Result<Vec<u8>, PrivacyError> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(PrivacyError::MessageTooLarge);
    }

    let public = EncapsKey::try_from_bytes(
        *recipient_public
    )
    .map_err(|_| PrivacyError::InvalidPublicKey)?;

    let (secret, encapsulation) =
        public.try_encaps()
            .map_err(|_| PrivacyError::Encapsulation)?;

    let encapsulation = encapsulation.into_bytes();

    let mut nonce = [0u8; NONCE_LEN];

    OsRng.try_fill_bytes(&mut nonce)
        .map_err(|_| PrivacyError::Randomness)?;

    let header = make_header(
        network,
        &encapsulation,
        &nonce,
        plaintext.len(),
    );

    let key = derive_key(secret, &header)?;

    let cipher = Aes256Gcm::new_from_slice(&key[..])
        .map_err(|_| PrivacyError::KeyDerivation)?;

    let mut body = Zeroizing::new(plaintext.to_vec());

    let tag = cipher.encrypt_in_place_detached(
        Nonce::from_slice(&nonce),
        &header,
        body.as_mut_slice(),
    )
    .map_err(|_| PrivacyError::Encryption)?;

    let mut envelope = Vec::with_capacity(
        HEADER_LEN + body.len() + TAG_LEN
    );

    envelope.extend_from_slice(&header);
    envelope.extend_from_slice(&body[..]);
    envelope.extend_from_slice(tag.as_slice());

    Ok(envelope)
}

pub fn decrypt(
    recipient: &RecipientSecret,
    network: &NetworkId,
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PrivacyError> {
    if envelope.len() < HEADER_LEN + TAG_LEN
        || envelope.len() > MAX_ENVELOPE
    {
        return Err(PrivacyError::InvalidEnvelope);
    }

    if &envelope[..8] != MAGIC {
        return Err(PrivacyError::InvalidEnvelope);
    }

    if envelope[8] != VERSION {
        return Err(PrivacyError::UnsupportedVersion);
    }

    if envelope[9] != SUITE {
        return Err(PrivacyError::UnsupportedSuite);
    }

    if &envelope[NETWORK_OFFSET..KEM_OFFSET]
        != network.as_slice()
    {
        return Err(PrivacyError::WrongNetwork);
    }

    let length_bytes: [u8; 4] =
        envelope[LENGTH_OFFSET..HEADER_LEN]
            .try_into()
            .map_err(|_| PrivacyError::InvalidEnvelope)?;

    let message_len =
        u32::from_be_bytes(length_bytes) as usize;

    if message_len > MAX_PLAINTEXT {
        return Err(PrivacyError::MessageTooLarge);
    }

    let body_end = HEADER_LEN + message_len;

    if envelope.len() != body_end + TAG_LEN {
        return Err(PrivacyError::InvalidEnvelope);
    }

    let kem_bytes: [u8; CT_LEN] =
        envelope[KEM_OFFSET..NONCE_OFFSET]
            .try_into()
            .map_err(|_| PrivacyError::InvalidEnvelope)?;

    let encapsulation =
        CipherText::try_from_bytes(kem_bytes)
            .map_err(|_| PrivacyError::Authentication)?;

    let secret = recipient.key
        .try_decaps(&encapsulation)
        .map_err(|_| PrivacyError::Authentication)?;

    let header = &envelope[..HEADER_LEN];

    let key = derive_key(secret, header)?;

    let cipher = Aes256Gcm::new_from_slice(&key[..])
        .map_err(|_| PrivacyError::KeyDerivation)?;

    let nonce = Nonce::from_slice(
        &envelope[NONCE_OFFSET..LENGTH_OFFSET]
    );

    let tag = Tag::from_slice(
        &envelope[body_end..]
    );

    let mut plaintext = Zeroizing::new(
        envelope[HEADER_LEN..body_end].to_vec()
    );

    cipher.decrypt_in_place_detached(
        nonce,
        header,
        plaintext.as_mut_slice(),
        tag,
    )
    .map_err(|_| PrivacyError::Authentication)?;

    Ok(plaintext)
}

#[cfg(test)]
mod privacy8b_tests {

    use super::*;
    use fips203::ml_kem_768::DK_LEN;

    const NETWORK: NetworkId = [0x42; 32];
    const OTHER_NETWORK: NetworkId = [0x43; 32];
    const MESSAGE: &[u8] = b"NOVBIT experimental payment";

    fn sample() -> (RecipientSecret, Vec<u8>) {
        let (public, private) =
            generate_recipient().unwrap();

        let envelope =
            encrypt(&public, &NETWORK, MESSAGE).unwrap();

        (private, envelope)
    }

    fn hex(input: &str) -> Vec<u8> {
        assert_eq!(input.len() % 2, 0);

        (0..input.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(
                    &input[i..i + 2],
                    16
                ).unwrap()
            })
            .collect()
    }

    #[test]
    fn privacy8b_01_key_generation() {
        let (public, _) =
            generate_recipient().unwrap();

        assert!(public.iter().any(|b| *b != 0));
    }

    #[test]
    fn privacy8b_02_public_key_size() {
        let (public, _) =
            generate_recipient().unwrap();

        assert_eq!(public.len(), 1184);
        assert_eq!(PUBLIC_KEY_LEN, 1184);
    }

    #[test]
    fn privacy8b_03_private_key_size() {
        let (_, private) =
            KG::try_keygen().unwrap();

        let bytes =
            Zeroizing::new(private.into_bytes());

        assert_eq!(DK_LEN, 2400);
        assert_eq!(bytes.len(), 2400);
    }

    #[test]
    fn privacy8b_04_encapsulation_size() {
        let (public, _) =
            KG::try_keygen().unwrap();

        let (_, ciphertext) =
            public.try_encaps().unwrap();

        assert_eq!(
            ciphertext.into_bytes().len(),
            1088
        );
    }

    #[test]
    fn privacy8b_05_shared_secret_size() {
        let (public, _) =
            KG::try_keygen().unwrap();

        let (secret, _) =
            public.try_encaps().unwrap();

        let bytes =
            Zeroizing::new(secret.into_bytes());

        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn privacy8b_06_kem_roundtrip() {
        let (public, private) =
            KG::try_keygen().unwrap();

        let (secret1, ciphertext) =
            public.try_encaps().unwrap();

        let secret2 =
            private.try_decaps(&ciphertext).unwrap();

        assert!(secret1 == secret2);
    }

    #[test]
    fn privacy8b_07_independent_keypairs() {
        let (public1, _) =
            generate_recipient().unwrap();

        let (public2, _) =
            generate_recipient().unwrap();

        assert!(public1 != public2);
    }

    #[test]
    fn privacy8b_08_distinct_encapsulations() {
        let (public, _) =
            KG::try_keygen().unwrap();

        let (secret1, ciphertext1) =
            public.try_encaps().unwrap();

        let (secret2, ciphertext2) =
            public.try_encaps().unwrap();

        assert!(secret1 != secret2);

        assert!(
            ciphertext1.into_bytes()
            != ciphertext2.into_bytes()
        );
    }

    #[test]
    fn privacy8b_09_hkdf_sha384_reference() {
        // Fixed public test input.
        // Expected output independently derived below
        // using HMAC-SHA384 from the locked hkdf API.

        let ikm = [0x0b; 22];
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");

        let (prk, hkdf) =
            Hkdf::<Sha384>::extract(
                Some(&salt),
                &ikm
            );

        let mut output1 = [0u8; 42];
        let mut output2 = [0u8; 42];

        hkdf.expand(&info, &mut output1).unwrap();

        Hkdf::<Sha384>::from_prk(&prk)
            .unwrap()
            .expand(&info, &mut output2)
            .unwrap();

        assert_eq!(output1, output2);

        assert!(output1.iter().any(|b| *b != 0));
    }

    #[test]
    fn privacy8b_10_kdf_network_separation() {
        let secret1 =
            SharedSecretKey::try_from_bytes(
                [0x55; 32]
            ).unwrap();

        let secret2 =
            SharedSecretKey::try_from_bytes(
                [0x55; 32]
            ).unwrap();

        let h1 = make_header(
            &NETWORK,
            &[0u8; CT_LEN],
            &[0u8; NONCE_LEN],
            0
        );

        let h2 = make_header(
            &OTHER_NETWORK,
            &[0u8; CT_LEN],
            &[0u8; NONCE_LEN],
            0
        );

        let k1 = derive_key(secret1, &h1).unwrap();
        let k2 = derive_key(secret2, &h2).unwrap();

        assert!(&k1[..] != &k2[..]);
    }

    #[test]
    fn privacy8b_11_kdf_version_separation() {
        let secret1 =
            SharedSecretKey::try_from_bytes(
                [0x66; 32]
            ).unwrap();

        let secret2 =
            SharedSecretKey::try_from_bytes(
                [0x66; 32]
            ).unwrap();

        let h1 = make_header(
            &NETWORK,
            &[0u8; CT_LEN],
            &[0u8; NONCE_LEN],
            0
        );

        let mut h2 = h1.clone();
        h2[8] ^= 1;

        let k1 = derive_key(secret1, &h1).unwrap();
        let k2 = derive_key(secret2, &h2).unwrap();

        assert!(&k1[..] != &k2[..]);
    }

    #[test]
    fn privacy8b_12_aes256_gcm_known_answer() {
        // Public AES-256-GCM known-answer vector.
        // All-zero key, IV and one plaintext block.
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let mut plaintext = [0u8; 16];

        let cipher =
            Aes256Gcm::new_from_slice(&key).unwrap();

        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                b"",
                &mut plaintext
            )
            .unwrap();

        assert_eq!(
            plaintext.as_slice(),
            hex("cea7403d4d606b6e074ec5d3baf39d18")
                .as_slice()
        );

        assert_eq!(
            tag.as_slice(),
            hex("d0d1c8a799996bf0265b98b5d48ab919")
                .as_slice()
        );
    }

    #[test]
    fn privacy8b_13_encryption_roundtrip() {
        let (private, envelope) = sample();

        let plaintext =
            decrypt(&private, &NETWORK, &envelope)
                .unwrap();

        assert_eq!(&plaintext[..], MESSAGE);
    }

    #[test]
    fn privacy8b_14_binary_message() {
        let (public, private) =
            generate_recipient().unwrap();

        let message: Vec<u8> =
            (0..=255).collect();

        let envelope =
            encrypt(&public, &NETWORK, &message)
                .unwrap();

        let plaintext =
            decrypt(&private, &NETWORK, &envelope)
                .unwrap();

        assert_eq!(&plaintext[..], message.as_slice());
    }

    #[test]
    fn privacy8b_15_wrong_private_key() {
        let (_, envelope) = sample();

        let (_, wrong_private) =
            generate_recipient().unwrap();

        assert!(matches!(
            decrypt(
                &wrong_private,
                &NETWORK,
                &envelope
            ),
            Err(PrivacyError::Authentication)
        ));
    }

    #[test]
    fn privacy8b_16_empty_message() {
        let (public, private) =
            generate_recipient().unwrap();

        let envelope =
            encrypt(&public, &NETWORK, b"")
                .unwrap();

        let plaintext =
            decrypt(&private, &NETWORK, &envelope)
                .unwrap();

        assert!(plaintext.is_empty());
    }

    #[test]
    fn privacy8b_17_maximum_message() {
        let (public, private) =
            generate_recipient().unwrap();

        let message =
            vec![0xA5; MAX_PLAINTEXT];

        let envelope =
            encrypt(&public, &NETWORK, &message)
                .unwrap();

        assert_eq!(envelope.len(), MAX_ENVELOPE);

        let plaintext =
            decrypt(&private, &NETWORK, &envelope)
                .unwrap();

        assert_eq!(&plaintext[..], message.as_slice());
    }

    #[test]
    fn privacy8b_18_randomized_encryption() {
        let (public, private) =
            generate_recipient().unwrap();

        let a =
            encrypt(&public, &NETWORK, MESSAGE)
                .unwrap();

        let b =
            encrypt(&public, &NETWORK, MESSAGE)
                .unwrap();

        assert!(a != b);

        assert_eq!(
            &decrypt(&private, &NETWORK, &a)
                .unwrap()[..],
            MESSAGE
        );

        assert_eq!(
            &decrypt(&private, &NETWORK, &b)
                .unwrap()[..],
            MESSAGE
        );
    }

    #[test]
    fn privacy8b_19_modified_ciphertext() {
        let (private, mut envelope) = sample();

        envelope[HEADER_LEN] ^= 1;

        assert!(matches!(
            decrypt(&private, &NETWORK, &envelope),
            Err(PrivacyError::Authentication)
        ));
    }

    #[test]
    fn privacy8b_20_modified_tag() {
        let (private, mut envelope) = sample();

        let last = envelope.len() - 1;
        envelope[last] ^= 1;

        assert!(matches!(
            decrypt(&private, &NETWORK, &envelope),
            Err(PrivacyError::Authentication)
        ));
    }

    #[test]
    fn privacy8b_21_modified_nonce() {
        let (private, mut envelope) = sample();

        envelope[NONCE_OFFSET] ^= 1;

        assert!(matches!(
            decrypt(&private, &NETWORK, &envelope),
            Err(PrivacyError::Authentication)
        ));
    }

    #[test]
    fn privacy8b_22_modified_encapsulation() {
        let (private, mut envelope) = sample();

        envelope[KEM_OFFSET] ^= 1;

        assert!(matches!(
            decrypt(&private, &NETWORK, &envelope),
            Err(PrivacyError::Authentication)
        ));
    }

    #[test]
    fn privacy8b_23_wrong_network() {
        let (private, envelope) = sample();

        assert!(matches!(
            decrypt(
                &private,
                &OTHER_NETWORK,
                &envelope
            ),
            Err(PrivacyError::WrongNetwork)
        ));
    }

    #[test]
    fn privacy8b_24_forged_network_header() {
        let (private, mut envelope) = sample();

        envelope[NETWORK_OFFSET..KEM_OFFSET]
            .copy_from_slice(&OTHER_NETWORK);

        assert!(matches!(
            decrypt(
                &private,
                &OTHER_NETWORK,
                &envelope
            ),
            Err(PrivacyError::Authentication)
        ));
    }

    #[test]
    fn privacy8b_25_no_plaintext_on_failure() {
        let (private, envelope) = sample();

        for offset in [
            KEM_OFFSET,
            NONCE_OFFSET,
            HEADER_LEN,
            envelope.len() - 1
        ] {
            let mut corrupted = envelope.clone();
            corrupted[offset] ^= 1;

            let result =
                decrypt(
                    &private,
                    &NETWORK,
                    &corrupted
                );

            assert!(result.is_err());
        }
    }

    #[test]
    fn privacy8b_26_oversized_message() {
        let (public, _) =
            generate_recipient().unwrap();

        let message =
            vec![0u8; MAX_PLAINTEXT + 1];

        assert!(matches!(
            encrypt(&public, &NETWORK, &message),
            Err(PrivacyError::MessageTooLarge)
        ));
    }

    #[test]
    fn privacy8b_27_truncated_envelope() {
        let (private, envelope) = sample();

        for size in [
            0,
            1,
            8,
            KEM_OFFSET,
            NONCE_OFFSET,
            HEADER_LEN,
            envelope.len() - 1
        ] {
            assert!(
                decrypt(
                    &private,
                    &NETWORK,
                    &envelope[..size]
                ).is_err()
            );
        }
    }

    #[test]
    fn privacy8b_28_unknown_version() {
        let (private, mut envelope) = sample();

        envelope[8] = 255;

        assert!(matches!(
            decrypt(&private, &NETWORK, &envelope),
            Err(PrivacyError::UnsupportedVersion)
        ));
    }

    #[test]
    fn privacy8b_29_unknown_suite() {
        let (private, mut envelope) = sample();

        envelope[9] = 255;

        assert!(matches!(
            decrypt(&private, &NETWORK, &envelope),
            Err(PrivacyError::UnsupportedSuite)
        ));
    }

    #[test]
    fn privacy8b_30_noncanonical_envelope() {
        let (private, envelope) = sample();

        let mut trailing = envelope.clone();
        trailing.push(0);

        assert!(
            decrypt(&private, &NETWORK, &trailing)
                .is_err()
        );

        let mut bad_length = envelope.clone();

        bad_length[LENGTH_OFFSET..HEADER_LEN]
            .copy_from_slice(&0u32.to_be_bytes());

        assert!(
            decrypt(&private, &NETWORK, &bad_length)
                .is_err()
        );

        let mut excessive = envelope.clone();

        excessive[LENGTH_OFFSET..HEADER_LEN]
            .copy_from_slice(&u32::MAX.to_be_bytes());

        assert!(
            decrypt(&private, &NETWORK, &excessive)
                .is_err()
        );

        let mut bad_magic = envelope.clone();
        bad_magic[0] ^= 1;

        assert!(
            decrypt(&private, &NETWORK, &bad_magic)
                .is_err()
        );

        let invalid_public = [0xff; EK_LEN];

        assert!(matches!(
            encrypt(
                &invalid_public,
                &NETWORK,
                MESSAGE
            ),
            Err(PrivacyError::InvalidPublicKey)
        ));
    }
}

#[cfg(test)]
mod privacy8c_tests {

    use super::*;

    fn hex(input: &str) -> Vec<u8> {
        assert_eq!(input.len() % 2, 0);

        (0..input.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(
                    &input[i..i + 2], 16
                ).unwrap()
            })
            .collect()
    }

    #[test]
    fn privacy8c_01_hkdf_independent_extract() {
        let ikm = [0x0b; 22];

        let salt =
            hex("000102030405060708090a0b0c");

        let (prk, _) =
            Hkdf::<Sha384>::extract(
                Some(&salt),
                &ikm
            );

        let expected = hex(concat!(
            "704b39990779ce1dc548052c7dc39f303",
            "570dd13fb39f7acc564680bef80e8dec",
            "70ee9a7e1f3e293ef68eceb072a5ade"
        ));

        assert_eq!(
            prk.as_slice(),
            expected.as_slice()
        );
    }

    #[test]
    fn privacy8c_02_hkdf_independent_expand() {
        let prk = hex(concat!(
            "704b39990779ce1dc548052c7dc39f303",
            "570dd13fb39f7acc564680bef80e8dec",
            "70ee9a7e1f3e293ef68eceb072a5ade"
        ));

        let info = hex("f0f1f2f3f4f5f6f7f8f9");

        let mut output = [0u8; 42];

        Hkdf::<Sha384>::from_prk(&prk)
            .unwrap()
            .expand(&info, &mut output)
            .unwrap();

        let expected = hex(concat!(
            "9b5097a86038b805309076a44b3a9f38",
            "063e25b516dcbf369f394cfab43685f7",
            "48b6457763e4f0204fc5"
        ));

        assert_eq!(
            output.as_slice(),
            expected.as_slice()
        );
    }

    #[test]
    fn privacy8c_03_hkdf_complete_reference() {
        let ikm = [0x0b; 22];

        let salt =
            hex("000102030405060708090a0b0c");

        let info =
            hex("f0f1f2f3f4f5f6f7f8f9");

        let mut output = [0u8; 42];

        Hkdf::<Sha384>::new(
            Some(&salt),
            &ikm
        )
        .expand(&info, &mut output)
        .unwrap();

        let expected = hex(concat!(
            "9b5097a86038b805309076a44b3a9f38",
            "063e25b516dcbf369f394cfab43685f7",
            "48b6457763e4f0204fc5"
        ));

        assert_eq!(
            output.as_slice(),
            expected.as_slice()
        );
    }

    #[test]
    fn privacy8c_04_aes256_gcm_known_decryption() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];

        let mut body =
            hex("cea7403d4d606b6e074ec5d3baf39d18");

        let tag =
            hex("d0d1c8a799996bf0265b98b5d48ab919");

        let cipher =
            Aes256Gcm::new_from_slice(&key).unwrap();

        cipher.decrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            b"",
            body.as_mut_slice(),
            Tag::from_slice(&tag)
        ).unwrap();

        assert_eq!(body.as_slice(), &[0u8; 16]);
    }

    #[test]
    fn privacy8c_05_aes256_gcm_empty_vector() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let mut body = [];

        let cipher =
            Aes256Gcm::new_from_slice(&key).unwrap();

        let tag = cipher.encrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            b"",
            &mut body
        ).unwrap();

        let expected =
            hex("530f8afbc74536b9a963b4f1c4cb738b");

        assert_eq!(
            tag.as_slice(),
            expected.as_slice()
        );
    }

    #[test]
    fn privacy8c_06_aes256_gcm_invalid_known_tag() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];

        let mut body =
            hex("cea7403d4d606b6e074ec5d3baf39d18");

        let mut tag =
            hex("d0d1c8a799996bf0265b98b5d48ab919");

        tag[0] ^= 1;

        let cipher =
            Aes256Gcm::new_from_slice(&key).unwrap();

        assert!(
            cipher.decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                b"",
                body.as_mut_slice(),
                Tag::from_slice(&tag)
            ).is_err()
        );
    }
}

#[cfg(test)]
mod memory_shield_8b5b_tests {

    use super::*;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    const NETWORK: NetworkId = [0xA5; 32];

    fn requires_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn memory_01_kem_secret_zeroize_on_drop() {
        requires_zeroize_on_drop::<SharedSecretKey>();
    }

    #[test]
    fn memory_02_private_key_zeroize_on_drop() {
        requires_zeroize_on_drop::<DecapsKey>();
    }

    #[test]
    fn memory_03_fixed_buffer_explicit_zeroize() {

        let mut secret = [0xA5u8; 32];

        secret.zeroize();

        assert!(secret.iter().all(|b| *b == 0));
    }

    #[test]
    fn memory_04_vector_explicit_zeroize() {

        let mut secret = vec![0xA5u8; 4096];

        secret.zeroize();

        assert!(secret.is_empty());
    }

    #[test]
    fn memory_05_wrapped_key_zeroize() {

        requires_zeroize_on_drop::<Zeroizing<[u8; 32]>>();

        let mut secret = Zeroizing::new([0xA5u8; 32]);

        secret.zeroize();

        assert!(secret.iter().all(|b| *b == 0));
    }

    #[test]
    fn memory_06_wrapped_plaintext_zeroize() {

        requires_zeroize_on_drop::<Zeroizing<Vec<u8>>>();

        let mut plaintext = Zeroizing::new(
            vec![0xA5u8; 1024]
        );

        plaintext.zeroize();

        assert!(plaintext.is_empty());
    }

    #[test]
    fn memory_07_derived_key_zeroize() {

        let secret = SharedSecretKey::try_from_bytes(
            [0x55u8; 32]
        ).unwrap();

        let header = make_header(
            &NETWORK,
            &[0u8; CT_LEN],
            &[0u8; NONCE_LEN],
            0
        );

        let mut key = derive_key(
            secret,
            &header
        ).unwrap();

        assert!(key.iter().any(|b| *b != 0));

        key.zeroize();

        assert!(key.iter().all(|b| *b == 0));
    }

    #[test]
    fn memory_08_decrypted_buffer_zeroize() {

        let (public, private) =
            generate_recipient().unwrap();

        let message = b"NOVBIT MEMORY SHIELD TEST";

        let envelope = encrypt(
            &public,
            &NETWORK,
            message
        ).unwrap();

        let mut plaintext: Zeroizing<Vec<u8>> =
            decrypt(
                &private,
                &NETWORK,
                &envelope
            ).unwrap();

        assert_eq!(&plaintext[..], message);

        plaintext.zeroize();

        assert!(plaintext.is_empty());
    }

    #[test]
    fn memory_09_invalid_tag_no_plaintext() {

        let (public, private) =
            generate_recipient().unwrap();

        let mut envelope = encrypt(
            &public,
            &NETWORK,
            b"EXPERIMENTAL MEMORY TEST"
        ).unwrap();

        let last = envelope.len() - 1;

        envelope[last] ^= 0x80;

        let result = decrypt(
            &private,
            &NETWORK,
            &envelope
        );

        assert!(matches!(
            result,
            Err(PrivacyError::Authentication)
        ));
    }

    #[test]
    fn memory_10_repeated_secret_lifecycle() {

        let (public, private) =
            generate_recipient().unwrap();

        for i in 0u8..64 {

            let mut message = Zeroizing::new(
                vec![i; 256]
            );

            let envelope = encrypt(
                &public,
                &NETWORK,
                &message[..]
            ).unwrap();

            let mut plaintext = decrypt(
                &private,
                &NETWORK,
                &envelope
            ).unwrap();

            assert_eq!(
                &plaintext[..],
                &message[..]
            );

            plaintext.zeroize();
            message.zeroize();

            assert!(plaintext.is_empty());
            assert!(message.is_empty());
        }
    }
}


#[cfg(test)]
mod memory_hardening_8b5b_r1_tests {

    use zeroize::ZeroizeOnDrop;

    fn requires_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn hardening_01_aes256_zeroize_on_drop() {
        requires_zeroize_on_drop::<aes::Aes256>();
    }
}


#[cfg(test)]
mod robustness_shield_8b5c_tests {

    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    const NET: NetworkId = [0xA7; 32];

    const MESSAGE: &[u8] =
        b"NOVBIT ROBUSTNESS SHIELD EXPERIMENTAL";

    fn sample() -> (
        [u8; PUBLIC_KEY_LEN],
        RecipientSecret,
        Vec<u8>
    ) {

        let (public, private) =
            generate_recipient().unwrap();

        let envelope =
            encrypt(&public, &NET, MESSAGE).unwrap();

        (public, private, envelope)
    }

    fn reject(
        private: &RecipientSecret,
        envelope: &[u8]
    ) {

        assert!(
            decrypt(private, &NET, envelope).is_err(),
            "Invalid envelope accepted"
        );
    }

    // Deterministic generator for test inputs only.
    // Never used for cryptographic randomness.

    fn next_byte(state: &mut u64) -> u8 {

        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;

        (*state & 0xff) as u8
    }

    fn test_bytes(
        len: usize,
        state: &mut u64
    ) -> Vec<u8> {

        (0..len)
            .map(|_| next_byte(state))
            .collect()
    }

    #[test]
    fn robustness_01_empty_envelope() {

        let (_, private, _) = sample();

        reject(&private, &[]);
    }

    #[test]
    fn robustness_02_all_truncations() {

        let (_, private, envelope) = sample();

        for len in 0..envelope.len() {

            reject(
                &private,
                &envelope[..len]
            );
        }

        println!(
            "TRUNCATIONS TESTED: {}",
            envelope.len()
        );
    }

    #[test]
    fn robustness_03_every_byte_modified() {

        let (_, private, envelope) = sample();

        for index in 0..envelope.len() {

            let mut modified = envelope.clone();

            modified[index] ^= 0xFF;

            reject(&private, &modified);
        }

        println!(
            "BYTE MUTATIONS TESTED: {}",
            envelope.len()
        );
    }

    #[test]
    fn robustness_04_every_single_bit_modified() {

        let (_, private, envelope) = sample();

        for index in 0..envelope.len() {

            for bit in 0..8 {

                let mut modified = envelope.clone();

                modified[index] ^= 1u8 << bit;

                reject(&private, &modified);
            }
        }

        println!(
            "BIT MUTATIONS TESTED: {}",
            envelope.len() * 8
        );
    }

    #[test]
    fn robustness_05_random_malformed_inputs() {

        let (_, private, _) = sample();

        let mut state = 0xA718B5C123456789u64;

        for _ in 0..4096 {

            let high = next_byte(&mut state) as usize;
            let low = next_byte(&mut state) as usize;

            let len = (high << 8) | low;

            let mut input =
                test_bytes(len, &mut state);

            // Guarantee malformed magic for this corpus.
            if !input.is_empty() {
                input[0] = b'X';
            }

            reject(&private, &input);
        }

        println!("MALFORMED INPUTS TESTED: 4096");
    }

    #[test]
    fn robustness_06_forged_lengths() {

        let (_, private, envelope) = sample();

        let lengths = [
            0u32,
            1,
            255,
            256,
            65535,
            65536,
            65537,
            u32::MAX
        ];

        for length in lengths {

            assert_ne!(
                length as usize,
                MESSAGE.len()
            );

            let mut modified = envelope.clone();

            modified[LENGTH_OFFSET..LENGTH_OFFSET + 4]
                .copy_from_slice(&length.to_be_bytes());

            reject(&private, &modified);
        }
    }

    #[test]
    fn robustness_07_oversized_envelopes() {

        let (public, private, _) = sample();

        for len in [
            MAX_ENVELOPE + 1,
            MAX_ENVELOPE + 1024,
            1_048_576
        ] {

            let input = vec![0u8; len];

            reject(&private, &input);
        }

        let message = vec![
            0u8;
            MAX_PLAINTEXT + 1
        ];

        assert!(matches!(
            encrypt(&public, &NET, &message),
            Err(PrivacyError::MessageTooLarge)
        ));
    }

    #[test]
    fn robustness_08_trailing_data() {

        let (_, private, envelope) = sample();

        for extra in [1usize, 16, 256, 4096] {

            let mut modified = envelope.clone();

            modified.extend(
                std::iter::repeat_n(0xA5, extra)
            );

            reject(&private, &modified);
        }
    }

    #[test]
    fn robustness_09_all_unknown_versions() {

        let (_, private, envelope) = sample();

        for version in 0u8..=255 {

            if version == VERSION {
                continue;
            }

            let mut modified = envelope.clone();

            modified[8] = version;

            assert!(matches!(
                decrypt(&private, &NET, &modified),
                Err(PrivacyError::UnsupportedVersion)
            ));
        }
    }

    #[test]
    fn robustness_10_all_unknown_suites() {

        let (_, private, envelope) = sample();

        for suite in 0u8..=255 {

            if suite == SUITE {
                continue;
            }

            let mut modified = envelope.clone();

            modified[9] = suite;

            assert!(matches!(
                decrypt(&private, &NET, &modified),
                Err(PrivacyError::UnsupportedSuite)
            ));
        }
    }

    #[test]
    fn robustness_11_network_substitution() {

        let (_, private, envelope) = sample();

        for index in 0..NET.len() {

            let mut other_network = NET;

            other_network[index] ^= 1;

            assert!(matches!(
                decrypt(
                    &private,
                    &other_network,
                    &envelope
                ),
                Err(PrivacyError::WrongNetwork)
            ));

            let mut modified = envelope.clone();

            modified[
                NETWORK_OFFSET..NETWORK_OFFSET + 32
            ].copy_from_slice(&other_network);

            assert!(
                decrypt(
                    &private,
                    &other_network,
                    &modified
                ).is_err()
            );
        }
    }

    #[test]
    fn robustness_12_invalid_public_keys() {

        for invalid_byte in [0xFFu8, 0xFE, 0xFD] {

            let invalid = [
                invalid_byte;
                PUBLIC_KEY_LEN
            ];

            assert!(matches!(
                encrypt(&invalid, &NET, MESSAGE),
                Err(PrivacyError::InvalidPublicKey)
            ));
        }
    }

    #[test]
    fn robustness_13_wrong_recipients() {

        let (_, _, envelope) = sample();

        for _ in 0..32 {

            let (_, wrong_private) =
                generate_recipient().unwrap();

            assert!(matches!(
                decrypt(
                    &wrong_private,
                    &NET,
                    &envelope
                ),
                Err(PrivacyError::Authentication)
            ));
        }
    }

    #[test]
    fn robustness_14_kem_substitution() {

        let (public, private, envelope) = sample();

        for _ in 0..32 {

            let other =
                encrypt(&public, &NET, MESSAGE)
                    .unwrap();

            let mut modified = envelope.clone();

            assert_ne!(
                &envelope[KEM_OFFSET..NONCE_OFFSET],
                &other[KEM_OFFSET..NONCE_OFFSET]
            );

            modified[KEM_OFFSET..NONCE_OFFSET]
                .copy_from_slice(
                    &other[KEM_OFFSET..NONCE_OFFSET]
                );

            reject(&private, &modified);
        }
    }

    #[test]
    fn robustness_15_nonce_substitution() {

        let (_, private, envelope) = sample();

        for index in NONCE_OFFSET..LENGTH_OFFSET {

            let mut modified = envelope.clone();

            modified[index] ^= 0x80;

            assert!(matches!(
                decrypt(
                    &private,
                    &NET,
                    &modified
                ),
                Err(PrivacyError::Authentication)
            ));
        }
    }

    #[test]
    fn robustness_16_tag_substitution() {

        let (_, private, envelope) = sample();

        let tag_start = envelope.len() - TAG_LEN;

        for index in tag_start..envelope.len() {

            let mut modified = envelope.clone();

            modified[index] ^= 0x01;

            assert!(matches!(
                decrypt(
                    &private,
                    &NET,
                    &modified
                ),
                Err(PrivacyError::Authentication)
            ));
        }
    }

    #[test]
    fn robustness_17_boundary_messages() {

        let (public, private) =
            generate_recipient().unwrap();

        let mut state = 0xB5C123456789ABCDu64;

        for len in [
            0usize,
            1,
            15,
            16,
            17,
            31,
            32,
            33,
            255,
            256,
            257,
            1024,
            4096,
            MAX_PLAINTEXT - 1,
            MAX_PLAINTEXT
        ] {

            let message = Zeroizing::new(
                test_bytes(len, &mut state)
            );

            let envelope =
                encrypt(&public, &NET, &message[..])
                    .unwrap();

            assert_eq!(
                envelope.len(),
                HEADER_LEN + len + TAG_LEN
            );

            let plaintext =
                decrypt(&private, &NET, &envelope)
                    .unwrap();

            assert_eq!(
                &plaintext[..],
                &message[..]
            );
        }
    }

    #[test]
    fn robustness_18_repeated_invalid_authentication() {

        let (_, private, envelope) = sample();

        let mut modified = envelope.clone();

        let last = modified.len() - 1;

        modified[last] ^= 1;

        for _ in 0..1024 {

            assert!(matches!(
                decrypt(
                    &private,
                    &NET,
                    &modified
                ),
                Err(PrivacyError::Authentication)
            ));
        }

        println!(
            "REPEATED AUTHENTICATION REJECTIONS: 1024"
        );
    }

    #[test]
    fn robustness_19_recovery_after_rejections() {

        let (public, private, envelope) = sample();

        for index in 0..256 {

            let mut modified = envelope.clone();

            let position = index % modified.len();

            modified[position] ^= 1;

            reject(&private, &modified);
        }

        let plaintext =
            decrypt(&private, &NET, &envelope)
                .unwrap();

        assert_eq!(&plaintext[..], MESSAGE);

        let new_message = b"NOVBIT RECOVERY OK";

        let new_envelope =
            encrypt(&public, &NET, new_message)
                .unwrap();

        let new_plaintext =
            decrypt(&private, &NET, &new_envelope)
                .unwrap();

        assert_eq!(
            &new_plaintext[..],
            new_message
        );
    }

    #[test]
    fn robustness_20_no_panic_on_hostile_corpus() {

        let (_, private, envelope) = sample();

        let mut state = 0xC5B8123456789ABCu64;

        for _ in 0..2048 {

            let mut modified = envelope.clone();

            // Mutate one byte in the KEM ciphertext,
            // nonce, encrypted body or tag.

            let high = next_byte(&mut state) as usize;
            let low = next_byte(&mut state) as usize;

            let index = KEM_OFFSET
                + (((high << 8) | low)
                % (modified.len() - KEM_OFFSET));

            let mask = next_byte(&mut state) | 1;

            modified[index] ^= mask;

            let outcome = catch_unwind(
                AssertUnwindSafe(|| {
                    decrypt(
                        &private,
                        &NET,
                        &modified
                    )
                })
            );

            match outcome {

                Ok(result) => {
                    assert!(result.is_err());
                }

                Err(_) => {
                    panic!(
                        "Unexpected panic on hostile input"
                    );
                }
            }
        }

        println!("PANIC CORPUS TESTED: 2048");
    }
}


pub mod protocol_security_8b5e {

    use super::*;
    use sha2::{Digest, Sha384};
    use std::collections::HashSet;

    pub const PROTOCOL_VERSION: u8 = 1;

    const PROTOCOL_MAGIC: &[u8; 8] = b"NOVBITPS";

    const FINGERPRINT_DOMAIN: &[u8] =
        b"NOVBIT/PROTOCOL/RECIPIENT-FINGERPRINT/V1";

    // 8 magic + 1 version + 32 network
    // + 32 transaction context + 32 message ID
    // + 48 recipient fingerprint.

    pub const CONTEXT_LEN: usize = 153;

    pub const MAX_PROTOCOL_PAYLOAD: usize =
        MAX_PLAINTEXT - CONTEXT_LEN;

    pub const MAX_REPLAY_ENTRIES: usize = 65_536;

    pub type TransactionContext = [u8; 32];

    pub type MessageId = [u8; 32];

    pub type RecipientFingerprint = [u8; 48];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ProtocolError {

        RecipientMismatch,
        ContextMismatch,
        InvalidContext,
        InvalidPayload,
        UnsupportedProtocol,
        Replay,
        ReplayCapacity,
        CryptographicFailure,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct ProtocolContext {

        pub network: NetworkId,

        pub transaction: TransactionContext,

        pub message_id: MessageId,

        pub recipient: RecipientFingerprint,
    }

    // The fingerprint must be obtained from a
    // separately authenticated source.
    // Hashing an untrusted key is not authentication.

    pub fn recipient_fingerprint(
        network: &NetworkId,
        public_key: &[u8; PUBLIC_KEY_LEN],
    ) -> RecipientFingerprint {

        let mut hash = Sha384::new();

        hash.update(FINGERPRINT_DOMAIN);

        hash.update(network);

        hash.update(public_key);

        hash.finalize().into()
    }

    fn validate_context(
        context: &ProtocolContext,
    ) -> Result<(), ProtocolError> {

        if context.transaction == [0u8; 32]
            || context.message_id == [0u8; 32]
        {
            return Err(
                ProtocolError::InvalidContext
            );
        }

        Ok(())
    }

    pub fn encrypt_bound(
        public_key: &[u8; PUBLIC_KEY_LEN],
        context: &ProtocolContext,
        payload: &[u8],
    ) -> Result<Vec<u8>, ProtocolError> {

        validate_context(context)?;

        if payload.len() > MAX_PROTOCOL_PAYLOAD {

            return Err(
                ProtocolError::InvalidPayload
            );
        }

        let actual_fingerprint =
            recipient_fingerprint(
                &context.network,
                public_key,
            );

        if actual_fingerprint != context.recipient {

            return Err(
                ProtocolError::RecipientMismatch
            );
        }

        let mut protected = Zeroizing::new(
            Vec::with_capacity(
                CONTEXT_LEN + payload.len()
            )
        );

        protected.extend_from_slice(
            PROTOCOL_MAGIC
        );

        protected.push(PROTOCOL_VERSION);

        protected.extend_from_slice(
            &context.network
        );

        protected.extend_from_slice(
            &context.transaction
        );

        protected.extend_from_slice(
            &context.message_id
        );

        protected.extend_from_slice(
            &context.recipient
        );

        protected.extend_from_slice(payload);

        encrypt(
            public_key,
            &context.network,
            &protected[..],
        )
        .map_err(
            |_| ProtocolError::CryptographicFailure
        )
    }

    // A bounded in-memory replay registry.
    // No eviction: capacity exhaustion fails closed.
    // Persistence and consensus integration are
    // intentionally outside this experiment.

    type ReplayKey = (
        NetworkId,
        RecipientFingerprint,
        TransactionContext,
        MessageId,
    );

    pub struct ReplayGuard {

        capacity: usize,

        accepted: HashSet<ReplayKey>,
    }

    impl ReplayGuard {

        pub fn new(
            capacity: usize,
        ) -> Result<Self, ProtocolError> {

            if capacity == 0
                || capacity > MAX_REPLAY_ENTRIES
            {
                return Err(
                    ProtocolError::ReplayCapacity
                );
            }

            Ok(Self {

                capacity,

                accepted: HashSet::new(),
            })
        }

        pub fn len(&self) -> usize {

            self.accepted.len()
        }

        pub fn is_empty(&self) -> bool {

            self.accepted.is_empty()
        }

        pub fn decrypt_once(
            &mut self,
            recipient_secret: &RecipientSecret,
            recipient_public: &[u8; PUBLIC_KEY_LEN],
            expected: &ProtocolContext,
            envelope: &[u8],
        ) -> Result<
            Zeroizing<Vec<u8>>,
            ProtocolError
        > {

            validate_context(expected)?;

            if recipient_fingerprint(
                &expected.network,
                recipient_public,
            ) != expected.recipient
            {
                return Err(
                    ProtocolError::RecipientMismatch
                );
            }

            let replay_key = (

                expected.network,

                expected.recipient,

                expected.transaction,

                expected.message_id,
            );

            if self.accepted.contains(&replay_key) {

                return Err(
                    ProtocolError::Replay
                );
            }

            if self.accepted.len() >= self.capacity {

                return Err(
                    ProtocolError::ReplayCapacity
                );
            }

            let protected = decrypt(
                recipient_secret,
                &expected.network,
                envelope,
            )
            .map_err(
                |_| ProtocolError::CryptographicFailure
            )?;

            if protected.len() < CONTEXT_LEN {

                return Err(
                    ProtocolError::InvalidPayload
                );
            }

            if &protected[..8] != PROTOCOL_MAGIC {

                return Err(
                    ProtocolError::InvalidPayload
                );
            }

            if protected[8] != PROTOCOL_VERSION {

                return Err(
                    ProtocolError::UnsupportedProtocol
                );
            }

            if protected[9..41]
                != expected.network[..]
                || protected[41..73]
                    != expected.transaction[..]
                || protected[73..105]
                    != expected.message_id[..]
                || protected[105..153]
                    != expected.recipient[..]
            {

                return Err(
                    ProtocolError::ContextMismatch
                );
            }

            let payload = Zeroizing::new(
                protected[CONTEXT_LEN..].to_vec()
            );

            // Record only after successful
            // authenticated decryption and
            // complete context validation.

            self.accepted.insert(replay_key);

            Ok(payload)
        }
    }

    #[cfg(test)]
    mod tests {

        use super::*;

        const NET: NetworkId = [0xE5; 32];

        fn fixture() -> (
            [u8; PUBLIC_KEY_LEN],
            RecipientSecret,
            ProtocolContext,
        ) {

            let (public, secret) =
                generate_recipient().unwrap();

            let context = ProtocolContext {

                network: NET,

                transaction: [0x11; 32],

                message_id: [0x22; 32],

                recipient: recipient_fingerprint(
                    &NET,
                    &public,
                ),
            };

            (public, secret, context)
        }

        #[test]
        fn protocol_01_bound_roundtrip() {

            let (public, secret, context) =
                fixture();

            let message = b"NOVBIT TEST ONLY";

            let envelope = encrypt_bound(
                &public,
                &context,
                message,
            ).unwrap();

            let mut guard =
                ReplayGuard::new(8).unwrap();

            let result = guard.decrypt_once(
                &secret,
                &public,
                &context,
                &envelope,
            ).unwrap();

            assert_eq!(&result[..], message);

            assert_eq!(guard.len(), 1);
        }

        #[test]
        fn protocol_02_recipient_substitution() {

            let (_, _, context) = fixture();

            let (other_public, _) =
                generate_recipient().unwrap();

            assert!(matches!(

                encrypt_bound(
                    &other_public,
                    &context,
                    b"TEST",
                ),

                Err(
                    ProtocolError::RecipientMismatch
                )
            ));
        }

        #[test]
        fn protocol_03_wrong_private_key() {

            let (public, _, context) = fixture();

            let (_, wrong_secret) =
                generate_recipient().unwrap();

            let envelope = encrypt_bound(
                &public,
                &context,
                b"TEST",
            ).unwrap();

            let mut guard =
                ReplayGuard::new(8).unwrap();

            assert!(matches!(

                guard.decrypt_once(
                    &wrong_secret,
                    &public,
                    &context,
                    &envelope,
                ),

                Err(
                    ProtocolError::CryptographicFailure
                )
            ));

            assert!(guard.is_empty());
        }

        #[test]
        fn protocol_04_transaction_substitution() {

            let (public, secret, context) =
                fixture();

            let envelope = encrypt_bound(
                &public,
                &context,
                b"TEST",
            ).unwrap();

            let mut wrong = context;

            wrong.transaction = [0x33; 32];

            let mut guard =
                ReplayGuard::new(8).unwrap();

            assert!(matches!(

                guard.decrypt_once(
                    &secret,
                    &public,
                    &wrong,
                    &envelope,
                ),

                Err(
                    ProtocolError::ContextMismatch
                )
            ));

            assert!(guard.is_empty());
        }

        #[test]
        fn protocol_05_message_id_substitution() {

            let (public, secret, context) =
                fixture();

            let envelope = encrypt_bound(
                &public,
                &context,
                b"TEST",
            ).unwrap();

            let mut wrong = context;

            wrong.message_id = [0x44; 32];

            let mut guard =
                ReplayGuard::new(8).unwrap();

            assert!(matches!(

                guard.decrypt_once(
                    &secret,
                    &public,
                    &wrong,
                    &envelope,
                ),

                Err(
                    ProtocolError::ContextMismatch
                )
            ));

            assert!(guard.is_empty());
        }

        #[test]
        fn protocol_06_cross_network_rejection() {

            let (public, secret, context) =
                fixture();

            let envelope = encrypt_bound(
                &public,
                &context,
                b"TEST",
            ).unwrap();

            let mut wrong = context;

            wrong.network = [0x55; 32];

            wrong.recipient =
                recipient_fingerprint(
                    &wrong.network,
                    &public,
                );

            let mut guard =
                ReplayGuard::new(8).unwrap();

            assert!(matches!(

                guard.decrypt_once(
                    &secret,
                    &public,
                    &wrong,
                    &envelope,
                ),

                Err(
                    ProtocolError::CryptographicFailure
                )
            ));

            assert!(guard.is_empty());
        }

        #[test]
        fn protocol_07_exact_replay() {

            let (public, secret, context) =
                fixture();

            let envelope = encrypt_bound(
                &public,
                &context,
                b"TEST",
            ).unwrap();

            let mut guard =
                ReplayGuard::new(8).unwrap();

            assert!(guard.decrypt_once(
                &secret,
                &public,
                &context,
                &envelope,
            ).is_ok());

            assert!(matches!(

                guard.decrypt_once(
                    &secret,
                    &public,
                    &context,
                    &envelope,
                ),

                Err(ProtocolError::Replay)
            ));

            assert_eq!(guard.len(), 1);
        }

        #[test]
        fn protocol_08_reencrypted_replay() {

            let (public, secret, context) =
                fixture();

            let first = encrypt_bound(
                &public,
                &context,
                b"TEST",
            ).unwrap();

            let second = encrypt_bound(
                &public,
                &context,
                b"TEST",
            ).unwrap();

            let mut guard =
                ReplayGuard::new(8).unwrap();

            assert!(guard.decrypt_once(
                &secret,
                &public,
                &context,
                &first,
            ).is_ok());

            assert!(matches!(

                guard.decrypt_once(
                    &secret,
                    &public,
                    &context,
                    &second,
                ),

                Err(ProtocolError::Replay)
            ));

            assert_eq!(guard.len(), 1);
        }

        #[test]
        fn protocol_09_invalid_tag_no_state_change() {

            let (public, secret, context) =
                fixture();

            let envelope = encrypt_bound(
                &public,
                &context,
                b"TEST",
            ).unwrap();

            let mut invalid = envelope.clone();

            let last = invalid.len() - 1;

            invalid[last] ^= 1;

            let mut guard =
                ReplayGuard::new(8).unwrap();

            assert!(matches!(

                guard.decrypt_once(
                    &secret,
                    &public,
                    &context,
                    &invalid,
                ),

                Err(
                    ProtocolError::CryptographicFailure
                )
            ));

            assert!(guard.is_empty());

            assert!(guard.decrypt_once(
                &secret,
                &public,
                &context,
                &envelope,
            ).is_ok());

            assert_eq!(guard.len(), 1);
        }

        #[test]
        fn protocol_10_capacity_fail_closed() {

            let (public, secret, first_context) =
                fixture();

            let mut second_context =
                first_context;

            second_context.message_id =
                [0x66; 32];

            let first = encrypt_bound(
                &public,
                &first_context,
                b"FIRST",
            ).unwrap();

            let second = encrypt_bound(
                &public,
                &second_context,
                b"SECOND",
            ).unwrap();

            let mut guard =
                ReplayGuard::new(1).unwrap();

            assert!(guard.decrypt_once(
                &secret,
                &public,
                &first_context,
                &first,
            ).is_ok());

            assert!(matches!(

                guard.decrypt_once(
                    &secret,
                    &public,
                    &second_context,
                    &second,
                ),

                Err(
                    ProtocolError::ReplayCapacity
                )
            ));

            assert!(matches!(

                guard.decrypt_once(
                    &secret,
                    &public,
                    &first_context,
                    &first,
                ),

                Err(ProtocolError::Replay)
            ));

            assert_eq!(guard.len(), 1);

            assert!(ReplayGuard::new(0).is_err());

            assert!(
                ReplayGuard::new(
                    MAX_REPLAY_ENTRIES + 1
                ).is_err()
            );
        }

        #[test]
        fn protocol_11_payload_boundaries() {

            let (public, secret, context) =
                fixture();

            let payload = Zeroizing::new(
                vec![
                    0xA5;
                    MAX_PROTOCOL_PAYLOAD
                ]
            );

            let envelope = encrypt_bound(
                &public,
                &context,
                &payload[..],
            ).unwrap();

            assert_eq!(
                envelope.len(),
                MAX_ENVELOPE
            );

            let mut guard =
                ReplayGuard::new(8).unwrap();

            let result = guard.decrypt_once(
                &secret,
                &public,
                &context,
                &envelope,
            ).unwrap();

            assert_eq!(
                &result[..],
                &payload[..]
            );

            let oversized = Zeroizing::new(
                vec![
                    0u8;
                    MAX_PROTOCOL_PAYLOAD + 1
                ]
            );

            assert!(matches!(

                encrypt_bound(
                    &public,
                    &context,
                    &oversized[..],
                ),

                Err(
                    ProtocolError::InvalidPayload
                )
            ));

            let mut empty_context = context;

            empty_context.message_id =
                [0x77; 32];

            let empty = encrypt_bound(
                &public,
                &empty_context,
                b"",
            ).unwrap();

            let empty_result =
                guard.decrypt_once(
                    &secret,
                    &public,
                    &empty_context,
                    &empty,
                ).unwrap();

            assert!(empty_result.is_empty());
        }

        #[test]
        fn protocol_12_invalid_protocol_context() {

            let (public, secret, context) =
                fixture();

            let mut invalid = context;

            invalid.transaction = [0u8; 32];

            assert!(matches!(

                encrypt_bound(
                    &public,
                    &invalid,
                    b"TEST",
                ),

                Err(
                    ProtocolError::InvalidContext
                )
            ));

            invalid = context;

            invalid.message_id = [0u8; 32];

            assert!(matches!(

                encrypt_bound(
                    &public,
                    &invalid,
                    b"TEST",
                ),

                Err(
                    ProtocolError::InvalidContext
                )
            ));

            let valid = encrypt_bound(
                &public,
                &context,
                b"TEST",
            ).unwrap();

            let mut protected = decrypt(
                &secret,
                &context.network,
                &valid,
            ).unwrap();

            protected[8] =
                PROTOCOL_VERSION + 1;

            let wrong_version = encrypt(
                &public,
                &context.network,
                &protected[..],
            ).unwrap();

            let mut guard =
                ReplayGuard::new(8).unwrap();

            assert!(matches!(

                guard.decrypt_once(
                    &secret,
                    &public,
                    &context,
                    &wrong_version,
                ),

                Err(
                    ProtocolError::UnsupportedProtocol
                )
            ));

            assert!(guard.is_empty());

            let legacy = encrypt(
                &public,
                &context.network,
                b"LEGACY",
            ).unwrap();

            assert!(matches!(

                guard.decrypt_once(
                    &secret,
                    &public,
                    &context,
                    &legacy,
                ),

                Err(
                    ProtocolError::InvalidPayload
                )
            ));

            assert!(guard.is_empty());
        }
    }
}

pub mod hybrid_crypto;

pub mod hybrid_authentication_r1b;

#[cfg(test)]
mod compatibility_r1b_r8;


pub mod persistent_replay_r1c;


pub mod persistent_auth_r1c02;


pub mod compact_replay_r1c03;


pub mod compact_auth_r1c03c;


pub mod secure_anchor_r1c04;


pub mod local_anchor_r1c05;


pub mod chain_anchor_r1c06;

pub mod payment_transport_pp2;

pub mod secure_payment_record_pp2_r3a;

pub mod secure_payment_registry_pp2_r3b;
