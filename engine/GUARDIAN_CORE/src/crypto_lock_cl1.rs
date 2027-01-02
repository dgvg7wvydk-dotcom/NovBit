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

pub const SECURITY_POLICY: &str =
    "NOVBIT-CRYPTO-LOCK-CL2";

pub const EXPERIMENTAL_ONLY: bool = true;

pub const PRODUCTION_AUTHORIZED: bool = false;

pub const REQUIRED_BACKEND: &str = "serial";

pub const KNOWN_ADVISORY: &str =
    "RUSTSEC-2026-0620";

pub const DEFINITIVE_FIX_PENDING: bool = true;