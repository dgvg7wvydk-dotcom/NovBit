fn main() {
    println!(
        "cargo::rustc-check-cfg=cfg(curve25519_dalek_backend, values(\"serial\", \"simd\", \"fiat\", \"avx512\", \"unstable_avx512\"))"
    );
    println!(
        "cargo::rustc-check-cfg=cfg(novbit_production)"
    );
    println!("cargo::rerun-if-changed=build.rs");
}