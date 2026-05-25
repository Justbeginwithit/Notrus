//! Local stub for hpke-rs' unused optional libcrux backend.
//!
//! Notrus uses OpenMLS with the RustCrypto provider. The upstream `hpke-rs`
//! crate still declares an optional `hpke-rs-libcrux` dependency, which causes
//! old libcrux AEAD crates to appear in Cargo.lock even though the feature is
//! not enabled. This stub keeps that unused optional dependency dependency-free.

