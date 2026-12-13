//! Async application-signing provider interface.
use crate::Error;
use std::{future::Future, pin::Pin};

/// Application-signing schemes supported by external providers.
///
/// These are not TLS signature schemes. Providers own key custody, protocol
/// coordination, and the encoding of returned signatures.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SigningAlgorithm {
    Bls12_381,
    FrostEd25519,
    FrostRistretto25519,
    FrostSecp256k1,
    FrostP256,
    ThresholdEcdsaSecp256k1,
    ThresholdEcdsaP256,
}

/// Future returned by a signing provider.
pub type SignFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, Error>> + Send + 'a>>;

/// Integration point for local, HSM, wallet, or remote custody signers.
///
/// Implementations must reject unknown key IDs and unsupported algorithms.
/// Threshold protocols should complete their authenticated coordination
/// inside `sign`; Balanco never receives shares or private key material.
pub trait SigningProvider: Send + Sync {
    /// Algorithms this provider can sign with.
    fn algorithms(&self) -> &'static [SigningAlgorithm];

    /// Sign a message using an opaque provider-owned key reference.
    fn sign<'a>(
        &'a self,
        key_id: &'a str,
        algorithm: SigningAlgorithm,
        message: &'a [u8],
    ) -> SignFuture<'a>;
}
