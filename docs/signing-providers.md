# Application signing providers

Balanco's TLS policy configures TLS key exchange, certificate authentication, and record cipher suites. Application signing for BLS12-381, FROST, and threshold ECDSA is a separate concern.

Rust consumers can implement the async `balanco::signing::SigningProvider` interface. Providers advertise supported schemes and sign with opaque key IDs; private keys and threshold shares stay with the provider. A provider can wrap a local signer, HSM, wallet, or remote custody service. FROST and threshold ECDSA providers are responsible for participant coordination, session authentication, replay protection, and durable nonce handling.

The provider interface returns the signature bytes without assigning a message format or protocol. The application must define what is signed, canonicalize it, verify the result, and select the correct algorithm and key. Balanco does not yet ship a custody backend or route application requests to a signing provider; implement and register a provider in the consuming Rust application. This interface does not change TLS certificates or TLS negotiation.

```rust,ignore
use balanco::{Error, signing::{SignFuture, SigningAlgorithm, SigningProvider}};

struct WalletSigner;

impl SigningProvider for WalletSigner {
    fn algorithms(&self) -> &'static [SigningAlgorithm] {
        &[SigningAlgorithm::Bls12_381]
    }

    fn sign<'a>(
        &'a self,
        key_id: &'a str,
        algorithm: SigningAlgorithm,
        message: &'a [u8],
    ) -> SignFuture<'a> {
        Box::pin(async move {
            if algorithm != SigningAlgorithm::Bls12_381 || key_id.is_empty() {
                return Err::<Vec<u8>, Error>("unsupported signing request".into());
            }
            // Call the application's wallet/HSM integration here.
            let _ = message;
            Err("wallet integration not configured".into())
        })
    }
}
```
