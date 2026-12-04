//! Named TLS policies that resolve key exchange and authentication together.
use crate::{
    Error,
    config::{KeyExchange, SignatureAuthentication},
};
use serde::Deserialize;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TlsPolicy {
    /// Prefer hybrid key exchange and ML-DSA signatures, with classical fallback.
    PostQuantumPreferred,
    /// Permit only classical key exchange and certificate signatures.
    ClassicalOnly,
    /// Require ML-KEM-only key exchange and ML-DSA certificate signatures.
    PostQuantumRequired,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ResolvedTlsPolicy {
    pub key_exchange: KeyExchange,
    pub signature_authentication: SignatureAuthentication,
}

/// Resolve one named policy or the existing explicit per-feature settings.
pub fn resolve(
    policy: Option<TlsPolicy>,
    key_exchange: Option<KeyExchange>,
    signature_authentication: Option<SignatureAuthentication>,
) -> Result<ResolvedTlsPolicy, Error> {
    if policy.is_some() && (key_exchange.is_some() || signature_authentication.is_some()) {
        return Err(
            "TLS policy cannot be combined with key_exchange or signature_authentication".into(),
        );
    }

    let resolved = match policy {
        Some(TlsPolicy::PostQuantumPreferred) => ResolvedTlsPolicy {
            key_exchange: KeyExchange::HybridPreferred,
            signature_authentication: SignatureAuthentication::MlDsaPreferred,
        },
        Some(TlsPolicy::ClassicalOnly) => ResolvedTlsPolicy {
            key_exchange: KeyExchange::Classical,
            signature_authentication: SignatureAuthentication::ClassicalRequired,
        },
        Some(TlsPolicy::PostQuantumRequired) => ResolvedTlsPolicy {
            key_exchange: KeyExchange::PostQuantumRequired,
            signature_authentication: SignatureAuthentication::MlDsaRequired,
        },
        None => ResolvedTlsPolicy {
            key_exchange: key_exchange.unwrap_or_default(),
            signature_authentication: signature_authentication.unwrap_or_default(),
        },
    };
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_policies_resolve_both_tls_algorithms_and_reject_mixed_settings() {
        assert_eq!(
            resolve(Some(TlsPolicy::PostQuantumPreferred), None, None).unwrap(),
            ResolvedTlsPolicy {
                key_exchange: KeyExchange::HybridPreferred,
                signature_authentication: SignatureAuthentication::MlDsaPreferred,
            }
        );
        assert_eq!(
            resolve(Some(TlsPolicy::ClassicalOnly), None, None).unwrap(),
            ResolvedTlsPolicy {
                key_exchange: KeyExchange::Classical,
                signature_authentication: SignatureAuthentication::ClassicalRequired,
            }
        );
        assert_eq!(
            resolve(Some(TlsPolicy::PostQuantumRequired), None, None).unwrap(),
            ResolvedTlsPolicy {
                key_exchange: KeyExchange::PostQuantumRequired,
                signature_authentication: SignatureAuthentication::MlDsaRequired,
            }
        );
        assert_eq!(
            resolve(None, None, None).unwrap(),
            ResolvedTlsPolicy {
                key_exchange: KeyExchange::HybridPreferred,
                signature_authentication: SignatureAuthentication::ClassicalPreferred,
            }
        );
        assert!(
            resolve(
                Some(TlsPolicy::PostQuantumRequired),
                Some(KeyExchange::HybridRequired),
                None
            )
            .is_err()
        );
    }
}
