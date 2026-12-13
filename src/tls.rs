//! Prepare verified frontend, upstream and management TLS before publication.
use crate::{
    Error,
    config::{Config, KeyExchange, Role, ServerTls, SignatureAuthentication},
};
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    },
};

pub struct Tls {
    pub geoip: Arc<crate::geoip::GeoIp>,
    pub acceptor: Option<TlsAcceptor>,
    pub connector: Option<TlsConnector>,
    pub management: Option<ManagementTls>,
    pub capabilities: TlsCapabilities,
}

/// Algorithms exposed by the active TLS crypto provider before policy filtering.
#[derive(Clone, Debug, serde::Serialize)]
pub struct TlsCapabilities {
    pub backend: &'static str,
    pub key_exchange: Vec<String>,
    pub signature_schemes: Vec<String>,
    pub cipher_suites: Vec<String>,
}

fn tls_capabilities() -> TlsCapabilities {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut key_exchange: Vec<_> = provider
        .kx_groups
        .iter()
        .filter_map(|group| group.name().as_str().map(str::to_owned))
        .collect();
    let mlkem = rustls::crypto::aws_lc_rs::kx_group::MLKEM768
        .name()
        .as_str()
        .expect("MLKEM768 has a registered TLS group name")
        .to_owned();
    if !key_exchange.contains(&mlkem) {
        key_exchange.push(mlkem);
    }
    TlsCapabilities {
        backend: "aws-lc-rs",
        key_exchange,
        signature_schemes: provider
            .signature_verification_algorithms
            .supported_schemes()
            .iter()
            .filter_map(|scheme| scheme.as_str().map(str::to_owned))
            .collect(),
        cipher_suites: provider
            .cipher_suites
            .iter()
            .filter_map(|suite| suite.suite().as_str().map(str::to_owned))
            .collect(),
    }
}
pub struct ManagementTls {
    pub acceptor: TlsAcceptor,
    pub clients: Vec<(CertificateDer<'static>, String, Role)>,
}
// Used by both TLS builders; each leg has an explicit key-exchange policy.
fn provider(
    policy: crate::tls_policy::ResolvedTlsPolicy,
) -> Result<Arc<rustls::crypto::CryptoProvider>, Error> {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let mut provider = default_provider();
    let capabilities = tls_capabilities();
    let hybrid_available = capabilities
        .key_exchange
        .iter()
        .any(|name| name == "X25519MLKEM768");
    if matches!(
        policy.key_exchange,
        KeyExchange::HybridPreferred | KeyExchange::HybridRequired
    ) && !hybrid_available
    {
        return Err(
            "TLS policy requires X25519+ML-KEM-768, which aws-lc-rs does not support".into(),
        );
    }
    let mldsa_available = capabilities
        .signature_schemes
        .iter()
        .any(|name| name.starts_with("ML_DSA_"));
    if matches!(
        policy.signature_authentication,
        SignatureAuthentication::MlDsaPreferred | SignatureAuthentication::MlDsaRequired
    ) && !mldsa_available
    {
        return Err("TLS policy requires ML-DSA, which aws-lc-rs does not support".into());
    }
    let desired_groups = match policy.key_exchange {
        KeyExchange::Classical => vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        KeyExchange::HybridPreferred => vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        KeyExchange::HybridRequired => vec![kx_group::X25519MLKEM768],
        KeyExchange::PostQuantumRequired => vec![kx_group::MLKEM768],
    };
    provider.kx_groups = desired_groups
        .into_iter()
        .filter(|group| {
            capabilities
                .key_exchange
                .iter()
                .any(|name| Some(name.as_str()) == group.name().as_str())
        })
        .collect();
    if provider.kx_groups.is_empty() {
        return Err(format!(
            "TLS policy requires an unavailable key-exchange group from aws-lc-rs ({:?})",
            policy.key_exchange
        )
        .into());
    }
    if matches!(
        policy.key_exchange,
        KeyExchange::HybridRequired | KeyExchange::PostQuantumRequired
    ) && provider.kx_groups.len() != 1
    {
        return Err(format!(
            "TLS policy requires an unavailable key-exchange group from aws-lc-rs ({:?})",
            policy.key_exchange
        )
        .into());
    }
    if policy.signature_authentication != SignatureAuthentication::ClassicalPreferred {
        provider.signature_verification_algorithms =
            signature_algorithms(policy.signature_authentication);
    }
    Ok(Arc::new(provider))
}
fn is_mldsa(scheme: rustls::SignatureScheme) -> bool {
    matches!(
        scheme,
        rustls::SignatureScheme::ML_DSA_44
            | rustls::SignatureScheme::ML_DSA_65
            | rustls::SignatureScheme::ML_DSA_87
    )
}
fn signature_algorithm_sets() -> [rustls::crypto::WebPkiSupportedAlgorithms; 3] {
    static ALGORITHMS: OnceLock<[rustls::crypto::WebPkiSupportedAlgorithms; 3]> = OnceLock::new();
    *ALGORITHMS.get_or_init(|| {
        let supported =
            rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        let classical: Vec<_> = supported
            .mapping
            .iter()
            .filter(|(scheme, _)| !is_mldsa(*scheme))
            .copied()
            .collect();
        let mut preferred = supported.mapping.to_vec();
        preferred.sort_by_key(|(scheme, _)| !is_mldsa(*scheme));
        let pq_required: Vec<_> = supported
            .mapping
            .iter()
            .filter(|(scheme, _)| is_mldsa(*scheme))
            .copied()
            .collect();

        let build = |mapping: Vec<_>, all: Vec<_>| rustls::crypto::WebPkiSupportedAlgorithms {
            // rustls providers require static slices; these three tiny sets live for the process.
            all: Box::leak(all.into_boxed_slice()),
            mapping: Box::leak(mapping.into_boxed_slice()),
        };
        let classical_all = classical
            .iter()
            .flat_map(|(_, algorithms)| algorithms.iter().copied())
            .collect::<Vec<_>>();
        let pq_all = pq_required
            .iter()
            .flat_map(|(_, algorithms)| algorithms.iter().copied())
            .collect::<Vec<_>>();
        let classical_set = build(classical.clone(), classical_all);
        let preferred_set = build(preferred, supported.all.to_vec());
        let pq_set = build(pq_required.clone(), pq_all);
        [classical_set, preferred_set, pq_set]
    })
}
fn signature_algorithms(
    authentication: SignatureAuthentication,
) -> rustls::crypto::WebPkiSupportedAlgorithms {
    if authentication == SignatureAuthentication::ClassicalPreferred {
        return rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
    }
    let sets = signature_algorithm_sets();
    match authentication {
        SignatureAuthentication::ClassicalPreferred => unreachable!(),
        SignatureAuthentication::ClassicalRequired => sets[0],
        SignatureAuthentication::MlDsaPreferred if sets[2].mapping.is_empty() => {
            rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms
        }
        SignatureAuthentication::MlDsaPreferred => sets[1],
        SignatureAuthentication::MlDsaRequired => sets[2],
    }
}
const MLDSA_SCHEMES: [rustls::SignatureScheme; 3] = [
    rustls::SignatureScheme::ML_DSA_44,
    rustls::SignatureScheme::ML_DSA_65,
    rustls::SignatureScheme::ML_DSA_87,
];
fn require_signer(
    key: &dyn rustls::sign::SigningKey,
    auth: SignatureAuthentication,
) -> Result<(), Error> {
    let schemes = match auth {
        SignatureAuthentication::MlDsaRequired => MLDSA_SCHEMES.to_vec(),
        SignatureAuthentication::ClassicalRequired => rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
            .into_iter()
            .filter(|scheme| !is_mldsa(*scheme))
            .collect(),
        SignatureAuthentication::ClassicalPreferred | SignatureAuthentication::MlDsaPreferred => {
            return Ok(());
        }
    };
    if key.choose_scheme(&schemes).is_none() {
        return Err(
            format!("{auth:?} requires a compatible local certificate and private key").into(),
        );
    }
    Ok(())
}
fn versions(
    policy: crate::tls_policy::ResolvedTlsPolicy,
) -> &'static [&'static rustls::SupportedProtocolVersion] {
    static TLS13_ONLY: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
    if matches!(
        policy.key_exchange,
        KeyExchange::HybridRequired | KeyExchange::PostQuantumRequired
    ) || policy.signature_authentication == SignatureAuthentication::MlDsaRequired
    {
        &TLS13_ONLY
    } else {
        rustls::DEFAULT_VERSIONS
    }
}
#[derive(Debug)]
struct CertificateResolver {
    fallback: Arc<rustls::sign::CertifiedKey>,
    exact: HashMap<String, Arc<rustls::sign::CertifiedKey>>,
    wildcard: Vec<(String, Arc<rustls::sign::CertifiedKey>)>,
    reject_unknown: bool,
    blocked: Vec<String>,
}
impl rustls::server::ResolvesServerCert for CertificateResolver {
    // Called by rustls on ClientHello; prefer exact SNI, then a one-label wildcard.
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let Some(name) = hello.server_name() else {
            return Some(self.fallback.clone());
        };
        let name = name.to_ascii_lowercase();
        if self.blocked.iter().any(|pattern| pattern == &name) {
            return None;
        }
        if let Some(cert) = self.exact.get(&name) {
            return Some(cert.clone());
        }
        if self
            .blocked
            .iter()
            .any(|pattern| crate::ingress::host_matches(pattern, &name))
        {
            return None;
        }
        self.wildcard
            .iter()
            .find(|(suffix, _)| {
                name.strip_suffix(suffix)
                    .is_some_and(|prefix| !prefix.is_empty() && !prefix.contains('.'))
            })
            .map(|(_, cert)| cert.clone())
            .or_else(|| (!self.reject_unknown).then(|| self.fallback.clone()))
    }
}

fn certified_key(
    cert: &str,
    key: &str,
    authentication: SignatureAuthentication,
) -> Result<Arc<rustls::sign::CertifiedKey>, Error> {
    let chain = certs(cert)?;
    let private_key = PrivateKeyDer::from_pem_file(key)?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&private_key)?;
    let certified = rustls::sign::CertifiedKey::new(chain, signing_key);
    certified.keys_match()?;
    require_signer(certified.key.as_ref(), authentication)?;
    Ok(Arc::new(certified))
}

fn server(tls: &ServerTls) -> Result<TlsAcceptor, Error> {
    server_with(tls, None, vec![])
}

pub type Identity = (Vec<String>, Vec<u8>, Vec<u8>);

// Called by the reconciler on a blocking worker; Secret keys never touch disk.
pub fn ingress_server(
    tls: &ServerTls,
    identities: Vec<Identity>,
    blocked: Vec<String>,
) -> Result<TlsAcceptor, Error> {
    server_with(tls, Some(identities), blocked)
}

pub fn memory_key(
    cert: &[u8],
    key: &[u8],
    authentication: SignatureAuthentication,
) -> Result<Arc<rustls::sign::CertifiedKey>, Error> {
    let chain = CertificateDer::pem_slice_iter(cert).collect::<Result<Vec<_>, _>>()?;
    if chain.is_empty() {
        return Err("empty certificate chain".into());
    }
    let key =
        rustls::crypto::aws_lc_rs::sign::any_supported_type(&PrivateKeyDer::from_pem_slice(key)?)?;
    let key = rustls::sign::CertifiedKey::new(chain, key);
    key.keys_match()?;
    require_signer(key.key.as_ref(), authentication)?;
    Ok(Arc::new(key))
}

fn server_with(
    tls: &ServerTls,
    identities: Option<Vec<Identity>>,
    blocked: Vec<String>,
) -> Result<TlsAcceptor, Error> {
    let policy =
        crate::tls_policy::resolve(tls.policy, tls.key_exchange, tls.signature_authentication)?;
    let provider = provider(policy)?;
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions(policy))?;
    let builder = match &tls.client_ca {
        Some(ca) => builder.with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots(ca)?),
                provider,
            )
            .build()?,
        ),
        None => builder.with_no_client_auth(),
    };
    let fallback = certified_key(&tls.cert, &tls.key, policy.signature_authentication)?;
    let mut exact = HashMap::new();
    let mut wildcard = Vec::new();
    let identities = match identities {
        Some(entries) => entries
            .into_iter()
            .map(|(names, cert, key)| {
                Ok((
                    names,
                    memory_key(&cert, &key, policy.signature_authentication)?,
                ))
            })
            .collect::<Result<Vec<_>, Error>>()?,
        None => tls
            .sni_certificates
            .iter()
            .map(|i| {
                Ok((
                    i.names.clone(),
                    certified_key(&i.cert, &i.key, policy.signature_authentication)?,
                ))
            })
            .collect::<Result<Vec<_>, Error>>()?,
    };
    for (names, key) in identities {
        for name in &names {
            let name = name.to_ascii_lowercase();
            if let Some(suffix) = name.strip_prefix("*") {
                let probe = format!("balanco-sni-check{suffix}");
                rustls::server::ResolvesServerCertUsingSni::new()
                    .add(&probe, key.as_ref().clone())?;
                wildcard.push((suffix.to_owned(), key.clone()));
            } else {
                rustls::server::ResolvesServerCertUsingSni::new()
                    .add(&name, key.as_ref().clone())?;
                exact.insert(name, key.clone());
            }
        }
    }
    wildcard.sort_by_key(|(suffix, _)| std::cmp::Reverse(suffix.len()));
    let resolver = Arc::new(CertificateResolver {
        fallback,
        exact,
        wildcard,
        reject_unknown: tls.reject_unknown_sni,
        blocked,
    });
    let mut server = builder.with_cert_resolver(resolver);
    server.max_early_data_size = 0;
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    server.send_tls13_tickets = 0;
    Ok(TlsAcceptor::from(Arc::new(server)))
}
fn certs(path: &str) -> Result<Vec<CertificateDer<'static>>, Error> {
    let certs: Vec<_> = CertificateDer::pem_file_iter(path)?.collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(format!("no certificates in {path}").into());
    }
    Ok(certs)
}
fn roots(path: &str) -> Result<rustls::RootCertStore, Error> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs(path)? {
        roots.add(cert)?;
    }
    Ok(roots)
}
impl Tls {
    // Called by startup and reload preparation; failure leaves active TLS unchanged.
    pub fn load(config: &Config) -> Result<Self, Error> {
        let capabilities = tls_capabilities();
        let acceptor = config.tls.as_ref().map(server).transpose()?;
        let connector = config
            .upstream_tls
            .as_ref()
            .map(|tls| -> Result<_, Error> {
                let policy = crate::tls_policy::resolve(
                    tls.policy,
                    tls.key_exchange,
                    tls.signature_authentication,
                )?;
                let builder = rustls::ClientConfig::builder_with_provider(provider(policy)?)
                    .with_protocol_versions(versions(policy))?
                    .with_root_certificates(roots(&tls.ca)?);
                let mut client = match (&tls.cert, &tls.key) {
                    (Some(cert), Some(key)) => {
                        let cert_chain = certs(cert)?;
                        let private_key = PrivateKeyDer::from_pem_file(key)?;
                        if policy.signature_authentication
                            != SignatureAuthentication::ClassicalPreferred
                        {
                            let signing_key =
                                rustls::crypto::aws_lc_rs::sign::any_supported_type(&private_key)?;
                            require_signer(signing_key.as_ref(), policy.signature_authentication)?;
                        }
                        builder.with_client_auth_cert(cert_chain, private_key)?
                    }
                    (None, None) => builder.with_no_client_auth(),
                    _ => return Err("upstream TLS cert/key mismatch".into()),
                };
                client.resumption = rustls::client::Resumption::disabled();
                Ok(TlsConnector::from(Arc::new(client)))
            })
            .transpose()?;
        for backend in &config.backends {
            if let Some(name) = &backend.server_name {
                ServerName::try_from(name.clone())?;
            }
        }
        let management = config
            .management
            .as_ref()
            .map(|m| -> Result<_, Error> {
                let acceptor = server(&m.tls)?;
                let mut clients = Vec::new();
                for client in &m.clients {
                    let chain = certs(&client.cert)?;
                    if chain.len() != 1 {
                        return Err(
                            "management allowlist files must contain exactly one leaf certificate"
                                .into(),
                        );
                    }
                    let cert = chain.into_iter().next().unwrap();
                    if clients.iter().any(|(c, _, _)| *c == cert) {
                        return Err("duplicate management client certificate".into());
                    }
                    clients.push((cert, client.name.clone(), client.role));
                }
                Ok(ManagementTls { acceptor, clients })
            })
            .transpose()?;
        Ok(Self {
            geoip: Arc::new(crate::geoip::GeoIp::load(config.geoip.as_ref())?),
            acceptor,
            connector,
            management,
            capabilities,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        path::PathBuf,
        process::{Command, Stdio},
    };

    pub(crate) struct Certificates(PathBuf);
    impl Certificates {
        pub(crate) fn new() -> Self {
            Self::generate(false)
        }
        pub(crate) fn new_mldsa() -> Self {
            Self::generate(true)
        }
        fn generate(mldsa: bool) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "balanco-tls-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            let fixture = Self(path);
            if mldsa {
                fixture.openssl(&[
                    "req",
                    "-x509",
                    "-newkey",
                    "ML-DSA-65",
                    "-nodes",
                    "-keyout",
                    "ca.key",
                    "-out",
                    "ca.pem",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=TestCA",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-addext",
                    "keyUsage=critical,keyCertSign,cRLSign",
                ]);
            } else {
                fixture.openssl(&[
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-nodes",
                    "-keyout",
                    "ca.key",
                    "-out",
                    "ca.pem",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=TestCA",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-addext",
                    "keyUsage=critical,keyCertSign,cRLSign",
                ]);
            }
            for (name, usage) in [
                ("server", "serverAuth"),
                ("client", "clientAuth"),
                ("reader", "clientAuth"),
            ] {
                if mldsa {
                    fixture.openssl(&[
                        "req",
                        "-new",
                        "-newkey",
                        "ML-DSA-65",
                        "-nodes",
                        "-keyout",
                        &format!("{name}.key"),
                        "-out",
                        &format!("{name}.csr"),
                        "-subj",
                        &format!("/CN={name}"),
                    ]);
                } else {
                    fixture.openssl(&[
                        "req",
                        "-new",
                        "-newkey",
                        "ec",
                        "-pkeyopt",
                        "ec_paramgen_curve:P-256",
                        "-nodes",
                        "-keyout",
                        &format!("{name}.key"),
                        "-out",
                        &format!("{name}.csr"),
                        "-subj",
                        &format!("/CN={name}"),
                    ]);
                }
                fs::write(fixture.0.join(format!("{name}.ext")),format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\nsubjectAltName=DNS:localhost,DNS:*.devices.test\n")).unwrap();
                fixture.openssl(&[
                    "x509",
                    "-req",
                    "-in",
                    &format!("{name}.csr"),
                    "-CA",
                    "ca.pem",
                    "-CAkey",
                    "ca.key",
                    "-CAcreateserial",
                    "-out",
                    &format!("{name}.pem"),
                    "-days",
                    "1",
                    "-extfile",
                    &format!("{name}.ext"),
                ]);
            }
            fixture
        }
        pub(crate) fn add_classical_client(&self) {
            self.openssl(&[
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                "classical-client.key",
                "-out",
                "classical-client.csr",
                "-subj",
                "/CN=classical-client",
            ]);
            fs::write(
                self.0.join("classical-client.ext"),
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n",
            )
            .unwrap();
            self.openssl(&[
                "x509",
                "-req",
                "-in",
                "classical-client.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-out",
                "classical-client.pem",
                "-days",
                "1",
                "-extfile",
                "classical-client.ext",
            ]);
        }
        fn openssl(&self, args: &[&str]) {
            assert!(
                Command::new("openssl")
                    .args(args)
                    .current_dir(&self.0)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .expect("OpenSSL is required for TLS tests")
                    .success()
            );
        }
        pub(crate) fn file(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().into()
        }
        pub(crate) fn config(&self) -> Config {
            let server = serde_json::json!({"cert":self.file("server.pem"),"key":self.file("server.key"),"client_ca":self.file("ca.pem"),
                "sni_certificates":[{"names":["localhost","*.devices.test"],"cert":self.file("server.pem"),"key":self.file("server.key")}],"reject_unknown_sni":true});
            let config:Config=serde_json::from_value(serde_json::json!({"backends":[{"address":"127.0.0.1:9001","server_name":"localhost"}],
                "tls":server,"upstream_tls":{"ca":self.file("ca.pem"),"cert":self.file("client.pem"),"key":self.file("client.key")},
                "management":{"listen":"127.0.0.1:0","tls":server,"clients":[
                    {"name":"operator","cert":self.file("client.pem"),"role":"admin"},
                    {"name":"observer","cert":self.file("reader.pem"),"role":"read_only"}]}})).unwrap();
            config.validate().unwrap();
            config
        }
    }
    impl Drop for Certificates {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn signature_policies_prefer_or_exclude_the_other_algorithm_family() {
        let preferred =
            signature_algorithms(SignatureAuthentication::MlDsaPreferred).supported_schemes();
        assert!(is_mldsa(preferred[0]));
        assert!(preferred.iter().any(|scheme| !is_mldsa(*scheme)));

        let classical =
            signature_algorithms(SignatureAuthentication::ClassicalRequired).supported_schemes();
        assert!(!classical.iter().any(|scheme| is_mldsa(*scheme)));

        let pq_only =
            signature_algorithms(SignatureAuthentication::MlDsaRequired).supported_schemes();
        assert!(pq_only.iter().all(|scheme| is_mldsa(*scheme)));
    }

    #[test]
    fn mutual_tls_negotiates_all_policies_and_selects_exact_and_wildcard_sni() {
        let fixture = Certificates::new();
        let mut sessions = Vec::new();
        for (policy, expected_group) in [
            (KeyExchange::Classical, rustls::NamedGroup::X25519),
            (
                KeyExchange::HybridPreferred,
                rustls::NamedGroup::X25519MLKEM768,
            ),
            (
                KeyExchange::HybridRequired,
                rustls::NamedGroup::X25519MLKEM768,
            ),
            (
                KeyExchange::PostQuantumRequired,
                rustls::NamedGroup::MLKEM768,
            ),
        ] {
            let mut config = fixture.config();
            config.tls.as_mut().unwrap().key_exchange = Some(policy);
            config.upstream_tls.as_mut().unwrap().key_exchange = Some(policy);
            sessions.push((Tls::load(&config).unwrap(), expected_group));
        }
        let fallback = Tls::load(&fixture.config()).unwrap();
        let mut no_sni = rustls::ClientConfig::builder_with_provider(
            provider(crate::tls_policy::ResolvedTlsPolicy {
                key_exchange: KeyExchange::Classical,
                signature_authentication: SignatureAuthentication::ClassicalPreferred,
            })
            .unwrap(),
        )
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots(&fixture.file("ca.pem")).unwrap())
        .with_client_auth_cert(
            certs(&fixture.file("client.pem")).unwrap(),
            PrivateKeyDer::from_pem_file(fixture.file("client.key")).unwrap(),
        )
        .unwrap();
        no_sni.enable_sni = false;
        let no_sni = TlsConnector::from(Arc::new(no_sni));
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                for (tls, expected_group) in sessions {
                    assert_eq!(tls.management.as_ref().unwrap().clients.len(), 2);
                    for name in ["localhost", "sensor.devices.test"] {
                        let (server, client) = tokio::io::duplex(65536);
                        let (server, client) =
                            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                                tokio::join!(
                                    tls.acceptor.as_ref().unwrap().accept(server),
                                    tls.connector
                                        .as_ref()
                                        .unwrap()
                                        .connect(ServerName::try_from(name).unwrap(), client)
                                )
                            })
                            .await
                            .unwrap();
                        let server = server.unwrap();
                        let client = client.unwrap();
                        assert_eq!(server.get_ref().1.peer_certificates().unwrap().len(), 1);
                        assert_eq!(
                            client.get_ref().1.protocol_version(),
                            Some(rustls::ProtocolVersion::TLSv1_3)
                        );
                        assert_eq!(
                            client
                                .get_ref()
                                .1
                                .negotiated_key_exchange_group()
                                .unwrap()
                                .name(),
                            expected_group
                        );
                    }
                }
                let (server, client) = tokio::io::duplex(65536);
                let (server, client) = tokio::join!(
                    fallback.acceptor.as_ref().unwrap().accept(server),
                    no_sni.connect(ServerName::try_from("localhost").unwrap(), client)
                );
                assert!(server.unwrap().get_ref().1.server_name().is_none());
                assert_eq!(
                    client.unwrap().get_ref().1.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_2)
                );
                let (server, client) = tokio::io::duplex(65536);
                let (server, client) =
                    tokio::time::timeout(std::time::Duration::from_secs(5), async {
                        tokio::join!(
                            fallback.acceptor.as_ref().unwrap().accept(server),
                            fallback
                                .connector
                                .as_ref()
                                .unwrap()
                                .connect(ServerName::try_from("unknown.test").unwrap(), client)
                        )
                    })
                    .await
                    .unwrap();
                assert!(server.is_err());
                assert!(client.is_err());
            });
    }

    #[test]
    fn ml_dsa_required_authenticates_both_tls_peers_and_rejects_classical_identity() {
        let algorithms = Command::new("openssl")
            .args(["list", "-public-key-algorithms"])
            .output()
            .expect("OpenSSL is required for TLS tests");
        if !String::from_utf8_lossy(&algorithms.stdout).contains("ML-DSA-65") {
            eprintln!("skipping ML-DSA TLS test: OpenSSL does not provide ML-DSA");
            return;
        }
        let fixture = Certificates::new_mldsa();
        fixture.add_classical_client();
        let mut config = fixture.config();
        config.tls.as_mut().unwrap().signature_authentication =
            Some(SignatureAuthentication::MlDsaRequired);
        config
            .upstream_tls
            .as_mut()
            .unwrap()
            .signature_authentication = Some(SignatureAuthentication::MlDsaRequired);
        config
            .management
            .as_mut()
            .unwrap()
            .tls
            .signature_authentication = Some(SignatureAuthentication::MlDsaRequired);
        let tls = Tls::load(&config).unwrap();

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (server, client) = tokio::io::duplex(65536);
                let (server, client) =
                    tokio::time::timeout(std::time::Duration::from_secs(5), async {
                        tokio::join!(
                            tls.acceptor.as_ref().unwrap().accept(server),
                            tls.connector
                                .as_ref()
                                .unwrap()
                                .connect(ServerName::try_from("localhost").unwrap(), client)
                        )
                    })
                    .await
                    .unwrap();
                let server = server.unwrap();
                let client = client.unwrap();
                assert_eq!(server.get_ref().1.peer_certificates().unwrap().len(), 1);
                assert_eq!(
                    client.get_ref().1.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3)
                );
                assert_eq!(
                    client
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .unwrap()
                        .name(),
                    rustls::NamedGroup::X25519MLKEM768
                );

                let mut required_config = fixture.config();
                required_config.tls.as_mut().unwrap().policy =
                    Some(crate::tls_policy::TlsPolicy::PostQuantumRequired);
                required_config.upstream_tls.as_mut().unwrap().policy =
                    Some(crate::tls_policy::TlsPolicy::PostQuantumRequired);
                required_config.management.as_mut().unwrap().tls.policy =
                    Some(crate::tls_policy::TlsPolicy::PostQuantumRequired);
                let required_tls = Tls::load(&required_config).unwrap();
                let (server, client) = tokio::io::duplex(65536);
                let (server, client) =
                    tokio::time::timeout(std::time::Duration::from_secs(5), async {
                        tokio::join!(
                            required_tls.acceptor.as_ref().unwrap().accept(server),
                            required_tls
                                .connector
                                .as_ref()
                                .unwrap()
                                .connect(ServerName::try_from("localhost").unwrap(), client)
                        )
                    })
                    .await
                    .unwrap();
                let _server = server.unwrap();
                let client = client.unwrap();
                assert_eq!(
                    client
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .unwrap()
                        .name(),
                    rustls::NamedGroup::MLKEM768
                );

                let classical_client = rustls::ClientConfig::builder_with_provider(
                    provider(crate::tls_policy::ResolvedTlsPolicy {
                        key_exchange: KeyExchange::Classical,
                        signature_authentication: SignatureAuthentication::ClassicalPreferred,
                    })
                    .unwrap(),
                )
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots(&fixture.file("ca.pem")).unwrap())
                .with_client_auth_cert(
                    certs(&fixture.file("classical-client.pem")).unwrap(),
                    PrivateKeyDer::from_pem_file(fixture.file("classical-client.key")).unwrap(),
                )
                .unwrap();
                let classical_client = TlsConnector::from(Arc::new(classical_client));
                let (server, _) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    let (server, client) = tokio::io::duplex(65536);
                    tokio::join!(
                        tls.acceptor.as_ref().unwrap().accept(server),
                        classical_client
                            .connect(ServerName::try_from("localhost").unwrap(), client)
                    )
                })
                .await
                .unwrap();
                assert!(server.is_err());
            });

        let classical = Certificates::new();
        let mut classical_config = classical.config();
        classical_config.tls.as_mut().unwrap().policy =
            Some(crate::tls_policy::TlsPolicy::PostQuantumRequired);
        assert!(Tls::load(&classical_config).is_err());
    }

    #[test]
    fn invalid_keys_trust_and_management_pins_fail_before_publication() {
        let fixture = Certificates::new();
        let baseline = fixture.config();
        let mut bad = baseline.clone();
        bad.tls.as_mut().unwrap().key = fixture.file("client.key");
        assert!(Tls::load(&bad).is_err());
        let mut bad = baseline.clone();
        bad.upstream_tls.as_mut().unwrap().key = None;
        assert!(Tls::load(&bad).is_err());
        let mut bad = baseline.clone();
        bad.backends[0].server_name = Some("invalid name!".into());
        assert!(Tls::load(&bad).is_err());
        let mut bad = baseline.clone();
        bad.management.as_mut().unwrap().clients[1].cert = fixture.file("client.pem");
        assert!(Tls::load(&bad).is_err());
        let bundle = [
            fs::read(fixture.file("client.pem")).unwrap(),
            fs::read(fixture.file("ca.pem")).unwrap(),
        ]
        .concat();
        fs::write(fixture.file("bundle.pem"), bundle).unwrap();
        let mut bad = baseline.clone();
        bad.management.as_mut().unwrap().clients[0].cert = fixture.file("bundle.pem");
        assert!(Tls::load(&bad).is_err());
        fs::write(fixture.file("empty.pem"), b"").unwrap();
        let mut bad = baseline;
        bad.upstream_tls.as_mut().unwrap().ca = fixture.file("empty.pem");
        assert!(Tls::load(&bad).is_err());
        assert!(roots(&fixture.file("missing.pem")).is_err());
    }

    #[test]
    fn proxy_relays_tcp_two_leg_mtls_and_transformed_http() {
        use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
        async fn origin<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, http: bool) {
            if http {
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    assert!(headers.len() < 16384);
                    headers.push(stream.read_u8().await.unwrap());
                }
                assert!(
                    String::from_utf8(headers)
                        .unwrap()
                        .to_ascii_lowercase()
                        .contains("x-gateway: balanco:localhost\r\n")
                );
            }
            let mut bytes = [0; 4];
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ping");
            let reply: &[u8] = if http {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nServer: origin\r\nConnection: close\r\n\r\npong"
            } else {
                b"pong"
            };
            stream.write_all(reply).await.unwrap();
            stream.shutdown().await.unwrap();
        }
        async fn client<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, http: bool) {
            let payload: &[u8] = if http {
                b"POST /devices HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\nping"
            } else {
                b"ping"
            };
            stream.write_all(payload).await.unwrap();
            if http {
                let mut reply = String::new();
                stream.read_to_string(&mut reply).await.unwrap();
                assert!(reply.starts_with("HTTP/1.1 200 OK"));
                assert!(reply.ends_with("pong"));
                assert!(reply.to_ascii_lowercase().contains("x-proxy: balanco\r\n"));
                assert!(!reply.to_ascii_lowercase().contains("\r\nserver:"));
            } else {
                let mut reply = [0; 4];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"pong");
            }
            stream.shutdown().await.unwrap();
        }
        let fixture = Certificates::new();
        let mut cases = Vec::new();
        for (encrypted, http) in [(false, false), (true, false), (true, true)] {
            let mut config = fixture.config();
            config.management = None;
            if !encrypted {
                config.tls = None;
                config.upstream_tls = None;
                config.backends[0].server_name = None;
            }
            if http {
                config.http1=Some(Arc::new(serde_json::from_value(serde_json::json!({"rules":[
                    {"phase":"request","action":{"op":"set","name":"x-gateway","value":"balanco:${sni}"}},
                    {"phase":"response","action":{"op":"remove","name":"server"}},
                    {"phase":"response","action":{"op":"set","name":"x-proxy","value":"balanco"}}]})).unwrap()));
            }
            let tls = Tls::load(&config).unwrap();
            cases.push((config, tls, encrypted, http));
        }
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            for (mut config,tls,encrypted,http) in cases {
                let backend=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                config.backends[0].address=backend.local_addr().unwrap();
                let frontend=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address=frontend.local_addr().unwrap();
                let acceptor=tls.acceptor.clone(); let connector=tls.connector.clone();
                let proxy=crate::Proxy{ingress:None,pool:Arc::new(crate::scheduler::Pool::from_config(&config)),
                    http:Arc::new(crate::http1::State::new(config.http1.clone(),vec![])),stats:Default::default()};
                let workload=async {
                    let (stream,_)=backend.accept().await.unwrap();
                    if encrypted {origin(acceptor.unwrap().accept(stream).await.unwrap(),http).await;}
                    else {origin(stream,http).await;}
                };
                let forwarding=async {
                    let (stream,_)=frontend.accept().await.unwrap();
                    proxy.handle(&config,stream,None,Arc::new(tls)).await.unwrap();
                };
                let exchange=async {
                    let stream=tokio::net::TcpStream::connect(address).await.unwrap();
                    if encrypted {client(connector.unwrap().connect(ServerName::try_from("localhost").unwrap(),stream).await.unwrap(),http).await;}
                    else {client(stream,http).await;}
                };
                tokio::time::timeout(std::time::Duration::from_secs(5),async {tokio::join!(workload,forwarding,exchange)}).await.unwrap();
                assert_eq!(proxy.pool.command(0,&["show"],None).unwrap().data["channels"][0]["active"],0);
            }
        });
    }
}
