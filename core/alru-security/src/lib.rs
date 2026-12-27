//! Secure sessions for ALRU: TLS 1.3 with mutual authentication (`rustls`).
//!
//! No cryptography is implemented here. Every node has a private CA; only
//! certificates signed by it are accepted, in both directions.
//! Encryption, integrity, replay protection and key updates come from TLS.

use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};

/// ALPN identifier; peers speaking anything else are rejected.
pub const ALPN: &[u8] = b"alwp/1";

/// Error while creating keys or TLS configuration.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// Certificate and private key of one peer, DER encoded.
pub struct Identity {
    /// Public certificate.
    pub cert: CertificateDer<'static>,
    key: Vec<u8>,
}

impl Identity {
    fn key(&self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.key.clone()).into()
    }
}

/// Private certificate authority of one deployment.
pub struct Authority {
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl Authority {
    /// Generate a new authority.
    pub fn generate() -> Result<Self, Error> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        Ok(Self { cert, key })
    }

    /// Public certificate that peers trust.
    pub fn certificate(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    /// Issue a certificate for a node; `name` is what clients verify.
    pub fn issue_server(&self, name: &str) -> Result<Identity, Error> {
        self.issue(name, ExtendedKeyUsagePurpose::ServerAuth)
    }

    /// Issue a client certificate.
    pub fn issue_client(&self, name: &str) -> Result<Identity, Error> {
        self.issue(name, ExtendedKeyUsagePurpose::ClientAuth)
    }

    fn issue(&self, name: &str, usage: ExtendedKeyUsagePurpose) -> Result<Identity, Error> {
        let mut params = CertificateParams::new(vec![name.to_owned()])?;
        params.extended_key_usages = vec![usage];
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.cert, &self.key)?;
        Ok(Identity {
            cert: cert.der().clone(),
            key: key.serialize_der(),
        })
    }
}

fn roots(ca: CertificateDer<'static>) -> Result<Arc<RootCertStore>, Error> {
    let mut store = RootCertStore::empty();
    store.add(ca)?;
    Ok(Arc::new(store))
}

/// TLS configuration for a node that requires client certificates.
pub fn server_config(
    ca: CertificateDer<'static>,
    id: &Identity,
) -> Result<Arc<ServerConfig>, Error> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(roots(ca)?, provider.clone()).build()?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![id.cert.clone()], id.key())?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(config))
}

/// TLS configuration for a client.
pub fn client_config(
    ca: CertificateDer<'static>,
    id: &Identity,
) -> Result<Arc<ClientConfig>, Error> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots(ca)?)
        .with_client_auth_cert(vec![id.cert.clone()], id.key())?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(config))
}
