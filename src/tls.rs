use std::sync::Arc;

use anyhow::{Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, PrivateKeyDer};

use crate::ALPN;

pub struct SelfSigned {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl SelfSigned {
    pub fn leaf(&self) -> CertificateDer<'static> {
        self.chain[0].clone()
    }
}

pub fn self_signed(names: &[&str]) -> Result<SelfSigned> {
    let names: Vec<String> = names.iter().map(|s| (*s).to_owned()).collect();
    let issued = rcgen::generate_simple_self_signed(names).context("generating test certificate")?;
    let key = PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der());
    Ok(SelfSigned {
        chain: vec![issued.cert.der().clone()],
        key: PrivateKeyDer::Pkcs8(key),
    })
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn server_crypto(certs: &SelfSigned) -> Result<Arc<QuicServerConfig>> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs.chain.clone(), certs.key.clone_key())?;
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(QuicServerConfig::try_from(cfg)?))
}

pub fn client_crypto(roots: &[CertificateDer<'static>]) -> Result<Arc<QuicClientConfig>> {
    let mut store = rustls::RootCertStore::empty();
    for cert in roots {
        store.add(cert.clone()).context("adding trust anchor")?;
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(store)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(QuicClientConfig::try_from(cfg)?))
}
