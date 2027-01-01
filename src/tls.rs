//! TLS for curl, which asks for it through php/curl/tls.wit. The keys, and the decision whether
//! a certificate is good, stay out here.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use pkcs8::EncryptedPrivateKeyInfoRef;
use pkcs8::der::{self, Decode};
use pkcs8::pkcs5::pbes2::Kdf;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, WebPkiServerVerifier, verify_server_name};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime,
};
use rustls::server::ParsedCertificate;
use rustls::{
    AlertDescription, CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error,
    NamedGroup, RootCertStore, SignatureScheme, SupportedProtocolVersion, version,
};
use sha2::{Digest, Sha256};

use crate::policy::HostPattern;

mod bindings {
    wasmtime::component::bindgen!({ path: "php/curl/tls.wit", world: "tls" });
}
pub use bindings::phox::tls::client as api;
use api::{Failure, Options, Problem, Version};

/// Makes the client's side of TLS connections, for all requests together.
pub struct Clients {
    /// Hosts that may have a bad certificate, if PHP does not mind either.
    unchecked: Vec<HostPattern>,
    authorities: OnceLock<Result<Arc<RootCertStore>, String>>,
    /// Apps use the same few options again and again. A configuration also has the sessions
    /// that a later connection can resume.
    configs: Mutex<HashMap<[u8; 32], Arc<ClientConfig>>>,
}

fn failure(problem: Problem, message: impl Into<String>) -> Failure {
    Failure { problem, message: message.into() }
}

impl Clients {
    /// Enough for any app. A script that makes up options only costs the others some time.
    const MAX_CONFIGS: usize = 64;

    pub fn new(unchecked: &[HostPattern]) -> Self {
        Self { unchecked: unchecked.to_vec(), authorities: OnceLock::new(), configs: Mutex::default() }
    }

    /// `name` is as `policy::normalize` returns it.
    pub fn connect(&self, name: &str, options: &Options) -> Result<ClientConnection, Failure> {
        let server = ServerName::try_from(name.to_owned())
            .map_err(|_| failure(Problem::Other, format!("{name:?} is not a host name")))?;
        let skip = self.unchecked.iter().any(|h| h.matches(name));
        let config = self.config(options, skip)?;
        let mut conn = ClientConnection::new(config, server)
            .map_err(|e| failure(Problem::Other, format!("cannot start TLS: {e}")))?;
        conn.set_buffer_limit(None); // net.rs has a limit of its own
        Ok(conn)
    }

    fn config(&self, options: &Options, skip: bool) -> Result<Arc<ClientConfig>, Failure> {
        let key = key(options, skip);
        if let Some(config) = self.configs.lock().unwrap().get(&key) {
            return Ok(config.clone());
        }
        let config = Arc::new(self.build(options, skip)?);
        let mut configs = self.configs.lock().unwrap();
        if configs.len() >= Self::MAX_CONFIGS {
            configs.clear();
        }
        configs.insert(key, config.clone());
        Ok(config)
    }

    fn build(&self, options: &Options, skip: bool) -> Result<ClientConfig, Failure> {
        let provider = Arc::new(provider(options)?);
        let versions: &[&SupportedProtocolVersion] = match (options.oldest, options.newest) {
            (Version::Tls12, Version::Tls13) => &[&version::TLS12, &version::TLS13],
            (Version::Tls12, Version::Tls12) => &[&version::TLS12],
            (Version::Tls13, Version::Tls13) => &[&version::TLS13],
            (Version::Tls13, Version::Tls12) => {
                return Err(failure(Problem::Other, "the oldest TLS version is newer than the newest"));
            }
        };
        let roots = match &options.authorities {
            Some(pem) => {
                let mut roots = RootCertStore::empty();
                let given = CertificateDer::pem_slice_iter(pem).filter_map(Result::ok);
                if roots.add_parsable_certificates(given).0 == 0 {
                    return Err(failure(Problem::Authorities, "there are no certificates in the file with the authorities"));
                }
                Arc::new(roots)
            }
            None => self.authorities()?,
        };
        let revoked = match &options.revoked {
            Some(pem) => CertificateRevocationListDer::pem_slice_iter(pem)
                .collect::<Result<Vec<_>, _>>()
                .ok()
                .filter(|lists| !lists.is_empty())
                .ok_or_else(|| failure(Problem::Revoked, "there is no list in the file with revoked certificates"))?,
            None => vec![],
        };
        let verifier = Verifier {
            inner: WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
                .with_crls(revoked)
                .build()
                .map_err(|e| failure(Problem::Revoked, format!("cannot use the revoked certificates: {e}")))?,
            roots,
            skip_all: skip && !options.check_certificate,
            skip_name: skip && !options.check_name,
        };
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|e| failure(Problem::Curves, e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier));
        let mut config = match &options.identity {
            Some(identity) => {
                let bad = |e: String| failure(Problem::Identity, format!("cannot use the client certificate: {e}"));
                let chain = CertificateDer::pem_slice_iter(&identity.certificate)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| bad(e.to_string()))?;
                let key = private_key(&identity.key, identity.password.as_deref()).map_err(bad)?;
                builder.with_client_auth_cert(chain, key).map_err(|e| bad(e.to_string()))?
            }
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = options.alpn.clone();
        if !options.resume {
            config.resumption = Resumption::disabled();
        }
        Ok(config)
    }

    /// Those of the operating system, or of the file in SSL_CERT_FILE.
    fn authorities(&self) -> Result<Arc<RootCertStore>, Failure> {
        let load = || {
            let found = rustls_native_certs::load_native_certs();
            let mut roots = RootCertStore::empty();
            if roots.add_parsable_certificates(found.certs).0 == 0 {
                return Err(format!("phox found no certificate authorities on this system {:?}", found.errors));
            }
            Ok(Arc::new(roots))
        };
        self.authorities.get_or_init(load).clone().map_err(|e| failure(Problem::Authorities, e))
    }

    /// What to tell PHP if it went wrong. `name` and `options` are those of `connect`.
    pub fn explain(&self, error: &Error, name: &str, wanted_checks: bool) -> Failure {
        let Error::InvalidCertificate(bad) = error else {
            return failure(Problem::Other, match error {
                Error::AlertReceived(AlertDescription::HandshakeFailure | AlertDescription::ProtocolVersion)
                | Error::PeerIncompatible(_) => {
                    format!("{name} and phox have no version of TLS or cipher in common ({error})")
                }
                _ => format!("TLS with {name} failed: {error}"),
            });
        };
        use CertificateError::*;
        let what = match bad {
            Expired | ExpiredContext { .. } => "has expired".into(),
            NotValidYet | NotValidYetContext { .. } => "is not valid yet".into(),
            Revoked => "was revoked".into(),
            UnknownRevocationStatus => "is not in the list of revoked certificates, nor does the list say it is good".into(),
            // The second if there is an authority of the same name, but with another key.
            UnknownIssuer | BadSignature => "is not signed by an authority that is trusted".into(),
            NotValidForName => "is for another name".into(),
            NotValidForNameContext { presented, .. } if presented.is_empty() => "does not say which name it is for".into(),
            NotValidForNameContext { presented, .. } => {
                // They come as DnsName("a.example").
                let names = presented.iter().map(|n| n.split('"').nth(1).unwrap_or(n));
                let more = if presented.len() > 5 { ", ..." } else { "" };
                format!("is for {}{more}", names.take(5).collect::<Vec<_>>().join(", "))
            }
            other if format!("{other:?}").contains("CaUsedAsEndEntity") => "is that of an authority, and not trusted itself".into(),
            other => format!("cannot be used: {other}"),
        };
        let mut message = format!("the certificate of {name} {what}");
        if !wanted_checks {
            message += &format!(
                ". phox checks it even if PHP asks not to. Allow this with --allow-insecure-tls {name}"
            );
        }
        failure(Problem::Certificate, message)
    }
}

/// Everything in the options but the name.
fn key(o: &Options, skip: bool) -> [u8; 32] {
    let mut hash = Sha256::new();
    let mut add = |bytes: Option<&[u8]>| {
        hash.update(bytes.map_or(u64::MAX, |b| b.len() as u64).to_le_bytes());
        hash.update(bytes.unwrap_or_default());
    };
    add(Some(&[
        o.oldest as u8, o.newest as u8, o.check_certificate.into(), o.check_name.into(), o.resume.into(), skip.into(),
    ]));
    add(Some(&o.ciphers.iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<_>>()));
    add(o.curves.as_deref());
    add(o.authorities.as_deref());
    add(o.revoked.as_deref());
    add(o.identity.as_ref().map(|i| &i.certificate[..]));
    add(o.identity.as_ref().map(|i| &i.key[..]));
    add(o.identity.as_ref().and_then(|i| i.password.as_deref()));
    o.alpn.iter().for_each(|p| add(Some(p)));
    hash.finalize().into()
}

fn provider(options: &Options) -> Result<CryptoProvider, Failure> {
    let mut provider = aws_lc_rs::default_provider();
    let wanted = |id: u16| options.ciphers.contains(&id);
    for tls13 in [false, true] {
        // A list for one version says nothing about the other.
        if provider.cipher_suites.iter().any(|s| s.tls13().is_some() == tls13 && wanted(s.suite().into())) {
            provider.cipher_suites.retain(|s| s.tls13().is_some() != tls13 || wanted(s.suite().into()));
        }
    }
    if let Some(curves) = &options.curves {
        let wanted: Vec<NamedGroup> =
            String::from_utf8_lossy(curves).split([':', ',']).filter_map(|c| curve(c.trim())).collect();
        provider.kx_groups.retain(|g| wanted.contains(&g.name()));
        provider.kx_groups.sort_by_key(|g| wanted.iter().position(|w| *w == g.name()));
        if provider.kx_groups.is_empty() {
            return Err(failure(Problem::Curves, "phox has none of these curves"));
        }
    }
    Ok(provider)
}

/// About a third of a second. OpenSSL uses 2048.
const MAX_ITERATIONS: u32 = 1_000_000;

/// By the names that OpenSSL uses.
fn curve(name: &str) -> Option<NamedGroup> {
    Some(match name.to_ascii_lowercase().as_str() {
        "x25519" => NamedGroup::X25519,
        "p-256" | "prime256v1" | "secp256r1" => NamedGroup::secp256r1,
        "p-384" | "secp384r1" => NamedGroup::secp384r1,
        "p-521" | "secp521r1" => NamedGroup::secp521r1,
        "x25519mlkem768" => NamedGroup::X25519MLKEM768,
        "secp256r1mlkem768" => NamedGroup::secp256r1MLKEM768,
        "mlkem768" => NamedGroup::MLKEM768,
        _ => return None,
    })
}

fn private_key(pem: &[u8], password: Option<&[u8]>) -> Result<PrivateKeyDer<'static>, String> {
    let error = match PrivateKeyDer::from_pem_slice(pem) {
        Ok(key) => return Ok(key),
        Err(e) => e,
    };
    let Ok((_, der)) = der::pem::decode_vec(encrypted_part(pem)) else {
        return Err(format!("no private key ({error})"));
    };
    let password = password.ok_or("the private key needs a password")?;
    let info = EncryptedPrivateKeyInfoRef::from_der(&der).map_err(|e| e.to_string())?;
    // The file says how much work it is to open it, and PHP made the file.
    match info.encryption_algorithm.pbes2().map(|p| &p.kdf) {
        Some(Kdf::Pbkdf2(p)) if p.iteration_count <= MAX_ITERATIONS => {}
        _ => return Err("phox cannot open a private key that is encrypted like this".into()),
    }
    let plain = info.decrypt(password).map_err(|_| "wrong password for the private key")?;
    Ok(PrivateKeyDer::Pkcs8(plain.as_bytes().to_vec().into()))
}

/// The file may have the certificate as well, and any text around it.
fn encrypted_part(pem: &[u8]) -> &[u8] {
    const BEGIN: &[u8] = b"-----BEGIN ENCRYPTED PRIVATE KEY-----";
    const END: &[u8] = b"-----END ENCRYPTED PRIVATE KEY-----";
    let find = |what: &[u8]| pem.windows(what.len()).position(|w| w == what);
    match (find(BEGIN), find(END)) {
        (Some(from), Some(to)) if from < to => &pem[from..to + END.len()],
        _ => &[],
    }
}

/// rustls's own checks, minus what the operator and PHP both do without.
#[derive(Debug)]
struct Verifier {
    inner: Arc<WebPkiServerVerifier>,
    roots: Arc<RootCertStore>,
    skip_all: bool,
    skip_name: bool,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if self.skip_all {
            return Ok(ServerCertVerified::assertion());
        }
        let right_name = || {
            if self.skip_name { Ok(()) } else { verify_server_name(&ParsedCertificate::try_from(cert)?, name) }
        };
        let trusted_itself = || {
            let mut own = RootCertStore::empty();
            own.add(cert.clone().into_owned()).is_ok() && self.roots.roots.contains(&own.roots[0])
        };
        match self.inner.verify_server_cert(cert, intermediates, name, ocsp, now) {
            // A server that made its own certificate, and it is among those we trust. rustls
            // objects that it is an authority's. It has already looked at the dates by then.
            Err(Error::InvalidCertificate(CertificateError::Other(e)))
                if format!("{e:?}").contains("CaUsedAsEndEntity") && trusted_itself() =>
            {
                right_name()?;
            }
            // The name is the last thing that rustls looks at.
            Err(Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) if self.skip_name => {}
            other => return other,
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
