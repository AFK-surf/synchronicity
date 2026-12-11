//! Process-wide rustls provider selection, and the trust anchors every TLS
//! client here verifies against.
//!
//! # Trust anchors
//!
//! Server certificates are checked against the *host's* trust store, never a
//! copy of Mozilla's roots compiled into the binary. A compiled-in bundle
//! ages with the release: a root the machine has since distrusted stays
//! trusted until the operator upgrades, and — the case that actually bites —
//! an enterprise or private CA the operator installed system-wide is not
//! trusted at all, so a node behind a TLS-inspecting proxy or talking to a
//! self-hosted relay cannot connect without rebuilding. Deferring to the host
//! means `update-ca-certificates`, Keychain, and the Windows certificate store
//! are what decide, which is what an operator already expects to be in charge.
//!
//! [`rustls_platform_verifier`] is the one implementation: the platform APIs
//! on macOS and Windows, and `/etc/ssl` (honouring `SSL_CERT_FILE` and
//! `SSL_CERT_DIR`) elsewhere. Three clients reach it three ways, all landing
//! on the same verifier:
//!
//! - reqwest — DoH, the monitor's tiles, the S3 gateway — uses it by default
//!   as of 0.13, so nothing is configured at those call sites.
//! - iroh's relay, net-report and pkarr clients take [`iroh_ca_tls_config`],
//!   set in [`endpoint`](crate::endpoint).
//! - The cloud-attach WebSocket takes a [`rustls::ClientConfig`] from
//!   [`client_config`] below.
//!
//! Both [`iroh_ca_tls_config`] and [`client_config`] wrap the platform
//! verifier in [`FqdnPlatformVerifier`], which strips a single trailing root
//! dot from DNS server names before delegating. iroh's default relay URLs carry
//! a trailing dot (`*.relay.n0.iroh.link.`) so DNS treats them as FQDNs, and
//! peers advertise them in that form; `rustls-webpki` strips the root dot when
//! matching X.509 `dNSName` SANs, whereas Windows CryptoAPI compares
//! `pwszServerName` literally and rejects every default relay with
//! `NotValidForName`.
//!
//! # Provider
//!
//! The workspace standardizes on [`aws_lc_rs`]: iroh is built with
//! `tls-aws-lc-rs` and hickory with `dnssec-aws-lc-rs`. reqwest therefore
//! takes `rustls-no-provider` rather than its `rustls` feature — the
//! provider is named in one place, and a second one arriving through a
//! dependency's features would leave rustls unable to guess a process
//! default, panicking on the first TLS handshake.
//!
//! With no provider installed, reqwest panics as soon as a `Client` is
//! *built*, so the provider cannot wait for rustls's fallback (pick the one
//! provider the crate features name, at the first handshake). Every binary
//! installs it as the first thing its `main` does, via
//! [`install_crypto_provider`]. Test binaries have no `main` of ours to
//! install from, so `sim` builds — the feature every test-carrying crate
//! dev-depends on — install it before `main` instead, with [`ctor`].

use std::sync::{Arc, OnceLock};

use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{aws_lc_rs, CryptoProvider},
    pki_types::{CertificateDer, DnsName, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, DistinguishedName, SignatureScheme,
};

use crate::error::NetError;

/// Wraps a [`ServerCertVerifier`] so a DNS name with a single trailing root dot
/// (for example `use1-1.relay.n0.iroh.link.`) is normalized before delegating
/// to the host verifier.
#[derive(Debug)]
struct FqdnPlatformVerifier {
    inner: Arc<dyn ServerCertVerifier>,
}

fn strip_trailing_dot(server_name: &ServerName<'_>) -> Option<ServerName<'static>> {
    let ServerName::DnsName(dns) = server_name else {
        return None;
    };
    let stripped = dns.as_ref().strip_suffix('.')?;
    DnsName::try_from(stripped.to_owned())
        .ok()
        .map(ServerName::DnsName)
}

impl ServerCertVerifier for FqdnPlatformVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let normalized = strip_trailing_dot(server_name);
        let server_name = normalized.as_ref().unwrap_or(server_name);
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
}

/// Builds a host-trust-store [`ServerCertVerifier`] with FQDN trailing-dot
/// normalization.
pub(crate) fn platform_verifier(
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, rustls::Error> {
    let inner = rustls_platform_verifier::Verifier::new(provider)?;
    Ok(Arc::new(FqdnPlatformVerifier {
        inner: Arc::new(inner),
    }))
}

/// Host-trust-store TLS config for iroh's external HTTPS/WebSocket clients
/// (relays, net-report probes, captive-portal checks, pkarr).
pub(crate) fn iroh_ca_tls_config() -> iroh::tls::CaTlsConfig {
    iroh::tls::CaTlsConfig::custom_server_cert_verifier(Arc::new(|provider| {
        platform_verifier(provider).map_err(std::io::Error::other)
    }))
}

/// A rustls client config that verifies against the host's trust store.
///
/// For the TLS clients that do not build their own — today the cloud-attach
/// WebSocket, which otherwise gets tungstenite's compiled-in roots.
///
/// Built once and shared. Reading the host store is not free (a keychain
/// query, or every file under `/etc/ssl/certs`), and attach dials in a
/// reconnect loop: paying that per attempt would put a syscall storm behind
/// every flap. The store is therefore read at the first TLS connection of the
/// process and not again, so a root added or revoked afterwards takes a
/// restart to see — the same bargain reqwest makes by holding a `Client`.
pub fn client_config() -> Result<Arc<ClientConfig>, NetError> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let provider = Arc::new(aws_lc_rs::default_provider());
            let verifier = platform_verifier(provider.clone()).map_err(|e| e.to_string())?;
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())
                .map(|builder| {
                    Arc::new(
                        builder
                            .dangerous()
                            .with_custom_certificate_verifier(verifier)
                            .with_no_client_auth(),
                    )
                })
        })
        .clone()
        .map_err(NetError::Tls)
}

/// Install `aws-lc-rs` as the process-wide rustls [`CryptoProvider`].
///
/// [`CryptoProvider`]: rustls::crypto::CryptoProvider
///
/// Idempotent and race-safe: a second call loses the race to install and the
/// error is dropped, because the outcome is the same provider either way.
pub fn install_crypto_provider() {
    let _ = aws_lc_rs::default_provider().install_default();
}

/// The test-binary stand-in for the `main` every shipped binary opens with.
#[cfg(feature = "sim")]
#[ctor::ctor]
fn pre_main_install() {
    install_crypto_provider();
}

#[cfg(test)]
mod tests {
    use std::{net::IpAddr, sync::Mutex};

    use super::*;

    #[derive(Debug, Default)]
    struct RecordingVerifier {
        seen: Mutex<Vec<ServerName<'static>>>,
    }

    impl ServerCertVerifier for RecordingVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            self.seen.lock().unwrap().push(server_name.to_owned());
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            Vec::new()
        }
    }

    /// The config builds, and the store behind it is read once: the second
    /// caller gets the first caller's `Arc`, not a second walk of `/etc/ssl`.
    #[test]
    fn client_config_is_built_once() {
        let first = client_config().expect("host trust store");
        let second = client_config().expect("host trust store");
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn fqdn_verifier_strips_single_trailing_dot() {
        let recorded = Arc::new(RecordingVerifier::default());
        let verifier = FqdnPlatformVerifier {
            inner: recorded.clone(),
        };
        let cert = CertificateDer::from(vec![0u8]);
        let now = UnixTime::now();

        let dotted = ServerName::try_from("usw1-1.relay.n0.iroh.link.").unwrap();
        verifier
            .verify_server_cert(&cert, &[], &dotted, &[], now)
            .unwrap();

        let plain = ServerName::try_from("use1-1.relay.n0.iroh.link").unwrap();
        verifier
            .verify_server_cert(&cert, &[], &plain, &[], now)
            .unwrap();

        let ip = ServerName::from("127.0.0.1".parse::<IpAddr>().unwrap());
        verifier
            .verify_server_cert(&cert, &[], &ip, &[], now)
            .unwrap();

        let seen = recorded.seen.lock().unwrap();
        assert_eq!(
            *seen,
            vec![
                ServerName::try_from("usw1-1.relay.n0.iroh.link").unwrap(),
                ServerName::try_from("use1-1.relay.n0.iroh.link").unwrap(),
                ip,
            ]
        );
    }

    #[test]
    fn iroh_ca_tls_config_builds_client_config() {
        let provider = Arc::new(aws_lc_rs::default_provider());
        iroh_ca_tls_config()
            .client_config(provider)
            .expect("iroh host trust store config");
    }
}
