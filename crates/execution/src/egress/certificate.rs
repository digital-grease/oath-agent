//! The certificate a machine shows, for a person to say whether it is theirs: one that makes its own,
//! as most routers and boxes for files do, is vouched for by nobody else.
//!
//! Once they did, that machine is known by that certificate and by no other. A browser that is told
//! to go on past a certificate's fault does so for a host, whatever is shown for it next, so it is
//! not the browser that is relied on: it reaches the machine through its gateway alone, and the
//! gateway ends TLS with the machine itself, refusing any other certificate, and speaks to
//! the browser by one of its own.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// How long one is waited for.
const FOR_IT: Duration = Duration::from_secs(10);

/// What takes one certificate, by its digest and nothing else of it; or where none is named, any,
/// nothing being said to whoever shows it.
#[derive(Debug)]
struct Known {
    provider: Arc<rustls::crypto::CryptoProvider>,
    only: Option<String>,
}

impl ServerCertVerifier for Known {
    fn verify_server_cert(
        &self,
        shown: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match &self.only {
            Some(only) if *only != digest(shown) => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let known = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, signed, known)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let known = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, signed, known)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The SHA-256 of the certificate the machine at `to`, called `host`, shows, as a browser writes
/// one: `AB:CD:…`.
///
/// # Errors
///
/// Why there is none.
pub async fn fingerprint(to: SocketAddr, host: &str) -> Result<String, String> {
    let config = client(None)?;
    let name = ServerName::try_from(host.to_owned()).map_err(|error| error.to_string())?;
    let shown = async {
        let stream = tokio::net::TcpStream::connect(to).await?;
        let connected = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await?;
        let shown = connected.get_ref().1.peer_certificates();
        Ok::<_, std::io::Error>(shown.and_then(|all| all.first().cloned()))
    };
    let certificate = tokio::time::timeout(FOR_IT, shown)
        .await
        .map_err(|_| "it did not answer in time".to_owned())?
        .map_err(|error| error.to_string())?
        .ok_or("it showed none")?;
    Ok(digest(&certificate))
}

/// What speaks TLS to a machine that shows the certificate `only` names, or any where none is named.
fn client(only: Option<String>) -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let known = Known {
        provider: Arc::clone(&provider),
        only,
    };
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(known))
        .with_no_client_auth())
}

fn digest(certificate: &CertificateDer<'_>) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, certificate.as_ref());
    let pairs: Vec<String> = digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    pairs.join(":")
}

/// A machine known by one certificate.
#[derive(Clone)]
pub(super) struct Pin {
    /// What speaks to it, and takes no other.
    machine: tokio_rustls::TlsConnector,
    /// What speaks to the browser in its place.
    browser: tokio_rustls::TlsAcceptor,
}

impl std::fmt::Debug for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pin")
    }
}

impl Pin {
    /// The machine called `host`, known by the certificate whose digest is `only`.
    ///
    /// # Errors
    ///
    /// Why it could not be made.
    pub(super) fn of(host: &str, only: &str) -> Result<Self, String> {
        let mut machine = client(Some(only.to_owned()))?;
        machine.alpn_protocols = vec![b"http/1.1".to_vec()];
        // The browser goes on past this one's fault, as it was told to for that host.
        let ours = rcgen::generate_simple_self_signed([host.to_owned()])
            .map_err(|error| error.to_string())?;
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(ours.signing_key.serialize_der());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut browser = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .with_no_client_auth()
            .with_single_cert(vec![ours.cert.der().clone()], key.into())
            .map_err(|error| error.to_string())?;
        browser.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            machine: tokio_rustls::TlsConnector::from(Arc::new(machine)),
            browser: tokio_rustls::TlsAcceptor::from(Arc::new(browser)),
        })
    }

    /// Speak TLS on `server` to the machine called `host`.
    ///
    /// # Errors
    ///
    /// That it is not the one, or could not be spoken to.
    pub(super) async fn reach<S>(
        &self,
        server: S,
        host: &str,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let name = ServerName::try_from(host.to_owned()).map_err(std::io::Error::other)?;
        self.machine.connect(name, server).await
    }

    /// Speak TLS on `browser` in that machine's place.
    ///
    /// # Errors
    ///
    /// That it would not.
    pub(super) async fn stand_in<S>(
        &self,
        browser: S,
    ) -> std::io::Result<tokio_rustls::server::TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.browser.accept(browser).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // What a machine shows is told as it is, by whatever name it goes, and one that shows none is no
    // certificate.
    #[tokio::test]
    async fn a_certificate_is_told_by_its_digest() {
        let made = rcgen::generate_simple_self_signed(["nas.local".to_owned()]).unwrap();
        let expected = ring::digest::digest(&ring::digest::SHA256, made.cert.der());
        let expected = expected.as_ref();
        let key = rustls::pki_types::PrivateKeyDer::try_from(made.signing_key.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key.unwrap())
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let serving = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let accept = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let _served = accept.accept(stream).await;
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let told = fingerprint(at, "192.168.1.13").await.unwrap();
        assert_eq!(told.len(), 95);
        assert!(told.starts_with(&format!("{:02X}:{:02X}:", expected[0], expected[1])));
        assert!(fingerprint(at, "nas.local").await.is_err());
        serving.await.unwrap();
    }

    // Known by one certificate, a machine that shows another is not spoken to, though it goes by the
    // same name; and the browser is spoken to in its place.
    #[tokio::test]
    async fn a_machine_known_by_its_certificate_is_no_other() {
        let made = || rcgen::generate_simple_self_signed(["nas.local".to_owned()]).unwrap();
        let (theirs, anothers) = (made(), made());
        let only = digest(theirs.cert.der());
        let pin = Pin::of("nas.local", &only).unwrap();
        for (shown, is_it) in [(theirs, true), (anothers, false)] {
            let key =
                rustls::pki_types::PrivatePkcs8KeyDer::from(shown.signing_key.serialize_der());
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![shown.cert.der().clone()], key.into())
                .unwrap();
            let (ours, machine) = tokio::io::duplex(64 * 1024);
            let serving = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let (reached, _served) =
                tokio::join!(pin.reach(ours, "nas.local"), serving.accept(machine));
            assert_eq!(reached.is_ok(), is_it);
        }
        let (ours, browser) = tokio::io::duplex(64 * 1024);
        let any = tokio_rustls::TlsConnector::from(Arc::new(client(None).unwrap()));
        let name = ServerName::try_from("nas.local").unwrap();
        let (stood_in, shown) = tokio::join!(pin.stand_in(ours), any.connect(name, browser));
        stood_in.unwrap();
        let shown = shown.unwrap();
        let shown = shown.get_ref().1.peer_certificates().unwrap();
        assert_ne!(digest(&shown[0]), only, "it is the gateway's own");
    }
}
