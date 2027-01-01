//! X.509 version 1 certificates, which OpenSSL takes and webpki refuses:
//! `openssl x509 -req` of OpenSSL 3.0 makes one if it is given no extensions.

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use rustls::Error;

use crate::mldsa::tlv;

/// A DER SEQUENCE of `content`, which is not empty.
fn sequence(content: &[u8]) -> Vec<u8> {
    let len = content.len().to_be_bytes();
    let len = &len[len.iter().take_while(|b| **b == 0).count()..];
    let mut der = vec![0x30];
    if content.len() >= 0x80 {
        der.push(0x80 | len.len() as u8);
    }
    der.extend_from_slice(len);
    der.extend_from_slice(content);
    der
}

/// A version 1 certificate labeled as version 3, for webpki to read its
/// public key; None for another one. Its issuer's signature does not hold
/// then, so it is never to be checked against a CA.
fn relabeled(cert: &CertificateDer) -> Option<CertificateDer<'static>> {
    let (0x30, content, []) = tlv(cert)? else { return None };
    let (0x30, tbs, signature) = tlv(content)? else { return None };
    // Version 1 is the default, and left out: the serial number is first.
    let (0x02, ..) = tlv(tbs)? else { return None };
    let tbs = sequence(&[&[0xa0, 3, 2, 1, 2], tbs].concat());
    Some(sequence(&[&tbs, signature].concat()).into())
}

/// The certificate as webpki can read its public key, which the signature
/// of a handshake is checked by.
pub fn readable<'a>(cert: &'a CertificateDer<'a>) -> CertificateDer<'a> {
    relabeled(cert).unwrap_or_else(|| cert.clone())
}

/// CertifiedKey::from_der(), which checks that the key is the
/// certificate's, for a version 1 certificate too.
pub fn certified_key(chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>, provider: &CryptoProvider) -> Result<CertifiedKey, Error> {
    let end = chain.first().ok_or(Error::NoCertificatesPresented)?;
    let mut certified = CertifiedKey::from_der(vec![readable(end).into_owned()], key, provider)?;
    certified.cert = chain;
    Ok(certified)
}

/// Whether `e` is webpki's for a certificate that is not version 3, which
/// rustls gives by its name only.
pub fn is_version_error(e: &Error) -> bool {
    matches!(e, Error::InvalidCertificate(e) if format!("{e:?}").contains("UnsupportedCertVersion"))
}
