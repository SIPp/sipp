//! ML-DSA certificates (FIPS 204, draft-ietf-tls-mldsa) on top of ring,
//! which has none: checking their signatures, in a chain and in the TLS
//! 1.3 handshake, and signing with their key, with RustCrypto's ML-DSA.

use std::marker::PhantomData;
use std::sync::{Arc, LazyLock};

use ml_dsa::{KeyInit, Keypair as _, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signer as _, Verifier as _};
use rustls::crypto::{CryptoProvider, KeyProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{alg_id, AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer};
use rustls::sign::{public_key_to_spki, Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};

/// One ML-DSA parameter set: its TLS scheme and its X.509 algorithm.
#[derive(Debug)]
struct Alg<P> {
    scheme: SignatureScheme,
    id: AlgorithmIdentifier,
    _p: PhantomData<P>,
}

static ML_DSA_44: Alg<MlDsa44> = Alg { scheme: SignatureScheme::ML_DSA_44, id: alg_id::ML_DSA_44, _p: PhantomData };
static ML_DSA_65: Alg<MlDsa65> = Alg { scheme: SignatureScheme::ML_DSA_65, id: alg_id::ML_DSA_65, _p: PhantomData };
static ML_DSA_87: Alg<MlDsa87> = Alg { scheme: SignatureScheme::ML_DSA_87, id: alg_id::ML_DSA_87, _p: PhantomData };

type Verify = &'static dyn SignatureVerificationAlgorithm;
static BY_44: [Verify; 1] = [&ML_DSA_44];
static BY_65: [Verify; 1] = [&ML_DSA_65];
static BY_87: [Verify; 1] = [&ML_DSA_87];

impl<P: MlDsaParams + Send + Sync> SignatureVerificationAlgorithm for Alg<P> {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        let key = ml_dsa::VerifyingKey::<P>::new_from_slice(public_key).map_err(|_| InvalidSignature)?;
        let signature = ml_dsa::Signature::<P>::try_from(signature).map_err(|_| InvalidSignature)?;
        key.verify(message, &signature).map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.id
    }
}

/// ring's signature algorithms, then ML-DSA's.
type Mapping = (SignatureScheme, &'static [Verify]);
static VERIFY: LazyLock<(Vec<Verify>, Vec<Mapping>)> = LazyLock::new(|| {
    let ring = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    let mut all = ring.all.to_vec();
    all.extend([BY_44[0], BY_65[0], BY_87[0]]);
    let mut mapping = ring.mapping.to_vec();
    mapping.extend([(ML_DSA_44.scheme, &BY_44[..]), (ML_DSA_65.scheme, &BY_65[..]), (ML_DSA_87.scheme, &BY_87[..])]);
    (all, mapping)
});

/// `provider` checks ML-DSA signatures and loads ML-DSA keys too.
pub fn add(provider: &mut CryptoProvider) {
    provider.signature_verification_algorithms = WebPkiSupportedAlgorithms { all: &VERIFY.0, mapping: &VERIFY.1 };
    provider.key_provider = &Keys;
}

#[derive(Debug)]
struct Keys;

impl KeyProvider for Keys {
    fn load_private_key(&self, der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, Error> {
        match ml_dsa_key(&der) {
            Some(key) => key,
            None => rustls::crypto::ring::default_provider().key_provider.load_private_key(der),
        }
    }
}

/// A DER tag, its content and what follows it.
pub fn tlv(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, der) = der.split_first()?;
    let (&len, der) = der.split_first()?;
    let (len, der) = match len {
        0..=0x7f => (len as usize, der),
        0x81..=0x83 if der.len() >= (len & 0x7f) as usize => {
            let (len, der) = der.split_at((len & 0x7f) as usize);
            (len.iter().fold(0, |n, &b| n << 8 | b as usize), der)
        }
        _ => return None,
    };
    (der.len() >= len).then(|| (tag, &der[..len], &der[len..]))
}

/// A PKCS#8 ML-DSA key (RFC 9881): its seed alone, or with the expanded
/// key as OpenSSL writes it by default. None when it is no ML-DSA key.
fn ml_dsa_key(der: &PrivateKeyDer) -> Option<Result<Arc<dyn SigningKey>, Error>> {
    let PrivateKeyDer::Pkcs8(der) = der else { return None };
    let Some((0x30, info, _)) = tlv(der.secret_pkcs8_der()) else { return None };
    let Some((0x02, _, info)) = tlv(info) else { return None };
    let Some((0x30, alg, info)) = tlv(info) else { return None };
    let Some((0x04, key, _)) = tlv(info) else { return None };
    let seed = match tlv(key) {
        Some((0x80, seed, _)) => Some(seed),
        Some((0x30, both, _)) => tlv(both).filter(|(tag, _, _)| *tag == 0x04).map(|(_, seed, _)| seed),
        _ => None,
    };
    let seed = seed.and_then(|s| ml_dsa::Seed::try_from(s).ok());
    fn load<P: MlDsaParams + Send + Sync>(alg: &'static Alg<P>, seed: Option<ml_dsa::Seed>) -> Result<Arc<dyn SigningKey>, Error> {
        let seed = seed.ok_or_else(|| Error::General("ML-DSA private key without its seed".into()))?;
        Ok(Arc::new(Key { key: Arc::new(ml_dsa::SigningKey::from_seed(&seed)), alg }))
    }
    Some(match alg {
        _ if alg == ML_DSA_44.id.as_ref() => load(&ML_DSA_44, seed),
        _ if alg == ML_DSA_65.id.as_ref() => load(&ML_DSA_65, seed),
        _ if alg == ML_DSA_87.id.as_ref() => load(&ML_DSA_87, seed),
        _ => return None,
    })
}

#[derive(Debug)]
struct Key<P: MlDsaParams + Send + Sync + 'static> {
    key: Arc<ml_dsa::SigningKey<P>>,
    alg: &'static Alg<P>,
}

impl<P: MlDsaParams + Send + Sync + 'static> SigningKey for Key<P> {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let signer = Key { key: self.key.clone(), alg: self.alg };
        offered.contains(&self.alg.scheme).then(|| Box::new(signer) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(public_key_to_spki(&self.alg.id, self.key.verifying_key().encode()))
    }

    /// No TLS 1.2 cipher suite takes it: ML-DSA is for TLS 1.3 only.
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

impl<P: MlDsaParams + Send + Sync + 'static> Signer for Key<P> {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.key.sign(message).encode().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        self.alg.scheme
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    /// A seed-only PKCS#8 ML-DSA-65 key.
    fn pkcs8(key: &[u8]) -> PrivateKeyDer<'static> {
        let alg = ML_DSA_65.id.as_ref();
        let mut info = vec![0x02, 0x01, 0x00, 0x30, alg.len() as u8];
        info.extend(alg);
        info.extend([0x04, key.len() as u8]);
        info.extend(key);
        let mut der = vec![0x30, info.len() as u8];
        der.extend(info);
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))
    }

    #[test]
    fn signs_and_checks() {
        let seed = [7u8; 32];
        let key = Keys.load_private_key(pkcs8(&[[0x80, 32].as_slice(), &seed].concat())).unwrap();
        assert!(key.choose_scheme(&[SignatureScheme::ED25519]).is_none());
        let signer = key.choose_scheme(&[SignatureScheme::ML_DSA_65]).unwrap();
        let signature = signer.sign(b"hello").unwrap();
        let public = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed.into()).verifying_key().encode();
        assert!(ML_DSA_65.verify_signature(&public, b"hello", &signature).is_ok());
        assert!(ML_DSA_65.verify_signature(&public, b"hellO", &signature).is_err());
    }

    #[test]
    fn refuses_a_key_without_seed() {
        assert!(Keys.load_private_key(pkcs8(&[0x04, 1, 0])).is_err());
    }
}
