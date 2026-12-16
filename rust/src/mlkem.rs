//! X25519MLKEM768, the hybrid post-quantum TLS 1.3 key exchange
//! (draft-ietf-tls-ecdhe-mlkem): ring's X25519 with RustCrypto's ML-KEM,
//! since rustls only has it with aws-lc-rs. Shares and secrets are the
//! ML-KEM part followed by the X25519 one.

use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, MlKem768, TryKeyInit};
use rustls::crypto::{ring::kx_group::X25519, ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

const X25519_LEN: usize = 32;
const ENCAP_KEY_LEN: usize = 1184;
const CIPHERTEXT_LEN: usize = 1088;
const BAD_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

#[derive(Debug)]
pub struct X25519MlKem768;

pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = X25519.start()?;
        let (dk, ek) = MlKem768::generate_keypair();
        let pub_key = [&ek.to_bytes()[..], classical.pub_key()].concat();
        Ok(Box::new(Active { classical, dk, pub_key }))
    }

    /// The server side: encapsulate to the client's ML-KEM key.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != ENCAP_KEY_LEN + X25519_LEN {
            return Err(BAD_SHARE);
        }
        let (pq, cl) = client_share.split_at(ENCAP_KEY_LEN);
        let ek = ml_kem::EncapsulationKey768::new_from_slice(pq).map_err(|_| BAD_SHARE)?;
        let (ct, pq_secret) = ek.encapsulate();
        let cl = X25519.start_and_complete(cl)?;
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: [&ct[..], &cl.pub_key].concat(),
            secret: SharedSecret::from([&pq_secret[..], cl.secret.secret_bytes()].concat()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    classical: Box<dyn ActiveKeyExchange>,
    dk: ml_kem::DecapsulationKey768,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    /// The client side: decapsulate the server's ciphertext.
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != CIPHERTEXT_LEN + X25519_LEN {
            return Err(BAD_SHARE);
        }
        let (pq, cl) = server_share.split_at(CIPHERTEXT_LEN);
        let pq_secret = self.dk.decapsulate_slice(pq).map_err(|_| BAD_SHARE)?;
        let cl = self.classical.complete(cl)?;
        Ok(SharedSecret::from([&pq_secret[..], cl.secret_bytes()].concat()))
    }

    /// Also offer the X25519 part alone, so a server without ML-KEM need
    /// not ask again for a share (HelloRetryRequest).
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, self.classical.pub_key()))
    }

    fn complete_hybrid_component(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        self.classical.complete(server_share)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_and_server_agree() {
        let client = X25519MLKEM768.start().unwrap();
        assert_eq!(client.pub_key().len(), ENCAP_KEY_LEN + X25519_LEN);
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), CIPHERTEXT_LEN + X25519_LEN);
        let secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(secret.secret_bytes().len(), 64);
    }

    #[test]
    fn bad_share_is_refused() {
        assert!(X25519MLKEM768.start_and_complete(&[0; 32]).is_err());
        assert!(X25519MLKEM768.start().unwrap().complete(&[0; 32]).is_err());
    }
}
