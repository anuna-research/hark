//! FIPS 204 ML-DSA-87 with the empty context. Protocols supply their
//! existing canonical signing bytes. No additional framing or prehash.
use ml_dsa::{Keypair, MlDsa87, Signer, Verifier};

/// RustCrypto signing key.
pub type SigningKey = ml_dsa::SigningKey<MlDsa87>;
/// Raw FIPS 204 public key.
pub type PublicKey = [u8; 2592];
/// Detached FIPS 204 signature.
pub type Signature = [u8; 4627];

/// Expand an independently generated ML-DSA seed.
pub fn from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_seed(seed.into())
}
/// Encode a verification key for the wire.
pub fn public(key: &SigningKey) -> PublicKey {
    key.verifying_key().encode().into()
}
/// Sign the caller's original bytes.
pub fn sign(key: &SigningKey, message: &[u8]) -> Signature {
    key.sign(message).encode().into()
}
/// Reject invalid encodings or signatures.
pub fn verify(public: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
    let Ok(sig) = ml_dsa::Signature::<MlDsa87>::try_from(signature) else {
        return false;
    };
    ml_dsa::VerifyingKey::<MlDsa87>::decode(public.into())
        .verify(message, &sig)
        .is_ok()
}

pub struct VerifyingKey(ml_dsa::VerifyingKey<MlDsa87>);
impl VerifyingKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        let key: &PublicKey = bytes
            .try_into()
            .map_err(|_| "invalid ML-DSA-87 public key length")?;
        Ok(Self(ml_dsa::VerifyingKey::decode(key.into())))
    }
    pub fn verify(&self, message: &[u8], signature: &Detached) -> Result<(), &'static str> {
        self.0
            .verify(message, &signature.0)
            .map_err(|_| "invalid ML-DSA-87 signature")
    }
}
pub struct Detached(ml_dsa::Signature<MlDsa87>);
impl Detached {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, &'static str> {
        ml_dsa::Signature::try_from(bytes)
            .map(Self)
            .map_err(|_| "invalid ML-DSA-87 signature encoding")
    }
}
