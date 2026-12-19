//! FIPS 204 ML-DSA-87 with the empty context. Protocols supply their
//! existing canonical signing bytes. No additional framing or prehash.
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

pub struct SigningKey(PqdsaKeyPair);
pub type PublicKey = [u8; 2592];
pub type Signature = [u8; 4627];

pub fn from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey(
        PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed).expect("ML-DSA-87 seed expansion failed"),
    )
}
pub fn public(key: &SigningKey) -> PublicKey {
    key.0
        .public_key()
        .as_ref()
        .try_into()
        .expect("ML-DSA-87 public key length")
}
pub fn sign(key: &SigningKey, message: &[u8]) -> Signature {
    let mut out = [0; 4627];
    let len = key
        .0
        .sign(message, &mut out)
        .expect("ML-DSA-87 signing failed");
    assert_eq!(len, out.len());
    out
}
pub fn verify(public: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
    signature.len() == 4627
        && UnparsedPublicKey::new(&ML_DSA_87, public)
            .verify(message, signature)
            .is_ok()
}

impl SigningKey {
    pub(crate) fn seed(&self) -> [u8; 32] {
        self.0
            .seed()
            .expect("seed-backed signing key")
            .as_ref()
            .try_into()
            .expect("ML-DSA seed length")
    }
}
pub struct VerifyingKey(PublicKey);
impl VerifyingKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| "invalid ML-DSA-87 public key length")
    }
    pub fn verify(&self, message: &[u8], signature: &Detached) -> Result<(), &'static str> {
        verify(&self.0, message, &signature.0)
            .then_some(())
            .ok_or("invalid ML-DSA-87 signature")
    }
}
pub struct Detached(Signature);
impl Detached {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, &'static str> {
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| "invalid ML-DSA-87 signature length")
    }
}
