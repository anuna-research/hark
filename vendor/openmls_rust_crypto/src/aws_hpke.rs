//! HPKE provider for our ML-KEM-1024 suite. Keep hpke-rs framing, AEAD and KDF.
//! Persist the same 64-byte FIPS 203 seed as the browser implementation.
use hpke_rs_crypto::{
    error::Error,
    types::{self, AeadAlgorithm, KemAlgorithm},
    HpkeCrypto, HpkeDefaultPrng, TryRng,
};
use hpke_rs_rust_crypto::HpkeRustCrypto as Base;

#[derive(Debug)]
pub(super) struct MlsHpke;

#[cfg(not(target_arch = "wasm32"))]
mod kem {
    use super::Error;
    use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_1024};
    use aws_lc_sys as lc;
    use std::ptr::null_mut;
    struct Context(*mut lc::EVP_PKEY_CTX);
    struct Key(*mut lc::EVP_PKEY);

    impl Drop for Context {
        fn drop(&mut self) {
            // SAFETY: unique owner of an AWS-LC context, free accepts NULL.
            unsafe { lc::EVP_PKEY_CTX_free(self.0) }
        }
    }
    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: unique owner of the key returned by keygen, free accepts NULL.
            unsafe { lc::EVP_PKEY_free(self.0) }
        }
    }
    impl Key {
        fn expand(seed: &[u8]) -> Result<Self, Error> {
            if seed.len() != 64 {
                return Err(Error::KemInvalidSecretKey);
            }
            // aws-lc-rs accepts only expanded ML-KEM secret keys. Use the pinned
            // AWS-LC experimental deterministic keygen API for seeded MLS keys.
            // SAFETY: check every allocation before use. The 64-byte seed and
            // output pointer remain live for the call. Neither is retained.
            unsafe {
                let ctx = Context(lc::EVP_PKEY_CTX_new_id(lc::EVP_PKEY_KEM, null_mut()));
                let mut key = Key(null_mut());
                let mut len = seed.len();
                if ctx.0.is_null()
                    || lc::EVP_PKEY_keygen_init(ctx.0) != 1
                    || lc::EVP_PKEY_CTX_kem_set_params(ctx.0, lc::NID_MLKEM1024) != 1
                    || lc::EVP_PKEY_keygen_deterministic(ctx.0, &mut key.0, seed.as_ptr(), &mut len)
                        != 1
                    || key.0.is_null()
                {
                    return Err(Error::KemInvalidSecretKey);
                }
                Ok(key)
            }
        }
        fn public(&self) -> Result<Vec<u8>, Error> {
            let mut pk = vec![0; 1568];
            let mut len = pk.len();
            // SAFETY: self holds a live ML-KEM-1024 key and len bounds the output.
            if unsafe { lc::EVP_PKEY_get_raw_public_key(self.0, pk.as_mut_ptr(), &mut len) } != 1
                || len != pk.len()
            {
                return Err(Error::KemInvalidPublicKey);
            }
            Ok(pk)
        }
        fn decapsulate(&self, ct: &[u8]) -> Result<Vec<u8>, Error> {
            if ct.len() != 1568 {
                return Err(Error::KemInvalidCiphertext);
            }
            let mut secret = vec![0; 32];
            let mut len = secret.len();
            // SAFETY: the key outlives the context. Both buffers are valid for
            // the indicated lengths and the input is disjoint from the output.
            unsafe {
                let ctx = Context(lc::EVP_PKEY_CTX_new(self.0, null_mut()));
                if ctx.0.is_null()
                    || lc::EVP_PKEY_decapsulate(
                        ctx.0,
                        secret.as_mut_ptr(),
                        &mut len,
                        ct.as_ptr(),
                        ct.len(),
                    ) != 1
                    || len != secret.len()
                {
                    return Err(Error::KemInvalidCiphertext);
                }
            }
            Ok(secret)
        }
    }

    pub(super) fn public(seed: &[u8]) -> Result<Vec<u8>, Error> {
        Key::expand(seed)?.public()
    }
    pub(super) fn decaps(seed: &[u8], ct: &[u8]) -> Result<Vec<u8>, Error> {
        Key::expand(seed)?.decapsulate(ct)
    }
    pub(super) fn encaps(pk_r: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let key =
            EncapsulationKey::new(&ML_KEM_1024, pk_r).map_err(|_| Error::KemInvalidPublicKey)?;
        let (ct, ss) = key.encapsulate().map_err(|_| Error::KemInvalidPublicKey)?;
        Ok((ss.as_ref().to_vec(), ct.as_ref().to_vec()))
    }
}

#[cfg(target_arch = "wasm32")]
mod kem {
    use super::Error;
    pub(super) fn public(seed: &[u8]) -> Result<Vec<u8>, Error> {
        aws_lc_browser::public1024(seed.try_into().map_err(|_| Error::KemInvalidSecretKey)?)
            .map(|p| p.to_vec())
            .map_err(|_| Error::KemInvalidSecretKey)
    }
    pub(super) fn decaps(seed: &[u8], ct: &[u8]) -> Result<Vec<u8>, Error> {
        aws_lc_browser::decaps1024(
            seed.try_into().map_err(|_| Error::KemInvalidSecretKey)?,
            ct.try_into().map_err(|_| Error::KemInvalidCiphertext)?,
        )
        .map_err(|_| Error::KemInvalidCiphertext)
    }
    pub(super) fn encaps(pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
        aws_lc_browser::encaps1024(pk.try_into().map_err(|_| Error::KemInvalidPublicKey)?)
            .map_err(|_| Error::KemInvalidPublicKey)
    }
}

impl HpkeDefaultPrng for MlsHpke {
    fn try_prng() -> Result<Self::HpkePrng, Error> {
        Base::try_prng()
    }
}

impl HpkeCrypto for MlsHpke {
    type HpkePrng = <Base as HpkeCrypto>::HpkePrng;
    fn name() -> String {
        "AWS-LC ML-KEM-1024 / hpke-rs".into()
    }
    fn supports_kem(alg: KemAlgorithm) -> Result<(), Error> {
        if alg == KemAlgorithm::MlKem1024 {
            Ok(())
        } else {
            Err(Error::UnknownKemAlgorithm)
        }
    }
    fn kem_key_gen(
        alg: KemAlgorithm,
        prng: &mut Self::HpkePrng,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        Self::supports_kem(alg)?;
        let mut seed = vec![0; 64];
        prng.try_fill_bytes(&mut seed)
            .map_err(|_| Error::InsufficientRandomness)?;
        Ok((kem::public(&seed)?, seed))
    }
    fn kem_key_gen_derand(alg: KemAlgorithm, seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
        Self::supports_kem(alg)?;
        Ok((kem::public(seed)?, seed.to_vec()))
    }
    fn kem_encaps(
        alg: KemAlgorithm,
        pk_r: &[u8],
        _prng: &mut Self::HpkePrng,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        Self::supports_kem(alg)?;
        kem::encaps(pk_r)
    }
    fn kem_decaps(alg: KemAlgorithm, ct: &[u8], sk_r: &[u8]) -> Result<Vec<u8>, Error> {
        Self::supports_kem(alg)?;
        kem::decaps(sk_r, ct)
    }
    // hpke-rs falls back to kem_encaps for randomized encapsulation.
    fn kem_encaps_derand(_: KemAlgorithm, _: &[u8], _: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
        Err(Error::UnsupportedKemOperation)
    }
    fn supports_kdf(alg: types::KdfAlgorithm) -> Result<(), Error> {
        Base::supports_kdf(alg)
    }
    fn supports_aead(alg: types::AeadAlgorithm) -> Result<(), Error> {
        Base::supports_aead(alg)
    }
    fn kdf_extract(
        alg: types::TwoStageKdfAlgorithm,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Base::kdf_extract(alg, salt, ikm)
    }
    fn kdf_expand(
        alg: types::TwoStageKdfAlgorithm,
        prk: &[u8],
        info: &[u8],
        output_size: usize,
    ) -> Result<Vec<u8>, Error> {
        Base::kdf_expand(alg, prk, info, output_size)
    }
    fn kdf_derive(
        alg: types::SingleStageKdfAlgorithm,
        ikm: &[u8],
        l: usize,
    ) -> Result<Vec<u8>, Error> {
        Base::kdf_derive(alg, ikm, l)
    }
    fn dh(alg: KemAlgorithm, pk: &[u8], sk: &[u8]) -> Result<Vec<u8>, Error> {
        Base::dh(alg, pk, sk)
    }
    fn secret_to_public(alg: KemAlgorithm, sk: &[u8]) -> Result<Vec<u8>, Error> {
        Base::secret_to_public(alg, sk)
    }
    fn dh_validate_sk(alg: KemAlgorithm, sk: &[u8]) -> Result<Vec<u8>, Error> {
        Base::dh_validate_sk(alg, sk)
    }
    fn aead_seal(
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        msg: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Base::aead_seal(alg, key, nonce, aad, msg)
    }
    fn aead_open(
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        msg: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Base::aead_open(alg, key, nonce, aad, msg)
    }
}
