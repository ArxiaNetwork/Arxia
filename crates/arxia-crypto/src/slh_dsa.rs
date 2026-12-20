//! SLH-DSA-SHA2-128s (FIPS 205), for signatures that are rare and must
//! stay valid for a long time: roster certificates and the governance
//! keys that sign them.
//!
//! SLH-DSA rests only on the security of its hash function, which makes
//! it the most conservative post-quantum choice. Its signatures are
//! large ([`SIGNATURE_LEN`] bytes) and slow to make, which does not
//! matter for a certificate signed once per roster epoch on an offline
//! machine. Verifying one takes milliseconds.
//!
//! Signing here is the deterministic variant of FIPS 205 (no added
//! randomness), so it needs no random number generator and the same
//! key, context and message always give the same signature. Every
//! signature is made with a context string that names its purpose, so
//! a signature for one kind of message never verifies as another.

use alloc::vec::Vec;
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};

/// Algorithm identifier of SLH-DSA-SHA2-128s in Arxia formats, as in the
/// algorithm table of the draft AIP on algorithm identifiers.
pub const ALG_SLH_DSA_SHA2_128S: u8 = 0x03;

/// Length of a public key.
pub const PUBLIC_KEY_LEN: usize = 32;

/// Length of a secret key: secret seed, PRF key and public key.
pub const SECRET_KEY_LEN: usize = 64;

/// Length of the seed a key pair is made from.
pub const SEED_LEN: usize = 48;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 7856;

/// A key, signature or context that is malformed, or a signature that
/// does not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlhDsaError;

impl core::fmt::Display for SlhDsaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SLH-DSA key, signature or context is invalid")
    }
}

impl core::error::Error for SlhDsaError {}

/// Make a key pair from 48 bytes of secret randomness: secret seed (16),
/// PRF key (16) and public seed (16), as in FIPS 205 `slh_keygen_internal`.
/// Returns (secret key, public key).
pub fn keypair_from_seed(seed: &[u8; SEED_LEN]) -> ([u8; SECRET_KEY_LEN], [u8; PUBLIC_KEY_LEN]) {
    let key = SigningKey::<Sha2_128s>::slh_keygen_internal(&seed[..16], &seed[16..32], &seed[32..]);
    let mut secret = [0u8; SECRET_KEY_LEN];
    secret.copy_from_slice(&key.to_bytes());
    let mut public = [0u8; PUBLIC_KEY_LEN];
    public.copy_from_slice(&AsRef::<VerifyingKey<Sha2_128s>>::as_ref(&key).to_bytes());
    (secret, public)
}

/// The public key held inside a secret key.
pub fn public_key(secret: &[u8; SECRET_KEY_LEN]) -> Result<[u8; PUBLIC_KEY_LEN], SlhDsaError> {
    let key = SigningKey::<Sha2_128s>::try_from(&secret[..]).map_err(|_| SlhDsaError)?;
    let mut public = [0u8; PUBLIC_KEY_LEN];
    public.copy_from_slice(&AsRef::<VerifyingKey<Sha2_128s>>::as_ref(&key).to_bytes());
    Ok(public)
}

/// Sign `message` under `context` (at most 255 bytes).
///
/// # Errors
///
/// [`SlhDsaError`] if the secret key or the context is malformed.
pub fn sign(
    secret: &[u8; SECRET_KEY_LEN],
    context: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, SlhDsaError> {
    let key = SigningKey::<Sha2_128s>::try_from(&secret[..]).map_err(|_| SlhDsaError)?;
    let signature = key
        .try_sign_with_context(message, context, None)
        .map_err(|_| SlhDsaError)?;
    Ok(signature.to_vec())
}

/// Check a signature on `message` under `context`.
///
/// # Errors
///
/// [`SlhDsaError`] if the key or signature is malformed or the
/// signature does not verify.
pub fn verify(
    public: &[u8; PUBLIC_KEY_LEN],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SlhDsaError> {
    let key = VerifyingKey::<Sha2_128s>::try_from(&public[..]).map_err(|_| SlhDsaError)?;
    let signature = Signature::<Sha2_128s>::try_from(signature).map_err(|_| SlhDsaError)?;
    key.try_verify_with_context(message, context, &signature)
        .map_err(|_| SlhDsaError)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> ([u8; SECRET_KEY_LEN], [u8; PUBLIC_KEY_LEN]) {
        let mut seed = [0u8; SEED_LEN];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        keypair_from_seed(&seed)
    }

    #[test]
    fn signs_and_verifies() {
        let (secret, public) = pair();
        assert_eq!(public_key(&secret).unwrap(), public);
        let signature = sign(&secret, b"ctx", b"message").unwrap();
        assert_eq!(signature.len(), SIGNATURE_LEN);
        assert!(verify(&public, b"ctx", b"message", &signature).is_ok());
        // Deterministic: the same inputs give the same signature.
        assert_eq!(sign(&secret, b"ctx", b"message").unwrap(), signature);
    }

    #[test]
    fn refuses_changes() {
        let (secret, public) = pair();
        let signature = sign(&secret, b"ctx", b"message").unwrap();
        assert!(verify(&public, b"ctx", b"messagE", &signature).is_err());
        assert!(verify(&public, b"other", b"message", &signature).is_err());
        let mut bad = signature.clone();
        bad[100] ^= 1;
        assert!(verify(&public, b"ctx", b"message", &bad).is_err());
        assert!(verify(&public, b"ctx", b"message", &signature[1..]).is_err());
        let (_, other) = keypair_from_seed(&[7u8; SEED_LEN]);
        assert!(verify(&other, b"ctx", b"message", &signature).is_err());
    }

    #[test]
    fn refuses_long_context() {
        let (secret, _) = pair();
        assert!(sign(&secret, &[0u8; 256], b"m").is_err());
    }
}
