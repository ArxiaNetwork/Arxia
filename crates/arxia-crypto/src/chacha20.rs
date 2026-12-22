//! ChaCha20-Poly1305 authenticated encryption for local data protection.
//!
//! Used to keep a wallet's signing seed encrypted at rest (see
//! [`crate::sealed`]). A thin wrapper over the RustCrypto
//! `chacha20poly1305` crate (RFC 8439): 32-byte key, 12-byte nonce,
//! 16-byte tag appended to the ciphertext.
//!
//! A nonce must never be used twice with the same key. Callers that
//! encrypt more than once under one key must track nonces; the sealed
//! seed derives a fresh key from a fresh salt every time it is sealed.
//!
//! Previously these functions returned `Err(Unimplemented)` (and
//! before that panicked: CRIT-002 in the security review).

use alloc::vec::Vec;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

/// Encryption or authentication failed: wrong key, wrong nonce,
/// altered ciphertext or altered associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadError;

impl core::fmt::Display for AeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("authenticated encryption failed")
    }
}

/// Encrypt `plaintext`, authenticating `aad` with it. Returns the
/// ciphertext followed by the 16-byte tag.
///
/// # Errors
///
/// [`AeadError`] if the input is too long for the cipher.
pub fn encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AeadError)
}

/// Decrypt and authenticate `ciphertext` (with its tag) and `aad`.
///
/// # Errors
///
/// [`AeadError`] if the tag does not verify.
pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .decrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| AeadError)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tag() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let ciphertext = encrypt(&key, &nonce, b"seed bytes", b"header").unwrap();
        assert_eq!(ciphertext.len(), 10 + 16);
        assert_eq!(
            decrypt(&key, &nonce, &ciphertext, b"header").unwrap(),
            b"seed bytes"
        );
    }

    #[test]
    fn any_change_is_refused() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let ciphertext = encrypt(&key, &nonce, b"seed bytes", b"header").unwrap();
        let mut altered = ciphertext.clone();
        altered[0] ^= 1;
        assert_eq!(decrypt(&key, &nonce, &altered, b"header"), Err(AeadError));
        assert_eq!(
            decrypt(&key, &nonce, &ciphertext, b"Header"),
            Err(AeadError)
        );
        assert_eq!(
            decrypt(&[8u8; 32], &nonce, &ciphertext, b"header"),
            Err(AeadError)
        );
        assert_eq!(
            decrypt(&key, &[0u8; 12], &ciphertext, b"header"),
            Err(AeadError)
        );
    }

    /// RFC 8439, section 2.8.2: the AEAD test vector.
    #[test]
    fn rfc8439_vector() {
        let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        let nonce = [
            0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let out = encrypt(&key, &nonce, plaintext, &aad).unwrap();
        let (ciphertext, tag) = out.split_at(out.len() - 16);
        assert_eq!(
            hex::encode(&ciphertext[..16]),
            "d31a8d34648e60db7b86afbc53ef7ec2"
        );
        assert_eq!(hex::encode(tag), "1ae10b594f09e26a7e902ecbd0600691");
    }
}
