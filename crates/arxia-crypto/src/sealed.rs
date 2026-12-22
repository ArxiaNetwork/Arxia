//! A signing seed sealed under a passphrase, for storage at rest.
//!
//! Record (90 bytes):
//!
//! | bytes | field |
//! |---|---|
//! | 3 | magic `AXS` |
//! | 1 | format version, 1 |
//! | 1 | algorithm, 1 = Argon2id + ChaCha20-Poly1305 |
//! | 4 | Argon2id memory, KiB, big-endian |
//! | 4 | Argon2id passes, big-endian |
//! | 1 | Argon2id lanes |
//! | 16 | salt |
//! | 12 | nonce |
//! | 48 | encrypted seed (32) and tag (16) |
//!
//! The first 42 bytes are authenticated with the seed, so a changed
//! parameter, salt or version fails like a wrong passphrase. A record
//! is sealed with a fresh salt each time, so a key is never reused
//! with a second nonce.

use alloc::vec::Vec;

use crate::chacha20;
use crate::kdf::{argon2id, KdfParams};

const MAGIC: &[u8; 3] = b"AXS";
const VERSION: u8 = 1;
const ALGORITHM: u8 = 1;
const HEADER: usize = 42;
/// Length of a sealed seed record.
pub const SEALED_LEN: usize = HEADER + 32 + 16;

/// Why a sealed seed could not be opened or made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// Not a sealed seed of a known version and algorithm.
    Malformed,
    /// Key derivation parameters out of range.
    Parameters,
    /// The passphrase is wrong, or the record was altered.
    Passphrase,
}

/// Whether `record` is a sealed seed (rather than a bare 32-byte seed).
pub fn is_sealed(record: &[u8]) -> bool {
    record.len() == SEALED_LEN && record.starts_with(MAGIC)
}

/// Seal `seed` under `passphrase`. `salt` and `nonce` must be fresh
/// random bytes.
///
/// # Errors
///
/// [`SealError::Parameters`] if `params` are out of range.
pub fn seal_seed(
    seed: &[u8; 32],
    passphrase: &[u8],
    params: KdfParams,
    salt: [u8; 16],
    nonce: [u8; 12],
) -> Result<Vec<u8>, SealError> {
    let mut record = Vec::with_capacity(SEALED_LEN);
    record.extend_from_slice(MAGIC);
    record.push(VERSION);
    record.push(ALGORITHM);
    record.extend_from_slice(&params.memory_kib.to_be_bytes());
    record.extend_from_slice(&params.iterations.to_be_bytes());
    record.push(params.lanes);
    record.extend_from_slice(&salt);
    record.extend_from_slice(&nonce);
    let key = argon2id(passphrase, &salt, params).map_err(|_| SealError::Parameters)?;
    let ciphertext =
        chacha20::encrypt(&key, &nonce, seed, &record).map_err(|_| SealError::Parameters)?;
    record.extend_from_slice(&ciphertext);
    Ok(record)
}

/// Open a sealed seed with `passphrase`.
///
/// # Errors
///
/// - [`SealError::Malformed`] if `record` is not a sealed seed.
/// - [`SealError::Parameters`] if its parameters are out of range.
/// - [`SealError::Passphrase`] if the passphrase is wrong or the
///   record was altered.
pub fn open_seed(record: &[u8], passphrase: &[u8]) -> Result<[u8; 32], SealError> {
    if !is_sealed(record) || record[3] != VERSION || record[4] != ALGORITHM {
        return Err(SealError::Malformed);
    }
    let word = |at: usize| {
        u32::from_be_bytes([record[at], record[at + 1], record[at + 2], record[at + 3]])
    };
    let params = KdfParams {
        memory_kib: word(5),
        iterations: word(9),
        lanes: record[13],
    };
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&record[14..30]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&record[30..HEADER]);
    let key = argon2id(passphrase, &salt, params).map_err(|_| SealError::Parameters)?;
    let seed = chacha20::decrypt(&key, &nonce, &record[HEADER..], &record[..HEADER])
        .map_err(|_| SealError::Passphrase)?;
    <[u8; 32]>::try_from(seed.as_slice()).map_err(|_| SealError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHEAP: KdfParams = KdfParams {
        memory_kib: 64,
        iterations: 1,
        lanes: 1,
    };

    #[test]
    fn seal_and_open() {
        let seed = [42u8; 32];
        let record = seal_seed(&seed, b"correct horse", CHEAP, [1; 16], [2; 12]).unwrap();
        assert_eq!(record.len(), SEALED_LEN);
        assert!(is_sealed(&record));
        assert!(!is_sealed(&seed));
        assert!(!record.windows(32).any(|w| w == seed));
        assert_eq!(open_seed(&record, b"correct horse").unwrap(), seed);
    }

    #[test]
    fn wrong_passphrase_and_tampering_are_refused() {
        let record = seal_seed(&[42u8; 32], b"correct horse", CHEAP, [1; 16], [2; 12]).unwrap();
        assert_eq!(open_seed(&record, b"wrong"), Err(SealError::Passphrase));
        // a changed cost parameter: authenticated, so refused
        let mut altered = record.clone();
        altered[8] ^= 1; // 64 -> 65 KiB
        assert_eq!(
            open_seed(&altered, b"correct horse"),
            Err(SealError::Passphrase)
        );
        // a changed salt
        let mut altered = record.clone();
        altered[20] ^= 1;
        assert_eq!(
            open_seed(&altered, b"correct horse"),
            Err(SealError::Passphrase)
        );
        // an unknown version
        let mut altered = record.clone();
        altered[3] = 2;
        assert_eq!(
            open_seed(&altered, b"correct horse"),
            Err(SealError::Malformed)
        );
        // a cost no device should be made to pay
        let mut altered = record;
        altered[5] = 0xff;
        assert_eq!(
            open_seed(&altered, b"correct horse"),
            Err(SealError::Parameters)
        );
    }
}
