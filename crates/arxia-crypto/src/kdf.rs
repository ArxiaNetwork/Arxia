//! Argon2id: a key from a passphrase (RFC 9106), for the sealed seed.

use argon2::{Algorithm, Argon2, Params, Version};

/// Cost of one Argon2id derivation. Stored next to what it protects,
/// so a device can choose its own cost and still open what it sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Passes over memory.
    pub iterations: u32,
    /// Degree of parallelism.
    pub lanes: u8,
}

impl KdfParams {
    /// 19 MiB, 2 passes, 1 lane: the minimum OWASP recommends for
    /// Argon2id, chosen so low-end phones open a wallet in about a
    /// second. Devices with more memory should use more.
    pub const DEFAULT: Self = Self {
        memory_kib: 19 * 1024,
        iterations: 2,
        lanes: 1,
    };

    /// Upper bounds a stored record may ask for: a record that was
    /// tampered with must not make a device exhaust its memory.
    pub const MAX_MEMORY_KIB: u32 = 1024 * 1024;
    /// See [`KdfParams::MAX_MEMORY_KIB`].
    pub const MAX_ITERATIONS: u32 = 64;
}

/// The parameters are out of range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfError;

/// Derive a 32-byte key from `passphrase` and a 16-byte `salt`.
///
/// # Errors
///
/// [`KdfError`] if the parameters are out of range.
pub fn argon2id(
    passphrase: &[u8],
    salt: &[u8; 16],
    params: KdfParams,
) -> Result<[u8; 32], KdfError> {
    if params.memory_kib > KdfParams::MAX_MEMORY_KIB
        || params.iterations > KdfParams::MAX_ITERATIONS
    {
        return Err(KdfError);
    }
    let params = Params::new(
        params.memory_kib,
        params.iterations,
        u32::from(params.lanes),
        Some(32),
    )
    .map_err(|_| KdfError)?;
    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|_| KdfError)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_salted() {
        let p = KdfParams {
            memory_kib: 64,
            iterations: 1,
            lanes: 1,
        };
        let a = argon2id(b"pass", &[1; 16], p).unwrap();
        assert_eq!(a, argon2id(b"pass", &[1; 16], p).unwrap());
        assert_ne!(a, argon2id(b"pass", &[2; 16], p).unwrap());
        assert_ne!(a, argon2id(b"Pass", &[1; 16], p).unwrap());
    }

    #[test]
    fn excessive_cost_is_refused() {
        let p = KdfParams {
            memory_kib: KdfParams::MAX_MEMORY_KIB + 1,
            iterations: 1,
            lanes: 1,
        };
        assert_eq!(argon2id(b"pass", &[1; 16], p), Err(KdfError));
    }
}
