//! Issuance: who may bring value into a ledger.
//!
//! An `Open` block states an opening balance. Under an
//! [`IssuancePolicy`], a ledger accepts a non-zero opening balance only
//! when an [`IssuanceCertificate`] for that account and that exact
//! amount carries valid signatures from enough of the policy's issuer
//! keys. An account can always be opened with a zero balance.
//!
//! # Certificates travel with payments
//!
//! A certificate is a small, self-contained statement. The holder of
//! an account hands it over together with the account's chain, so a
//! receiver with no network can check the origin of the funds with
//! nothing but the policy it was configured with.
//!
//! # What is signed
//!
//! Each issuer signs [`ISSUANCE_DOMAIN`] followed by the 32-byte
//! account key and the amount as eight big-endian bytes. The domain
//! prefix keeps an issuance signature from being valid as anything
//! else.
//!
//! # Counting signatures
//!
//! Only valid signatures from distinct issuers count. A signature that
//! does not verify, a repeated issuer or an index outside the policy
//! is ignored rather than fatal, so adding noise to a valid
//! certificate cannot invalidate it.
//!
//! # Encoding
//!
//! `[32B account][8B amount][1B count]` then `count` entries of
//! `[1B issuer index][64B signature]`. Three signatures take 236
//! bytes, within the value limit of the flash backend.

#[allow(unused_imports)]
use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use arxia_core::{ArxiaError, IssuanceFault};
use ed25519_dalek::SigningKey;

/// Domain prefix of the message issuers sign.
pub const ISSUANCE_DOMAIN: &[u8] = b"arxia-issuance-v1";

/// Largest number of issuer keys a policy can hold.
pub const MAX_ISSUERS: usize = 16;

const HEADER_LEN: usize = 32 + 8 + 1;
const ENTRY_LEN: usize = 1 + 64;

fn fault(fault: IssuanceFault) -> ArxiaError {
    ArxiaError::Issuance { fault }
}

/// The issuer keys of a ledger and how many of them must sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuancePolicy {
    issuers: Vec<[u8; 32]>,
    threshold: usize,
}

impl IssuancePolicy {
    /// Build a policy from issuer public keys and a signature
    /// threshold.
    ///
    /// # Errors
    ///
    /// [`IssuanceFault::PolicyInvalid`] if the threshold is zero or
    /// above the number of issuers, if there are more than
    /// [`MAX_ISSUERS`] keys, or if a key is repeated. Any error of
    /// [`arxia_crypto::validate_pubkey_strict`] for a key that is not
    /// a valid public key.
    pub fn new(issuers: Vec<[u8; 32]>, threshold: usize) -> Result<Self, ArxiaError> {
        if threshold == 0 || threshold > issuers.len() || issuers.len() > MAX_ISSUERS {
            return Err(fault(IssuanceFault::PolicyInvalid));
        }
        for (position, key) in issuers.iter().enumerate() {
            arxia_crypto::validate_pubkey_strict(key)?;
            if issuers[..position].contains(key) {
                return Err(fault(IssuanceFault::PolicyInvalid));
            }
        }
        Ok(Self { issuers, threshold })
    }

    /// Number of distinct issuers that must sign a certificate.
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Position of `key` among the issuers, if it is one.
    pub fn index_of(&self, key: &[u8; 32]) -> Option<u8> {
        self.issuers
            .iter()
            .position(|issuer| issuer == key)
            .and_then(|position| u8::try_from(position).ok())
    }

    /// Check that `certificate` carries enough valid signatures.
    ///
    /// # Errors
    ///
    /// [`IssuanceFault::InsufficientSignatures`] otherwise.
    pub fn verify(&self, certificate: &IssuanceCertificate) -> Result<(), ArxiaError> {
        let message = certificate.message();
        let mut counted = [false; MAX_ISSUERS];
        let mut valid = 0usize;
        for (index, signature) in &certificate.signatures {
            let position = usize::from(*index);
            let Some(issuer) = self.issuers.get(position) else {
                continue;
            };
            if counted[position] {
                continue;
            }
            if arxia_crypto::verify(issuer, &message, signature).is_ok() {
                counted[position] = true;
                valid += 1;
            }
        }
        if valid < self.threshold {
            return Err(fault(IssuanceFault::InsufficientSignatures {
                valid,
                required: self.threshold,
            }));
        }
        Ok(())
    }
}

/// A statement by the issuers that `account` may open with `amount`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuanceCertificate {
    account: [u8; 32],
    amount: u64,
    signatures: Vec<(u8, [u8; 64])>,
}

impl IssuanceCertificate {
    /// Start a certificate for `account` (hex-encoded public key) and
    /// `amount` in micro-ARX, with no signature yet.
    ///
    /// # Errors
    ///
    /// [`IssuanceFault::Undecodable`] if `account` is not 64 hex
    /// characters.
    pub fn new(account: &str, amount: u64) -> Result<Self, ArxiaError> {
        let bytes = hex::decode(account).map_err(|_| fault(IssuanceFault::Undecodable))?;
        let account = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| fault(IssuanceFault::Undecodable))?;
        Ok(Self {
            account,
            amount,
            signatures: Vec::new(),
        })
    }

    /// Hex-encoded public key of the account.
    pub fn account(&self) -> String {
        hex::encode(self.account)
    }

    /// Certified opening balance in micro-ARX.
    pub fn amount(&self) -> u64 {
        self.amount
    }

    /// The bytes each issuer signs.
    pub fn message(&self) -> Vec<u8> {
        let mut message = Vec::with_capacity(ISSUANCE_DOMAIN.len() + 40);
        message.extend_from_slice(ISSUANCE_DOMAIN);
        message.extend_from_slice(&self.account);
        message.extend_from_slice(&self.amount.to_be_bytes());
        message
    }

    /// Add the signature of one issuer. `key` must be one of the
    /// policy's issuer keys.
    ///
    /// # Errors
    ///
    /// - [`IssuanceFault::UnknownIssuer`] if `key` is not in `policy`.
    /// - [`IssuanceFault::TooManySignatures`] if the certificate is
    ///   already full.
    pub fn sign(&mut self, policy: &IssuancePolicy, key: &SigningKey) -> Result<(), ArxiaError> {
        let index = policy
            .index_of(key.verifying_key().as_bytes())
            .ok_or(fault(IssuanceFault::UnknownIssuer))?;
        if self.signatures.len() >= MAX_ISSUERS {
            return Err(fault(IssuanceFault::TooManySignatures));
        }
        let signature = arxia_crypto::sign(key, &self.message());
        self.signatures.push((index, signature));
        Ok(())
    }

    /// Encode for storage or transport.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_LEN + self.signatures.len() * ENTRY_LEN);
        bytes.extend_from_slice(&self.account);
        bytes.extend_from_slice(&self.amount.to_be_bytes());
        // `sign` and `from_bytes` both bound the count by MAX_ISSUERS.
        bytes.push(self.signatures.len() as u8);
        for (index, signature) in &self.signatures {
            bytes.push(*index);
            bytes.extend_from_slice(signature);
        }
        bytes
    }

    /// Decode a certificate. The length must match the stated number
    /// of signatures exactly.
    ///
    /// # Errors
    ///
    /// [`IssuanceFault::Undecodable`] for any other shape.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ArxiaError> {
        let undecodable = || fault(IssuanceFault::Undecodable);
        if bytes.len() < HEADER_LEN {
            return Err(undecodable());
        }
        let (header, entries) = bytes.split_at(HEADER_LEN);
        let count = usize::from(header[40]);
        if count > MAX_ISSUERS || entries.len() != count * ENTRY_LEN {
            return Err(undecodable());
        }
        let account = <[u8; 32]>::try_from(&header[..32]).map_err(|_| undecodable())?;
        let amount =
            u64::from_be_bytes(<[u8; 8]>::try_from(&header[32..40]).map_err(|_| undecodable())?);
        let signatures = entries
            .chunks_exact(ENTRY_LEN)
            .map(|entry| {
                <[u8; 64]>::try_from(&entry[1..])
                    .map(|signature| (entry[0], signature))
                    .map_err(|_| undecodable())
            })
            .collect::<Result<Vec<_>, ArxiaError>>()?;
        Ok(Self {
            account,
            amount,
            signatures,
        })
    }
}

/// SLH-DSA context of post-quantum issuance signatures.
pub const PQ_ISSUANCE_CONTEXT: &[u8] = b"arxia-issuance-v2";

/// A post-quantum statement by the issuers that `account` may open with
/// `amount`: signed with SLH-DSA-SHA2-128s by issuer keys that a roster
/// certificate of version 2 names (see [`crate::roster`]).
///
/// # What is signed
///
/// Each issuer signs, with the context [`PQ_ISSUANCE_CONTEXT`], the
/// 32-byte account key, the amount as eight big-endian bytes and the
/// roster epoch whose issuer set signs, as four big-endian bytes. The
/// epoch tells a verifier which issuer set to check against, so a
/// certificate stays valid after the issuers change.
///
/// # Encoding
///
/// `"AXI"` | version 2 | algorithm 0x03 | account (32) | amount u64 |
/// epoch u32 | count (1) | count x (issuer index (1) | signature (7856)).
/// Two signatures take 15,764 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqIssuanceCertificate {
    account: [u8; 32],
    amount: u64,
    epoch: u32,
    signatures: Vec<(u8, Vec<u8>)>,
}

const PQ_MAGIC: &[u8; 3] = b"AXI";
const PQ_VERSION: u8 = 2;
const PQ_HEADER_LEN: usize = 3 + 1 + 1 + 32 + 8 + 4 + 1;

impl PqIssuanceCertificate {
    /// Start a certificate for `account` (hex-encoded public key) and
    /// `amount` in micro-ARX, to be signed by the issuers of `epoch`.
    ///
    /// # Errors
    ///
    /// [`IssuanceFault::Undecodable`] if `account` is not 64 hex
    /// characters.
    pub fn new(account: &str, amount: u64, epoch: u32) -> Result<Self, ArxiaError> {
        let bytes = hex::decode(account).map_err(|_| fault(IssuanceFault::Undecodable))?;
        let account = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| fault(IssuanceFault::Undecodable))?;
        Ok(Self {
            account,
            amount,
            epoch,
            signatures: Vec::new(),
        })
    }

    /// Hex-encoded public key of the account.
    pub fn account(&self) -> String {
        hex::encode(self.account)
    }

    /// Certified opening balance in micro-ARX.
    pub fn amount(&self) -> u64 {
        self.amount
    }

    /// The roster epoch whose issuer set signs this certificate.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The bytes each issuer signs.
    pub fn message(&self) -> Vec<u8> {
        let mut message = Vec::with_capacity(44);
        message.extend_from_slice(&self.account);
        message.extend_from_slice(&self.amount.to_be_bytes());
        message.extend_from_slice(&self.epoch.to_be_bytes());
        message
    }

    /// Add the signature of the issuer key `secret`, which must be in
    /// `issuers`, the issuer set of the certificate's epoch. A signature
    /// already present for the same key is replaced.
    ///
    /// # Errors
    ///
    /// [`IssuanceFault::UnknownIssuer`] if the key is not in `issuers`
    /// or cannot sign.
    pub fn sign(
        &mut self,
        issuers: &[[u8; arxia_crypto::slh_dsa::PUBLIC_KEY_LEN]],
        secret: &[u8; arxia_crypto::slh_dsa::SECRET_KEY_LEN],
    ) -> Result<(), ArxiaError> {
        let unknown = || fault(IssuanceFault::UnknownIssuer);
        let public = arxia_crypto::slh_dsa::public_key(secret).map_err(|_| unknown())?;
        let index = issuers
            .iter()
            .position(|key| *key == public)
            .and_then(|i| u8::try_from(i).ok())
            .ok_or_else(unknown)?;
        let signature = arxia_crypto::slh_dsa::sign(secret, PQ_ISSUANCE_CONTEXT, &self.message())
            .map_err(|_| unknown())?;
        self.signatures.retain(|(i, _)| *i != index);
        self.signatures.push((index, signature));
        self.signatures.sort_by_key(|(i, _)| *i);
        Ok(())
    }

    /// Check that at least `threshold` distinct keys of `issuers` signed.
    /// Signatures that do not verify, repeated indexes and indexes
    /// outside the set are ignored.
    ///
    /// # Errors
    ///
    /// [`IssuanceFault::InsufficientSignatures`] if too few verify.
    pub fn verify(
        &self,
        issuers: &[[u8; arxia_crypto::slh_dsa::PUBLIC_KEY_LEN]],
        threshold: u8,
    ) -> Result<(), ArxiaError> {
        let message = self.message();
        let mut seen: Vec<u8> = Vec::new();
        for (index, signature) in &self.signatures {
            if seen.contains(index) {
                continue;
            }
            let Some(key) = issuers.get(usize::from(*index)) else {
                continue;
            };
            if arxia_crypto::slh_dsa::verify(key, PQ_ISSUANCE_CONTEXT, &message, signature).is_ok()
            {
                seen.push(*index);
            }
        }
        if threshold == 0 || seen.len() < usize::from(threshold) {
            return Err(fault(IssuanceFault::InsufficientSignatures {
                valid: seen.len(),
                required: usize::from(threshold),
            }));
        }
        Ok(())
    }

    /// Encode for storage or transport.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            PQ_HEADER_LEN + self.signatures.len() * (1 + arxia_crypto::slh_dsa::SIGNATURE_LEN),
        );
        bytes.extend_from_slice(PQ_MAGIC);
        bytes.push(PQ_VERSION);
        bytes.push(arxia_crypto::slh_dsa::ALG_SLH_DSA_SHA2_128S);
        bytes.extend_from_slice(&self.account);
        bytes.extend_from_slice(&self.amount.to_be_bytes());
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        // `sign` adds at most one signature per issuer index (< 256), and
        // `from_bytes` bounds the count by MAX_ISSUERS.
        bytes.push(self.signatures.len() as u8);
        for (index, signature) in &self.signatures {
            bytes.push(*index);
            bytes.extend_from_slice(signature);
        }
        bytes
    }

    /// Decode a certificate. The length must match the stated number of
    /// signatures exactly.
    ///
    /// # Errors
    ///
    /// [`IssuanceFault::Undecodable`] for any other shape.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ArxiaError> {
        let undecodable = || fault(IssuanceFault::Undecodable);
        let entry = 1 + arxia_crypto::slh_dsa::SIGNATURE_LEN;
        if bytes.len() < PQ_HEADER_LEN
            || &bytes[..3] != PQ_MAGIC
            || bytes[3] != PQ_VERSION
            || bytes[4] != arxia_crypto::slh_dsa::ALG_SLH_DSA_SHA2_128S
        {
            return Err(undecodable());
        }
        let (header, entries) = bytes.split_at(PQ_HEADER_LEN);
        let count = usize::from(header[PQ_HEADER_LEN - 1]);
        if count > MAX_ISSUERS || entries.len() != count * entry {
            return Err(undecodable());
        }
        let account = <[u8; 32]>::try_from(&header[5..37]).map_err(|_| undecodable())?;
        let amount =
            u64::from_be_bytes(<[u8; 8]>::try_from(&header[37..45]).map_err(|_| undecodable())?);
        let epoch =
            u32::from_be_bytes(<[u8; 4]>::try_from(&header[45..49]).map_err(|_| undecodable())?);
        let signatures = entries
            .chunks_exact(entry)
            .map(|entry| (entry[0], entry[1..].to_vec()))
            .collect();
        Ok(Self {
            account,
            amount,
            epoch,
            signatures,
        })
    }
}
