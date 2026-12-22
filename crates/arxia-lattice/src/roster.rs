//! Roster certificates: how the witness roster of a network changes.
//!
//! A [`RosterCertificate`] names the witnesses of one **epoch**: their
//! Ed25519 keys, their weights and the Reticulum identity each one runs
//! under. It also names the **governance keys** that may sign the next
//! certificate, and how many of them must. Governance keys are
//! SLH-DSA-SHA2-128s keys (FIPS 205), kept offline.
//!
//! Certificates form a chain. The first, the **genesis** certificate, is
//! trusted by its hash, which every device of the network is configured
//! with; it is signed by its own governance set. Every later certificate
//! is signed by at least the threshold of the governance set of the one
//! before, has the next epoch number, and names the hash of the one
//! before. A device can therefore check any roster change on its own,
//! from the genesis hash and the chain, without trusting whoever handed
//! it the certificates. Announces never make a witness.
//!
//! An epoch starts at its certificate's `valid_from`. For `overlap`
//! seconds after that, confirmations under the previous epoch's roster
//! still count, so a block settled shortly before the change stays a
//! valid starting point while wallets and witnesses move to the new
//! roster. After the window, only the new roster counts: old-epoch
//! confirmations expire on schedule. A certificate also has an expiry;
//! when the latest known roster has expired, nothing is final until
//! governance signs a new one.
//!
//! # Post-quantum epochs (version 2)
//!
//! A version 2 certificate also gives each witness an **ML-DSA-44 key**
//! (FIPS 204). Under such an epoch a confirmation counts only if both
//! its Ed25519 and its ML-DSA signature verify (see
//! [`crate::witness::WitnessConfirmation`]), so a block settled under it
//! is a hybrid checkpoint. It also names the network's **issuer keys**,
//! SLH-DSA keys that sign issuance certificates
//! ([`crate::issuance::PqIssuanceCertificate`]), and may set the
//! **cutoff** flag: from that epoch on, Ed25519 issuance certificates are
//! refused, so an account issued under Ed25519 is accepted only from a
//! block that a hybrid checkpoint already covers.
//!
//! Once a chain has a version 2 certificate, every later one must be
//! version 2, and once it has set the cutoff, every later one must keep
//! it: governance can't go back.
//!
//! # Encoding
//!
//! ```text
//! body:
//!   "AXR" (3) | version 1 or 2 (1) | signature algorithm 0x03 = SLH-DSA-SHA2-128s (1)
//!   network (32) | epoch u32 | previous body hash (32, zero for genesis)
//!   valid_from u32 | overlap u32 | expires u32          (Unix seconds)
//!   governance threshold (1) | governance count (1) | count x public key (32)
//!   witness count (1) | count x (Ed25519 key (32) | weight u64 | Reticulum identity hash (16)
//!                                [version 2: | ML-DSA-44 key (1312)])
//!   [version 2: flags (1, bit 0 = cutoff) | issuer threshold (1) | issuer count (1)
//!               | count x SLH-DSA public key (32)]
//! certificate:
//!   body | signature count (1) | count x (signer index (1) | signature (7856))
//! ```
//!
//! Integers are big-endian. The body hash is BLAKE3 of the body. Each
//! signature is SLH-DSA over the body with the context
//! [`ROSTER_CERTIFICATE_DOMAIN`]; the signer index points into the
//! governance set that must sign this certificate (the previous
//! certificate's, or the genesis certificate's own).

#[allow(unused_imports)]
use alloc::{vec, vec::Vec};

use crate::witness::{PqRules, WitnessRoster};
use arxia_core::{ArxiaError, WitnessFault};
use arxia_crypto::{ml_dsa, slh_dsa};

/// SLH-DSA context string of roster certificate signatures.
pub const ROSTER_CERTIFICATE_DOMAIN: &[u8] = b"arxia-roster-certificate-v1";

const MAGIC: &[u8; 3] = b"AXR";
const VERSION: u8 = 1;
const VERSION_PQ: u8 = 2;
const FLAG_CUTOFF: u8 = 1;

/// Most governance keys a certificate may name.
pub const MAX_GOVERNANCE: usize = 16;

/// Length of a Reticulum identity hash.
pub const BINDING_LEN: usize = 16;

fn fault(fault: WitnessFault) -> ArxiaError {
    ArxiaError::Witness { fault }
}

fn malformed() -> ArxiaError {
    fault(WitnessFault::CertificateMalformed)
}

/// One witness of an epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterWitness {
    /// Ed25519 public key the witness signs confirmations with.
    pub key: [u8; 32],
    /// Weight of its confirmations.
    pub weight: u64,
    /// Hash of the Reticulum identity it runs its service under, so a
    /// node can tell the real witness from an announce that copies its
    /// key.
    pub binding: [u8; BINDING_LEN],
    /// ML-DSA-44 public key of the witness: present in every witness of
    /// a version 2 certificate, absent in version 1.
    pub pq_key: Option<Vec<u8>>,
}

/// The post-quantum part of a version 2 certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqPolicy {
    /// From this epoch on, Ed25519 issuance certificates are refused.
    pub cutoff: bool,
    /// How many issuer keys must sign an issuance certificate.
    pub issuer_threshold: u8,
    /// SLH-DSA public keys of the issuers.
    pub issuers: Vec<[u8; slh_dsa::PUBLIC_KEY_LEN]>,
}

/// The signed content of a roster certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterBody {
    /// Identifier of the network, the same in every certificate.
    pub network: [u8; 32],
    /// Epoch number.
    pub epoch: u32,
    /// Body hash of the previous certificate; zero for genesis.
    pub previous: [u8; 32],
    /// When this epoch starts (Unix seconds).
    pub valid_from: u32,
    /// How long after `valid_from` the previous roster still counts.
    pub overlap: u32,
    /// When this roster stops counting unless a later one replaces it.
    pub expires: u32,
    /// How many governance keys must sign the next certificate.
    pub governance_threshold: u8,
    /// SLH-DSA public keys that may sign the next certificate.
    pub governance: Vec<[u8; slh_dsa::PUBLIC_KEY_LEN]>,
    /// The witnesses of this epoch.
    pub witnesses: Vec<RosterWitness>,
    /// Present in a version 2 (post-quantum) certificate.
    pub pq: Option<PqPolicy>,
}

impl RosterBody {
    /// Encode the body.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(128 + 32 * self.governance.len() + 56 * self.witnesses.len());
        out.extend_from_slice(MAGIC);
        out.push(if self.pq.is_some() {
            VERSION_PQ
        } else {
            VERSION
        });
        out.push(slh_dsa::ALG_SLH_DSA_SHA2_128S);
        out.extend_from_slice(&self.network);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.previous);
        out.extend_from_slice(&self.valid_from.to_be_bytes());
        out.extend_from_slice(&self.overlap.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.push(self.governance_threshold);
        // Lengths are bounded by `check`; encoding an unchecked body
        // truncates them, and the result will not decode.
        out.push(self.governance.len() as u8);
        for key in &self.governance {
            out.extend_from_slice(key);
        }
        out.push(self.witnesses.len() as u8);
        for witness in &self.witnesses {
            out.extend_from_slice(&witness.key);
            out.extend_from_slice(&witness.weight.to_be_bytes());
            out.extend_from_slice(&witness.binding);
            if let Some(key) = &witness.pq_key {
                out.extend_from_slice(key);
            }
        }
        if let Some(pq) = &self.pq {
            out.push(if pq.cutoff { FLAG_CUTOFF } else { 0 });
            out.push(pq.issuer_threshold);
            out.push(pq.issuers.len() as u8);
            for key in &pq.issuers {
                out.extend_from_slice(key);
            }
        }
        out
    }

    /// Whether this is a version 2 (post-quantum) certificate.
    pub fn is_pq(&self) -> bool {
        self.pq.is_some()
    }

    /// Whether this epoch refuses Ed25519 issuance certificates.
    pub fn cutoff(&self) -> bool {
        self.pq.as_ref().is_some_and(|pq| pq.cutoff)
    }

    /// BLAKE3 hash of the encoded body: the certificate's identity.
    pub fn hash(&self) -> [u8; 32] {
        arxia_crypto::hash_blake3_bytes(&self.to_bytes())
    }

    /// The witness roster of this epoch, on its own.
    ///
    /// # Errors
    ///
    /// As [`WitnessRoster::new`].
    pub fn roster(&self) -> Result<WitnessRoster, ArxiaError> {
        let roster =
            WitnessRoster::new(self.witnesses.iter().map(|w| (w.key, w.weight)).collect())?;
        if self.pq.is_none() {
            return Ok(roster);
        }
        let pq = self.pq.as_ref().map(|pq| PqRules {
            epoch: self.epoch,
            keys: self
                .witnesses
                .iter()
                .filter_map(|w| w.pq_key.clone().map(|k| (w.key, k)))
                .collect(),
            cutoff: pq.cutoff,
            issuer_threshold: pq.issuer_threshold,
            issuers: pq.issuers.clone(),
        });
        Ok(match pq {
            Some(pq) => roster.with_pq(pq),
            None => roster,
        })
    }

    /// Check the fields on their own: a governance set of 1 to
    /// [`MAX_GOVERNANCE`] distinct keys with a threshold between 1 and
    /// its size, 1 to 255 witnesses that form a valid roster, and an
    /// expiry after the start. In version 2, every witness has an
    /// ML-DSA-44 key of the right length, the keys are distinct, and the
    /// issuer set is up to [`MAX_GOVERNANCE`] distinct keys with a
    /// threshold between 1 and its size (or empty with threshold 0: no
    /// issuance). In version 1, no witness has one.
    ///
    /// # Errors
    ///
    /// [`WitnessFault::CertificateMalformed`], or any error of
    /// [`WitnessRoster::new`].
    pub fn check(&self) -> Result<(), ArxiaError> {
        let count = self.governance.len();
        if count == 0
            || count > MAX_GOVERNANCE
            || self.governance_threshold == 0
            || usize::from(self.governance_threshold) > count
            || self.witnesses.len() > 255
            || self.expires <= self.valid_from
        {
            return Err(malformed());
        }
        for (i, key) in self.governance.iter().enumerate() {
            if self.governance[..i].contains(key) {
                return Err(malformed());
            }
        }
        match &self.pq {
            None => {
                if self.witnesses.iter().any(|w| w.pq_key.is_some()) {
                    return Err(malformed());
                }
            }
            Some(pq) => {
                for (i, witness) in self.witnesses.iter().enumerate() {
                    let Some(key) = &witness.pq_key else {
                        return Err(malformed());
                    };
                    if key.len() != ml_dsa::PUBLIC_KEY_LEN
                        || self.witnesses[..i]
                            .iter()
                            .any(|w| w.pq_key.as_ref() == Some(key))
                    {
                        return Err(malformed());
                    }
                }
                let count = pq.issuers.len();
                let threshold = usize::from(pq.issuer_threshold);
                if count > MAX_GOVERNANCE || (count == 0) != (threshold == 0) || threshold > count {
                    return Err(malformed());
                }
                for (i, key) in pq.issuers.iter().enumerate() {
                    if pq.issuers[..i].contains(key) {
                        return Err(malformed());
                    }
                }
            }
        }
        self.roster().map(|_| ())
    }
}

/// A roster certificate: a body and the governance signatures on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterCertificate {
    body: RosterBody,
    signatures: Vec<(u8, Vec<u8>)>,
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ArxiaError> {
        if self.bytes.len() < n {
            return Err(malformed());
        }
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ArxiaError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, ArxiaError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, ArxiaError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, ArxiaError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
}

impl RosterCertificate {
    /// An unsigned certificate for `body`.
    ///
    /// # Errors
    ///
    /// As [`RosterBody::check`].
    pub fn new(body: RosterBody) -> Result<Self, ArxiaError> {
        body.check()?;
        Ok(Self {
            body,
            signatures: Vec::new(),
        })
    }

    /// The signed content.
    pub fn body(&self) -> &RosterBody {
        &self.body
    }

    /// The signatures, as (signer index, signature), in index order.
    pub fn signatures(&self) -> &[(u8, Vec<u8>)] {
        &self.signatures
    }

    /// Add the signature of the governance key `secret`, which must be in
    /// `signing_set`: the governance set of the previous certificate, or
    /// this certificate's own for genesis. A signature already present
    /// for the same key is replaced.
    ///
    /// # Errors
    ///
    /// [`WitnessFault::CertificateMalformed`] if the key is not in the
    /// signing set or cannot sign.
    pub fn sign(
        &mut self,
        signing_set: &[[u8; slh_dsa::PUBLIC_KEY_LEN]],
        secret: &[u8; slh_dsa::SECRET_KEY_LEN],
    ) -> Result<(), ArxiaError> {
        let public = slh_dsa::public_key(secret).map_err(|_| malformed())?;
        let index = signing_set
            .iter()
            .position(|key| *key == public)
            .and_then(|i| u8::try_from(i).ok())
            .ok_or_else(malformed)?;
        let signature = slh_dsa::sign(secret, ROSTER_CERTIFICATE_DOMAIN, &self.body.to_bytes())
            .map_err(|_| malformed())?;
        self.signatures.retain(|(i, _)| *i != index);
        self.signatures.push((index, signature));
        self.signatures.sort_by_key(|(i, _)| *i);
        Ok(())
    }

    /// Check that at least `threshold` distinct keys of `signing_set`
    /// signed this certificate. Signatures that do not verify, or whose
    /// index is outside the set, are not counted.
    ///
    /// # Errors
    ///
    /// [`WitnessFault::CertificateSignatures`] if too few verify.
    pub fn verify_signatures(
        &self,
        signing_set: &[[u8; slh_dsa::PUBLIC_KEY_LEN]],
        threshold: u8,
    ) -> Result<(), ArxiaError> {
        let message = self.body.to_bytes();
        let mut seen: Vec<u8> = Vec::new();
        for (index, signature) in &self.signatures {
            if seen.contains(index) {
                continue;
            }
            let Some(key) = signing_set.get(usize::from(*index)) else {
                continue;
            };
            if slh_dsa::verify(key, ROSTER_CERTIFICATE_DOMAIN, &message, signature).is_ok() {
                seen.push(*index);
            }
        }
        if seen.len() < usize::from(threshold) || threshold == 0 {
            return Err(fault(WitnessFault::CertificateSignatures {
                valid: seen.len(),
                needed: usize::from(threshold),
            }));
        }
        Ok(())
    }

    /// Encode the certificate.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.body.to_bytes();
        out.push(self.signatures.len() as u8);
        for (index, signature) in &self.signatures {
            out.push(*index);
            out.extend_from_slice(signature);
        }
        out
    }

    /// Decode a certificate. Only the format and the fields are checked
    /// here; signatures are checked against the chain.
    ///
    /// # Errors
    ///
    /// [`WitnessFault::CertificateMalformed`] for anything that does not
    /// decode exactly, or any error of [`RosterBody::check`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ArxiaError> {
        let mut r = Reader { bytes };
        if r.take(3)? != MAGIC {
            return Err(malformed());
        }
        let version = r.u8()?;
        if (version != VERSION && version != VERSION_PQ)
            || r.u8()? != slh_dsa::ALG_SLH_DSA_SHA2_128S
        {
            return Err(malformed());
        }
        let network = r.array()?;
        let epoch = r.u32()?;
        let previous = r.array()?;
        let valid_from = r.u32()?;
        let overlap = r.u32()?;
        let expires = r.u32()?;
        let governance_threshold = r.u8()?;
        let governance_count = r.u8()?;
        let mut governance = Vec::new();
        for _ in 0..governance_count {
            governance.push(r.array()?);
        }
        let witness_count = r.u8()?;
        let mut witnesses = Vec::new();
        for _ in 0..witness_count {
            witnesses.push(RosterWitness {
                key: r.array()?,
                weight: r.u64()?,
                binding: r.array()?,
                pq_key: if version == VERSION_PQ {
                    Some(r.take(ml_dsa::PUBLIC_KEY_LEN)?.to_vec())
                } else {
                    None
                },
            });
        }
        let pq = if version == VERSION_PQ {
            let flags = r.u8()?;
            if flags & !FLAG_CUTOFF != 0 {
                return Err(malformed());
            }
            let issuer_threshold = r.u8()?;
            let issuer_count = r.u8()?;
            let mut issuers = Vec::new();
            for _ in 0..issuer_count {
                issuers.push(r.array()?);
            }
            Some(PqPolicy {
                cutoff: flags & FLAG_CUTOFF != 0,
                issuer_threshold,
                issuers,
            })
        } else {
            None
        };
        let body = RosterBody {
            network,
            epoch,
            previous,
            valid_from,
            overlap,
            expires,
            governance_threshold,
            governance,
            witnesses,
            pq,
        };
        body.check()?;
        let signature_count = r.u8()?;
        if usize::from(signature_count) > MAX_GOVERNANCE {
            return Err(malformed());
        }
        let mut signatures: Vec<(u8, Vec<u8>)> = Vec::new();
        for _ in 0..signature_count {
            let index = r.u8()?;
            let signature = r.take(slh_dsa::SIGNATURE_LEN)?.to_vec();
            if signatures.last().is_some_and(|(last, _)| *last >= index) {
                return Err(malformed());
            }
            signatures.push((index, signature));
        }
        if !r.bytes.is_empty() {
            return Err(malformed());
        }
        Ok(Self { body, signatures })
    }
}

/// A checked chain of roster certificates, from the trusted genesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterChain {
    certificates: Vec<RosterCertificate>,
}

impl RosterChain {
    /// Start a chain from the genesis certificate, which must have the
    /// trusted hash, no previous hash, and enough signatures of its own
    /// governance set.
    ///
    /// # Errors
    ///
    /// [`WitnessFault::ChainBroken`] if the hash or previous hash is
    /// wrong; [`WitnessFault::CertificateSignatures`] if it is not signed
    /// well enough.
    pub fn new(genesis_hash: &[u8; 32], genesis: RosterCertificate) -> Result<Self, ArxiaError> {
        let body = genesis.body();
        if body.hash() != *genesis_hash || body.previous != [0u8; 32] {
            return Err(fault(WitnessFault::ChainBroken));
        }
        genesis.verify_signatures(&body.governance, body.governance_threshold)?;
        Ok(Self {
            certificates: vec![genesis],
        })
    }

    /// Check `next` against the last certificate and add it.
    ///
    /// # Errors
    ///
    /// [`WitnessFault::ChainBroken`] if it is for another network, is not
    /// the next epoch, names another previous hash, starts no later
    /// than the last, or goes back from version 2 to version 1 or drops
    /// the cutoff; [`WitnessFault::CertificateSignatures`] if the last
    /// certificate's governance set did not sign it well enough.
    pub fn append(&mut self, next: RosterCertificate) -> Result<(), ArxiaError> {
        let last = self.latest().body();
        let body = next.body();
        if body.network != last.network
            || Some(body.epoch) != last.epoch.checked_add(1)
            || body.previous != last.hash()
            || body.valid_from <= last.valid_from
            || (last.is_pq() && !body.is_pq())
            || (last.cutoff() && !body.cutoff())
        {
            return Err(fault(WitnessFault::ChainBroken));
        }
        next.verify_signatures(&last.governance, last.governance_threshold)?;
        self.certificates.push(next);
        Ok(())
    }

    /// The certificates, genesis first.
    pub fn certificates(&self) -> &[RosterCertificate] {
        &self.certificates
    }

    /// The last certificate of the chain, whether or not it has started.
    pub fn latest(&self) -> &RosterCertificate {
        // A chain always holds at least its genesis.
        &self.certificates[self.certificates.len() - 1]
    }

    /// Index of the certificate in force at `now`.
    fn index_at(&self, now: u32) -> Result<usize, ArxiaError> {
        self.certificates
            .iter()
            .rposition(|c| c.body().valid_from <= now)
            .ok_or_else(|| fault(WitnessFault::RosterNotYetValid))
    }

    /// The certificate in force at `now`.
    ///
    /// # Errors
    ///
    /// [`WitnessFault::RosterNotYetValid`] before genesis starts.
    pub fn current_at(&self, now: u32) -> Result<&RosterCertificate, ArxiaError> {
        Ok(&self.certificates[self.index_at(now)?])
    }

    /// The certificate of `epoch`, if the chain has it.
    pub fn epoch(&self, epoch: u32) -> Option<&RosterCertificate> {
        self.certificates.iter().find(|c| c.body().epoch == epoch)
    }

    /// When the overlap window of the epoch in force at `now` ends, if it
    /// is still open: until then the previous roster also counts.
    pub fn overlap_until(&self, now: u32) -> Option<u32> {
        let i = self.index_at(now).ok()?;
        if i == 0 {
            return None;
        }
        let body = self.certificates[i].body();
        let end = body.valid_from.saturating_add(body.overlap);
        (now < end).then_some(end)
    }

    /// The roster that decides finality at `now`: the roster of the
    /// epoch in force, with the previous epoch's roster beside it while
    /// the overlap window is open. It also carries every earlier epoch's
    /// roster as history, which only a device's own stored records are
    /// checked against ([`crate::witness::final_under_chain`]).
    ///
    /// # Errors
    ///
    /// [`WitnessFault::RosterNotYetValid`] before genesis starts;
    /// [`WitnessFault::RosterExpired`] once the epoch in force has
    /// expired.
    pub fn roster_at(&self, now: u32) -> Result<WitnessRoster, ArxiaError> {
        let i = self.index_at(now)?;
        let body = self.certificates[i].body();
        if now >= body.expires {
            return Err(fault(WitnessFault::RosterExpired { epoch: body.epoch }));
        }
        let history = self.certificates[..i]
            .iter()
            .map(|c| c.body().roster())
            .collect::<Result<Vec<_>, _>>()?;
        let roster = body.roster()?.with_history(history);
        Ok(match self.overlap_until(now) {
            Some(_) => roster.with_previous(self.certificates[i - 1].body().roster()?),
            None => roster,
        })
    }

    /// Encode the chain: each certificate as a 4-byte big-endian length
    /// and its bytes, genesis first.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for certificate in &self.certificates {
            let bytes = certificate.to_bytes();
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(&bytes);
        }
        out
    }

    /// Decode and check a chain encoded by [`RosterChain::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`WitnessFault::CertificateMalformed`] if it does not decode; any
    /// error of [`RosterChain::new`] or [`RosterChain::append`].
    pub fn from_bytes(genesis_hash: &[u8; 32], bytes: &[u8]) -> Result<Self, ArxiaError> {
        let mut certificates = split(bytes)?.into_iter();
        let genesis = certificates.next().ok_or_else(malformed)?;
        let mut chain = Self::new(genesis_hash, RosterCertificate::from_bytes(genesis)?)?;
        for bytes in certificates {
            chain.append(RosterCertificate::from_bytes(bytes)?)?;
        }
        Ok(chain)
    }
}

/// Split an encoded chain into the bytes of each certificate.
///
/// # Errors
///
/// [`WitnessFault::CertificateMalformed`] if a length runs past the end.
pub fn split(bytes: &[u8]) -> Result<Vec<&[u8]>, ArxiaError> {
    let mut r = Reader { bytes };
    let mut out = Vec::new();
    while !r.bytes.is_empty() {
        let n = usize::try_from(r.u32()?).map_err(|_| malformed())?;
        out.push(r.take(n)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::Block;
    use crate::witness::{assess, WitnessConfirmation, WitnessRoster};
    use ed25519_dalek::SigningKey;

    fn gov(i: u8) -> ([u8; 64], [u8; 32]) {
        slh_dsa::keypair_from_seed(&[i; slh_dsa::SEED_LEN])
    }

    fn witness_key(i: u8) -> SigningKey {
        SigningKey::from_bytes(&[i; 32])
    }

    fn body(epoch: u32, previous: [u8; 32], valid_from: u32, witnesses: &[u8]) -> RosterBody {
        RosterBody {
            network: [9u8; 32],
            epoch,
            previous,
            valid_from,
            overlap: 100,
            expires: valid_from + 10_000,
            governance_threshold: 2,
            governance: vec![gov(1).1, gov(2).1, gov(3).1],
            witnesses: witnesses
                .iter()
                .map(|i| RosterWitness {
                    key: witness_key(*i).verifying_key().to_bytes(),
                    weight: 10,
                    binding: [*i; 16],
                    pq_key: None,
                })
                .collect(),
            pq: None,
        }
    }

    fn witness_pq_seed(i: u8) -> [u8; ml_dsa::SEED_LEN] {
        crate::witness::pq_seed(&[i; 32])
    }

    /// `body`, as a version 2 certificate: ML-DSA keys for its witnesses,
    /// issuers 4 and 5 (both must sign), and the cutoff if asked.
    fn pq_body(
        epoch: u32,
        previous: [u8; 32],
        valid_from: u32,
        witnesses: &[u8],
        cutoff: bool,
    ) -> RosterBody {
        let mut body = body(epoch, previous, valid_from, witnesses);
        for (w, i) in body.witnesses.iter_mut().zip(witnesses) {
            w.pq_key = Some(ml_dsa::public_key(&witness_pq_seed(*i)));
        }
        body.pq = Some(PqPolicy {
            cutoff,
            issuer_threshold: 2,
            issuers: vec![gov(4).1, gov(5).1],
        });
        body
    }

    fn block() -> Block {
        crate::chain::AccountChain::from_seed(&[50; 32])
            .open(100, &mut crate::chain::VectorClock::new())
            .unwrap()
    }

    fn hybrid(witnesses: &[u8], block: &Block) -> Vec<WitnessConfirmation> {
        witnesses
            .iter()
            .map(|i| {
                WitnessConfirmation::sign_hybrid(&witness_key(*i), &witness_pq_seed(*i), block)
                    .unwrap()
            })
            .collect()
    }

    /// Epoch 1 (version 1, W11-14), epoch 2 (version 2, same witnesses)
    /// from 2000, and epoch 3 (version 2 with the cutoff) from 3000.
    fn pq_chain() -> RosterChain {
        let genesis = signed(body(1, [0; 32], 1000, &[11, 12, 13, 14]), &[1, 2]);
        let hash = genesis.body().hash();
        let mut chain = RosterChain::new(&hash, genesis).unwrap();
        let second = signed(pq_body(2, hash, 2000, &[11, 12, 13, 14], false), &[1, 2]);
        let second_hash = second.body().hash();
        chain.append(second).unwrap();
        chain
            .append(signed(
                pq_body(3, second_hash, 3000, &[11, 12, 13, 14], true),
                &[1, 2],
            ))
            .unwrap();
        chain
    }

    #[test]
    fn a_post_quantum_certificate_round_trips() {
        let cert = signed(
            pq_body(2, [3; 32], 2000, &[11, 12, 13, 14, 15], true),
            &[1, 2],
        );
        let bytes = cert.to_bytes();
        assert_eq!(
            bytes.len(),
            87 + 3 * 32
                + 1
                + 5 * (56 + ml_dsa::PUBLIC_KEY_LEN)
                + 3
                + 2 * 32
                + 1
                + 2 * (1 + slh_dsa::SIGNATURE_LEN)
        );
        let again = RosterCertificate::from_bytes(&bytes).unwrap();
        assert_eq!(again, cert);
        assert!(again.body().is_pq() && again.body().cutoff());
        let roster = again.body().roster().unwrap();
        assert_eq!(roster.pq().unwrap().keys.len(), 5);
        assert!(roster.cutoff());
        // A version 2 body without an ML-DSA key for every witness, or a
        // version 1 body with one, is malformed.
        let mut missing = pq_body(2, [3; 32], 2000, &[11, 12], false);
        missing.witnesses[1].pq_key = None;
        assert!(RosterCertificate::new(missing).is_err());
        let mut extra = body(2, [3; 32], 2000, &[11, 12]);
        extra.witnesses[0].pq_key = Some(ml_dsa::public_key(&witness_pq_seed(11)));
        assert!(RosterCertificate::new(extra).is_err());
        let mut short = pq_body(2, [3; 32], 2000, &[11, 12], false);
        short.witnesses[0].pq_key = Some(vec![0; 100]);
        assert!(RosterCertificate::new(short).is_err());
    }

    #[test]
    fn a_chain_cannot_go_back_from_post_quantum_or_drop_the_cutoff() {
        let chain = pq_chain();
        let last = chain.latest().body().hash();
        let mut downgrade = chain.clone();
        assert!(matches!(
            downgrade.append(signed(body(4, last, 4000, &[11, 12, 13, 14]), &[1, 2])),
            Err(ArxiaError::Witness {
                fault: WitnessFault::ChainBroken
            })
        ));
        let mut uncut = chain.clone();
        assert!(matches!(
            uncut.append(signed(
                pq_body(4, last, 4000, &[11, 12, 13, 14], false),
                &[1, 2]
            )),
            Err(ArxiaError::Witness {
                fault: WitnessFault::ChainBroken
            })
        ));
        let mut fine = chain;
        fine.append(signed(
            pq_body(4, last, 4000, &[11, 12, 13, 14], true),
            &[1, 2],
        ))
        .unwrap();
    }

    #[test]
    fn under_a_post_quantum_epoch_only_hybrid_confirmations_count() {
        let chain = pq_chain();
        let block = block();
        let ed_only: Vec<WitnessConfirmation> = [11u8, 12, 13]
            .iter()
            .map(|i| WitnessConfirmation::sign(&witness_key(*i), &block).unwrap())
            .collect();
        let both = hybrid(&[11, 12, 13], &block);
        let final_at = |confirmations: &[WitnessConfirmation], now| {
            assess(&block, confirmations, &chain.roster_at(now).unwrap())
                .unwrap()
                .is_final()
        };
        // Epoch 1: Ed25519 suffices, and a hybrid confirmation counts too.
        assert!(final_at(&ed_only, 1500));
        assert!(final_at(&both, 1500));
        // Epoch 2, during its overlap: epoch 1 still counts Ed25519 only.
        assert!(final_at(&ed_only, 2050));
        // After the overlap: Ed25519 alone no longer counts.
        assert!(!final_at(&ed_only, 2500));
        assert!(final_at(&both, 2500));
        // An ML-DSA half that does not verify, or that a different key
        // made, does not count.
        let mut forged = both.clone();
        let mut signature = forged[0].pq_signature().unwrap().to_vec();
        signature[10] ^= 1;
        forged[0] = forged[0].clone().with_pq_signature(signature);
        assert!(!final_at(&forged, 2500));
        let swapped =
            WitnessConfirmation::sign_hybrid(&witness_key(11), &witness_pq_seed(12), &block)
                .unwrap();
        let mut wrong_key = both.clone();
        wrong_key[0] = swapped;
        assert!(!final_at(&wrong_key, 2500));
        // A hybrid checkpoint: final under a post-quantum roster.
        let roster = chain.roster_at(3500).unwrap();
        assert!(crate::witness::final_under_pq(&block, &both, &roster));
        assert!(!crate::witness::final_under_pq(&block, &ed_only, &roster));
        assert!(roster.cutoff());
        assert!(!chain.roster_at(2500).unwrap().cutoff());
    }

    #[test]
    fn hybrid_confirmations_round_trip_in_chunked_frames() {
        use crate::bundle::{decode, encode, Frame, MAX_FRAME_LEN};
        let block = block();
        let both = hybrid(&[11, 12], &block);
        let bytes = encode(&[
            Frame::Confirmation(both[0].clone()),
            Frame::Confirmation(both[1].clone()),
        ])
        .unwrap();
        // 130-byte Ed25519 frame, then 2,484 bytes in 11 chunks of 3-byte headers.
        assert_eq!(bytes.len(), 2 * (130 + 2484 + 11 * 3));
        let mut at = 0;
        while at < bytes.len() {
            let length = usize::from(bytes[at + 1]);
            assert!(length + 2 <= MAX_FRAME_LEN);
            at += length + 2;
        }
        let frames = decode(&bytes).unwrap();
        assert_eq!(frames.len(), 2);
        for (frame, original) in frames.iter().zip(&both) {
            let Frame::Confirmation(confirmation) = frame else {
                panic!("not a confirmation");
            };
            assert_eq!(confirmation, original);
        }
        // Chunks that belong to another confirmation are refused.
        let one = encode(&[Frame::Confirmation(both[0].clone())]).unwrap();
        let mut mixed = encode(&[Frame::Confirmation(both[1].clone().without_pq())]).unwrap();
        mixed.extend_from_slice(&one[130..]);
        assert!(decode(&mixed).is_err());
        // A run of chunks on its own is refused.
        assert!(decode(&one[130..]).is_err());
    }

    fn signed(body: RosterBody, signers: &[u8]) -> RosterCertificate {
        let set = body.governance.clone();
        let mut cert = RosterCertificate::new(body).unwrap();
        for i in signers {
            cert.sign(&set, &gov(*i).0).unwrap();
        }
        cert
    }

    fn two_epochs() -> (RosterChain, [u8; 32], RosterCertificate) {
        let genesis = signed(body(1, [0; 32], 1000, &[11, 12, 13, 14]), &[1, 3]);
        let hash = genesis.body().hash();
        let chain = RosterChain::new(&hash, genesis.clone()).unwrap();
        let next = signed(body(2, hash, 2000, &[11, 12, 13, 14, 15]), &[2, 3]);
        (chain, hash, next)
    }

    #[test]
    fn certificate_round_trips() {
        let (_, _, next) = two_epochs();
        let bytes = next.to_bytes();
        assert_eq!(
            bytes.len(),
            87 + 3 * 32 + 1 + 5 * 56 + 1 + 2 * (1 + slh_dsa::SIGNATURE_LEN)
        );
        assert_eq!(RosterCertificate::from_bytes(&bytes).unwrap(), next);
        for cut in [0, 10, bytes.len() - 1] {
            assert!(RosterCertificate::from_bytes(&bytes[..cut]).is_err());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(RosterCertificate::from_bytes(&longer).is_err());
    }

    #[test]
    fn chain_accepts_a_properly_signed_next_epoch() {
        let (mut chain, hash, next) = two_epochs();
        chain.append(next).unwrap();
        let again = RosterChain::from_bytes(&hash, &chain.to_bytes()).unwrap();
        assert_eq!(again, chain);
        assert_eq!(chain.current_at(1500).unwrap().body().epoch, 1);
        assert_eq!(chain.current_at(2000).unwrap().body().epoch, 2);
    }

    #[test]
    fn chain_refuses_too_few_or_foreign_signatures() {
        let (mut chain, hash, _) = two_epochs();
        let one = signed(body(2, hash, 2000, &[11, 15]), &[2]);
        assert!(matches!(
            chain.append(one),
            Err(ArxiaError::Witness {
                fault: WitnessFault::CertificateSignatures {
                    valid: 1,
                    needed: 2
                }
            })
        ));
        // Two signatures, but one from a key outside the signing set.
        let mut foreign = signed(body(2, hash, 2000, &[11, 15]), &[2]);
        let mut outsider_set = foreign.body().governance.clone();
        outsider_set[0] = gov(7).1;
        foreign.sign(&outsider_set, &gov(7).0).unwrap();
        assert!(matches!(
            chain.append(foreign),
            Err(ArxiaError::Witness {
                fault: WitnessFault::CertificateSignatures { valid: 1, .. }
            })
        ));
        // Tampering after signing.
        let mut tampered = signed(body(2, hash, 2000, &[11, 15]), &[1, 2]);
        tampered.body.witnesses[0].weight = 1000;
        assert!(chain.append(tampered).is_err());
    }

    #[test]
    fn chain_refuses_out_of_sequence_certificates() {
        let (mut chain, hash, _) = two_epochs();
        for bad in [
            body(3, hash, 2000, &[11]),    // skips an epoch
            body(2, [1; 32], 2000, &[11]), // wrong previous hash
            body(2, hash, 1000, &[11]),    // does not start later
        ] {
            assert!(matches!(
                chain.append(signed(bad, &[1, 2])),
                Err(ArxiaError::Witness {
                    fault: WitnessFault::ChainBroken
                })
            ));
        }
        let mut other_network = body(2, hash, 2000, &[11]);
        other_network.network = [8; 32];
        assert!(chain.append(signed(other_network, &[1, 2])).is_err());
        // A genesis that is not the trusted one.
        let genesis = signed(body(1, [0; 32], 1000, &[11]), &[1, 2]);
        assert!(RosterChain::new(&[0; 32], genesis).is_err());
    }

    #[test]
    fn rosters_follow_the_clock_with_an_overlap() {
        let (mut chain, _, next) = two_epochs();
        chain.append(next).unwrap();
        assert!(chain.roster_at(999).is_err());
        let first = chain.roster_at(1000).unwrap();
        assert_eq!(first.total_weight(), 40);
        assert!(first.previous().is_none());
        let during = chain.roster_at(2050).unwrap();
        assert_eq!(during.total_weight(), 50);
        assert_eq!(during.previous().unwrap().total_weight(), 40);
        assert_eq!(chain.overlap_until(2050), Some(2100));
        let after = chain.roster_at(2100).unwrap();
        assert!(after.previous().is_none());
        assert!(matches!(
            chain.roster_at(12_000),
            Err(ArxiaError::Witness {
                fault: WitnessFault::RosterExpired { epoch: 2 }
            })
        ));
    }

    #[test]
    fn old_epoch_confirmations_count_only_during_the_overlap() {
        let (mut chain, _, next) = two_epochs();
        chain.append(next).unwrap();
        let block: Block = crate::chain::AccountChain::from_seed(&[50; 32])
            .open(100, &mut crate::chain::VectorClock::new())
            .unwrap();
        // Three of the four epoch-1 witnesses: final under epoch 1 (30 of 40),
        // not under epoch 2 (30 of 50).
        let confirmations: Vec<WitnessConfirmation> = [11u8, 12, 13]
            .iter()
            .map(|i| WitnessConfirmation::sign(&witness_key(*i), &block).unwrap())
            .collect();
        let final_at =
            |now| assess(&block, &confirmations, &chain.roster_at(now).unwrap()).unwrap();
        assert!(final_at(1500).is_final());
        assert!(final_at(2050).is_final());
        let after = final_at(2100);
        assert!(!after.is_final());
        assert_eq!((after.confirmed_weight, after.total_weight), (30, 50));
        // With the new witness, four of five are final in epoch 2.
        let mut more = confirmations.clone();
        more.push(WitnessConfirmation::sign(&witness_key(15), &block).unwrap());
        assert!(assess(&block, &more, &chain.roster_at(2100).unwrap())
            .unwrap()
            .is_final());
        // Before epoch 2, the new witness does not count.
        let early = assess(&block, &more[2..], &chain.roster_at(1500).unwrap()).unwrap();
        assert_eq!(early.confirmed_weight, 10);
    }

    #[test]
    fn stored_settlements_reopen_under_a_later_epoch_but_not_a_foreign_roster() {
        let (mut chain, _, next) = two_epochs();
        chain.append(next).unwrap();
        let block: Block = crate::chain::AccountChain::from_seed(&[50; 32])
            .open(100, &mut crate::chain::VectorClock::new())
            .unwrap();
        let confirmations: Vec<WitnessConfirmation> = [11u8, 12, 13]
            .iter()
            .map(|i| WitnessConfirmation::sign(&witness_key(*i), &block).unwrap())
            .collect();
        // After the overlap: not final for new purposes, but a record of
        // epoch 1 in the device's own storage is taken back.
        let mut ledger = crate::ledger::Ledger::new();
        ledger.set_witness_roster(chain.roster_at(2100).unwrap());
        assert!(ledger.add_settlement(&block, &confirmations).is_err());
        ledger.restore_settlement(&block, &confirmations).unwrap();
        assert_eq!(ledger.settlement_for(&block.hash).unwrap().len(), 3);
        // Under a roster from elsewhere it is refused.
        let mut foreign = crate::ledger::Ledger::new();
        foreign.set_witness_roster(
            WitnessRoster::new(vec![(witness_key(30).verifying_key().to_bytes(), 10)]).unwrap(),
        );
        assert!(foreign.restore_settlement(&block, &confirmations).is_err());
        // Two of four were never final under any epoch.
        let mut ledger = crate::ledger::Ledger::new();
        ledger.set_witness_roster(chain.roster_at(2100).unwrap());
        assert!(ledger
            .restore_settlement(&block, &confirmations[..2])
            .is_err());
    }
}
