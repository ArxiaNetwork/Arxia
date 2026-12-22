//! Cold signing: an offline signer that holds an account's key, and a
//! watch-only device that holds everything else.
//!
//! The watch-only device (for example a phone wallet) knows the
//! account's chain, talks to witnesses and receivers, and builds
//! bundles, but holds no key. The **cold signer** holds the key and
//! never connects to any network. They exchange two short codes that a
//! person types on a keyboard:
//!
//! - a [`ColdRequest`] (85 characters): what to sign, from the
//!   watch-only device to the signer;
//! - a [`ColdAnswer`] (106 characters): the signature, back.
//!
//! The request carries every field of the block that the signer can't
//! work out for itself (kind, position, amount, timestamp, destination
//! or source) and the first four bytes of the previous block's hash. The
//! signer rebuilds the block from the request and **its own record of
//! the account** (previous hash, balance, position), so it checks what
//! it signs instead of signing a hash it can't read. The watch-only
//! device rebuilds the same block and attaches the signature, which
//! must verify.
//!
//! **High-water mark:** the signer keeps the highest position it has
//! signed and signs only the next one. A request at or below the mark is
//! refused, so the signer never signs two different blocks for one
//! position, whatever the watch-only device or a restored copy of it
//! asks. The mark is raised before the answer is shown.
//!
//! A signer restored from its seed alone has no record and no mark. It
//! signs nothing until it is given one (not implemented here: it needs a
//! witness-signed checkpoint, too long to type).
//!
//! # Codes
//!
//! Each code is its payload, then a 2-byte check (the first two bytes of
//! BLAKE3 over a one-byte code type and the payload), written in
//! Crockford base32 in groups of four separated by `-`. Decoding ignores
//! case, spaces and dashes, and reads `I`/`L` as `1` and `O` as `0`. The
//! check catches almost every typing mistake (1 in 65,536 slips
//! through); the signer also shows what it is about to sign.
//!
//! ```text
//! account  (55 chars):  account public key (32)
//! request  (85 chars):  kind (1) | position u32 | amount u48 | timestamp u32 (Unix seconds)
//!                       | destination key or source block hash (32) | previous hash, first 4 bytes
//! answer  (106 chars):  Ed25519 signature (64)
//! ```

#[allow(unused_imports)]
use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::block::{Block, BlockType};
use crate::validation::verify_block;
use ed25519_dalek::{Signer, SigningKey};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const TYPE_ACCOUNT: u8 = b'A';
const TYPE_REQUEST: u8 = b'R';
const TYPE_ANSWER: u8 = b'S';

/// Payload length of a request.
pub const REQUEST_LEN: usize = 1 + 4 + 6 + 4 + 32 + 4;

/// Largest amount a request can carry (48 bits).
pub const MAX_AMOUNT: u64 = (1 << 48) - 1;

/// What went wrong with a code or a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ColdError {
    /// A character outside the alphabet.
    BadCharacter(char),
    /// The code has the wrong length for its type.
    BadLength {
        /// Characters expected.
        expected: usize,
        /// Characters given.
        got: usize,
    },
    /// The check does not match: a typing mistake, or a code of another type.
    BadCheck,
    /// The request's kind byte is unknown, or its fields don't fit it.
    Malformed,
    /// The position is at or below the high-water mark.
    BelowHighWater {
        /// Position requested.
        position: u64,
        /// Highest position signed.
        high_water: u64,
    },
    /// The position is not the next one.
    Gap {
        /// Position requested.
        position: u64,
        /// The next position.
        expected: u64,
    },
    /// The request does not build on the signer's last block: the
    /// watch-only device's record and the signer's differ.
    PreviousMismatch,
    /// The amount is more than the balance.
    Insufficient {
        /// Balance.
        balance: u64,
        /// Amount requested.
        amount: u64,
    },
    /// A payment to the account itself.
    SelfSend,
    /// The timestamp is earlier than the last block's.
    Timestamp,
    /// The signer has no record of the account (restored from seed).
    Locked,
    /// The rebuilt block is refused by Arxia's own checks, or the answer
    /// does not verify.
    Invalid(String),
}

impl core::fmt::Display for ColdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadCharacter(c) => write!(f, "'{c}' is not a code character"),
            Self::BadLength { expected, got } => {
                write!(f, "the code has {got} characters, {expected} expected")
            }
            Self::BadCheck => f.write_str("the code's check does not match: retype it"),
            Self::Malformed => f.write_str("the request is malformed"),
            Self::BelowHighWater {
                position,
                high_water,
            } => write!(
                f,
                "refused: position {position} is at or below the high-water mark {high_water}"
            ),
            Self::Gap { position, expected } => {
                write!(
                    f,
                    "refused: position {position} requested, {expected} is next"
                )
            }
            Self::PreviousMismatch => {
                f.write_str("refused: the request does not follow this signer's last block")
            }
            Self::Insufficient { balance, amount } => {
                write!(
                    f,
                    "refused: amount {amount} is more than the balance {balance}"
                )
            }
            Self::SelfSend => f.write_str("refused: a payment to this account itself"),
            Self::Timestamp => f.write_str("refused: the timestamp is before the last block's"),
            Self::Locked => {
                f.write_str("locked: this signer has no record of its account (restored from seed)")
            }
            Self::Invalid(why) => write!(f, "invalid: {why}"),
        }
    }
}

impl core::error::Error for ColdError {}

fn check(kind: u8, payload: &[u8]) -> [u8; 2] {
    let mut data = Vec::with_capacity(payload.len() + 1);
    data.push(kind);
    data.extend_from_slice(payload);
    let hash = arxia_crypto::hash_blake3_bytes(&data);
    [hash[0], hash[1]]
}

fn base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn chars_for(bytes: usize) -> usize {
    (bytes * 8).div_ceil(5)
}

/// Write `payload` as a code of type `kind`.
fn encode(kind: u8, payload: &[u8]) -> String {
    let mut data = payload.to_vec();
    data.extend_from_slice(&check(kind, payload));
    let text = base32(&data);
    let groups: Vec<&str> = text
        .as_bytes()
        .chunks(4)
        .map(|c| core::str::from_utf8(c).unwrap_or(""))
        .collect();
    groups.join("-")
}

/// Read a code of type `kind` with a payload of `len` bytes.
fn decode(kind: u8, len: usize, text: &str) -> Result<Vec<u8>, ColdError> {
    let mut values = Vec::new();
    for c in text.chars() {
        let c = match c.to_ascii_uppercase() {
            ' ' | '-' | '\t' | '\n' | '\r' => continue,
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        };
        let value = ALPHABET
            .iter()
            .position(|&a| a as char == c)
            .ok_or(ColdError::BadCharacter(c))?;
        values.push(value as u32);
    }
    let expected = chars_for(len + 2);
    if values.len() != expected {
        return Err(ColdError::BadLength {
            expected,
            got: values.len(),
        });
    }
    let mut out = Vec::with_capacity(len + 2);
    let (mut acc, mut bits) = (0u32, 0u32);
    for v in values {
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    // Leftover padding bits must be zero, so every payload has one code.
    if acc & ((1 << bits) - 1) != 0 || out.len() != len + 2 {
        return Err(ColdError::BadCheck);
    }
    let (payload, sum) = out.split_at(len);
    if sum != check(kind, payload) {
        return Err(ColdError::BadCheck);
    }
    Ok(payload.to_vec())
}

fn hex32(text: &str) -> Result<[u8; 32], ColdError> {
    let bytes = hex::decode(text).map_err(|_| ColdError::Malformed)?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| ColdError::Malformed)
}

/// The account code of a public key.
pub fn account_code(account: &[u8; 32]) -> String {
    encode(TYPE_ACCOUNT, account)
}

/// Read an account code.
///
/// # Errors
///
/// [`ColdError`] if it does not decode or its check fails.
pub fn read_account_code(text: &str) -> Result<[u8; 32], ColdError> {
    let bytes = decode(TYPE_ACCOUNT, 32, text)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// What a request asks the signer to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColdKind {
    /// The account's first block, with a balance of zero.
    Open,
    /// Take in a payment: `field` is the hash of its SEND block.
    Receive,
    /// Pay: `field` is the destination account.
    Send,
}

impl ColdKind {
    fn byte(self) -> u8 {
        match self {
            Self::Open => 1,
            Self::Receive => 2,
            Self::Send => 3,
        }
    }
}

/// A request to sign one block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdRequest {
    /// What kind of block.
    pub kind: ColdKind,
    /// Position of the block in the account's chain (1 for open).
    pub position: u32,
    /// Amount paid or received (0 for open).
    pub amount: u64,
    /// Block timestamp, in Unix seconds (Arxia stores milliseconds).
    pub timestamp: u32,
    /// Destination account (send), source SEND hash (receive), or zero.
    pub field: [u8; 32],
    /// First four bytes of the previous block's hash (zero for open).
    pub previous: [u8; 4],
}

impl ColdRequest {
    /// The request for `block`, the next block of an account whose
    /// balance was `previous_balance`. `block` may be unsigned: only its
    /// fields are read.
    ///
    /// # Errors
    ///
    /// [`ColdError::Malformed`] for a block kind or value a request can't
    /// carry.
    pub fn for_block(block: &Block, previous_balance: u64) -> Result<Self, ColdError> {
        let previous = if block.previous.is_empty() {
            [0u8; 4]
        } else {
            let p = hex32(&block.previous)?;
            [p[0], p[1], p[2], p[3]]
        };
        let (kind, amount, field) = match &block.block_type {
            BlockType::Open { initial_balance: 0 } => (ColdKind::Open, 0, [0u8; 32]),
            BlockType::Receive { source_hash } => (
                ColdKind::Receive,
                block
                    .balance
                    .checked_sub(previous_balance)
                    .ok_or(ColdError::Malformed)?,
                hex32(source_hash)?,
            ),
            BlockType::Send {
                destination,
                amount,
            } => (ColdKind::Send, *amount, hex32(destination)?),
            _ => return Err(ColdError::Malformed),
        };
        if !block.timestamp.is_multiple_of(1000) || amount > MAX_AMOUNT {
            return Err(ColdError::Malformed);
        }
        Ok(Self {
            kind,
            position: u32::try_from(block.nonce).map_err(|_| ColdError::Malformed)?,
            amount,
            timestamp: u32::try_from(block.timestamp / 1000).map_err(|_| ColdError::Malformed)?,
            field,
            previous,
        })
    }

    /// Encode the request as a code.
    pub fn to_code(&self) -> String {
        let mut p = Vec::with_capacity(REQUEST_LEN);
        p.push(self.kind.byte());
        p.extend_from_slice(&self.position.to_be_bytes());
        p.extend_from_slice(&self.amount.to_be_bytes()[2..]);
        p.extend_from_slice(&self.timestamp.to_be_bytes());
        p.extend_from_slice(&self.field);
        p.extend_from_slice(&self.previous);
        encode(TYPE_REQUEST, &p)
    }

    /// Read a request code.
    ///
    /// # Errors
    ///
    /// [`ColdError`] if it does not decode, its check fails, or a field
    /// doesn't fit its kind.
    pub fn from_code(text: &str) -> Result<Self, ColdError> {
        let p = decode(TYPE_REQUEST, REQUEST_LEN, text)?;
        let kind = match p[0] {
            1 => ColdKind::Open,
            2 => ColdKind::Receive,
            3 => ColdKind::Send,
            _ => return Err(ColdError::Malformed),
        };
        let mut amount = [0u8; 8];
        amount[2..].copy_from_slice(&p[5..11]);
        let mut field = [0u8; 32];
        field.copy_from_slice(&p[15..47]);
        let request = Self {
            kind,
            position: u32::from_be_bytes([p[1], p[2], p[3], p[4]]),
            amount: u64::from_be_bytes(amount),
            timestamp: u32::from_be_bytes([p[11], p[12], p[13], p[14]]),
            field,
            previous: [p[47], p[48], p[49], p[50]],
        };
        let open_ok = request.position == 1
            && request.amount == 0
            && request.field == [0; 32]
            && request.previous == [0; 4];
        let fits = match kind {
            ColdKind::Open => open_ok,
            ColdKind::Receive | ColdKind::Send => request.position > 1 && request.amount > 0,
        };
        if !fits {
            return Err(ColdError::Malformed);
        }
        Ok(request)
    }
}

/// The record both sides keep of an account's last block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Hash of the last block (hex), empty before the first.
    pub hash: String,
    /// Balance after it.
    pub balance: u64,
    /// Its position: the high-water mark on the signer.
    pub position: u64,
    /// Its timestamp in milliseconds.
    pub timestamp: u64,
}

impl Head {
    /// The record of an account with no block yet.
    pub fn empty() -> Self {
        Self {
            hash: String::new(),
            balance: 0,
            position: 0,
            timestamp: 0,
        }
    }

    /// The record after `block`.
    pub fn after(block: &Block) -> Self {
        Self {
            hash: block.hash.clone(),
            balance: block.balance,
            position: block.nonce,
            timestamp: block.timestamp,
        }
    }
}

/// Rebuild the unsigned block a request describes, as the next block
/// after `head` of `account`. Both sides call this; the signer then
/// signs it and the watch-only device attaches the signature.
///
/// For a receive, `amount` in the request is the amount received.
///
/// # Errors
///
/// [`ColdError`] if the request does not follow `head` (position,
/// previous hash, timestamp, balance) or is a payment to the account
/// itself.
pub fn rebuild(account: &[u8; 32], head: &Head, request: &ColdRequest) -> Result<Block, ColdError> {
    let position = u64::from(request.position);
    if position <= head.position {
        return Err(ColdError::BelowHighWater {
            position,
            high_water: head.position,
        });
    }
    if position != head.position + 1 {
        return Err(ColdError::Gap {
            position,
            expected: head.position + 1,
        });
    }
    let previous_check = if head.hash.is_empty() {
        [0u8; 4]
    } else {
        let p = hex32(&head.hash)?;
        [p[0], p[1], p[2], p[3]]
    };
    if previous_check != request.previous {
        return Err(ColdError::PreviousMismatch);
    }
    let timestamp = u64::from(request.timestamp) * 1000;
    if timestamp < head.timestamp {
        return Err(ColdError::Timestamp);
    }
    let (block_type, balance) = match request.kind {
        ColdKind::Open => {
            if !head.hash.is_empty() {
                return Err(ColdError::Malformed);
            }
            (BlockType::Open { initial_balance: 0 }, 0)
        }
        ColdKind::Receive => (
            BlockType::Receive {
                source_hash: hex::encode(request.field),
            },
            head.balance
                .checked_add(request.amount)
                .ok_or(ColdError::Malformed)?,
        ),
        ColdKind::Send => {
            if request.field == *account {
                return Err(ColdError::SelfSend);
            }
            if request.amount > head.balance {
                return Err(ColdError::Insufficient {
                    balance: head.balance,
                    amount: request.amount,
                });
            }
            (
                BlockType::Send {
                    destination: hex::encode(request.field),
                    amount: request.amount,
                },
                head.balance - request.amount,
            )
        }
    };
    if request.kind != ColdKind::Open && head.hash.is_empty() {
        return Err(ColdError::Malformed);
    }
    let account_hex = hex::encode(account);
    let hash = Block::compute_hash(
        &account_hex,
        &head.hash,
        &block_type,
        balance,
        position,
        timestamp,
    )
    .map_err(|e| ColdError::Invalid(e.to_string()))?;
    Ok(Block {
        account: account_hex,
        previous: head.hash.clone(),
        block_type,
        balance,
        nonce: position,
        timestamp,
        hash,
        signature: Vec::new(),
    })
}

/// The signature answering a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdAnswer {
    /// Ed25519 signature over the block hash.
    pub signature: [u8; 64],
}

impl ColdAnswer {
    /// Encode as a code.
    pub fn to_code(&self) -> String {
        encode(TYPE_ANSWER, &self.signature)
    }

    /// Read an answer code.
    ///
    /// # Errors
    ///
    /// [`ColdError`] if it does not decode or its check fails.
    pub fn from_code(text: &str) -> Result<Self, ColdError> {
        let bytes = decode(TYPE_ANSWER, 64, text)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes);
        Ok(Self { signature })
    }

    /// Attach the signature to the block rebuilt from the request, and
    /// check it.
    ///
    /// # Errors
    ///
    /// [`ColdError::Invalid`] if the signature does not verify for this
    /// block: the answer belongs to another request, or was mistyped in
    /// a way the check missed.
    pub fn attach(&self, mut block: Block) -> Result<Block, ColdError> {
        block.signature = self.signature.to_vec();
        verify_block(&block).map_err(|e| ColdError::Invalid(e.to_string()))?;
        Ok(block)
    }
}

/// A human-readable line saying what a request asks, for the signer to
/// show before signing. Amounts are in micro-units.
pub fn describe(request: &ColdRequest) -> String {
    match request.kind {
        ColdKind::Open => "open the account (balance 0)".to_string(),
        ColdKind::Receive => format!(
            "receive {} from payment {}",
            request.amount,
            &hex::encode(request.field)[..16]
        ),
        ColdKind::Send => format!(
            "pay {} to account {}",
            request.amount,
            &hex::encode(request.field)[..16]
        ),
    }
}

/// The signer's side: check a request against its record, sign it, and
/// return the answer, the signed block and the new record. The caller
/// must store the new record (raising the high-water mark) **before**
/// showing the answer.
///
/// # Errors
///
/// Any [`ColdError`] of [`rebuild`]; [`ColdError::Locked`] if `head` is
/// `None` (no record).
pub fn sign_request(
    key: &SigningKey,
    head: Option<&Head>,
    request: &ColdRequest,
) -> Result<(ColdAnswer, Block, Head), ColdError> {
    let head = head.ok_or(ColdError::Locked)?;
    let account = key.verifying_key().to_bytes();
    let mut block = rebuild(&account, head, request)?;
    let hash = hex::decode(&block.hash).map_err(|_| ColdError::Malformed)?;
    let signature = key.sign(&hash).to_bytes();
    block.signature = signature.to_vec();
    verify_block(&block).map_err(|e| ColdError::Invalid(e.to_string()))?;
    let next = Head::after(&block);
    Ok((ColdAnswer { signature }, block, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn other() -> [u8; 32] {
        SigningKey::from_bytes(&[8u8; 32])
            .verifying_key()
            .to_bytes()
    }

    fn open() -> ColdRequest {
        ColdRequest {
            kind: ColdKind::Open,
            position: 1,
            amount: 0,
            timestamp: 1_800_000_000,
            field: [0; 32],
            previous: [0; 4],
        }
    }

    #[test]
    fn codes_round_trip_and_have_the_stated_lengths() {
        let request = ColdRequest {
            kind: ColdKind::Send,
            position: 3,
            amount: 4_000_000,
            timestamp: 1_800_000_100,
            field: other(),
            previous: [1, 2, 3, 4],
        };
        let code = request.to_code();
        assert_eq!(code.replace('-', "").len(), 85);
        assert_eq!(ColdRequest::from_code(&code).unwrap(), request);
        // Case, spaces and look-alike letters don't matter.
        let sloppy = code
            .to_lowercase()
            .replace('-', " ")
            .replace('1', "l")
            .replace('0', "o");
        assert_eq!(ColdRequest::from_code(&sloppy).unwrap(), request);
        let answer = ColdAnswer {
            signature: [9u8; 64],
        };
        assert_eq!(answer.to_code().replace('-', "").len(), 106);
        assert_eq!(ColdAnswer::from_code(&answer.to_code()).unwrap(), answer);
        assert_eq!(account_code(&other()).replace('-', "").len(), 55);
        assert_eq!(read_account_code(&account_code(&other())).unwrap(), other());
    }

    #[test]
    fn typing_mistakes_are_caught() {
        let code = open().to_code();
        let mut wrong: Vec<char> = code.chars().collect();
        let i = wrong.iter().position(|c| *c != '-').unwrap() + 5;
        wrong[i] = if wrong[i] == 'Z' { 'Y' } else { 'Z' };
        let wrong: String = wrong.into_iter().collect();
        assert!(ColdRequest::from_code(&wrong).is_err());
        assert!(matches!(
            ColdRequest::from_code(&code[..code.len() - 2]),
            Err(ColdError::BadLength { .. })
        ));
        assert_eq!(
            ColdRequest::from_code("U"),
            Err(ColdError::BadCharacter('U'))
        );
        // An answer code is not a request code, even at the right length.
        let answer = ColdAnswer { signature: [1; 64] }.to_code();
        assert!(ColdRequest::from_code(&answer).is_err());
    }

    #[test]
    fn both_sides_build_the_same_block_and_the_signature_verifies() {
        let k = key();
        let account = k.verifying_key().to_bytes();
        let (answer, block, head) = sign_request(&k, Some(&Head::empty()), &open()).unwrap();
        let watched = rebuild(&account, &Head::empty(), &open()).unwrap();
        let attached = answer.attach(watched).unwrap();
        assert_eq!(
            (attached.hash, attached.signature),
            (block.hash.clone(), block.signature.clone())
        );
        assert_eq!(head.position, 1);
        // The request for a block round-trips through the block.
        assert_eq!(ColdRequest::for_block(&block, 0).unwrap(), open());
    }

    #[test]
    fn the_signer_refuses_at_or_below_its_high_water_mark() {
        let k = key();
        let (_, open_block, head) = sign_request(&k, Some(&Head::empty()), &open()).unwrap();
        let receive = ColdRequest {
            kind: ColdKind::Receive,
            position: 2,
            amount: 20,
            timestamp: 1_800_000_050,
            field: [5; 32],
            previous: hex32(&open_block.hash).unwrap()[..4].try_into().unwrap(),
        };
        let (_, received, head) = sign_request(&k, Some(&head), &receive).unwrap();
        assert_eq!(head.balance, 20);
        assert_eq!(ColdRequest::for_block(&received, 0).unwrap(), receive);
        let pay = |position, amount, previous: &str| ColdRequest {
            kind: ColdKind::Send,
            position,
            amount,
            timestamp: 1_800_000_100,
            field: other(),
            previous: hex32(previous).unwrap()[..4].try_into().unwrap(),
        };
        let first = pay(3, 4, &received.hash);
        let (_, sent, after) = sign_request(&k, Some(&head), &first).unwrap();
        assert_eq!((after.position, after.balance), (3, 16));
        // The same request again, and another block for position 3.
        assert_eq!(
            sign_request(&k, Some(&after), &first).err(),
            Some(ColdError::BelowHighWater {
                position: 3,
                high_water: 3
            })
        );
        assert!(matches!(
            sign_request(&k, Some(&after), &pay(3, 9, &received.hash)).err(),
            Some(ColdError::BelowHighWater { .. })
        ));
        assert!(matches!(
            sign_request(&k, Some(&after), &pay(5, 1, &sent.hash)).err(),
            Some(ColdError::Gap {
                position: 5,
                expected: 4
            })
        ));
        assert_eq!(
            sign_request(&k, Some(&after), &pay(4, 1, &received.hash)).err(),
            Some(ColdError::PreviousMismatch)
        );
        assert!(matches!(
            sign_request(&k, Some(&after), &pay(4, 17, &sent.hash)).err(),
            Some(ColdError::Insufficient {
                balance: 16,
                amount: 17
            })
        ));
        let mut to_self = pay(4, 1, &sent.hash);
        to_self.field = k.verifying_key().to_bytes();
        assert_eq!(
            sign_request(&k, Some(&after), &to_self).err(),
            Some(ColdError::SelfSend)
        );
        assert_eq!(
            sign_request(&k, None, &pay(4, 1, &sent.hash)).err(),
            Some(ColdError::Locked)
        );
        sign_request(&k, Some(&after), &pay(4, 1, &sent.hash)).unwrap();
    }

    #[test]
    fn an_answer_for_another_request_does_not_attach() {
        let k = key();
        let account = k.verifying_key().to_bytes();
        let (answer, _, _) = sign_request(&k, Some(&Head::empty()), &open()).unwrap();
        let mut later = open();
        later.timestamp += 1;
        let block = rebuild(&account, &Head::empty(), &later).unwrap();
        assert!(matches!(answer.attach(block), Err(ColdError::Invalid(_))));
    }
}
