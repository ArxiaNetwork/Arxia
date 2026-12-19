//! Offline settlement between separate processes.
//!
//! Each invocation is one device doing one thing: a wallet signing a
//! payment, a witness confirming it, a receiver crediting it. Devices
//! share nothing but the files they hand to each other, which stand in
//! for radio packets: a bundle is a sequence of frames, each small
//! enough for one LoRa packet (see `arxia_lattice::bundle`).
//!
//! State lives in a redb database per device and survives between
//! invocations. Every block is on storage before the file that carries
//! it is written.
//!
//! This is a demonstration of the settlement rules end to end. It is
//! not the node: keys and seeds are kept in plain files, there is no
//! transport, and none of the requirements of
//! `docs/SECURITY_INTERFACES.md` are claimed.
//!
//! ```text
//! offline_settlement authority-init --dir AUTH
//! offline_settlement init     --data DIR [--seed HEX]
//! offline_settlement network  --issuers AUTH/issuers.json --witness KEY:WEIGHT... --out NET
//! offline_settlement certify  --dir AUTH --account KEY --amount N --out CERT
//! offline_settlement open     --data DIR --network NET [--certificate CERT]
//! offline_settlement pay      --data DIR --network NET --to KEY --amount N --out BUNDLE [--bundle full|delta]
//! offline_settlement witness  --data DIR --network NET --in BUNDLE --out CONFIRMATION
//! offline_settlement receive  --data DIR --network NET --in BUNDLE [--confirmation FILE]...
//! offline_settlement settle   --data DIR --network NET --in BUNDLE --confirmation FILE...
//! offline_settlement balance  --data DIR --network NET
//! ```
//!
//! Passing on what a device has learned, so that a double spend seen
//! by one witness freezes the account everywhere:
//!
//! ```text
//! offline_settlement proofs   --data DIR --network NET --out PROOFS
//! offline_settlement ingest   --data DIR --network NET --in BUNDLE_OR_PROOFS
//! offline_settlement attest   --data WITNESS --network NET --in BUNDLE --synced UNIX [--now UNIX] --out ATTESTATION
//! ```
//!
//! `proofs` and `ingest` print one line per frozen account:
//! `frozen ACCOUNT NONCE`. `attest` is a witness's signed statement of
//! when it last synced with a quorum (see [`attest`]).
//!
//! A reserve, for paying where no witness is in reach, is a second
//! device funded by an ordinary payment and then certified:
//!
//! ```text
//! offline_settlement request  --data RESERVE --network NET --out BUNDLE
//! offline_settlement witness  --data WITNESS --network NET --in BUNDLE --out CONFIRMATION
//! offline_settlement reserve  --data RESERVE --network NET --confirmation FILE...
//! offline_settlement receive  --data DIR --network NET --in BUNDLE --mode isolated
//! ```
//!
//! Amounts are in micro-ARX.
//!
//! If the environment variable `ARXIA_PASSPHRASE_FILE` names a file,
//! its first line is the passphrase that seals the device's signing
//! seed at rest (Argon2id and ChaCha20-Poly1305): a new seed is stored
//! sealed, a seed in clear is sealed on the next open, and a sealed
//! seed cannot be opened without it. `ARXIA_KDF_MEMORY_KIB` sets the
//! Argon2id memory for a seed sealed from now on (default 19456).
//!
//! `init --seed HEX` creates the device from a known seed, for
//! example one derived from a backup. Restoring a device this way
//! gives it the key, not the history: see `ingest`.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use arxia_core::ArxiaError;
use arxia_finality::witness::{receive_final, Witness, WitnessRoster};
use arxia_lattice::bundle::{decode, encode, Frame};
use arxia_lattice::durable::KdfParams;
use arxia_lattice::witness::WitnessConfirmation;
use arxia_lattice::{
    BlockType, DurableWallet, EquivocationProof, IssuanceCertificate, IssuancePolicy,
    ReserveCertificate, WalletConfig,
};
use arxia_storage_redb::RedbStorage;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

type Outcome<T> = Result<T, Box<dyn Error>>;
type Device = DurableWallet<RedbStorage>;

/// Issuer public keys and how many must sign.
#[derive(Serialize, Deserialize)]
struct Issuers {
    threshold: usize,
    issuers: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct WitnessEntry {
    key: String,
    weight: u64,
}

/// What every device of one network is configured with.
#[derive(Serialize, Deserialize)]
struct Network {
    threshold: usize,
    issuers: Vec<String>,
    witnesses: Vec<WitnessEntry>,
}

/// Command-line flags, in order of appearance.
struct Flags(Vec<(String, String)>);

impl Flags {
    fn parse(args: &[String]) -> Outcome<Self> {
        let mut flags = Vec::new();
        let mut rest = args.iter();
        while let Some(name) = rest.next() {
            let name = name
                .strip_prefix("--")
                .ok_or_else(|| format!("expected a --flag, got '{name}'"))?;
            let value = rest
                .next()
                .ok_or_else(|| format!("--{name} needs a value"))?;
            flags.push((name.to_string(), value.clone()));
        }
        Ok(Self(flags))
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(flag, _)| flag == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }

    fn one(&self, name: &str) -> Outcome<&str> {
        match self.all(name).as_slice() {
            [value] => Ok(value),
            [] => Err(format!("--{name} is required").into()),
            _ => Err(format!("--{name} was given more than once").into()),
        }
    }

    fn optional(&self, name: &str) -> Outcome<Option<&str>> {
        match self.all(name).as_slice() {
            [] => Ok(None),
            [value] => Ok(Some(value)),
            _ => Err(format!("--{name} was given more than once").into()),
        }
    }

    fn amount(&self) -> Outcome<u64> {
        Ok(self.one("amount")?.parse()?)
    }
}

fn key_from_hex(text: &str) -> Outcome<[u8; 32]> {
    let bytes = hex::decode(text.trim())?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "a key must be 32 bytes of hex".into())
}

fn policy(threshold: usize, issuers: &[String]) -> Outcome<IssuancePolicy> {
    let keys = issuers
        .iter()
        .map(|key| key_from_hex(key))
        .collect::<Outcome<Vec<_>>>()?;
    Ok(IssuancePolicy::new(keys, threshold)?)
}

impl Network {
    fn load(path: &str) -> Outcome<Self> {
        Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
    }

    fn roster(&self) -> Outcome<WitnessRoster> {
        let entries = self
            .witnesses
            .iter()
            .map(|entry| Ok((key_from_hex(&entry.key)?, entry.weight)))
            .collect::<Outcome<Vec<_>>>()?;
        Ok(WitnessRoster::new(entries)?)
    }

    fn config(&self) -> Outcome<WalletConfig> {
        Ok(WalletConfig {
            issuance: Some(policy(self.threshold, &self.issuers)?),
            witnesses: Some(self.roster()?),
        })
    }
}

/// The passphrase from `ARXIA_PASSPHRASE_FILE`, if set.
fn passphrase() -> Outcome<Option<Vec<u8>>> {
    match std::env::var_os("ARXIA_PASSPHRASE_FILE") {
        None => Ok(None),
        Some(path) => {
            let text = fs::read_to_string(path)?;
            let line = text.lines().next().unwrap_or("");
            if line.is_empty() {
                return Err("the passphrase file is empty".into());
            }
            Ok(Some(line.as_bytes().to_vec()))
        }
    }
}

fn kdf_params() -> Outcome<KdfParams> {
    let mut params = KdfParams::DEFAULT;
    if let Some(memory) = std::env::var_os("ARXIA_KDF_MEMORY_KIB") {
        params.memory_kib = memory.to_string_lossy().parse()?;
    }
    Ok(params)
}

/// 32 random bytes from the workspace's cryptographic source.
fn random32() -> [u8; 32] {
    arxia_lattice::Wallet::new().seed()
}

/// Open (or create) the wallet in `data`, with `seed` for a new one.
fn open_wallet(data: &str, config: WalletConfig, seed: Option<[u8; 32]>) -> Outcome<Device> {
    let storage = database(data)?;
    let new_seed = move || seed.unwrap_or_else(random32);
    Ok(match passphrase()? {
        Some(passphrase) => DurableWallet::open_with_passphrase(
            storage,
            config,
            &passphrase,
            kdf_params()?,
            move || {
                let mut bytes = [0u8; 60];
                bytes[..32].copy_from_slice(&new_seed());
                bytes[32..].copy_from_slice(&random32()[..28]);
                bytes
            },
        )?,
        None => DurableWallet::open_with_entropy(storage, config, new_seed)?,
    })
}

fn database(data: &str) -> Outcome<RedbStorage> {
    fs::create_dir_all(data)?;
    Ok(RedbStorage::open(Path::new(data).join("wallet.redb"))?)
}

/// Open the device in `--data` under the configuration in `--network`.
fn device(flags: &Flags) -> Outcome<(Device, Network)> {
    let network = Network::load(flags.one("network")?)?;
    let wallet = open_wallet(flags.one("data")?, network.config()?, None)?;
    Ok((wallet, network))
}

fn authority_init(flags: &Flags) -> Outcome<()> {
    let dir = PathBuf::from(flags.one("dir")?);
    fs::create_dir_all(&dir)?;
    let mut issuers = Vec::new();
    for index in 0..3 {
        // A wallet is the workspace's way to obtain a fresh key.
        let seed = arxia_lattice::Wallet::new().seed();
        let key = SigningKey::from_bytes(&seed);
        fs::write(dir.join(format!("issuer-{index}.seed")), hex::encode(seed))?;
        issuers.push(hex::encode(key.verifying_key().to_bytes()));
    }
    let issuers = Issuers {
        threshold: 2,
        issuers,
    };
    fs::write(
        dir.join("issuers.json"),
        serde_json::to_string_pretty(&issuers)?,
    )?;
    Ok(())
}

fn certify(flags: &Flags) -> Outcome<()> {
    let dir = PathBuf::from(flags.one("dir")?);
    let issuers: Issuers = serde_json::from_str(&fs::read_to_string(dir.join("issuers.json"))?)?;
    let policy = policy(issuers.threshold, &issuers.issuers)?;
    let mut certificate = IssuanceCertificate::new(flags.one("account")?, flags.amount()?)?;
    for index in 0..issuers.threshold {
        let seed = key_from_hex(&fs::read_to_string(
            dir.join(format!("issuer-{index}.seed")),
        )?)?;
        certificate.sign(&policy, &SigningKey::from_bytes(&seed))?;
    }
    fs::write(flags.one("out")?, certificate.to_bytes())?;
    Ok(())
}

fn init(flags: &Flags) -> Outcome<()> {
    let seed = flags.optional("seed")?.map(key_from_hex).transpose()?;
    let wallet = open_wallet(flags.one("data")?, WalletConfig::default(), seed)?;
    if let Some(seed) = seed {
        if wallet.wallet().seed() != seed {
            return Err("this device already holds a different seed".into());
        }
    }
    println!("{}", wallet.id());
    Ok(())
}

fn network(flags: &Flags) -> Outcome<()> {
    let issuers: Issuers = serde_json::from_str(&fs::read_to_string(flags.one("issuers")?)?)?;
    let witnesses = flags
        .all("witness")
        .into_iter()
        .map(|entry| {
            let (key, weight) = entry.split_once(':').ok_or("--witness takes KEY:WEIGHT")?;
            Ok(WitnessEntry {
                key: key.to_string(),
                weight: weight.parse()?,
            })
        })
        .collect::<Outcome<Vec<_>>>()?;
    let network = Network {
        threshold: issuers.threshold,
        issuers: issuers.issuers,
        witnesses,
    };
    // Refuse to write a configuration no device could load.
    network.config()?;
    fs::write(flags.one("out")?, serde_json::to_string_pretty(&network)?)?;
    Ok(())
}

fn open(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    match flags.optional("certificate")? {
        Some(path) => {
            let certificate = IssuanceCertificate::from_bytes(&fs::read(path)?)?;
            wallet.open_certified(&certificate)?;
        }
        None => {
            wallet.open_account(0)?;
        }
    }
    println!("{}", wallet.balance());
    Ok(())
}

fn pay(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    // The payment is on storage before the bundle is written.
    let payment = wallet.send(flags.one("to")?, flags.amount()?)?;
    // `full` carries the whole history; `delta` starts at this device's
    // last settled block (see `settle`), so its size follows recent
    // activity rather than the age of the account.
    let bundle = match flags.optional("bundle")? {
        None | Some("full") => wallet.payment_bundle(&payment)?,
        Some("delta") => wallet.delta_bundle(&payment),
        Some(other) => return Err(format!("unknown bundle kind '{other}'").into()),
    };
    fs::write(flags.one("out")?, encode(&bundle)?)?;
    println!("{}", wallet.balance());
    Ok(())
}

fn witness(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    let frames = decode(&fs::read(flags.one("in")?)?)?;
    let (payment, _confirmations) = wallet.ingest_bundle(&frames)?;
    // The ledger accepts again a block it already holds, even at a
    // frozen position. A witness must not sign it again: once it holds
    // the proof, every confirmation for that position is void.
    if let Some(proof) = wallet.wallet().ledger().equivocation_for(&payment.account) {
        if payment.nonce >= proof.nonce() {
            return Err(format!(
                "account {} is frozen from position {} by an equivocation proof",
                payment.account,
                proof.nonce()
            )
            .into());
        }
    }
    // Confirming stores the payment in the witness's own ledger first;
    // a different block for the same account position is refused.
    let confirmation = Witness::new(wallet).confirm(&payment)?;
    fs::write(
        flags.one("out")?,
        encode(&[Frame::Confirmation(confirmation)])?,
    )?;
    Ok(())
}

/// The confirmations in the files given as `--confirmation`.
fn confirmation_files(flags: &Flags) -> Outcome<Vec<WitnessConfirmation>> {
    let mut confirmations = Vec::new();
    for path in flags.all("confirmation") {
        for frame in decode(&fs::read(path)?)? {
            if let Frame::Confirmation(confirmation) = frame {
                confirmations.push(confirmation);
            }
        }
    }
    Ok(confirmations)
}

/// Ask for a confirmation of this device's latest block: the bundle a
/// witness needs to replay it.
fn request(flags: &Flags) -> Outcome<()> {
    let (wallet, _network) = device(flags)?;
    let latest = wallet
        .chain()
        .last()
        .ok_or("this device has no block yet")?
        .clone();
    fs::write(flags.one("out")?, encode(&wallet.payment_bundle(&latest)?)?)?;
    Ok(())
}

/// Turn this device into a certified reserve. Its chain must be an
/// empty opening followed by the RECEIVE of the funding payment, and
/// the confirmations must be of that RECEIVE.
fn reserve(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    let [opening, received] = wallet.chain() else {
        return Err("a reserve is an empty account that received exactly one payment".into());
    };
    let BlockType::Receive { source_hash } = &received.block_type else {
        return Err("the second block of a reserve must be a RECEIVE".into());
    };
    let funding = wallet
        .history()?
        .into_iter()
        .find(|block| block.hash == *source_hash)
        .ok_or("the funding payment is not on this device")?;
    let certificate = ReserveCertificate::new(
        funding,
        opening.clone(),
        received.clone(),
        confirmation_files(flags)?,
    )?;
    // Verified against the roster, then kept: every later payment
    // from this device carries it.
    wallet.ingest_reserve(&certificate)?;
    println!("{}", certificate.amount());
    Ok(())
}

fn receive(flags: &Flags) -> Outcome<()> {
    let (mut wallet, network) = device(flags)?;
    let frames = decode(&fs::read(flags.one("in")?)?)?;
    let (payment, mut confirmations) = wallet.ingest_bundle(&frames)?;
    confirmations.extend(confirmation_files(flags)?);
    match flags.optional("mode")? {
        None | Some("final") => {}
        Some("isolated") => {
            // No witness in reach: only a payment from a certified
            // reserve is credited, and the ledger bounds it by the
            // certified amount.
            if wallet
                .wallet()
                .ledger()
                .reserve_for(&payment.account)
                .is_none()
            {
                return Err("an isolated payment must come from a certified reserve".into());
            }
            wallet.receive(&payment)?;
            println!("{}", wallet.balance());
            return Ok(());
        }
        Some(other) => return Err(format!("unknown mode '{other}'").into()),
    }
    // Credited only when the witnesses that confirmed this exact block
    // hold more than two thirds of the roster weight.
    receive_final(&mut wallet, &payment, &confirmations, &network.roster()?)?;
    println!("{}", wallet.balance());
    Ok(())
}

/// Record that this device's own payment was settled: the payment from
/// the bundle it sent, with the confirmations the witnesses returned.
/// The next `pay --bundle delta` starts from it.
fn settle(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    let payment = decode(&fs::read(flags.one("in")?)?)?
        .into_iter()
        .find_map(|frame| match frame {
            Frame::Payment(block) => Some(block),
            _ => None,
        })
        .ok_or("the bundle holds no payment")?;
    if payment.account != wallet.id() {
        return Err("the payment is not from this device".into());
    }
    // Verified against the roster: kept only if the confirmations of
    // this exact block hold more than two thirds of the weight.
    wallet.ingest_settlement(&payment, &confirmation_files(flags)?)?;
    println!("{}", wallet.balance());
    Ok(())
}

fn balance(flags: &Flags) -> Outcome<()> {
    let (wallet, _network) = device(flags)?;
    println!("{}", wallet.balance());
    Ok(())
}

/// The equivocation proofs this device holds, two frames each.
fn proof_frames(wallet: &Device) -> Vec<Frame> {
    let mut frames = Vec::new();
    for proof in wallet.wallet().ledger().equivocations() {
        let (first, second) = proof.blocks();
        frames.push(Frame::EquivocationBlock(first.clone()));
        frames.push(Frame::EquivocationBlock(second.clone()));
    }
    frames
}

fn print_frozen(wallet: &Device) {
    for proof in wallet.wallet().ledger().equivocations() {
        println!("frozen {} {}", proof.account(), proof.nonce());
    }
}

/// Write the equivocation proofs this device holds, for other nodes.
fn proofs(flags: &Flags) -> Outcome<()> {
    let (wallet, _network) = device(flags)?;
    fs::write(flags.one("out")?, encode(&proof_frames(&wallet))?)?;
    print_frozen(&wallet);
    Ok(())
}

/// Take in what another node passed on: equivocation proofs, and/or a
/// payment bundle it accepted. Nothing is confirmed or credited.
///
/// A payment that conflicts with a block this device holds is not an
/// error here: the device keeps the pair as a proof and freezes the
/// account, which is what passing the bundle on is for. Proofs are
/// taken in first, so a payment from an account they freeze is
/// refused rather than stored.
fn ingest(flags: &Flags) -> Outcome<()> {
    let (mut wallet, _network) = device(flags)?;
    let frames = decode(&fs::read(flags.one("in")?)?)?;
    let (proof_blocks, rest): (Vec<Frame>, Vec<Frame>) = frames
        .into_iter()
        .partition(|frame| matches!(frame, Frame::EquivocationBlock(_)));
    let proof_blocks: Vec<_> = proof_blocks
        .into_iter()
        .filter_map(|frame| match frame {
            Frame::EquivocationBlock(block) => Some(block),
            _ => None,
        })
        .collect();
    if !proof_blocks.len().is_multiple_of(2) {
        return Err("equivocation blocks come in pairs".into());
    }
    for pair in proof_blocks.chunks_exact(2) {
        let proof = EquivocationProof::new(pair[0].clone(), pair[1].clone())?;
        wallet.ingest_equivocation(&proof)?;
    }
    if rest.iter().any(|frame| matches!(frame, Frame::Payment(_))) {
        let outcome = wallet
            .ingest_bundle(&rest)
            .and_then(|(payment, _confirmations)| wallet.ingest(&payment).map(|()| payment));
        match outcome {
            Ok(payment) => println!(
                "accepted {} {} {}",
                payment.account, payment.nonce, payment.hash
            ),
            Err(error @ (ArxiaError::NonceConflict { .. } | ArxiaError::Equivocation { .. })) => {
                println!("refused: {error}");
            }
            Err(error) => return Err(error.into()),
        }
    }
    print_frozen(&wallet);
    Ok(())
}

/// Domain prefix of a freshness attestation. This is a convention of
/// the Reticulum adapter, not one of Arxia's settlement rules.
const FRESHNESS_DOMAIN: &[u8] = b"arxia-rns-freshness-v1";

/// A witness's signed statement that, when it confirmed the payment in
/// `--in`, it had last synced with a quorum of the roster at
/// `--synced` (Unix seconds, 0 for never). A receiver can then give no
/// weight to a confirmation from a witness that was cut off.
///
/// Signed message: domain, witness key (32), block hash (32), synced
/// (4, big-endian), issued (4, big-endian). Output: synced, issued,
/// signature: 72 bytes. Prints `ACCOUNT NONCE HASH` of the payment.
fn attest(flags: &Flags) -> Outcome<()> {
    let (wallet, _network) = device(flags)?;
    let frames = decode(&fs::read(flags.one("in")?)?)?;
    let payment = frames
        .iter()
        .find_map(|frame| match frame {
            Frame::Payment(block) => Some(block),
            _ => None,
        })
        .ok_or("the bundle holds no payment")?;
    let synced: u32 = flags.one("synced")?.parse()?;
    let issued: u32 = match flags.optional("now")? {
        Some(now) => now.parse()?,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .try_into()?,
    };
    let hash = key_from_hex(&payment.hash)?;
    let key = SigningKey::from_bytes(&wallet.wallet().seed());
    let mut message = FRESHNESS_DOMAIN.to_vec();
    message.extend_from_slice(&key.verifying_key().to_bytes());
    message.extend_from_slice(&hash);
    message.extend_from_slice(&synced.to_be_bytes());
    message.extend_from_slice(&issued.to_be_bytes());
    let mut out = Vec::with_capacity(72);
    out.extend_from_slice(&synced.to_be_bytes());
    out.extend_from_slice(&issued.to_be_bytes());
    out.extend_from_slice(&key.sign(&message).to_bytes());
    fs::write(flags.one("out")?, out)?;
    println!("{} {} {}", payment.account, payment.nonce, payment.hash);
    Ok(())
}

/// Dispatch one command line.
pub fn run(args: &[String]) -> Outcome<()> {
    let (command, rest) = args.split_first().ok_or("a command is required")?;
    let flags = Flags::parse(rest)?;
    match command.as_str() {
        "authority-init" => authority_init(&flags),
        "certify" => certify(&flags),
        "init" => init(&flags),
        "network" => network(&flags),
        "open" => open(&flags),
        "pay" => pay(&flags),
        "witness" => witness(&flags),
        "request" => request(&flags),
        "reserve" => reserve(&flags),
        "receive" => receive(&flags),
        "settle" => settle(&flags),
        "balance" => balance(&flags),
        "proofs" => proofs(&flags),
        "ingest" => ingest(&flags),
        "attest" => attest(&flags),
        other => Err(format!("unknown command '{other}'").into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(error) = run(&args) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
