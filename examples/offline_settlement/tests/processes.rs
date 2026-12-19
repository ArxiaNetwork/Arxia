//! Settlement between separate operating-system processes.
//!
//! Every step below is one run of the example binary. The processes
//! share no memory: each device keeps its own database, and the only
//! things that pass between devices are files of frames.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const ARX: u64 = 1_000_000;

/// A directory holding an authority, a network file and devices.
struct World {
    root: tempfile::TempDir,
    network: String,
    witnesses: Vec<String>,
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_offline_settlement"))
        .args(args)
        .output()
        .expect("the example binary runs")
}

/// Run a step that must succeed and return what it printed.
fn ok(args: &[&str]) -> String {
    let output = run(args);
    assert!(
        output.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// Run a step that must be refused and return the reason.
fn refused(args: &[&str]) -> String {
    let output = run(args);
    assert!(!output.status.success(), "{args:?} was expected to fail");
    String::from_utf8_lossy(&output.stderr).trim().to_string()
}

impl World {
    /// An authority and three witnesses of equal weight.
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = |name: &str| root.path().join(name).to_string_lossy().to_string();
        ok(&["authority-init", "--dir", &path("authority")]);

        let witnesses: Vec<String> = (0..3).map(|i| path(&format!("witness-{i}"))).collect();
        let mut args: Vec<String> = vec![
            "network".into(),
            "--issuers".into(),
            Path::new(&path("authority"))
                .join("issuers.json")
                .to_string_lossy()
                .to_string(),
            "--out".into(),
            path("network.json"),
        ];
        for witness in &witnesses {
            let key = ok(&["init", "--data", witness]);
            args.push("--witness".into());
            args.push(format!("{key}:10"));
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ok(&args);

        Self {
            network: path("network.json"),
            witnesses,
            root,
        }
    }

    fn path(&self, name: &str) -> String {
        self.root.path().join(name).to_string_lossy().to_string()
    }

    /// Create a device and return its account key.
    fn device(&self, name: &str) -> String {
        ok(&["init", "--data", &self.path(name)])
    }

    /// Open a device's account, with a certified balance or empty.
    fn open(&self, name: &str, key: &str, balance: Option<u64>) {
        let data = self.path(name);
        let mut args = vec!["open", "--data", &data, "--network", &self.network];
        let certificate = self.path(&format!("{name}.certificate"));
        let amount = balance.unwrap_or(0).to_string();
        if balance.is_some() {
            ok(&[
                "certify",
                "--dir",
                &self.path("authority"),
                "--account",
                key,
                "--amount",
                &amount,
                "--out",
                &certificate,
            ]);
            args.extend(["--certificate", &certificate]);
        }
        ok(&args);
    }

    fn balance(&self, name: &str) -> u64 {
        ok(&[
            "balance",
            "--data",
            &self.path(name),
            "--network",
            &self.network,
        ])
        .parse()
        .unwrap()
    }

    /// `from` signs a payment; the bundle lands in a file.
    fn pay(&self, from: &str, to_key: &str, amount: u64, bundle: &str) -> PathBuf {
        let out = self.path(bundle);
        ok(&[
            "pay",
            "--data",
            &self.path(from),
            "--network",
            &self.network,
            "--to",
            to_key,
            "--amount",
            &amount.to_string(),
            "--out",
            &out,
        ]);
        PathBuf::from(out)
    }

    /// Ask every witness to confirm a bundle. Returns the confirmation
    /// files of those that did, and the reasons of those that did not.
    fn confirm(&self, bundle: &Path, tag: &str) -> (Vec<String>, Vec<String>) {
        let mut files = Vec::new();
        let mut reasons = Vec::new();
        for (index, witness) in self.witnesses.iter().enumerate() {
            let out = self.path(&format!("{tag}.confirmation-{index}"));
            let output = run(&[
                "witness",
                "--data",
                witness,
                "--network",
                &self.network,
                "--in",
                &bundle.to_string_lossy(),
                "--out",
                &out,
            ]);
            if output.status.success() {
                files.push(out);
            } else {
                reasons.push(String::from_utf8_lossy(&output.stderr).trim().to_string());
            }
        }
        (files, reasons)
    }

    fn receive_args(&self, name: &str, bundle: &Path, confirmations: &[String]) -> Vec<String> {
        let mut args = vec![
            "receive".to_string(),
            "--data".into(),
            self.path(name),
            "--network".into(),
            self.network.clone(),
            "--in".into(),
            bundle.to_string_lossy().to_string(),
        ];
        for confirmation in confirmations {
            args.push("--confirmation".into());
            args.push(confirmation.clone());
        }
        args
    }

    fn receive(&self, name: &str, bundle: &Path, confirmations: &[String]) {
        let args = self.receive_args(name, bundle, confirmations);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ok(&args);
    }

    fn receive_refused(&self, name: &str, bundle: &Path, confirmations: &[String]) -> String {
        let args = self.receive_args(name, bundle, confirmations);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        refused(&args)
    }
}

#[test]
fn two_payments_settle_between_separate_processes() {
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    let carol = world.device("carol");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    world.open("carol", &carol, None);

    // Alice pays Bob.
    let bundle = world.pay("alice", &bob, 30 * ARX, "alice-to-bob");
    let (confirmations, reasons) = world.confirm(&bundle, "first");
    assert_eq!(confirmations.len(), 3, "{reasons:?}");
    world.receive("bob", &bundle, &confirmations);
    assert_eq!(world.balance("alice"), 70 * ARX);
    assert_eq!(world.balance("bob"), 30 * ARX);

    // Bob pays Carol with what he just received.
    let bundle = world.pay("bob", &carol, 20 * ARX, "bob-to-carol");
    let (confirmations, reasons) = world.confirm(&bundle, "second");
    assert_eq!(confirmations.len(), 3, "{reasons:?}");
    world.receive("carol", &bundle, &confirmations);

    assert_eq!(world.balance("alice"), 70 * ARX);
    assert_eq!(world.balance("bob"), 10 * ARX);
    assert_eq!(world.balance("carol"), 20 * ARX);
}

#[test]
fn a_payment_is_not_credited_without_enough_confirmations() {
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);

    let bundle = world.pay("alice", &bob, 30 * ARX, "alice-to-bob");
    let reason = world.receive_refused("bob", &bundle, &[]);
    assert!(reason.contains("not final"), "{reason}");

    let (confirmations, _) = world.confirm(&bundle, "first");
    let reason = world.receive_refused("bob", &bundle, &confirmations[..2]);
    assert!(reason.contains("not final"), "{reason}");
    assert_eq!(world.balance("bob"), 0);

    // With the third confirmation the same bundle is credited.
    world.receive("bob", &bundle, &confirmations);
    assert_eq!(world.balance("bob"), 30 * ARX);
}

#[test]
fn a_restored_copy_of_a_wallet_cannot_pay_a_second_time() {
    // Alice copies her device's storage, pays Bob, then restores the
    // copy and pays Dave with the same funds. The restored device has
    // no memory of the first payment and signs the second one.
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    let dave = world.device("dave");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    world.open("dave", &dave, None);

    std::fs::create_dir_all(world.path("alice-copy")).unwrap();
    std::fs::copy(
        Path::new(&world.path("alice")).join("wallet.redb"),
        Path::new(&world.path("alice-copy")).join("wallet.redb"),
    )
    .unwrap();

    let to_bob = world.pay("alice", &bob, 80 * ARX, "alice-to-bob");
    let (confirmations, _) = world.confirm(&to_bob, "first");
    world.receive("bob", &to_bob, &confirmations);
    assert_eq!(world.balance("bob"), 80 * ARX);

    let to_dave = world.pay("alice-copy", &dave, 80 * ARX, "alice-to-dave");

    // Every witness refuses: it already holds another block for that
    // position of Alice's account.
    let (confirmations, reasons) = world.confirm(&to_dave, "second");
    assert!(confirmations.is_empty());
    assert_eq!(reasons.len(), 3);
    assert!(
        reasons
            .iter()
            .all(|reason| reason.contains("nonce conflict")),
        "{reasons:?}"
    );

    world.receive_refused("dave", &to_dave, &[]);
    assert_eq!(world.balance("dave"), 0);
    assert_eq!(world.balance("bob"), 80 * ARX);
}

#[test]
fn a_reserve_pays_a_receiver_with_no_witness_in_reach() {
    let world = World::new();
    let alice = world.device("alice");
    let reserve = world.device("reserve");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("reserve", &reserve, None);
    world.open("bob", &bob, None);

    // Alice funds the reserve with an ordinary, witnessed payment.
    let funding = world.pay("alice", &reserve, 20 * ARX, "funding");
    let (confirmations, _) = world.confirm(&funding, "funding");
    world.receive("reserve", &funding, &confirmations);

    // The witnesses confirm the reserve's RECEIVE; the reserve is
    // certified.
    let request = world.path("reserve.request");
    ok(&[
        "request",
        "--data",
        &world.path("reserve"),
        "--network",
        &world.network,
        "--out",
        &request,
    ]);
    let (confirmations, reasons) = world.confirm(Path::new(&request), "reserve");
    assert_eq!(confirmations.len(), 3, "{reasons:?}");
    let certify = |files: &[String]| -> Vec<String> {
        let mut args = vec![
            "reserve".to_string(),
            "--data".into(),
            world.path("reserve"),
            "--network".into(),
            world.network.clone(),
        ];
        for file in files {
            args.push("--confirmation".into());
            args.push(file.clone());
        }
        args
    };
    let too_few = certify(&confirmations[..2]);
    let too_few: Vec<&str> = too_few.iter().map(String::as_str).collect();
    assert!(refused(&too_few).contains("not final"));
    let enough = certify(&confirmations);
    let enough: Vec<&str> = enough.iter().map(String::as_str).collect();
    assert_eq!(ok(&enough), (20 * ARX).to_string());

    // Later, with no witness to ask, the reserve pays Bob.
    let payment = world.pay("reserve", &bob, 5 * ARX, "reserve-to-bob");
    let mut args = world.receive_args("bob", &payment, &[]);
    args.extend(["--mode".to_string(), "isolated".to_string()]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    ok(&args);
    assert_eq!(world.balance("bob"), 5 * ARX);
    assert_eq!(world.balance("reserve"), 15 * ARX);
}

#[test]
fn an_isolated_payment_from_an_ordinary_account_is_refused() {
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);

    let payment = world.pay("alice", &bob, 10 * ARX, "alice-to-bob");
    let mut args = world.receive_args("bob", &payment, &[]);
    args.extend(["--mode".to_string(), "isolated".to_string()]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    assert!(refused(&args).contains("certified reserve"));
    assert_eq!(world.balance("bob"), 0);
}

#[test]
fn delta_bundles_stay_the_same_size_once_payments_settle() {
    // Alice pays Bob five times. After each payment the witnesses'
    // confirmations go back to Alice, who records the settlement; her
    // next delta bundle then starts at that settled block, so from the
    // second payment on every bundle has the same size.
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);

    let mut sizes = Vec::new();
    for round in 0..5 {
        let out = world.path(&format!("delta-{round}"));
        ok(&[
            "pay",
            "--data",
            &world.path("alice"),
            "--network",
            &world.network,
            "--to",
            &bob,
            "--amount",
            &ARX.to_string(),
            "--out",
            &out,
            "--bundle",
            "delta",
        ]);
        let bundle = PathBuf::from(&out);
        let (confirmations, reasons) = world.confirm(&bundle, &format!("delta-{round}"));
        assert_eq!(confirmations.len(), 3, "{reasons:?}");
        world.receive("bob", &bundle, &confirmations);
        let mut args = vec![
            "settle".to_string(),
            "--data".into(),
            world.path("alice"),
            "--network".into(),
            world.network.clone(),
            "--in".into(),
            out.clone(),
        ];
        for confirmation in &confirmations {
            args.push("--confirmation".into());
            args.push(confirmation.clone());
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ok(&args);
        sizes.push(std::fs::metadata(&bundle).unwrap().len());
    }

    assert_eq!(world.balance("bob"), 5 * ARX);
    assert_eq!(world.balance("alice"), 95 * ARX);
    assert!(sizes[1..].iter().all(|size| *size == sizes[1]), "{sizes:?}");
}

#[test]
fn settle_refuses_a_payment_from_another_device() {
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    let bundle = world.pay("alice", &bob, ARX, "alice-to-bob");
    let (confirmations, _) = world.confirm(&bundle, "first");
    let mut args = vec![
        "settle".to_string(),
        "--data".into(),
        world.path("bob"),
        "--network".into(),
        world.network.clone(),
        "--in".into(),
        bundle.to_string_lossy().to_string(),
    ];
    for confirmation in &confirmations {
        args.push("--confirmation".into());
        args.push(confirmation.clone());
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    assert!(refused(&args).contains("not from this device"));
}

#[test]
fn a_balance_without_a_certificate_is_refused() {
    // A device is handed a certificate made out to another account.
    let world = World::new();
    let alice = world.device("alice");
    let mallory = world.device("mallory");
    world.open("alice", &alice, Some(100 * ARX));
    let reason = refused(&[
        "open",
        "--data",
        &world.path("mallory"),
        "--network",
        &world.network,
        "--certificate",
        &world.path("alice.certificate"),
    ]);
    assert!(reason.contains("issuance"), "{reason}");
    let _ = mallory;
}

#[test]
fn malformed_command_lines_are_reported_not_crashed() {
    assert!(refused(&[]).contains("command"));
    assert!(refused(&["launch"]).contains("unknown command"));
    assert!(refused(&["init"]).contains("--data"));
    assert!(refused(&["init", "data"]).contains("--flag"));
    assert!(refused(&["init", "--data"]).contains("needs a value"));
}

/// Run `witness` on one device for a bundle; the reason if it refused.
fn witness_on(world: &World, data: &str, bundle: &Path, out: &str) -> Result<(), String> {
    let output = run(&[
        "witness",
        "--data",
        data,
        "--network",
        &world.network,
        "--in",
        &bundle.to_string_lossy(),
        "--out",
        &world.path(out),
    ]);
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

#[test]
fn a_double_spend_seen_by_one_witness_freezes_the_account_everywhere() {
    // Alice pays Bob, then pays Dave from a restored copy. The roster
    // witnesses refuse the second payment and keep a proof. A ledger
    // that saw neither payment would confirm the second one; once it
    // takes in the proof it refuses it.
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    let dave = world.device("dave");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    world.open("dave", &dave, None);
    std::fs::create_dir_all(world.path("alice-copy")).unwrap();
    std::fs::copy(
        Path::new(&world.path("alice")).join("wallet.redb"),
        Path::new(&world.path("alice-copy")).join("wallet.redb"),
    )
    .unwrap();
    for name in ["outsider", "cut-off"] {
        let key = world.device(name);
        world.open(name, &key, None);
    }

    let to_bob = world.pay("alice", &bob, 80 * ARX, "alice-to-bob");
    let (confirmations, _) = world.confirm(&to_bob, "first");
    world.receive("bob", &to_bob, &confirmations);
    let to_dave = world.pay("alice-copy", &dave, 80 * ARX, "alice-to-dave");
    let (confirmations, _) = world.confirm(&to_dave, "second");
    assert!(confirmations.is_empty());

    // A witness that refused holds the proof and passes it on.
    let proofs = world.path("proofs");
    let frozen = ok(&[
        "proofs",
        "--data",
        &world.witnesses[0],
        "--network",
        &world.network,
        "--out",
        &proofs,
    ]);
    assert_eq!(frozen, format!("frozen {alice} 2"));
    assert_eq!(std::fs::read(&proofs).unwrap().len(), 2 * (2 + 193));

    // A cut-off ledger confirms the double spend: it has seen nothing
    // else. The outsider takes in the proof first and refuses it.
    assert!(witness_on(&world, &world.path("cut-off"), &to_dave, "cut-off.conf").is_ok());
    let printed = ok(&[
        "ingest",
        "--data",
        &world.path("outsider"),
        "--network",
        &world.network,
        "--in",
        &proofs,
    ]);
    assert_eq!(printed, format!("frozen {alice} 2"));
    let reason =
        witness_on(&world, &world.path("outsider"), &to_dave, "outsider.conf").unwrap_err();
    assert!(reason.contains("frozen"), "{reason}");

    // When the cut-off ledger later takes in the honest payment it
    // finds the conflict itself, keeps the proof, and freezes Alice.
    let printed = ok(&[
        "ingest",
        "--data",
        &world.path("cut-off"),
        "--network",
        &world.network,
        "--in",
        &to_bob.to_string_lossy(),
    ]);
    assert!(printed.starts_with("refused: nonce conflict"), "{printed}");
    assert!(printed.ends_with(&format!("frozen {alice} 2")), "{printed}");
    // It holds the double spend itself, but no longer signs it.
    let reason = witness_on(&world, &world.path("cut-off"), &to_dave, "again.conf").unwrap_err();
    assert!(reason.contains("frozen"), "{reason}");
    // Nor the honest payment: every confirmation for that position is void.
    let reason = witness_on(&world, &world.path("cut-off"), &to_bob, "honest.conf").unwrap_err();
    assert!(
        reason.contains("frozen") || reason.contains("nonce conflict"),
        "{reason}"
    );

    // Bob's payment was received before the proof: it stays credited
    // after he takes the proof in, and Dave is refused.
    ok(&[
        "ingest",
        "--data",
        &world.path("bob"),
        "--network",
        &world.network,
        "--in",
        &proofs,
    ]);
    assert_eq!(world.balance("bob"), 80 * ARX);
    ok(&[
        "ingest",
        "--data",
        &world.path("dave"),
        "--network",
        &world.network,
        "--in",
        &proofs,
    ]);
    let cut_off_conf = world.path("cut-off.conf");
    world.receive_refused("dave", &to_dave, &[cut_off_conf]);
    assert_eq!(world.balance("dave"), 0);
}

#[test]
fn an_ingested_payment_is_stored_but_not_credited() {
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    let to_bob = world.pay("alice", &bob, 30 * ARX, "alice-to-bob");
    let witness = &world.witnesses[0];
    let args = [
        "ingest",
        "--data",
        witness,
        "--network",
        &world.network,
        "--in",
    ];
    let bundle = to_bob.to_string_lossy().to_string();
    let mut first = args.to_vec();
    first.push(&bundle);
    assert!(ok(&first).starts_with(&format!("accepted {alice} 2 ")));
    // The same payment again is harmless, and the witness still
    // confirms it when asked.
    assert!(ok(&first).starts_with(&format!("accepted {alice} 2 ")));
    assert!(witness_on(&world, witness, &to_bob, "conf").is_ok());
    assert_eq!(world.balance("bob"), 0);
}

#[test]
fn an_attestation_is_signed_by_the_witness_key() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let world = World::new();
    let alice = world.device("alice");
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    let to_bob = world.pay("alice", &bob, 10 * ARX, "alice-to-bob");
    let witness = &world.witnesses[0];
    let witness_key = ok(&["init", "--data", witness]);
    let out = world.path("attestation");
    let printed = ok(&[
        "attest",
        "--data",
        witness,
        "--network",
        &world.network,
        "--in",
        &to_bob.to_string_lossy(),
        "--synced",
        "1700000000",
        "--now",
        "1700000600",
        "--out",
        &out,
    ]);
    let fields: Vec<&str> = printed.split(' ').collect();
    assert_eq!(fields[..2], [alice.as_str(), "2"]);
    let attestation = std::fs::read(&out).unwrap();
    assert_eq!(attestation.len(), 72);
    assert_eq!(attestation[..4], 1_700_000_000u32.to_be_bytes());
    assert_eq!(attestation[4..8], 1_700_000_600u32.to_be_bytes());

    let key: [u8; 32] = hex::decode(&witness_key).unwrap().try_into().unwrap();
    let mut message = b"arxia-rns-freshness-v1".to_vec();
    message.extend_from_slice(&key);
    message.extend_from_slice(&hex::decode(fields[2]).unwrap());
    message.extend_from_slice(&attestation[..8]);
    let signature = Signature::from_slice(&attestation[8..]).unwrap();
    let key = VerifyingKey::from_bytes(&key).unwrap();
    assert!(key.verify(&message, &signature).is_ok());
    // Any change to the stated sync time breaks the signature.
    let at = message.len() - 8;
    message[at] ^= 1;
    assert!(key.verify(&message, &signature).is_err());
}

#[test]
fn a_device_restored_from_its_seed_rebuilds_from_the_latest_bundle() {
    // The restored device has the key but no history. A witness hands
    // it the latest payment it holds from the account, with its
    // confirmations; from that the device knows its position and
    // balance, and its next payment follows on.
    let world = World::new();
    let seed = "11".repeat(32);
    let alice = ok(&["init", "--data", &world.path("alice"), "--seed", &seed]);
    let bob = world.device("bob");
    world.open("alice", &alice, Some(100 * ARX));
    world.open("bob", &bob, None);
    let mut last = (PathBuf::new(), Vec::new());
    for index in 0..3 {
        let bundle = world.pay("alice", &bob, ARX, &format!("p{index}"));
        let (confirmations, _) = world.confirm(&bundle, &format!("c{index}"));
        world.receive("bob", &bundle, &confirmations);
        last = (bundle, confirmations);
    }
    assert_eq!(world.balance("alice"), 97 * ARX);

    let restored = ok(&["init", "--data", &world.path("restored"), "--seed", &seed]);
    assert_eq!(restored, alice);
    assert_eq!(world.balance("restored"), 0);
    let mut bundle = std::fs::read(&last.0).unwrap();
    for confirmation in &last.1 {
        bundle.extend(std::fs::read(confirmation).unwrap());
    }
    let latest = world.path("latest");
    std::fs::write(&latest, bundle).unwrap();
    let printed = ok(&[
        "ingest",
        "--data",
        &world.path("restored"),
        "--network",
        &world.network,
        "--in",
        &latest,
    ]);
    assert!(
        printed.starts_with(&format!("accepted {alice} 4 ")),
        "{printed}"
    );
    assert_eq!(world.balance("restored"), 97 * ARX);

    // Its next payment is the account's position 5: witnesses confirm
    // it and Bob is paid.
    let next = world.pay("restored", &bob, 5 * ARX, "after-restore");
    let (confirmations, reasons) = world.confirm(&next, "after-restore");
    assert!(reasons.is_empty(), "{reasons:?}");
    world.receive("bob", &next, &confirmations);
    assert_eq!(world.balance("bob"), 8 * ARX);
}

fn with_passphrase(args: &[&str], passphrase_file: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_offline_settlement"));
    command.args(args).env("ARXIA_KDF_MEMORY_KIB", "64");
    match passphrase_file {
        Some(file) => command.env("ARXIA_PASSPHRASE_FILE", file),
        None => command.env_remove("ARXIA_PASSPHRASE_FILE"),
    };
    command.output().expect("the example binary runs")
}

#[test]
fn a_sealed_seed_needs_its_passphrase() {
    let world = World::new();
    let right = world.path("right");
    let wrong = world.path("wrong");
    std::fs::write(&right, "correct horse battery\n").unwrap();
    std::fs::write(&wrong, "incorrect horse\n").unwrap();
    let seed_hex = "5a".repeat(32);
    let seed = hex::decode(&seed_hex).unwrap();
    let data = world.path("sealed");

    let output = with_passphrase(
        &["init", "--data", &data, "--seed", &seed_hex],
        Some(&right),
    );
    assert!(output.status.success());
    let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
    // The seed is nowhere on disk in clear.
    let database = std::fs::read(Path::new(&data).join("wallet.redb")).unwrap();
    assert!(!database.windows(32).any(|window| window == seed.as_slice()));

    let output = with_passphrase(&["init", "--data", &data], None);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("passphrase is required"));
    let output = with_passphrase(&["init", "--data", &data], Some(&wrong));
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not open"));
    let output = with_passphrase(&["init", "--data", &data], Some(&right));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), id);

    // A wallet created in clear is sealed the first time it is opened
    // with a passphrase, and its seed record no longer holds the seed.
    let plain = world.path("plain");
    let plain_id = ok(&["init", "--data", &plain, "--seed", &seed_hex]);
    let database = std::fs::read(Path::new(&plain).join("wallet.redb")).unwrap();
    assert!(database.windows(32).any(|window| window == seed.as_slice()));
    let output = with_passphrase(&["init", "--data", &plain], Some(&right));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), plain_id);
    let output = with_passphrase(&["init", "--data", &plain], None);
    assert!(!output.status.success());
}

#[test]
fn init_refuses_a_different_seed_for_an_existing_device() {
    let world = World::new();
    let data = world.path("device");
    ok(&["init", "--data", &data, "--seed", &"01".repeat(32)]);
    let reason = refused(&["init", "--data", &data, "--seed", &"02".repeat(32)]);
    assert!(reason.contains("different seed"), "{reason}");
}
