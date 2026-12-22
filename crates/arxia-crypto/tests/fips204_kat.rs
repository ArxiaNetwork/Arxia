//! ML-DSA-44 against NIST's ACVP test vectors (FIPS 204): key
//! generation from a seed, deterministic signing, and signature
//! verification, including signatures NIST modified so they must fail.

use arxia_crypto::ml_dsa as ours;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/ml_dsa_44_acvp.json")).unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

#[test]
fn key_generation_matches_nist() {
    let cases = vectors()["keyGen"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 10);
    for case in cases {
        let seed: [u8; 32] = hex(&case["seed"]).try_into().unwrap();
        assert_eq!(
            ours::public_key(&seed),
            hex(&case["pk"]),
            "tcId {}",
            case["tcId"]
        );
    }
}

#[test]
#[allow(deprecated)]
fn deterministic_signing_matches_nist() {
    use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa44};
    let cases = vectors()["sigGen_deterministic_external_pure"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(cases.len(), 5);
    for case in cases {
        let sk = hex(&case["sk"]);
        let sk = ExpandedSigningKeyBytes::<MlDsa44>::try_from(sk.as_slice()).unwrap();
        let key = ExpandedSigningKey::<MlDsa44>::from_expanded(&sk);
        let signature = key
            .sign_deterministic(&hex(&case["message"]), &hex(&case["context"]))
            .unwrap();
        assert_eq!(
            signature.encode().to_vec(),
            hex(&case["signature"]),
            "tcId {}",
            case["tcId"]
        );
    }
}

#[test]
fn verification_matches_nist() {
    let cases = vectors()["sigVer_external_pure"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(cases.len(), 15);
    let mut valid = 0;
    for case in cases {
        let expected = case["testPassed"].as_bool().unwrap();
        let result = ours::verify(
            &hex(&case["pk"]),
            &hex(&case["context"]),
            &hex(&case["message"]),
            &hex(&case["signature"]),
        );
        assert_eq!(
            result.is_ok(),
            expected,
            "tcId {} ({})",
            case["tcId"],
            case["reason"]
        );
        valid += usize::from(expected);
    }
    assert_eq!(valid, 3);
}
