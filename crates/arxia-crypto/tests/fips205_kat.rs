//! Known-answer tests for SLH-DSA-SHA2-128s against NIST's ACVP
//! vectors (FIPS 205), stored in `vectors/slh_dsa_sha2_128s_acvp.json`.
//!
//! Key generation must reproduce NIST's secret and public keys from the
//! same seeds. Signature verification must accept exactly the cases NIST
//! marks as valid and refuse the rest (modified signatures, modified
//! messages, wrong lengths). The signature cases use the external,
//! pure interface with a context string, which is how Arxia signs.

use arxia_crypto::slh_dsa;

fn hex(value: &serde_json::Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("vectors/slh_dsa_sha2_128s_acvp.json")).unwrap()
}

#[test]
fn key_generation_matches_nist() {
    let v = vectors();
    let cases = v["keyGen"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    for case in cases {
        let mut seed = [0u8; slh_dsa::SEED_LEN];
        seed[..16].copy_from_slice(&hex(&case["skSeed"]));
        seed[16..32].copy_from_slice(&hex(&case["skPrf"]));
        seed[32..].copy_from_slice(&hex(&case["pkSeed"]));
        let (secret, public) = slh_dsa::keypair_from_seed(&seed);
        assert_eq!(secret.to_vec(), hex(&case["sk"]), "tcId {}", case["tcId"]);
        assert_eq!(public.to_vec(), hex(&case["pk"]), "tcId {}", case["tcId"]);
    }
}

#[test]
fn signature_verification_matches_nist() {
    let v = vectors();
    let cases = v["sigVer"].as_array().unwrap();
    let mut valid = 0;
    for case in cases {
        let public: [u8; 32] = hex(&case["pk"]).try_into().unwrap();
        let result = slh_dsa::verify(
            &public,
            &hex(&case["context"]),
            &hex(&case["message"]),
            &hex(&case["signature"]),
        );
        let expected = case["testPassed"].as_bool().unwrap();
        assert_eq!(
            result.is_ok(),
            expected,
            "tcId {} ({})",
            case["tcId"],
            case["reason"]
        );
        valid += usize::from(expected);
    }
    assert_eq!((cases.len(), valid), (9, 2));
}
