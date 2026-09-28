// Integration tests driving gatekeeper through its public API the way a
// downstream auth service would: hash/verify passwords, issue/verify tokens,
// and the crypto primitives underneath, checked against published vectors.

use gatekeeper::base64url;
use gatekeeper::hmac::{constant_time_eq, hmac_sha256};
use gatekeeper::password::{check, hash, hash_with_rounds, MAX_PASSWORD_LEN};
use gatekeeper::sha256::sha256;
use gatekeeper::token::{issue, verify, MAX_SECRET_LEN, MAX_SUBJECT_LEN, MAX_TOKEN_LEN};
use gatekeeper::GatekeeperError;

const SECRET: &[u8] = b"test-secret-key";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ---- primitives: published test vectors through the public API ----

#[test]
fn sha256_two_block_fips_vector() {
    // FIPS 180-2 B.2: a 56-byte message that spans two padded blocks.
    let digest = sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
    assert_eq!(
        hex(&digest),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn hmac_sha256_rfc4231_case_4() {
    let key = from_hex("0102030405060708090a0b0c0d0e0f10111213141516171819");
    let data = from_hex(&"cd".repeat(50));
    let tag = hmac_sha256(&key, &data);
    assert_eq!(
        hex(&tag),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
    );
}

#[test]
fn base64url_uses_url_safe_alphabet_and_round_trips() {
    // Bytes chosen so both index 62 ('-') and 63 ('_') appear.
    assert_eq!(base64url::encode(&[251, 255, 191]), "-_-_");
    for case in [&b""[..], b"f", b"fo", b"foo", b"any binary \x00\xff data"] {
        assert_eq!(base64url::decode(&base64url::encode(case)).unwrap(), case);
    }
    // A padding character is never valid input.
    assert!(matches!(
        base64url::decode("Zm9v="),
        Err(GatekeeperError::InvalidBase64)
    ));
}

#[test]
fn constant_time_eq_semantics() {
    assert!(constant_time_eq(&[1, 2, 3], &[1, 2, 3]));
    assert!(!constant_time_eq(&[1, 2, 3], &[1, 2, 4]));
    assert!(!constant_time_eq(&[1, 2, 3], &[1, 2])); // length mismatch
}

// ---- tokens ----

#[test]
fn token_issue_verify_round_trip() {
    let token = issue("alice", 3600, SECRET, 1_000_000).unwrap();
    // A downstream client sees three base64url segments.
    assert_eq!(token.split('.').count(), 3);
    let claims = verify(&token, SECRET, 1_000_500).unwrap();
    assert_eq!(claims.sub, "alice");
    assert_eq!(claims.iat, 1_000_000);
    assert_eq!(claims.exp, 1_003_600);
}

#[test]
fn token_issue_is_deterministic() {
    let a = issue("bob", 60, SECRET, 42).unwrap();
    let b = issue("bob", 60, SECRET, 42).unwrap();
    assert_eq!(a, b, "same inputs must produce the same signed token");
}

#[test]
fn token_expiry_is_exact_at_the_boundary() {
    let token = issue("alice", 10, SECRET, 1_000).unwrap(); // exp = 1010
    assert!(verify(&token, SECRET, 1_009).is_ok(), "valid 1s before exp");
    assert!(matches!(
        verify(&token, SECRET, 1_010),
        Err(GatekeeperError::Expired)
    ));
}

#[test]
fn token_tampering_and_wrong_secret_are_rejected() {
    let token = issue("alice", 3600, SECRET, 1_000_000).unwrap();
    let parts: Vec<&str> = token.split('.').collect();

    // Flip a payload byte -> signature no longer matches.
    let mut payload = base64url::decode(parts[1]).unwrap();
    let last = payload.len() - 1;
    payload[last] ^= 0x01;
    let tampered = format!("{}.{}.{}", parts[0], base64url::encode(&payload), parts[2]);
    assert!(matches!(
        verify(&tampered, SECRET, 1_000_500),
        Err(GatekeeperError::BadSignature)
    ));

    // Flip a header byte -> header no longer matches the HS256 template.
    let mut header = base64url::decode(parts[0]).unwrap();
    header[0] ^= 0x01;
    let bad_header = format!("{}.{}.{}", base64url::encode(&header), parts[1], parts[2]);
    assert!(matches!(
        verify(&bad_header, SECRET, 1_000_500),
        Err(GatekeeperError::UnsupportedAlgorithm)
    ));

    // Correct token, wrong secret.
    assert!(matches!(
        verify(&token, b"other-secret", 1_000_500),
        Err(GatekeeperError::BadSignature)
    ));
}

#[test]
fn token_structural_errors_are_typed() {
    // Not three dot-separated segments.
    assert!(matches!(
        verify("only.two", SECRET, 0),
        Err(GatekeeperError::MalformedToken)
    ));
    // Right shape, but a segment is not valid base64url.
    assert!(matches!(
        verify("bad*base.payload.sig", SECRET, 0),
        Err(GatekeeperError::InvalidBase64)
    ));
}

#[test]
fn token_size_limits_are_enforced() {
    // Oversized subject rejected at issue time.
    let big_sub = "x".repeat(MAX_SUBJECT_LEN + 1);
    assert!(matches!(
        issue(&big_sub, 60, SECRET, 0),
        Err(GatekeeperError::SubjectTooLarge)
    ));
    // Oversized secret rejected at issue and verify time.
    let big_secret = vec![0u8; MAX_SECRET_LEN + 1];
    assert!(matches!(
        issue("a", 60, &big_secret, 0),
        Err(GatekeeperError::SecretTooLarge)
    ));
    assert!(matches!(
        verify("a.b.c", &big_secret, 0),
        Err(GatekeeperError::SecretTooLarge)
    ));
    // Oversized token rejected at verify time.
    let big_token = "a".repeat(MAX_TOKEN_LEN + 1);
    assert!(matches!(
        verify(&big_token, SECRET, 0),
        Err(GatekeeperError::TokenTooLarge)
    ));
}

#[test]
fn token_preserves_empty_and_special_subjects() {
    for sub in ["", "user@example.com", r#"weird "quoted"\ and	tabbed"#, "unicode-λ-名"] {
        let token = issue(sub, 3600, SECRET, 1_000).unwrap();
        let claims = verify(&token, SECRET, 1_500).unwrap();
        assert_eq!(claims.sub, sub, "subject must survive JSON escaping round-trip");
    }
}

// ---- passwords ----

#[test]
fn password_hash_verify_round_trip() {
    let h = hash_with_rounds("correct horse battery staple", 2_000).unwrap();
    assert!(check("correct horse battery staple", &h).unwrap());
    assert!(!check("wrong password", &h).unwrap());
}

#[test]
fn password_hashes_are_salted_and_check_is_stable() {
    let a = hash_with_rounds("same", 1_000).unwrap();
    let b = hash_with_rounds("same", 1_000).unwrap();
    assert_ne!(a, b, "fresh salt per hash");
    // Same hash checked repeatedly is deterministic.
    assert!(check("same", &a).unwrap());
    assert!(check("same", &a).unwrap());
    assert!(check("same", &b).unwrap());
    // A default-rounds hash also round-trips.
    let d = hash("via-default-rounds").unwrap();
    assert!(check("via-default-rounds", &d).unwrap());
}

#[test]
fn password_empty_round_trips() {
    let h = hash_with_rounds("", 1_000).unwrap();
    assert!(check("", &h).unwrap());
    assert!(!check("nonempty", &h).unwrap());
}

#[test]
fn password_malformed_hash_strings_are_typed() {
    let cases = [
        "not-a-valid-hash-string",             // wrong field count
        "wrong-algo$1000$c2FsdA$aGFzaA",       // unknown algorithm tag
        "gkdf-hmac-sha256$abc$c2FsdA$aGFzaA",  // non-numeric rounds
        "gkdf-hmac-sha256$1000$bad=salt$aGFz", // invalid base64 salt
    ];
    for c in cases {
        assert!(
            matches!(check("pw", c), Err(GatekeeperError::MalformedHash)),
            "expected MalformedHash for {c:?}"
        );
    }
}

#[test]
fn password_too_large_is_rejected() {
    let big = "p".repeat(MAX_PASSWORD_LEN + 1);
    assert!(matches!(hash(&big), Err(GatekeeperError::PasswordTooLarge)));
    let valid = hash_with_rounds("small", 500).unwrap();
    assert!(matches!(
        check(&big, &valid),
        Err(GatekeeperError::PasswordTooLarge)
    ));
}
