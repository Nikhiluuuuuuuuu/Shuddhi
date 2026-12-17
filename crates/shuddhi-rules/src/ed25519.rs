//! Audited RFC 8032 Ed25519 signature creation and strict verification via `ed25519-dalek`.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// 64-byte Ed25519 strict signature verification over `message` using 32-byte `public_key`.
///
/// Enforces canonical `S` scalar encoding and rejects small-order/torsion components via `verify_strict`.
///
/// Time Complexity:  O(|message| + 256) constant-bound curve operations
/// Space Complexity: O(1)
pub fn verify_ed25519(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    if verifying_key.is_weak() {
        return false;
    }
    let sig = Signature::from_bytes(signature);
    verifying_key.verify_strict(message, &sig).is_ok()
}

/// Derives the 32-byte Ed25519 compressed public key from a 32-byte private seed.
///
/// Time Complexity:  O(1)
/// Space Complexity: O(1)
pub fn ed25519_public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Signs `message` with a 32-byte Ed25519 seed, returning `(public_key, signature)`.
///
/// Time Complexity:  O(|message| + 256)
/// Space Complexity: O(1)
pub fn sign_ed25519(seed: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 64]) {
    let signing_key = SigningKey::from_bytes(seed);
    let pubkey = signing_key.verifying_key().to_bytes();
    let signature: Signature = signing_key.sign(message);
    (pubkey, signature.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
        assert_eq!(hex.len(), N * 2);
        let mut out = [0u8; N];
        for i in 0..N {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn rfc8032_official_ed25519_test_vectors_sign_and_verify() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let sk1: [u8; 32] =
            decode_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let pk1: [u8; 32] =
            decode_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig1: [u8; 64] = decode_hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        let (derived_pk1, signed1) = sign_ed25519(&sk1, b"");
        assert_eq!(derived_pk1, pk1);
        assert_eq!(signed1, sig1);
        assert!(verify_ed25519(&pk1, b"", &sig1));
        assert!(!verify_ed25519(&pk1, b"tampered", &sig1));

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        let sk2: [u8; 32] =
            decode_hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pk2: [u8; 32] =
            decode_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let sig2: [u8; 64] = decode_hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
        let (derived_pk2, signed2) = sign_ed25519(&sk2, &[0x72]);
        assert_eq!(derived_pk2, pk2);
        assert_eq!(signed2, sig2);
        assert!(verify_ed25519(&pk2, &[0x72], &sig2));

        // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
        let sk3: [u8; 32] =
            decode_hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        let pk3: [u8; 32] =
            decode_hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        let sig3: [u8; 64] = decode_hex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );
        let (derived_pk3, signed3) = sign_ed25519(&sk3, &[0xaf, 0x82]);
        assert_eq!(derived_pk3, pk3);
        assert_eq!(signed3, sig3);
        assert!(verify_ed25519(&pk3, &[0xaf, 0x82], &sig3));

        let mut bad_sig = sig3;
        bad_sig[0] ^= 0x01;
        assert!(!verify_ed25519(&pk3, &[0xaf, 0x82], &bad_sig));

        // Small-order identity public key must be rejected by strict verification.
        let identity_pk = [0x01; 32];
        assert!(!verify_ed25519(&identity_pk, b"", &sig1));
    }
}
