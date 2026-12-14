use crate::core::model::UrlContext;
use crate::core::text::with_lower_ascii;

/// Prefixes of cryptographically signed query parameter families.
const SIGNED_PREFIXES: &[&str] = &["x-amz-", "x-goog-", "x-oss-", "x-cos-", "x-obs-"];

/// Exact parameter keys that participate in canonical request signing.
const SIGNED_EXACT_KEYS: &[&str] = &[
    "awsaccesskeyid",
    "googleaccessid",
    "signature",
    "x-signature",
    "hmac",
    "sig",
    "lsig",
    "policy",
    "key-pair-id",
    "x-auth-signature",
];

/// Keys present in Azure Shared Access Signature (SAS) or Google signed stream URLs when paired with `sig`/`expire`.
const AZURE_OR_STREAM_SIGNED_KEYS: &[&str] = &[
    "sv", "ss", "srt", "sp", "se", "st", "spr", "sig", "sr", "si", "sip", "rscd", "rsce", "rscl",
    "rsct", "ske", "skoid", "sks", "skt", "sktid", "skv", "sparams", "lsig",
];

/// Returns true when the query parameter list contains a cryptographic signature context.
///
/// Time Complexity:  O(P) where P = query parameter count
/// Space Complexity: O(1) stack scratch
pub fn url_has_signed_context(pairs: &[(String, String)]) -> bool {
    let mut has_sig = false;
    let mut has_sas_marker = false;
    let mut has_expires = false;
    let mut has_discord_ex = false;
    let mut has_discord_is = false;
    let mut has_discord_hm = false;
    let mut has_meta_oh = false;
    let mut has_meta_oe = false;

    for (raw_key, raw_val) in pairs {
        let is_immediate_signed = with_lower_ascii(raw_key, |k| {
            if SIGNED_PREFIXES.iter().any(|p| k.starts_with(p)) {
                return true;
            }
            if matches!(
                k,
                "signature"
                    | "x-signature"
                    | "hmac"
                    | "awsaccesskeyid"
                    | "googleaccessid"
                    | "key-pair-id"
                    | "x-auth-signature"
            ) {
                return true;
            }
            match k {
                "sig" | "lsig" => has_sig = true,
                "sv" | "se" | "sp" | "sr" | "srt" | "sparams" => has_sas_marker = true,
                "expires" | "expire" | "exp" => has_expires = true,
                "ex" if raw_val.len() >= 6 && raw_val.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    has_discord_ex = true;
                }
                "is" if raw_val.len() >= 6 && raw_val.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    has_discord_is = true;
                }
                "hm" if raw_val.len() >= 16 && raw_val.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    has_discord_hm = true;
                }
                "oh" if raw_val.len() >= 8 => has_meta_oh = true,
                "oe" if raw_val.len() >= 6 && raw_val.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    has_meta_oe = true;
                }
                _ => {}
            }
            false
        });
        if is_immediate_signed {
            return true;
        }
    }

    (has_sig && (has_sas_marker || has_expires))
        || (has_sas_marker && has_expires)
        || (has_discord_ex && has_discord_is && has_discord_hm)
        || (has_meta_oh && has_meta_oe)
}

/// Checks whether a parameter belongs to a signed URL context and must never be modified.
///
/// Time Complexity:  O(|key|)
/// Space Complexity: O(1) stack scratch
pub fn check_signed_param(ctx: &UrlContext, key: &str) -> Option<&'static str> {
    with_lower_ascii(key, |k| {
        if SIGNED_PREFIXES.iter().any(|p| k.starts_with(p)) {
            return Some("cryptographic signed-URL header parameter");
        }
        if SIGNED_EXACT_KEYS.contains(&k) {
            return Some("cryptographic signature parameter");
        }
        if ctx.has_signed_context {
            if AZURE_OR_STREAM_SIGNED_KEYS.contains(&k)
                || matches!(k, "expires" | "expire" | "exp" | "token")
            {
                return Some("bound to signed URL canonical payload");
            }
            // Any parameter in a signed URL cannot safely be dropped without breaking the signature.
            return Some("preserved inside signed URL context");
        }
        None
    })
}
