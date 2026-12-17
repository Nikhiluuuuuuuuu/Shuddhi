use url::Url;

use crate::model::UrlContext;
use crate::text::with_lower_ascii;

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
    "stripe_signature",
];

/// Keys present in Azure Shared Access Signature (SAS) or Google signed stream URLs when paired with `sig`/`expire`.
const AZURE_OR_STREAM_SIGNED_KEYS: &[&str] = &[
    "sv", "ss", "srt", "sp", "se", "st", "spr", "sig", "sr", "si", "sip", "rscd", "rsce", "rscl",
    "rsct", "ske", "skoid", "sks", "skt", "sktid", "skv", "sparams", "lsig",
];

/// Returns true when query parameters (and optional host/path context) carry a cryptographic signature
/// where stripping any sibling parameter or altering the URL would invalidate the signature.
///
/// Time Complexity:  O(P + |host| + |path|)
/// Space Complexity: O(1) stack scratch
pub fn url_has_signed_context_with_url(url: &Url, pairs: &[(String, String)]) -> bool {
    if url_has_signed_context(pairs) {
        return true;
    }

    let host = url.host_str().unwrap_or("");
    let path = url.path();

    // Cloudinary path-embedded HMAC signature segment (`/s--<8+ b64url chars>--/`).
    if path.contains("s--") && has_cloudinary_signature_segment(path, host) {
        return true;
    }

    let mut imgix_s_hex = false;
    let mut has_imgix_param = false;
    let mut has_long_token = false;
    let mut has_expires = false;
    let mut has_stripe_t = false;
    let mut has_stripe_v1 = false;
    let mut has_docusign_marker = false;

    for (raw_key, raw_val) in pairs {
        with_lower_ascii(raw_key, |k| match k {
            "s" if (16..=64).contains(&raw_val.len())
                && raw_val.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                imgix_s_hex = true;
            }
            "auto" | "fit" | "ixlib" | "dpr" | "w" | "h" | "fm" | "crop" | "q" => {
                has_imgix_param = true;
            }
            "token" if raw_val.len() >= 16 => {
                has_long_token = true;
            }
            "expires" | "expire" | "exp" => {
                has_expires = true;
            }
            "t" if raw_val.len() >= 8 && raw_val.bytes().all(|b| b.is_ascii_digit()) => {
                has_stripe_t = true;
            }
            "v1" if raw_val.len() == 64 && raw_val.bytes().all(|b| b.is_ascii_hexdigit()) => {
                has_stripe_v1 = true;
            }
            "ti" | "envelopeid" | "ds_rl" => {
                has_docusign_marker = true;
            }
            _ => {}
        });
    }

    let is_imgix_host =
        with_lower_ascii(host, |lh| lh == "imgix.net" || lh.ends_with(".imgix.net"));
    if imgix_s_hex && (is_imgix_host || has_imgix_param) {
        return true;
    }

    // BunnyCDN / token-authenticated CDN streams (`token=<16+>&expires=<epoch>`).
    if has_long_token && has_expires {
        return true;
    }

    // Stripe webhook / checkout signed payloads (`t=<epoch>&v1=<64-hex>`).
    if has_stripe_t && has_stripe_v1 {
        return true;
    }

    // DocuSign signed envelope URLs (`*.docusign.net` / `*.docusign.com` with `ti`/`envelopeId`/`ds_rl`).
    let is_docusign_host = with_lower_ascii(host, |lh| {
        lh == "docusign.net"
            || lh.ends_with(".docusign.net")
            || lh == "docusign.com"
            || lh.ends_with(".docusign.com")
    });
    is_docusign_host && has_docusign_marker
}

/// Returns true when the query parameter list contains a cryptographic signature context.
///
/// Time Complexity:  O(P) where P = query parameter count
/// Space Complexity: O(1) stack scratch
pub fn url_has_signed_context(pairs: &[(String, String)]) -> bool {
    let mut has_sig = false;
    let mut has_policy = false;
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
                    | "stripe_signature"
            ) {
                return true;
            }
            match k {
                "sig" | "lsig" => has_sig = true,
                "policy" => has_policy = true,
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
        || (has_policy && (has_expires || has_sig))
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

fn has_cloudinary_signature_segment(path: &str, host: &str) -> bool {
    let host_or_delivery_path = with_lower_ascii(host, |lh| {
        lh == "cloudinary.com" || lh.ends_with(".cloudinary.com")
    }) || with_lower_ascii(path, |lp| {
        lp.contains("/image/") || lp.contains("/video/") || lp.contains("/raw/")
    });
    if !host_or_delivery_path {
        return false;
    }

    path.split('/').any(|seg| {
        seg.len() >= 13
            && seg.starts_with("s--")
            && seg.ends_with("--")
            && seg[3..seg.len() - 2]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}
