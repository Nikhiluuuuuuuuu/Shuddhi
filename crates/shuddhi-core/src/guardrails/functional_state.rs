use crate::features::{KeyMorphology, analyze_key_morphology, is_three_part_jwt};
use crate::guardrails::auth_oauth::is_optout_path;
use crate::model::UrlContext;
use crate::priors::domain_priors::host_is_or_subdomain;
use crate::text::with_lower_ascii;
use crate::unwrapper::redirect_decoder::{is_redirect_carrier_key, looks_like_url_payload};

/// Unambiguously functional query keys across search, pagination, filtering, i18n, and media state.
const CORE_FUNCTIONAL_KEYS: &[&str] = &[
    "q",
    "query",
    "search",
    "page",
    "p",
    "pg",
    "per_page",
    "page_size",
    "limit",
    "offset",
    "cursor",
    "after",
    "before",
    "sort",
    "sort_by",
    "order",
    "order_by",
    "dir",
    "filter",
    "category",
    "cat",
    "lang",
    "language",
    "locale",
    "hl",
    "gl",
    "currency",
    "format",
    "output",
    "theme",
    "view",
    "mode",
    "tab",
    "step",
    "section",
    "list",
    "index",
    "playlist",
    "id",
    "item",
    "post",
    "article",
    "doc",
    "file",
    "room",
    "channel",
    "thread",
    "msg",
    "comment",
    "reply",
    "download",
    "raw",
    "embed",
    "autoplay",
    "width",
    "height",
    "w",
    "h",
    "zoom",
    "z",
    "lat",
    "lon",
    "lng",
    "start",
    "end",
    "since",
    "until",
    "year",
    "month",
    "day",
    "date",
    "alt",
    "gid",
    "range",
    "discount",
    "coupon",
    "couponcode",
    "coupon_code",
    "voucher",
    "vouchercode",
    "discount_code",
    "unlocked_article_code",
    "goods_id",
    "sk",
    "resourcekey",
    "ref_id",
    "ref_code",
    "ref_no",
    "reference_id",
    "invoice_id",
    "order_id",
    "returnurl",
    "return_url",
    "callback_url",
];

/// Protects high-severity workflow invariants that must never be overridden by statistical heuristics:
/// email opt-out verifiers, transactional form/checkout fields, compact JWT payloads,
/// non-unwrapped URL/script carriers, and failed redirect-gateway parameters.
///
/// Time Complexity:  O(|key| + |value| + |path|)
/// Space Complexity: O(1)
pub fn check_capability_or_workflow_param(
    ctx: &UrlContext,
    key: &str,
    value: &str,
) -> Option<&'static str> {
    let morph = analyze_key_morphology(key);
    check_capability_or_workflow_param_with_morph(ctx, key, value, &morph)
}

/// Evaluates workflow & capability invariants reusing a precomputed `KeyMorphology`.
///
/// Time Complexity:  O(|key| + |value| + |path|)
/// Space Complexity: O(1) stack scratch
pub fn check_capability_or_workflow_param_with_morph(
    ctx: &UrlContext,
    key: &str,
    value: &str,
    morph: &KeyMorphology,
) -> Option<&'static str> {
    with_lower_ascii(key, |k| {
        // Email opt-out & preference-center verification tokens (must never break unsubscribe flows).
        if is_optout_path(&ctx.path)
            && matches!(
                k,
                "email"
                    | "e"
                    | "user_email"
                    | "subscriber_email"
                    | "mkt_tok"
                    | "tok"
                    | "token"
                    | "id"
                    | "u"
                    | "c"
                    | "mid"
                    | "cid"
                    | "list_id"
            )
        {
            return Some("email opt-out or preference-center verification parameter");
        }

        // State-mutating commerce, checkout, account, or form workflows (e.g. `checkout[email]=...`).
        if ctx.is_transactional_path
            && (matches!(
                k,
                "email"
                    | "user_email"
                    | "account_email"
                    | "mail"
                    | "discount"
                    | "coupon"
                    | "promo_code"
            ) || (!k.starts_with('_')
                && k.contains('[')
                && k.contains(']')
                && !morph.has_strong_tracking_grammar))
        {
            return Some("transactional checkout or account form field");
        }

        // Structured non-underscore HTML form or API filter inputs (e.g. `checkout[email]`, `filters[status][]`).
        if !k.starts_with('_')
            && k.contains('[')
            && k.contains(']')
            && !morph.has_strong_tracking_grammar
        {
            return Some("structured form or API filter array parameter");
        }

        // RFC 7519 compact 3-part JWT/JWS tokens when not under an explicit tracking namespace.
        if !morph.has_strong_tracking_grammar && is_three_part_jwt(value) {
            return Some("JWT/JWS bearer capability credential");
        }

        // Non-tracking URL, script, data, or file payloads left intact when unwrapping was refused or skipped.
        // Excludes telemetry keys carrying encoded referrer URLs (e.g. `guce_referrer`, `top_gallery_url`).
        if !morph.has_strong_tracking_grammar
            && morph.tracking_root_score < 0.35
            && !matches!(
                k,
                "ref_url" | "utparam-url" | "dd_referrer" | "top_gallery_url"
            )
            && !k.contains("referrer")
            && !k.contains("referer")
            && looks_like_url_payload(value)
        {
            return Some("URL or scheme-guarded destination carrier");
        }

        // Redirect Carrier Fail-Safe Invariant: if Layer 2 did not unwrap a redirect gateway (unknown cipher
        // or blocked scheme), NEVER delete the destination carrier or gateway dispatch parameters.
        if ctx.is_redirect_gateway
            && (is_redirect_carrier_key(k)
                || (ctx.host.starts_with("urldefense.")
                    && matches!(k, "d" | "c" | "r" | "m" | "s" | "e"))
                || ((ctx.host.starts_with("linkprotect.") || ctx.host.contains(".cudasvc."))
                    && matches!(k, "a" | "c" | "typo")))
        {
            return Some("redirect gateway carrier or dispatch parameter");
        }

        None
    })
}

/// Protects core functional parameters whose semantics depend on URL context or value shape.
///
/// Time Complexity:  O(|key| + |value| + |path|)
/// Space Complexity: O(1) stack scratch
pub fn check_functional_param(ctx: &UrlContext, key: &str, value: &str) -> Option<&'static str> {
    with_lower_ascii(key, |k| {
        if CORE_FUNCTIONAL_KEYS.contains(&k) {
            return Some("core functional state or resource-selector key");
        }

        // `keyword`/`keywords` is functional on search/catalog pages, but search-journey telemetry on canonical `/dp/...` item pages.
        if matches!(k, "keyword" | "keywords") && !ctx.is_item_detail_path {
            return Some("search keyword query parameter");
        }

        // E-commerce item variant selectors (`th=1`, `psc=1`, `sku_id=...`, `var=...`, `variant=...`) on item-detail paths.
        if ctx.is_item_detail_path
            && matches!(
                k,
                "th" | "psc" | "sku_id" | "var" | "variant" | "size" | "color"
            )
        {
            return Some("product variant selector");
        }

        // `v`: Video ID on `/watch` / `/embed` or version/cache-buster token (e.g. `v=1.2.3`, `v=42`).
        if k == "v" {
            let trusted_video_host = !ctx.has_userinfo
                && !ctx.has_path_confusion
                && (host_is_or_subdomain(&ctx.host, "youtube.com")
                    || host_is_or_subdomain(&ctx.host, "youtu.be")
                    || host_is_or_subdomain(&ctx.host, "youtube-nocookie.com"));
            let has_video_path = with_lower_ascii(&ctx.path, |lp| {
                lp.contains("/watch") || lp.contains("/embed") || lp.contains("/video")
            });
            if has_video_path || trusted_video_host || is_version_like(value) {
                return Some("video identifier or version selector");
            }
        }

        // `t`: Media playback offset (`t=95`, `t=1m30s`, `t=01:23`) vs X/Twitter share tracker (`t=<random>`).
        if k == "t" && is_media_timestamp(value) {
            return Some("media playback timestamp offset");
        }

        // `ref`: Git branch/tag/commit ref on repository URLs, documentation version selectors,
        // or package registries (leaving referral tags like `ref=sr_gallery-1-2` to scoring).
        if k == "ref" && (is_code_repository_context(ctx) || is_git_branch_or_version_ref(value)) {
            return Some("code repository branch/tag or version reference");
        }

        // `s`: Search query parameter (`/?s=rust+async` on WordPress/blogs) vs short numeric share sheet (`?s=20&t=...` on `/status/<id>`).
        if k == "s" {
            let is_short_numeric_share = value.len() <= 3
                && value.bytes().all(|b| b.is_ascii_digit())
                && ctx.path_has_terminal_id
                && ctx.total_query_params >= 2;
            if !is_short_numeric_share {
                return Some("search query or non-tracking state parameter");
            }
        }

        None
    })
}

fn is_version_like(value: &str) -> bool {
    if value.is_empty() || value.len() > 24 {
        return false;
    }
    value.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || (value.starts_with('v') && value[1..].bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

fn is_git_branch_or_version_ref(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.eq_ignore_ascii_case("main")
        || trimmed.eq_ignore_ascii_case("master")
        || trimmed.eq_ignore_ascii_case("develop")
        || trimmed.eq_ignore_ascii_case("trunk")
        || trimmed.eq_ignore_ascii_case("head")
        || is_version_like(trimmed)
}

fn is_media_timestamp(value: &str) -> bool {
    if value.is_empty() || value.len() > 16 {
        return false;
    }
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // Matches `120s`, `1m30s`, `1h2m3s`, `01:23`
    let has_digit = value.bytes().any(|b| b.is_ascii_digit());
    let valid_chars = value
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'h' | b'm' | b's' | b':'));
    has_digit && valid_chars
}

fn is_code_repository_context(ctx: &UrlContext) -> bool {
    if ctx.has_userinfo || ctx.has_path_confusion {
        return false;
    }
    host_is_or_subdomain(&ctx.host, "github.com")
        || host_is_or_subdomain(&ctx.host, "gitlab.com")
        || host_is_or_subdomain(&ctx.host, "bitbucket.org")
        || host_is_or_subdomain(&ctx.host, "codeberg.org")
        || host_is_or_subdomain(&ctx.host, "gitea.io")
        || with_lower_ascii(&ctx.path, |lower_path| {
            lower_path.contains("/blob/")
                || lower_path.contains("/tree/")
                || lower_path.contains("/raw/")
                || lower_path.contains("/commit/")
                || lower_path.contains("/compare/")
        })
}
