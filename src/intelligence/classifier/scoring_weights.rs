use crate::core::model::UrlContext;
use crate::core::text::with_lower_ascii;
use crate::intelligence::features::FeatureVector;

/// Calibrated baseline log-odds favoring parameter preservation when uncertain.
pub const BIAS: f32 = -1.65;

/// Linear weights aligned with `FeatureVector::values` (18 features).
pub const WEIGHTS: [f32; 18] = [
    2.20,  // 0: tracking_root_score
    -2.60, // 1: functional_root_score
    2.40,  // 2: has_strong_tracking_grammar
    0.40,  // 3: is_ambiguous_carrier_key
    0.30,  // 4: len_scaled
    0.35,  // 5: shannon_scaled
    0.20,  // 6: normalized_entropy
    0.25,  // 7: info_scaled
    0.20,  // 8: class_transition_rate
    -0.15, // 9: digit_ratio
    2.10,  // 10: is_known_click_envelope
    0.35,  // 11: is_uuid_or_hex
    0.25,  // 12: is_dense_opaque_blob
    1.60,  // 13: is_email_or_pii_leak
    -1.10, // 14: is_clean_small_integer
    -0.85, // 15: is_clean_short_word
    0.40,  // 16: path_has_terminal_id
    0.75,  // 17: position_and_sibling_context
];

/// Computes second-order nonlinear feature interactions to separate overloaded keys safely.
///
/// Time Complexity:  O(|key| + |value|)
/// Space Complexity: O(1) stack scratch
pub fn interaction_term(ctx: &UrlContext, key: &str, value: &str, fv: &FeatureVector) -> f32 {
    with_lower_ascii(key, |lower_key| {
        with_lower_ascii(value, |lower_val| {
            interaction_term_lower(ctx, lower_key, value, lower_val, fv)
        })
    })
}

fn interaction_term_lower(
    ctx: &UrlContext,
    lower_key: &str,
    value: &str,
    lower_val: &str,
    fv: &FeatureVector,
) -> f32 {
    let mut delta = 0.0f32;
    let trusted_origin = !ctx.has_userinfo && !ctx.has_path_confusion;

    // Ambiguous tracking key (`si`, `t`, `r`, `cid`, `pp`) carrying an opaque high-entropy blob on a resource path.
    if fv.is_ambiguous_carrier_key
        && (fv.is_dense_opaque_blob || fv.is_known_click_envelope)
        && fv.path_has_terminal_id
    {
        delta += 1.55;
    }

    // Ambiguous referral carrier (`ref`, `referrer`, `ref_`, `source`) on a resource path without functional roots.
    if matches!(lower_key, "ref" | "referrer" | "referer" | "source")
        && fv.path_has_terminal_id
        && fv.functional_root_score < 0.1
    {
        delta += 1.35;
    }

    // Media share & client telemetry values (`feature=shared`, `feature=youtu.be`, `feature=emb_*`, `app=desktop`).
    if trusted_origin
        && ((lower_key == "feature"
            && (matches!(
                lower_val,
                "shared" | "share" | "youtu.be" | "player_embedded"
            ) || lower_val.starts_with("emb_")))
            || (lower_key == "app" && matches!(lower_val, "desktop" | "m" | "mobile")))
    {
        delta += 2.40;
    }

    // Search-journey attribution & placement parameters on canonical item-detail paths.
    // (`keywords`/`tag` on `/dp/` are handled strictly per-host by `domain_priors` so `@` spoofing is immune.)
    if trusted_origin
        && ctx.is_item_detail_path
        && matches!(
            lower_key,
            "sr" | "sprefix" | "qid" | "crid" | "dib" | "dib_tag"
        )
    {
        delta += 5.20;
    }

    // Amazon-style affiliate tag syntax (`tag=partner-20` / `tag=site-21`).
    if trusted_origin && lower_key == "tag" && is_affiliate_tag_value(lower_val) {
        delta += 2.10;
    }

    // Unknown/non-functional parameter carrying a Unix epoch click timestamp or telemetry tuple on a resource page.
    if fv.functional_root_score < 0.05
        && (fv.is_unix_epoch_timestamp || fv.is_telemetry_tuple)
        && fv.path_has_terminal_id
    {
        delta += 1.65;
    }

    // Known envelope or tracking-rooted parameter carrying an opaque high-entropy blob on a terminal resource URL.
    if fv.functional_root_score < 0.05
        && !fv.has_strong_tracking_grammar
        && (fv.is_known_click_envelope
            || (fv.is_dense_opaque_blob
                && (fv.tracking_root_score >= 0.25
                    || fv.is_underscore_private
                    || fv.is_ambiguous_carrier_key)))
        && fv.path_has_terminal_id
    {
        delta += 0.90;
    }

    // Social share-sheet numeric code (`s=20`) co-occurring with another tracking token on a terminal ID path.
    if lower_key == "s"
        && fv.path_has_terminal_id
        && ctx.known_tracking_siblings >= 1
        && fv.is_clean_small_integer
    {
        delta += 2.35;
    }

    // Underscore/dunder internal instrumentation namespaces (`_t`, `_r`, `__tn__`, `__cft__[0]`, `_bhlid`).
    if fv.is_underscore_private && fv.functional_root_score < 0.05 {
        delta += 2.15;
        if fv.path_has_terminal_id
            || fv.is_compact_mixed_id
            || fv.is_dense_opaque_blob
            || fv.is_long_numeric_id
        {
            delta += 0.75;
        }
    }

    let is_semantic_entity_id = matches!(
        lower_key,
        "user_id"
            | "order_id"
            | "doc_id"
            | "item_id"
            | "product_id"
            | "category_id"
            | "cat_id"
            | "post_id"
            | "page_id"
            | "file_id"
            | "goods_id"
            | "pid"
            | "gid"
            | "listing_id"
            | "sku_id"
            | "variant_id"
            | "offer_id"
            | "ref_id"
            | "ref_no"
            | "ref_code"
            | "reference_id"
            | "invoice_id"
            | "tx_id"
            | "txn_id"
    );

    // Long 64-bit / Snowflake click IDs (`_branch_match_id=1234567890123456789`, etc.).
    if fv.is_long_numeric_id
        && fv.functional_root_score < 0.05
        && !is_semantic_entity_id
        && (fv.is_underscore_private
            || ctx.path_has_terminal_id
            || ctx.known_tracking_siblings >= 1)
    {
        delta += 1.95;
    }

    // Attribution cluster inference on canonical resource paths (`/itm/<id>`, `/dp/<id>`):
    // When multiple verified tracking siblings &/or a shared prefix cohort are active, neutral telemetry IDs
    // (`siteid=0`, `toolid=10001`, `mkevt=1`) join the tracking cluster while semantic entity IDs remain spared.
    if trusted_origin
        && ctx.path_has_terminal_id
        && fv.functional_root_score < 0.05
        && fv.is_id_or_event_key
        && (ctx.is_item_detail_path || ctx.shared_prefix_cohort_max >= 2)
        && ctx.known_tracking_siblings >= 2
        && !is_semantic_entity_id
    {
        delta += 3.15;
    }

    // Compact mixed-case/alnum attribution IDs on canonical terminal resource paths (`r=2a9x4f`, `_t=8kLmN2PqRsT`).
    if fv.is_compact_mixed_id
        && fv.path_has_terminal_id
        && fv.functional_root_score < 0.05
        && (fv.is_ambiguous_carrier_key
            || fv.is_underscore_private
            || ctx.known_tracking_siblings >= 1)
    {
        delta += 1.35;
    }

    // Co-occurrence Bayesian boost: tracking-rooted, underscore-private, or long numeric keys alongside verified siblings.
    // Excludes neutral compact slugs (`var-host=web-01`) when there is zero tracking root evidence.
    if ctx.known_tracking_siblings >= 1
        && fv.functional_root_score < 0.05
        && (fv.tracking_root_score >= 0.30
            || fv.is_underscore_private
            || fv.is_ambiguous_carrier_key
            || fv.is_long_numeric_id)
    {
        delta += 1.10;
    }

    // Factor-Graph Prefix-Family Edge Propagation: shares a 3-char stem (`guc*`, etc.) with an active tracker.
    if fv.functional_root_score < 0.05 {
        if let Some(stem) = fv.prefix_stem3 {
            if ctx.active_tracking_stems.contains(&stem) {
                delta += 3.45;
            }
        }
    }

    // Unreadable vowel-less compact acronyms (`dlsi`, `s_r`) when strongly backed by tracking siblings
    // and never holding formula/expression values (`expr=a=b=c`).
    if fv.is_consonant_acronym
        && fv.functional_root_score < 0.05
        && ctx.known_tracking_siblings >= 2
        && lower_key.len() <= 4
        && !lower_key
            .bytes()
            .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y'))
        && !value.contains('=')
    {
        delta += 1.65;
    }

    // Cryptic vowel-less 2-3 char telemetry switches (`nd=1`, `_r=1`) on canonical entity paths alongside >= 2 trackers.
    if ctx.is_canonical_entity_path
        && ctx.known_tracking_siblings >= 2
        && fv.functional_root_score < 0.05
        && fv.is_cryptic_short_flag
        && fv.is_boolean_or_unit_flag
    {
        delta += 3.10;
    }

    // Short functional-looking values paired with strong tracking grammar (e.g. `utm_medium=social`) remain Tracking.
    if fv.has_strong_tracking_grammar && (fv.is_clean_short_word || fv.is_clean_small_integer) {
        delta += 0.90;
    }

    delta
}

fn is_affiliate_tag_value(lower_val: &str) -> bool {
    if let Some((prefix, suffix)) = lower_val.rsplit_once('-') {
        !prefix.is_empty()
            && suffix.len() == 2
            && suffix.bytes().all(|b| b.is_ascii_digit())
            && matches!(suffix, "20" | "21" | "22" | "23" | "24" | "25")
    } else {
        false
    }
}
