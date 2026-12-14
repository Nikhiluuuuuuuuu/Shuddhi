use crate::core::text::with_lower_ascii;

/// Morphological decomposition signals extracted from a query parameter key.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KeyMorphology {
    pub key_len: usize,
    pub token_count: usize,
    /// Continuous tracking affinity across prefix/suffix/subword tokens [0.0, 1.5].
    pub tracking_root_score: f32,
    /// Continuous functional affinity across subword tokens [0.0, 1.5].
    pub functional_root_score: f32,
    /// True if key matches structural click-ID, campaign prefix, or logging-UID grammar.
    pub has_strong_tracking_grammar: bool,
    /// True if key starts with `_` or `__` instrumentation/telemetry namespace prefix.
    pub is_underscore_private: bool,
    /// True if key carries a semantic/telemetry identifier or event suffix (`*id`, `*evt`, `*parms`).
    pub is_id_or_event_key: bool,
    /// True if key is a 2–3 char vowel-less opaque acronym (e.g. `nd`, `pp`) outside known functional symbols.
    pub is_cryptic_short_flag: bool,
    /// True if key is a compact unreadable consonant-heavy abbreviation (3+ consecutive consonants).
    pub is_consonant_acronym: bool,
    /// Normalized 3-character lowercase stem used for prefix-family telemetry propagation (`guc*`).
    pub prefix_stem3: Option<[u8; 3]>,
    /// True if key is a short/ambiguous tracking carrier (`si`, `ref`, `cid`, `src`, `r`, `t`, `pp`, etc.).
    pub is_ambiguous_carrier_key: bool,
}

const STRONG_TRACKING_PREFIXES: &[&str] = &[
    "utm_",
    "mtm_",
    "pk_",
    "piwik_",
    "matomo_",
    "itm_",
    "hsa_",
    "wt_",
    "at_",
    "vero_",
    "oly_",
    "mc_",
    "_hs",
    "hs",
    "ga_",
    "_ga",
    "_gl",
    "_kx",
    "gcl",
    "gad_",
    "fb_",
    "li_fat",
    "tt_",
    "sc_",
    "wicked",
    "irclick",
    "trk",
    "mkt_",
    "ck_subscriber",
    "pf_rd_",
    "pd_rd_",
    "guce_",
    "spm",
    "algo_",
    "pdp_",
    "utparam",
];

const STRONG_TRACKING_EXACT: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "ttclid",
    "twclid",
    "yclid",
    "sclid",
    "gclsrc",
    "srsltid",
    "igshid",
    "igsh",
    "mkt_tok",
    "hsctatracking",
    "__hsfp",
    "__hssc",
    "__hstc",
    "_hsenc",
    "_hsmi",
    "_kx",
    "mc_cid",
    "mc_eid",
    "epik",
    "sccid",
    "li_fat_id",
    "lipi",
    "trackingid",
    "rcm",
    "rdt",
    "wickedid",
    "irclickid",
    "s_kwcid",
    "ef_id",
    "cmpid",
    "icid",
    "ncid",
    "ocid",
    "sc_cid",
    "oly_anon_id",
    "oly_enc_id",
    "vero_id",
    "vero_conv",
    "rb_clickid",
    "vgo_ee",
    "ml_subscriber",
    "ml_subscriber_hash",
    "ymclid",
    "_openstat",
    "__s",
    "qid",
    "sprefix",
    "crid",
    "dib",
    "dib_tag",
    "ref_",
    "ref_src",
    "ref_url",
    "ref_noscript",
    "curpageloguid",
    "pdp_npi",
    "utparam-url",
    "pcampaignid",
    "cjevent",
];

/// Iterates over subword slices split by delimiters (`_`, `-`, `.`, `[`, `]`, `:`),
/// camelCase boundaries, and glued attribution morphemes (`campid`, `mkcid`, `trkparms`) ZERO-alloc.
///
/// Time Complexity:  O(|key|)
/// Space Complexity: O(1)
fn visit_key_tokens(key: &str, mut visitor: impl FnMut(&str)) {
    let mut emit_or_decompose = |raw_tok: &str| {
        if raw_tok.len() >= 5 && !raw_tok.as_bytes().iter().any(|b| !b.is_ascii_alphabetic()) {
            let mut buf = [0u8; 32];
            let len = raw_tok.len().min(buf.len());
            for (dst, &src) in buf[..len].iter_mut().zip(raw_tok.as_bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            let low = std::str::from_utf8(&buf[..len]).unwrap_or("");

            // Glued marketing/telemetry prefixes (`mkcid`, `mkrid`, `mkevt`, `trkparms`, `trkid`).
            if let Some(rest) = low.strip_prefix("trk") {
                if matches!(rest, "parms" | "params" | "id" | "src" | "cid") {
                    visitor(&raw_tok[..3]);
                    visitor(&raw_tok[3..]);
                    return;
                }
            }
            if let Some(rest) = low.strip_prefix("mk") {
                if matches!(rest, "cid" | "rid" | "evt" | "id" | "sid") {
                    visitor(&raw_tok[..2]);
                    visitor(&raw_tok[2..]);
                    return;
                }
            }
            if let Some(stem) = low.strip_suffix("counter") {
                if stem.len() >= 2
                    && !matches!(stem, "en" | "re" | "dis" | "over" | "under" | "sub")
                {
                    let split_at = raw_tok.len() - "counter".len();
                    visitor(&raw_tok[..split_at]);
                    visitor(&raw_tok[split_at..]);
                    return;
                }
            }
            // Glued attribution suffixes (`campid`, `customid`, `toolid`, `siteid`, `subid`, `pubid`, `partnerid`, `affid`).
            for suffix in ["id", "uid", "sid", "cid", "evt", "code"] {
                if let Some(stem) = low.strip_suffix(suffix) {
                    if matches!(
                        stem,
                        "camp"
                            | "custom"
                            | "tool"
                            | "site"
                            | "sub"
                            | "pub"
                            | "aff"
                            | "partner"
                            | "track"
                            | "click"
                            | "share"
                            | "promo"
                            | "ref"
                            | "log"
                            | "trace"
                            | "session"
                            | "visitor"
                            | "client"
                            | "user"
                            | "mk"
                    ) {
                        let split_at = raw_tok.len() - suffix.len();
                        visitor(&raw_tok[..split_at]);
                        visitor(&raw_tok[split_at..]);
                        return;
                    }
                }
            }
        }
        visitor(raw_tok);
    };

    let bytes = key.as_bytes();
    let mut start = 0usize;
    let mut prev_was_lower = false;

    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(b, b'_' | b'-' | b'.' | b'[' | b']' | b':') {
            if idx > start {
                emit_or_decompose(&key[start..idx]);
            }
            start = idx + 1;
            prev_was_lower = false;
            continue;
        }
        if b.is_ascii_uppercase() && prev_was_lower && idx > start {
            emit_or_decompose(&key[start..idx]);
            start = idx;
        }
        prev_was_lower = b.is_ascii_lowercase();
    }

    if start < bytes.len() {
        emit_or_decompose(&key[start..]);
    }
}

/// Tokenizes a parameter key along delimiters and camelCase boundaries with zero heap token vectors.
///
/// Time Complexity:  O(|key|)
/// Space Complexity: O(1) stack scratch
pub fn analyze_key_morphology(key: &str) -> KeyMorphology {
    with_lower_ascii(key, |lower| analyze_key_morphology_with_lower(key, lower))
}

/// Evaluates `KeyMorphology` reusing an already-lowercased ASCII slice to avoid redundant work.
///
/// Time Complexity:  O(|key|)
/// Space Complexity: O(1) stack scratch
pub fn analyze_key_morphology_with_lower(key: &str, lower: &str) -> KeyMorphology {
    let mut token_count = 0usize;
    let mut tracking_score = 0.0f32;
    let mut functional_score = 0.0f32;
    let mut has_log_telemetry_root = false;
    let mut has_id_suffix = false;
    let mut has_marketing_compound_root = false;
    let mut has_provenance_root = false;
    let mut has_telemetry_target = false;
    let mut has_from_range_qualifier = false;
    let mut has_client_context_qualifier = false;

    visit_key_tokens(key, |tok| {
        token_count += 1;
        let mut t_buf = [0u8; 32];
        let t_len = tok.len().min(t_buf.len());
        for (dst, &src) in t_buf[..t_len].iter_mut().zip(tok.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        let t = std::str::from_utf8(&t_buf[..t_len]).unwrap_or("");
        tracking_score += tracking_token_weight(t);
        functional_score += functional_token_weight(t);

        if matches!(
            t,
            "log" | "trace" | "diag" | "telemetry" | "beacon" | "pvid" | "utparam" | "npi"
        ) {
            has_log_telemetry_root = true;
        }
        if matches!(
            t,
            "uid"
                | "id"
                | "sid"
                | "cid"
                | "rid"
                | "uuid"
                | "key"
                | "token"
                | "url"
                | "eid"
                | "code"
                | "evt"
                | "parms"
        ) {
            has_id_suffix = true;
        }
        if matches!(
            t,
            "click"
                | "track"
                | "trk"
                | "campaign"
                | "camp"
                | "aff"
                | "affiliate"
                | "partner"
                | "ad"
                | "adgroup"
                | "adset"
                | "creative"
                | "session"
                | "visitor"
                | "subscriber"
                | "email"
                | "share"
                | "sharer"
                | "ref"
                | "promo"
                | "mc"
                | "fb"
                | "ig"
                | "ga"
                | "tt"
                | "li"
                | "sc"
                | "cmp"
                | "ef"
                | "srslt"
                | "wicked"
                | "ir"
                | "rb"
                | "mk"
                | "branch"
        ) {
            has_marketing_compound_root = true;
        }
        if matches!(
            t,
            "partner"
                | "aff"
                | "affiliate"
                | "sponsor"
                | "promo"
                | "campaign"
                | "camp"
                | "sharer"
                | "sender"
                | "webapp"
                | "referral"
                | "sub"
                | "pub"
                | "via"
                | "is"
                | "tried"
                | "mk"
                | "trk"
                | "custom"
                | "tool"
        ) {
            has_provenance_root = true;
        }
        if matches!(
            t,
            "id" | "uid"
                | "sid"
                | "cid"
                | "rid"
                | "aid"
                | "code"
                | "token"
                | "device"
                | "webapp"
                | "redirect"
                | "evt"
                | "parms"
        ) {
            has_telemetry_target = true;
        }
        if matches!(
            t,
            "date" | "time" | "price" | "year" | "month" | "day" | "page"
        ) {
            has_from_range_qualifier = true;
        }
        if matches!(
            t,
            "is" | "webapp" | "app" | "device" | "sender" | "email" | "mail" | "share" | "social"
        ) {
            has_client_context_qualifier = true;
        }
    });

    // Standalone `from` / `to` (or date/price range bounds) remain functional; `is_from_webapp` is telemetry.
    if has_client_context_qualifier
        && !has_from_range_qualifier
        && (lower.contains("from") || lower.contains("to"))
    {
        functional_score = (functional_score - 0.55).max(0.0);
    }
    if (token_count == 1 && matches!(lower, "from" | "to"))
        || (token_count >= 2
            && has_from_range_qualifier
            && (lower.contains("from") || lower.contains("to")))
    {
        functional_score += 0.55;
    }

    let is_logging_telemetry_compound = token_count >= 2 && has_log_telemetry_root && has_id_suffix;
    let is_attribution_compound = token_count >= 2 && has_provenance_root && has_telemetry_target;
    let is_underscore_private = key.starts_with('_');

    if is_logging_telemetry_compound || is_attribution_compound {
        functional_score = 0.0;
    }
    if has_id_suffix && (has_marketing_compound_root || has_provenance_root) {
        tracking_score += 0.65;
    }

    let strong_grammar = is_logging_telemetry_compound
        || is_attribution_compound
        || lower.ends_with("clid")
        || lower.ends_with("clickid")
        || lower.ends_with("click_id")
        || lower.starts_with("utm_")
        || lower.starts_with("mtm_")
        || lower.starts_with("hsa_")
        || lower.starts_with("pk_")
        || lower.starts_with("piwik_")
        || lower.starts_with("matomo_")
        || lower.starts_with("gad_")
        || lower.starts_with("__hs")
        || lower.starts_with("_hs")
        || lower.starts_with("_ga")
        || lower.starts_with("_gl")
        || lower.starts_with("mc_")
        || lower.starts_with("oly_")
        || lower.starts_with("vero_")
        || lower.starts_with("ref_")
        || STRONG_TRACKING_PREFIXES
            .iter()
            .any(|p| p.len() >= 3 && lower.starts_with(p))
        || STRONG_TRACKING_EXACT.contains(&lower);

    if strong_grammar {
        tracking_score += 1.05;
    }

    let is_ambiguous = matches!(
        lower,
        "si" | "ref"
            | "referrer"
            | "referer"
            | "cid"
            | "src"
            | "source"
            | "r"
            | "_r"
            | "t"
            | "_t"
            | "s"
            | "via"
            | "subid"
            | "app"
            | "tag"
            | "sr"
            | "context"
    );

    let is_id_or_event_key = lower.ends_with("id")
        || lower.ends_with("evt")
        || lower.ends_with("parms")
        || lower.ends_with("params")
        || has_id_suffix;

    let clean_stem = lower.trim_start_matches('_');
    let sb = clean_stem.as_bytes();
    let prefix_stem3 = if clean_stem.len() >= 4
        && sb[0].is_ascii_alphabetic()
        && sb[1].is_ascii_alphabetic()
        && sb[2].is_ascii_alphabetic()
        && !is_common_functional_stem(&clean_stem[..3])
    {
        Some([sb[0], sb[1], sb[2]])
    } else {
        None
    };

    let has_vowels = clean_stem
        .bytes()
        .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y'));
    let is_cryptic_short_flag = functional_score == 0.0
        && (2..=3).contains(&clean_stem.len())
        && !has_vowels
        && clean_stem.bytes().all(|b| b.is_ascii_alphabetic())
        && !matches!(
            clean_stem,
            "id" | "pg"
                | "hl"
                | "gl"
                | "os"
                | "js"
                | "db"
                | "km"
                | "gb"
                | "mb"
                | "kb"
                | "tv"
                | "hd"
        );
    let is_consonant_acronym = functional_score == 0.0
        && clean_stem.len() <= 6
        && clean_stem.bytes().all(|b| b.is_ascii_alphabetic())
        && max_consonant_run(clean_stem) >= 3;

    KeyMorphology {
        key_len: key.len(),
        token_count,
        tracking_root_score: tracking_score.min(1.5),
        functional_root_score: functional_score.min(1.5),
        has_strong_tracking_grammar: strong_grammar,
        is_underscore_private,
        is_id_or_event_key,
        is_cryptic_short_flag,
        is_consonant_acronym,
        prefix_stem3,
        is_ambiguous_carrier_key: is_ambiguous,
    }
}

fn max_consonant_run(s: &str) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    for b in s.bytes() {
        if b.is_ascii_alphabetic() && !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y') {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else {
            cur = 0;
        }
    }
    best
}

fn is_common_functional_stem(stem: &str) -> bool {
    matches!(
        stem,
        "pag"
            | "sea"
            | "sor"
            | "fil"
            | "lan"
            | "loc"
            | "cur"
            | "for"
            | "the"
            | "vie"
            | "mod"
            | "tab"
            | "ste"
            | "sec"
            | "lis"
            | "ind"
            | "pla"
            | "art"
            | "doc"
            | "roo"
            | "cha"
            | "thr"
            | "msg"
            | "com"
            | "rep"
            | "dow"
            | "wid"
            | "hei"
            | "zoo"
            | "lat"
            | "lon"
            | "dat"
            | "tim"
            | "sta"
            | "end"
            | "use"
            | "ord"
            | "ite"
            | "pro"
            | "cat"
            | "key"
            | "tag"
            | "var"
            | "ver"
            | "det"
            | "exp"
            | "inc"
            | "fie"
            | "emp"
            | "par"
            | "cus"
            | "cou"
            | "hos"
            | "vou"
    )
}

fn tracking_token_weight(tok: &str) -> f32 {
    match tok {
        "utm" | "mtm" | "clid" | "clickid" | "gclid" | "fbclid" | "msclkid" | "ttclid"
        | "twclid" | "yclid" | "dclid" | "gbraid" | "wbraid" | "srsltid" | "igshid" | "igsh"
        | "hsctatracking" | "trk" | "track" | "tracking" => 0.90,
        "campaign" | "camp" | "medium" | "attribution" | "attr" | "pixel" | "beacon"
        | "impression" | "imp" | "sharer" | "sender" | "webapp" | "affiliate" | "aff"
        | "referrer" | "referer" | "referral" | "via" | "subid" | "pubid" | "partner"
        | "subscriber" | "mkt" | "tok" | "cmpid" | "icid" | "ncid" | "ocid" | "eid" | "spm"
        | "pvid" | "log" | "telemetry" => 0.65,
        "device" | "redirect" | "entrypoint" | "surface" | "channel" | "counter" => 0.50,
        "source" | "src" | "content" | "term" | "promo" | "sponsor" | "context" | "adid"
        | "adgroup" | "adset" | "creative" | "placement" | "click" | "share" | "si" | "ref"
        | "cid" | "fb" | "ig" | "ga" | "gad" | "gclsrc" | "rcm" | "rdt" | "lipi" => 0.35,
        "session" | "sess" | "visitor" | "vid" | "uid" | "sid" => 0.25,
        _ => 0.0,
    }
}

fn functional_token_weight(tok: &str) -> f32 {
    match tok {
        "query" | "search" | "keyword" | "keywords" | "page" | "limit" | "offset" | "cursor"
        | "sort" | "order" | "filter" | "facet" | "category" | "lang" | "locale" | "currency"
        | "format" | "theme" | "view" | "mode" | "tab" | "step" | "download" | "version"
        | "ver" | "variant" | "sku" | "verbose" | "pretty" | "compact" | "minimal" | "detail"
        | "details" | "summary" | "expand" | "include" | "fields" | "recursive" | "depth"
        | "strict" | "async" | "sync" | "callback" | "raw" | "debug" | "empty" | "quiet"
        | "coupon" | "voucher" => 0.85,
        "var" => 0.65,
        "width" | "height" | "zoom" | "lat" | "lon" | "lng" | "date" | "time" | "start" | "end"
        | "since" | "until" | "file" | "doc" | "item" | "post" | "article" | "room" | "channel"
        | "thread" | "comment" | "reply" | "price" | "min" | "max" | "size" | "color" | "tag"
        | "type" | "status" | "option" | "edition" | "host" | "cluster" | "namespace"
        | "instance" | "region" | "orgid" | "dashboard" | "panel" | "datasource" | "expire"
        | "expires" => 0.55,
        _ => 0.0,
    }
}
