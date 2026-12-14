use crate::core::model::candidate::UrlContext;
use crate::core::text::with_lower_ascii;

/// Action dictated by a strictly parsed-hostname domain prior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainPriorAction {
    /// Functional or capability parameter required for correct page rendering or access.
    Protect,
    /// Inherently host-scoped attribution, analytics, or session-telemetry parameter.
    Strip,
}

/// Decision returned when a domain-scoped semantic prior matches cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainPriorDecision {
    pub action: DomainPriorAction,
    pub reason: &'static str,
}

/// Evaluates domain-specific semantic priors strictly against the parsed, canonical `ctx.host`.
///
/// Security invariant: immediately returns `None` if `@` userinfo or `//` path confusion is present,
/// guaranteeing host-spoofed URLs (e.g. `https://www.amazon.com@evil.example/dp/...`) never trigger
/// victim-site rules.
///
/// Time Complexity:  O(|host| + |path| + |key|)
/// Space Complexity: O(1) auxiliary working memory
pub fn evaluate_domain_prior(
    ctx: &UrlContext,
    key: &str,
    value: &str,
) -> Option<DomainPriorDecision> {
    if ctx.has_userinfo || ctx.has_path_confusion || ctx.host.is_empty() {
        return None;
    }

    let host = ctx.host.trim_end_matches('.');
    let path = ctx.path.as_str();
    with_lower_ascii(key, |k| {
        if host_is_brand_domain(host, "amazon") {
            return evaluate_amazon_prior(path, k);
        }
        if host_is_or_subdomain(host, "flipkart.com") {
            return evaluate_flipkart_prior(path, k);
        }
        if host_is_or_subdomain(host, "temu.com") {
            return evaluate_temu_prior(path, k);
        }
        if host_is_or_subdomain(host, "medium.com") {
            return evaluate_medium_prior(k, value);
        }
        if host_is_or_subdomain(host, "docs.google.com") {
            return evaluate_google_docs_prior(k);
        }
        if host_is_or_subdomain(host, "drive.google.com") {
            return evaluate_google_drive_prior(k);
        }
        if host_is_or_subdomain(host, "play.google.com") {
            return evaluate_google_play_prior(k);
        }
        if host_is_or_subdomain(host, "maps.google.com")
            || (host_is_brand_domain(host, "google")
                && with_lower_ascii(path, |lp| lp.starts_with("/maps")))
        {
            return evaluate_google_maps_prior(k);
        }
        if host_is_brand_domain(host, "google")
            && (path == "/search" || path.starts_with("/search/"))
        {
            return evaluate_google_search_prior(k);
        }
        if host_is_or_subdomain(host, "zoom.us") {
            return evaluate_zoom_prior(k);
        }
        if host_is_brand_domain(host, "bestbuy") {
            return evaluate_bestbuy_prior(k);
        }
        if host_is_or_subdomain(host, "target.com") {
            return evaluate_target_prior(k);
        }
        if host_is_or_subdomain(host, "booking.com") {
            return evaluate_booking_prior(k);
        }
        if host_is_or_subdomain(host, "store.steampowered.com") {
            return evaluate_steam_store_prior(k);
        }
        if host_is_brand_domain(host, "pinterest") || host_is_or_subdomain(host, "pin.it") {
            return evaluate_pinterest_prior(k);
        }
        if host_is_brand_domain(host, "airbnb") {
            return evaluate_airbnb_prior(k);
        }
        if host_is_or_subdomain(host, "etsy.com") {
            return evaluate_etsy_prior(k);
        }
        if host_is_or_subdomain(host, "threads.net") || host_is_or_subdomain(host, "threads.com") {
            return evaluate_threads_prior(k);
        }
        if host_is_or_subdomain(host, "bilibili.com") || host_is_or_subdomain(host, "b23.tv") {
            return evaluate_bilibili_prior(k);
        }
        if host_is_or_subdomain(host, "music.apple.com")
            || host_is_or_subdomain(host, "podcasts.apple.com")
        {
            return evaluate_apple_media_prior(k);
        }
        if host_is_or_subdomain(host, "youtube.com")
            || host_is_or_subdomain(host, "youtu.be")
            || host_is_or_subdomain(host, "youtube-nocookie.com")
        {
            return evaluate_youtube_prior(k);
        }
        if host_is_or_subdomain(host, "x.com")
            || host_is_or_subdomain(host, "twitter.com")
            || host_is_or_subdomain(host, "fxtwitter.com")
            || host_is_or_subdomain(host, "vxtwitter.com")
        {
            return evaluate_x_prior(k);
        }
        if host_is_or_subdomain(host, "linkedin.com") {
            return evaluate_linkedin_prior(k);
        }
        if host_is_or_subdomain(host, "open.spotify.com") {
            return evaluate_spotify_prior(k);
        }
        if host_is_or_subdomain(host, "tiktok.com") {
            return evaluate_tiktok_prior(k);
        }
        if host_is_brand_domain(host, "ebay") {
            return evaluate_ebay_prior(path, k);
        }
        if host_is_brand_domain(host, "aliexpress") {
            return evaluate_aliexpress_prior(k);
        }
        if host_is_or_subdomain(host, "substack.com") {
            return evaluate_substack_prior(k);
        }
        if host_is_or_subdomain(host, "netflix.com") {
            return evaluate_netflix_prior(k);
        }
        if host_is_or_subdomain(host, "notion.site") || host_is_or_subdomain(host, "notion.so") {
            return evaluate_notion_prior(k);
        }
        if host_is_or_subdomain(host, "wa.me") || host_is_or_subdomain(host, "api.whatsapp.com") {
            return evaluate_whatsapp_prior(k);
        }
        if host_is_brand_domain(host, "zomato") || host_is_or_subdomain(host, "zoma.to") {
            return evaluate_zomato_prior(k);
        }
        if host_is_or_subdomain(host, "nytimes.com") {
            return evaluate_nytimes_prior(k);
        }

        None
    })
}

fn evaluate_amazon_prior(path: &str, k: &str) -> Option<DomainPriorDecision> {
    let lower_path = path.to_ascii_lowercase();
    let is_item_path = lower_path.contains("/dp/")
        || lower_path.contains("/gp/product/")
        || lower_path.contains("/gp/aw/d/");

    if is_item_path && matches!(k, "th" | "psc" | "language") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Amazon product variant or locale parameter",
        });
    }

    if is_item_path
        && matches!(
            k,
            "keywords" | "keyword" | "sr" | "sprefix" | "qid" | "crid" | "dib" | "dib_tag"
        )
    {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Amazon search-journey parameter on canonical product URL",
        });
    }

    if matches!(
        k,
        "tag"
            | "linkcode"
            | "linkid"
            | "ref_"
            | "smid"
            | "ascsubtag"
            | "camp"
            | "creative"
            | "creativeasin"
            | "content-id"
            | "hydadcr"
            | "mcid"
    ) || k.starts_with("pf_rd_")
        || k.starts_with("pd_rd_")
        || k.starts_with("hv")
            && matches!(
                k,
                "hvadid"
                    | "hvpos"
                    | "hvnetw"
                    | "hvrand"
                    | "hvpone"
                    | "hvptwo"
                    | "hvqmt"
                    | "hvdev"
                    | "hvdvcmdl"
                    | "hvlocint"
                    | "hvlocphy"
                    | "hvtargid"
            )
    {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Amazon affiliate or placement telemetry parameter",
        });
    }

    None
}

fn evaluate_flipkart_prior(path: &str, k: &str) -> Option<DomainPriorDecision> {
    if k == "pid" {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Flipkart canonical product identifier",
        });
    }
    if path.contains("/p/") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Flipkart product-page search/session telemetry parameter",
        });
    }
    if matches!(
        k,
        "otracker"
            | "otracker1"
            | "fm"
            | "lid"
            | "iid"
            | "ppt"
            | "ppn"
            | "ssid"
            | "cmpid"
            | "affid"
            | "spotlighttagid"
            | "srno"
            | "pageuid"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Flipkart navigation or affiliate telemetry parameter",
        });
    }
    None
}

fn evaluate_temu_prior(path: &str, k: &str) -> Option<DomainPriorDecision> {
    if k == "goods_id" {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Temu product identifier",
        });
    }
    let lower_path = path.to_ascii_lowercase();
    if lower_path == "/goods.html" || lower_path.ends_with("/goods.html") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Temu product-page referrer or session telemetry",
        });
    }
    if matches!(
        k,
        "refer_page_sn"
            | "refer_source"
            | "refer_page_el_sn"
            | "refer_page_name"
            | "refer_page_id"
            | "freesia_scene"
            | "search_key"
            | "_x_sessn_id"
            | "_x_ns"
    ) || k.starts_with("_x_ads_")
        || k.starts_with("_x_vst_")
        || k.starts_with("_oak_")
    {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Temu referral or attribution telemetry parameter",
        });
    }
    None
}

fn evaluate_medium_prior(k: &str, value: &str) -> Option<DomainPriorDecision> {
    if k == "sk" {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Medium Friend Link access capability key",
        });
    }
    if k == "source" {
        if value.eq_ignore_ascii_case("friends_link") {
            return Some(DomainPriorDecision {
                action: DomainPriorAction::Protect,
                reason: "Medium Friend Link bypass qualifier",
            });
        }
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Medium feed-source referral parameter",
        });
    }
    None
}

fn evaluate_google_docs_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(
        k,
        "gid"
            | "range"
            | "edit"
            | "format"
            | "single"
            | "widget"
            | "headers"
            | "chrome"
            | "rm"
            | "slide"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Google Workspace sheet or viewport selector",
        });
    }
    if matches!(k, "usp" | "ouid" | "urp" | "disco") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Google Docs share-origin telemetry parameter",
        });
    }
    None
}

fn evaluate_google_search_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(
        k,
        "q" | "tbm" | "tbs" | "udm" | "start" | "num" | "hl" | "gl" | "lr" | "safe" | "as_q" | "cr"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Google Search functional query or result filter",
        });
    }
    if matches!(
        k,
        "oq" | "sourceid"
            | "uact"
            | "gs_lcrp"
            | "gs_lp"
            | "sclient"
            | "ved"
            | "ei"
            | "sca_esv"
            | "aqs"
            | "rlz"
            | "client"
            | "bih"
            | "biw"
            | "dpr"
            | "sxsrf"
            | "iflsig"
            | "psi"
            | "opi"
            | "sa"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Google Search autocomplete/session telemetry parameter",
        });
    }
    None
}

fn evaluate_airbnb_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(
        k,
        "check_in"
            | "checkin"
            | "check_out"
            | "checkout"
            | "adults"
            | "children"
            | "infants"
            | "pets"
            | "guests"
            | "category_tag"
            | "amenities"
            | "tab_id"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Airbnb reservation dates or guest-count selector",
        });
    }
    if matches!(
        k,
        "source_impression_id"
            | "previous_page_section_name"
            | "federated_search_id"
            | "c"
            | "af_xp"
            | "af_dp"
            | "af_force_deeplink"
            | "pid"
            | "is_retargeting"
            | "deep_link_value"
            | "channel"
            | "modal"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Airbnb AppsFlyer or search-impression telemetry parameter",
        });
    }
    None
}

fn evaluate_etsy_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "variation0" | "variation1" | "listing_id") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Etsy item variant selector",
        });
    }
    if matches!(
        k,
        "pro"
            | "organic_search_click"
            | "click_key"
            | "click_sum"
            | "ref"
            | "search_preloaded_img"
            | "dd_referrer"
            | "sts"
            | "plkey"
    ) || k.starts_with("ga_")
    {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Etsy gallery click or ad-placement telemetry parameter",
        });
    }
    None
}

fn evaluate_threads_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "xmt" | "slof" | "igsh" | "igshid") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Meta Threads share-session telemetry parameter",
        });
    }
    None
}

fn evaluate_bilibili_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "p" | "t") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Bilibili video page or playback timestamp",
        });
    }
    if matches!(
        k,
        "buvid"
            | "vd_source"
            | "spm_id_from"
            | "from_spmid"
            | "share_source"
            | "share_medium"
            | "share_plat"
            | "share_session_id"
            | "share_tag"
            | "bbid"
            | "ts"
            | "-arouter"
            | "up_id"
            | "unique_k"
            | "is_story_h5"
            | "mid"
            | "plat_id"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Bilibili device fingerprint or share telemetry parameter",
        });
    }
    None
}

fn evaluate_apple_media_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "i" | "l") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Apple Music track identifier or locale",
        });
    }
    if matches!(k, "ls" | "itsct" | "itscg" | "app" | "ct" | "at" | "uo") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Apple Music campaign or affiliate attribution parameter",
        });
    }
    None
}

fn evaluate_youtube_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "v" | "list" | "index" | "t" | "start" | "search_query") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "YouTube playback or playlist identifier",
        });
    }
    if matches!(k, "si" | "pp" | "feature" | "ab_channel" | "kw") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "YouTube share-source or feature attribution parameter",
        });
    }
    None
}

fn evaluate_x_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "s" | "t" | "ref_src" | "ref_url" | "cxt") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "X/Twitter share client or referral token",
        });
    }
    None
}

fn evaluate_linkedin_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(
        k,
        "rcm"
            | "lipi"
            | "licu"
            | "trackingid"
            | "trk"
            | "trkinfo"
            | "midtoken"
            | "midsig"
            | "otptoken"
            | "eid"
            | "ebp"
            | "refid"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "LinkedIn member share or tracking identifier",
        });
    }
    None
}

fn evaluate_spotify_prior(k: &str) -> Option<DomainPriorDecision> {
    if k == "t" {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Spotify playback timestamp",
        });
    }
    if matches!(k, "si" | "context" | "dlsi" | "nd") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Spotify share identifier or open telemetry flag",
        });
    }
    None
}

fn evaluate_tiktok_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "q" | "t") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "TikTok search query or timestamp",
        });
    }
    if matches!(
        k,
        "is_from_webapp"
            | "sender_device"
            | "_r"
            | "_t"
            | "checksum"
            | "sec_uid"
            | "share_app_id"
            | "tt_from"
            | "u_code"
            | "web_id"
            | "enter_from"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "TikTok share device or user telemetry parameter",
        });
    }
    None
}

fn evaluate_ebay_prior(path: &str, k: &str) -> Option<DomainPriorDecision> {
    if k == "var" {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "eBay item variation selector",
        });
    }
    let is_item = path.to_ascii_lowercase().starts_with("/itm/");
    if is_item
        && matches!(
            k,
            "hash"
                | "amdata"
                | "mkcid"
                | "mkrid"
                | "siteid"
                | "campid"
                | "customid"
                | "toolid"
                | "mkevt"
                | "_trkparms"
                | "_trksid"
                | "itmmeta"
                | "ssspo"
                | "sssrc"
                | "ssuid"
                | "widget_ver"
                | "media"
        )
    {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "eBay item affiliate or tracking parameter",
        });
    }
    None
}

fn evaluate_aliexpress_prior(k: &str) -> Option<DomainPriorDecision> {
    if k == "sku_id" {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "AliExpress item SKU selector",
        });
    }
    if matches!(
        k,
        "spm"
            | "algo_pvid"
            | "algo_exp_id"
            | "pdp_npi"
            | "utparam-url"
            | "curpageloguid"
            | "aff_fcid"
            | "aff_fsk"
            | "aff_platform"
            | "pdp_ext_f"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "AliExpress attribution or impression identifier",
        });
    }
    None
}

fn evaluate_substack_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(
        k,
        "triedredirect" | "r" | "publication_id" | "isfreemail" | "showwelcomeonshare" | "open_app"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Substack redirect-state or reader referral parameter",
        });
    }
    None
}

fn evaluate_google_drive_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "resourcekey" | "id" | "export" | "authuser") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Google Drive access key or resource selector",
        });
    }
    if matches!(k, "usp" | "ouid" | "urp" | "disco") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Google Drive share-origin telemetry parameter",
        });
    }
    None
}

fn evaluate_google_play_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "id" | "hl" | "gl" | "c") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Google Play Store app identifier or storefront locale",
        });
    }
    if matches!(k, "referrer" | "pcampaignid" | "pli") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Google Play campaign attribution parameter",
        });
    }
    None
}

fn evaluate_google_maps_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(
        k,
        "q" | "ll" | "z" | "tbm" | "pb" | "query" | "query_place_id"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Google Maps location or viewport query parameter",
        });
    }
    if matches!(k, "entry" | "g_ep" | "coh" | "tts") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Google Maps share entry telemetry parameter",
        });
    }
    None
}

fn evaluate_zoom_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "pwd" | "uname") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Zoom meeting passcode or display preference",
        });
    }
    if k == "from" {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Zoom client launch telemetry parameter",
        });
    }
    None
}

fn evaluate_bestbuy_prior(k: &str) -> Option<DomainPriorDecision> {
    if k == "skuid" {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Best Buy product SKU identifier",
        });
    }
    if matches!(
        k,
        "loc" | "irgwc" | "ref" | "acampid" | "mpid" | "cmpid" | "intl"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Best Buy location/affiliate attribution parameter",
        });
    }
    None
}

fn evaluate_target_prior(k: &str) -> Option<DomainPriorDecision> {
    if k == "preselect" {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Target product variation selector",
        });
    }
    if matches!(k, "afid" | "lnk" | "ref" | "clkid" | "cpng" | "tcid") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Target affiliate or click attribution parameter",
        });
    }
    None
}

fn evaluate_booking_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(
        k,
        "checkin"
            | "checkout"
            | "group_adults"
            | "group_children"
            | "no_rooms"
            | "req_adults"
            | "req_children"
            | "dest_id"
            | "dest_type"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Booking.com stay dates or guest count selector",
        });
    }
    if matches!(
        k,
        "aid"
            | "label"
            | "sid"
            | "srpvid"
            | "ucfs"
            | "from_sf"
            | "srepoch"
            | "chal_t"
            | "force_referer"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Booking.com affiliate or session tracking parameter",
        });
    }
    None
}

fn evaluate_steam_store_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "snr" | "curator_clanid") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Steam Store referral or curator attribution parameter",
        });
    }
    None
}

fn evaluate_pinterest_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(
        k,
        "sender" | "epik" | "invite_code" | "sfo" | "mt" | "et" | "share_id"
    ) {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Pinterest sharer identity or tracking parameter",
        });
    }
    None
}

fn evaluate_netflix_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "clip" | "jbv") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "Netflix shared clip or title modal selector",
        });
    }
    if matches!(k, "s" | "trg" | "tctx" | "trkid" | "trackid") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Netflix share-surface or playback tracking parameter",
        });
    }
    None
}

fn evaluate_notion_prior(k: &str) -> Option<DomainPriorDecision> {
    if k == "pvs" {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Notion workspace view-source navigation parameter",
        });
    }
    None
}

fn evaluate_whatsapp_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "text" | "phone") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "WhatsApp direct message draft or recipient number",
        });
    }
    if k == "app_absent" {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "WhatsApp client-fallback telemetry parameter",
        });
    }
    None
}

fn evaluate_zomato_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "zsource" | "_branch_match_id" | "_branch_referrer") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "Zomato share-sheet or referral attribution parameter",
        });
    }
    None
}

fn evaluate_nytimes_prior(k: &str) -> Option<DomainPriorDecision> {
    if matches!(k, "unlocked_article_code" | "gift_code") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Protect,
            reason: "NYT gift article access capability token",
        });
    }
    if matches!(k, "smid" | "smprod") {
        return Some(DomainPriorDecision {
            action: DomainPriorAction::Strip,
            reason: "NYT social-share attribution parameter",
        });
    }
    None
}

/// Exact domain or subdomain match without allocation (`host == domain || host.ends_with(".{domain}")`).
///
/// Time Complexity:  O(|host|)
/// Space Complexity: O(1)
pub fn host_is_or_subdomain(host: &str, domain: &str) -> bool {
    let h = host.trim_end_matches('.');
    if h.eq_ignore_ascii_case(domain) {
        return true;
    }
    h.len() > domain.len()
        && h.as_bytes()[h.len() - domain.len() - 1] == b'.'
        && h[h.len() - domain.len()..].eq_ignore_ascii_case(domain)
}

/// Matches registered multi-ccTLD brand apexes such as `amazon.co.uk` or `www.google.co.in`
/// while rejecting spoofed host chains like `amazon.com.evil.example`.
///
/// Time Complexity:  O(|host|)
/// Space Complexity: O(1)
pub fn host_is_brand_domain(host: &str, brand: &str) -> bool {
    let h = host.trim_end_matches('.');
    let mut rev = h.rsplit('.');
    let last = match rev.next() {
        Some(v) if !v.is_empty() => v,
        Some(_) | None => return false,
    };
    let second = match rev.next() {
        Some(v) if !v.is_empty() => v,
        Some(_) | None => return false,
    };

    if second.eq_ignore_ascii_case(brand) && is_recognized_single_tld(last) {
        return true;
    }

    if let Some(third) = rev.next() {
        if third.eq_ignore_ascii_case(brand) && is_recognized_two_label_suffix(second, last) {
            return true;
        }
    }

    false
}

fn is_recognized_single_tld(tld: &str) -> bool {
    with_lower_ascii(tld, |lower| {
        matches!(
            lower,
            "com"
                | "net"
                | "org"
                | "in"
                | "de"
                | "fr"
                | "es"
                | "it"
                | "nl"
                | "se"
                | "pl"
                | "ca"
                | "sg"
                | "ae"
                | "sa"
                | "eg"
                | "jp"
                | "uk"
                | "au"
                | "br"
                | "mx"
                | "tr"
                | "ch"
                | "at"
                | "be"
                | "dk"
                | "no"
                | "fi"
                | "ie"
                | "pt"
                | "kr"
                | "tw"
                | "hk"
                | "nz"
                | "id"
                | "my"
                | "ph"
                | "th"
                | "vn"
                | "cz"
                | "gr"
                | "hu"
                | "ro"
                | "ru"
                | "cn"
                | "cl"
                | "pe"
                | "si"
                | "sk"
                | "bg"
                | "hr"
                | "lt"
                | "lv"
                | "ee"
                | "lu"
        )
    })
}

fn is_recognized_two_label_suffix(second: &str, last: &str) -> bool {
    with_lower_ascii(second, |s| {
        with_lower_ascii(last, |l| {
            matches!(
                (s, l),
                ("co", "uk")
                    | ("co", "jp")
                    | ("co", "in")
                    | ("co", "kr")
                    | ("co", "nz")
                    | ("co", "za")
                    | ("co", "id")
                    | ("co", "th")
                    | ("co", "il")
                    | ("co", "cr")
                    | ("co", "ve")
                    | ("com", "au")
                    | ("com", "br")
                    | ("com", "mx")
                    | ("com", "tr")
                    | ("com", "ar")
                    | ("com", "sg")
                    | ("com", "tw")
                    | ("com", "hk")
                    | ("com", "sa")
                    | ("com", "eg")
                    | ("com", "co")
                    | ("com", "pl")
                    | ("com", "my")
                    | ("com", "ph")
                    | ("com", "vn")
                    | ("com", "pe")
                    | ("com", "ng")
            )
        })
    })
}
