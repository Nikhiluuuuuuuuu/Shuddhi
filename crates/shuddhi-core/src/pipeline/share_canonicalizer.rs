use url::Url;

use crate::priors::domain_priors::host_is_brand_domain;

/// Shortens verbose canonical paths in `ShareReady` mode (e.g., `/Product-Title/dp/ASIN` -> `/dp/ASIN`).
///
/// Time Complexity:  O(|path|)
/// Space Complexity: O(|path|) when shortened
pub(crate) fn canonicalize_share_ready_path(url: &mut Url) -> bool {
    if !url.username().is_empty() || url.password().is_some() || url.path().contains("//") {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    if !host_is_brand_domain(host, "amazon") {
        return false;
    }
    let path = url.path().to_owned();
    if let Some(dp_pos) = path.find("/dp/")
        && dp_pos > 0
    {
        let after_dp = &path[dp_pos + 4..];
        let asin = after_dp.split('/').next().unwrap_or("");
        if asin.len() == 10 && asin.bytes().all(|b| b.is_ascii_alphanumeric()) {
            let short_path = format!("/dp/{asin}");
            if short_path != path {
                url.set_path(&short_path);
                return true;
            }
        }
    }
    false
}
