pub mod amp_stripper;
pub mod redirect_decoder;

use std::collections::HashSet;

use url::Url;

/// Recursively unwraps structural redirect wrappers and AMP proxies up to `max_depth`.
///
/// Tracks full canonical URLs rather than hostnames so multi-hop same-host chains
/// (`l.facebook.com -> l.facebook.com -> example.org`) unwrap cleanly while blocking genuine loops.
///
/// Time Complexity:  O(D * |U|) where D = max_depth and |U| = URL length
/// Space Complexity: O(D * |U|)
pub fn unwrap_url(mut current: Url, max_depth: usize) -> (Url, Vec<String>) {
    let mut hops = Vec::new();
    let mut visited: Option<HashSet<String>> = None;

    for _ in 0..max_depth {
        if let Some(unwrapped_amp) = amp_stripper::try_strip_amp(&current) {
            let set = visited.get_or_insert_with(|| {
                let mut s = HashSet::with_capacity(max_depth + 1);
                s.insert(current.as_str().to_owned());
                s
            });
            if !set.insert(unwrapped_amp.as_str().to_owned()) {
                break;
            }
            hops.push(format!("amp -> {}", unwrapped_amp.host_str().unwrap_or("")));
            current = unwrapped_amp;
            continue;
        }
        if let Some((next_url, reason)) = redirect_decoder::try_unwrap_redirect(&current) {
            let set = visited.get_or_insert_with(|| {
                let mut s = HashSet::with_capacity(max_depth + 1);
                s.insert(current.as_str().to_owned());
                s
            });
            if !set.insert(next_url.as_str().to_owned()) {
                break;
            }
            hops.push(reason);
            current = next_url;
            continue;
        }
        break;
    }
    (current, hops)
}
