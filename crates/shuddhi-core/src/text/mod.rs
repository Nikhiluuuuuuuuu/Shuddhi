pub mod ascii_fast;
pub mod hygiene;
pub mod psl;
pub mod url_scanner;

pub use ascii_fast::{escape_tolerant_url_tail, has_http_scheme_prefix, with_lower_ascii};
pub use hygiene::{
    infer_privacy_impact, inspect_host_homograph, is_invisible_watermark_char,
    social_identity_leak_explanation, strip_invisible_unicode_watermarks,
};
pub use psl::{EtldParts, extract_etld_plus_one, normalize_host_ascii, split_etld_plus_one};
pub use url_scanner::{UrlSpan, replace_url_spans, scan_http_urls};
