#![forbid(unsafe_code)]

pub mod canonical_parser;
pub mod clean_probe;
pub mod equivalence;
pub mod oblivious;
pub mod redirect_oracle;

pub use canonical_parser::{CanonicalMetadata, extract_canonical_urls, parse_http_link_canonical};
pub use clean_probe::{
    BatchProbeOutcome, ProbeVerdict, is_probable_shortlink, resolve_shortlink_cleanly,
    validate_public_probe_url, validate_resolved_ip, verify_batch_and_isolate,
    verify_stripped_candidate,
};
pub use equivalence::{
    ContentTypeKind, PageSignature, compare_clean_vs_noise, extract_page_signature,
    simhash_similarity,
};
pub use oblivious::{
    BhttpResponse, decode_bhttp_response, encode_bhttp_request, encode_bhttp_response,
    execute_via_ohttp_relay,
};
pub use redirect_oracle::{extract_html_soft_redirect, is_blackbox_redirect_candidate};
