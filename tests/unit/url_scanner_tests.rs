use shuddhi::core::config::{ClipboardScope, RuntimeConfig};
use shuddhi::core::text::scan_http_urls;
use shuddhi::intelligence::pipeline::clean_text_with_cache;
use shuddhi::storage::LearningCache;

#[test]
fn extracts_markdown_links_with_balanced_wikipedia_parentheses() {
    let text = "Read [Rust language](https://en.wikipedia.org/wiki/Rust_(programming_language)?utm_source=discord) and also see <https://example.org/news?fbclid=IwAR123>.";
    let spans = scan_http_urls(text);
    assert_eq!(spans.len(), 2);
    assert_eq!(
        &text[spans[0].start..spans[0].end],
        "https://en.wikipedia.org/wiki/Rust_(programming_language)?utm_source=discord"
    );
    assert_eq!(
        &text[spans[1].start..spans[1].end],
        "https://example.org/news?fbclid=IwAR123"
    );
}

#[test]
fn embedded_text_cleaning_preserves_multibyte_utf8_and_surrounding_prose() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);
    let input = "Check out शुद्ध article: https://example.org/post?utm_medium=social&gclid=Cj0Kabc! Great read.";

    let outcome = clean_text_with_cache(&config, &cache, input);
    assert!(outcome.changed);
    assert_eq!(outcome.urls_found, 1);
    assert_eq!(outcome.urls_cleaned, 1);
    assert_eq!(
        outcome.cleaned_text,
        "Check out शुद्ध article: https://example.org/post! Great read."
    );
}

#[test]
fn standalone_only_scope_ignores_paragraphs_with_urls() {
    let config = RuntimeConfig {
        clipboard_scope: ClipboardScope::StandaloneOnly,
        ..Default::default()
    };
    let cache = LearningCache::in_memory(64);
    let input = "Look at https://example.org/post?utm_source=slack";

    let outcome = clean_text_with_cache(&config, &cache, input);
    assert!(!outcome.changed);
    assert_eq!(outcome.cleaned_text, input);
}

#[test]
fn plain_non_url_text_remains_completely_untouched() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);
    let input = "fn main() { let x = 42; println!(\"{}\", x); }";

    let outcome = clean_text_with_cache(&config, &cache, input);
    assert!(!outcome.changed);
    assert_eq!(outcome.urls_found, 0);
    assert_eq!(outcome.cleaned_text, input);
}

#[test]
fn url_scanner_handles_query_brackets_like_facebook_c_array_cleanly() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);
    let input = "https://l.facebook.com/l.php?u=https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%253A%252F%252Fexample.com%252Farticle%253Fid%253D42%2526utm_source%253Dfb&h=AT2xyz&c[0]=AT1abc";

    let outcome = clean_text_with_cache(&config, &cache, input);
    assert!(outcome.changed);
    assert_eq!(outcome.cleaned_text, "https://example.com/article?id=42");
}

#[test]
fn standalone_url_with_unescaped_query_spaces_and_pipes_cleans_via_clipboard_scanner() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);
    let input = "https://example.com/search|v2?q=hello world&utm_campaign=test";

    let outcome = clean_text_with_cache(&config, &cache, input);
    assert!(outcome.changed);
    assert_eq!(
        outcome.cleaned_text,
        "https://example.com/search|v2?q=hello%20world"
    );
}

#[test]
fn standalone_url_with_raw_spaces_brackets_dot_and_pipes_cleans_cleanly() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);
    let input = "https://example.org/search?q=doc. [Final]|2026&utm_campaign=test&fbclid=IwAR0abc";

    let outcome = clean_text_with_cache(&config, &cache, input);
    assert!(outcome.changed);
    assert_eq!(
        outcome.cleaned_text,
        "https://example.org/search?q=doc.%20[Final]|2026"
    );

    // Non-URL prose without `://` short-circuits immediately in nanoseconds.
    let plain = "function check(a, b) { return a. [Final] | b; }";
    let skipped = clean_text_with_cache(&config, &cache, plain);
    assert!(!skipped.changed);
    assert_eq!(skipped.urls_found, 0);
}
