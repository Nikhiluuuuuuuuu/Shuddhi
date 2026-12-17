/// Semantic category of an inline telemetry diff chip displayed in the tray popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffChipKind {
    RemovedParam,
    BypassedHop,
    BytesSaved,
    SecurityAlert,
    CleanBadge,
}

/// Compact pill badge summarizing a single sanitization delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffChip {
    pub kind: DiffChipKind,
    pub label: String,
}

/// Privacy-preserving summary of the most recent automatic clipboard purification.
///
/// Stores only stripped parameter names, sanitized host, and scalar deltas (zero full URL retention).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecentCleanDiff {
    pub host: String,
    pub removed_keys: Vec<String>,
    pub hops_removed: usize,
    pub bytes_saved: usize,
    pub security_warning_count: usize,
}

/// Aggregate session counters used as fallback chip telemetry when no recent diff is selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiffTotals {
    pub cleaned_count: usize,
    pub trackers_blocked: usize,
    pub hops_bypassed: usize,
    pub bytes_stripped: usize,
}

/// Formats up to `max_chips` compact telemetry diff chips from the latest clean event or session totals.
///
/// Time Complexity:  O(K) bounded by `recent.removed_keys.len()` and `max_chips`
/// Space Complexity: O(max_chips)
pub fn format_diff_chips(
    recent: Option<&RecentCleanDiff>,
    totals: DiffTotals,
    max_chips: usize,
) -> Vec<DiffChip> {
    if max_chips == 0 {
        return Vec::new();
    }

    let mut chips = Vec::with_capacity(max_chips);

    if let Some(diff) = recent {
        if diff.security_warning_count > 0 && chips.len() < max_chips {
            let label = if diff.security_warning_count == 1 {
                "1 alert".to_owned()
            } else {
                format!("{} alerts", diff.security_warning_count)
            };
            chips.push(DiffChip {
                kind: DiffChipKind::SecurityAlert,
                label,
            });
        }

        if !diff.removed_keys.is_empty() && chips.len() < max_chips {
            let label = if diff.removed_keys.len() == 1 {
                format_single_param_chip(&diff.removed_keys[0])
            } else {
                format!("-{} params", diff.removed_keys.len())
            };
            chips.push(DiffChip {
                kind: DiffChipKind::RemovedParam,
                label,
            });
        }

        if diff.hops_removed > 0 && chips.len() < max_chips {
            let unit = if diff.hops_removed == 1 {
                "hop"
            } else {
                "hops"
            };
            chips.push(DiffChip {
                kind: DiffChipKind::BypassedHop,
                label: format!("-{} {unit}", diff.hops_removed),
            });
        }

        if diff.bytes_saved > 0 && chips.len() < max_chips {
            chips.push(DiffChip {
                kind: DiffChipKind::BytesSaved,
                label: format!("-{}", format_compact_bytes(diff.bytes_saved)),
            });
        }
    }

    if chips.is_empty() {
        if totals.trackers_blocked > 0 && chips.len() < max_chips {
            chips.push(DiffChip {
                kind: DiffChipKind::RemovedParam,
                label: format!("-{} trackers", totals.trackers_blocked),
            });
        }
        if totals.hops_bypassed > 0 && chips.len() < max_chips {
            let unit = if totals.hops_bypassed == 1 {
                "hop"
            } else {
                "hops"
            };
            chips.push(DiffChip {
                kind: DiffChipKind::BypassedHop,
                label: format!("-{} {unit}", totals.hops_bypassed),
            });
        }
        if totals.bytes_stripped > 0 && chips.len() < max_chips {
            chips.push(DiffChip {
                kind: DiffChipKind::BytesSaved,
                label: format!("-{}", format_compact_bytes(totals.bytes_stripped)),
            });
        }
    }

    if chips.is_empty() {
        chips.push(DiffChip {
            kind: DiffChipKind::CleanBadge,
            label: "Auto-shield ready".to_owned(),
        });
    }

    chips.truncate(max_chips);
    chips
}

/// Formats an optional concise single-line summary for tray tooltip / menu secondary labels.
///
/// Time Complexity:  O(min(|removed_keys|, 2))
/// Space Complexity: O(1)
pub fn format_recent_diff_summary(recent: Option<&RecentCleanDiff>) -> Option<String> {
    let diff = recent?;
    if diff.removed_keys.is_empty() && diff.hops_removed == 0 && diff.security_warning_count == 0 {
        return None;
    }

    let mut parts = Vec::with_capacity(3);
    for key in diff.removed_keys.iter().take(2) {
        parts.push(format!("-{key}"));
    }
    if diff.removed_keys.len() > 2 {
        parts.push(format!("+{} more", diff.removed_keys.len() - 2));
    }
    if diff.hops_removed > 0 {
        parts.push(format!("-{} hop", diff.hops_removed));
    }
    if diff.host.trim().is_empty() {
        Some(parts.join(", "))
    } else {
        Some(format!(
            "{} · {}",
            truncate_chars(&diff.host, 20),
            parts.join(", ")
        ))
    }
}

/// Formats byte counts cleanly for compact metric cards and diff chips.
///
/// Time Complexity:  O(1)
/// Space Complexity: O(1)
pub fn format_compact_bytes(bytes: usize) -> String {
    if bytes < 1_024 {
        format!("{bytes} B")
    } else if bytes < 1_048_576 {
        format!("{:.1} KB", bytes as f64 / 1_024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    }
}

fn format_single_param_chip(key: &str) -> String {
    let clean = key.trim();
    if clean.is_empty() {
        return "-1 param".to_owned();
    }
    let prefix_trunc = truncate_chars(clean, 12);
    format!("-{prefix_trunc}")
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('~');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_recent_single_param_hop_and_bytes_within_chip_budget() {
        let recent = RecentCleanDiff {
            host: "shop.example.org".to_owned(),
            removed_keys: vec!["utm_source".to_owned()],
            hops_removed: 1,
            bytes_saved: 48,
            security_warning_count: 0,
        };
        let chips = format_diff_chips(Some(&recent), DiffTotals::default(), 3);
        assert_eq!(chips.len(), 3);
        assert_eq!(chips[0].kind, DiffChipKind::RemovedParam);
        assert_eq!(chips[0].label, "-utm_source");
        assert_eq!(chips[1].label, "-1 hop");
        assert_eq!(chips[2].label, "-48 B");

        let summary = format_recent_diff_summary(Some(&recent)).expect("summary");
        assert_eq!(summary, "shop.example.org · -utm_source, -1 hop");
    }

    #[test]
    fn formats_multi_param_truncation_security_alert_and_idle_fallback() {
        let multi = RecentCleanDiff {
            host: "news.example.com".to_owned(),
            removed_keys: vec![
                "fbclid".to_owned(),
                "gclid".to_owned(),
                "very_long_tracking_token_parameter".to_owned(),
            ],
            hops_removed: 0,
            bytes_saved: 2048,
            security_warning_count: 1,
        };
        let chips = format_diff_chips(Some(&multi), DiffTotals::default(), 3);
        assert_eq!(chips[0].kind, DiffChipKind::SecurityAlert);
        assert_eq!(chips[0].label, "1 alert");
        assert_eq!(chips[1].label, "-3 params");
        assert_eq!(chips[2].label, "-2.0 KB");

        let idle = format_diff_chips(None, DiffTotals::default(), 3);
        assert_eq!(idle.len(), 1);
        assert_eq!(idle[0].kind, DiffChipKind::CleanBadge);
        assert_eq!(idle[0].label, "Auto-shield ready");
    }
}
