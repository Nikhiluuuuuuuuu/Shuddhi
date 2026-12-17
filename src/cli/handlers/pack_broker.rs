use std::path::Path;

use crate::classifier::{extract_samples_from_corpus, train_asymmetric_calibrated_model};
use crate::core::config::{PortableRuleBundle, RuntimeConfig};
use crate::core::error::{Result, ShuddhiError};
use crate::engine::CleaningEngine;
use crate::platform::link_broker::{
    disable_link_broker, enable_link_broker, execute_cleaned_open, link_broker_status,
};
use crate::platform::policy_os::load_effective_policy;
use crate::priors::{
    RulePack, built_in_curated_dnr_rules, ed25519_public_key_from_seed, export_dnr_ruleset_json,
    export_pack_to_dnr_json, parse_external_rules,
};
use crate::storage::LearningCache;

use super::super::args::{LinkBrokerAction, PackAction, PolicyAction, SyncAction, SyncFormatArg};
use super::resolve_shuddhi_exe;

pub(super) fn cmd_pack(data_dir_override: Option<&Path>, action: PackAction) -> Result<()> {
    match action {
        PackAction::Keygen => {
            let mut seed = [0u8; 32];
            let now_nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1);
            let mut state =
                (now_nanos as u64) ^ ((std::process::id() as u64) << 32) ^ 0x9E37_79B9_7F4A_7C15;
            for byte in &mut seed {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                *byte = (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
            }
            let pubkey = ed25519_public_key_from_seed(&seed);
            println!("signing_seed_hex={}", encode_hex(&seed));
            println!("public_key_hex={}", encode_hex(&pubkey));
        }
        PackAction::Compile {
            input,
            format,
            out,
            signing_seed_hex,
        } => {
            let raw =
                std::fs::read_to_string(&input).map_err(|source| ShuddhiError::StorageIo {
                    path: input.display().to_string(),
                    source,
                })?;
            let rules = parse_external_rules(&raw, format.into())?;
            let seed = RuntimeConfig::parse_hex_32(&signing_seed_hex, "signing_seed_hex")?;
            let packed = RulePack::compile_signed_bytes(&rules, &seed)?;
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&out, &packed).map_err(|source| ShuddhiError::StorageIo {
                path: out.display().to_string(),
                source,
            })?;
            let pubkey = ed25519_public_key_from_seed(&seed);
            println!(
                "Compiled & Ed25519-signed {} rules -> {} ({} bytes, pubkey={})",
                rules.len(),
                out.display(),
                packed.len(),
                encode_hex(&pubkey)
            );
        }
        PackAction::Verify { pack, pubkey_hex } => {
            let expected = match pubkey_hex {
                Some(ref h) => Some(RuntimeConfig::parse_hex_32(h, "pubkey_hex")?),
                None => None,
            };
            let loaded = RulePack::load_verified_file(&pack, expected.as_ref())?;
            println!(
                "Verified Ed25519 signature OK: {} rules (v{}, signer={})",
                loaded.rule_count,
                loaded.version,
                encode_hex(&loaded.signer_pubkey)
            );
        }
        PackAction::Install { pack, pubkey_hex } => {
            let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
            let expected = match pubkey_hex {
                Some(ref h) => Some(RuntimeConfig::parse_hex_32(h, "pubkey_hex")?),
                None => cfg.parsed_pack_pubkey()?,
            };
            let loaded = RulePack::load_verified_file(&pack, expected.as_ref())?;
            let bytes = std::fs::read(&pack).map_err(|source| ShuddhiError::StorageIo {
                path: pack.display().to_string(),
                source,
            })?;
            let dest = cfg.rule_pack_path();
            crate::core::atomic_io::write_atomic_with_backup(&dest, &bytes)?;
            println!(
                "Installed verified signed pack ({} rules) to {}",
                loaded.rule_count,
                dest.display()
            );
        }
        PackAction::ExportDnr {
            input,
            format,
            pack,
            out,
        } => {
            let json_out = if let Some(ref pack_path) = pack {
                let loaded = RulePack::load_verified_file(pack_path, None)?;
                export_pack_to_dnr_json(&loaded)?
            } else if let Some(ref raw_path) = input {
                let raw = std::fs::read_to_string(raw_path).map_err(|source| {
                    ShuddhiError::StorageIo {
                        path: raw_path.display().to_string(),
                        source,
                    }
                })?;
                let rules = parse_external_rules(&raw, format.into())?;
                export_dnr_ruleset_json(&rules)?
            } else {
                let rules = built_in_curated_dnr_rules();
                export_dnr_ruleset_json(&rules)?
            };
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&out, json_out.as_bytes()).map_err(|source| {
                ShuddhiError::StorageIo {
                    path: out.display().to_string(),
                    source,
                }
            })?;
            println!(
                "Exported Chrome MV3 declarativeNetRequest rules -> {}",
                out.display()
            );
        }
    }
    Ok(())
}

pub(super) fn cmd_calibrate(corpus_path: &Path, fp_cost: f32, epochs: usize) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct RawPair {
        input: String,
        expected: String,
    }
    let raw = std::fs::read_to_string(corpus_path).map_err(|source| ShuddhiError::StorageIo {
        path: corpus_path.display().to_string(),
        source,
    })?;
    let items: Vec<RawPair> =
        serde_json::from_str(&raw).map_err(|err| ShuddhiError::StorageCorruption {
            path: corpus_path.display().to_string(),
            reason: err.to_string(),
        })?;
    let pairs: Vec<(String, String)> = items.into_iter().map(|i| (i.input, i.expected)).collect();
    let samples = extract_samples_from_corpus(&pairs);
    let report = train_asymmetric_calibrated_model(&samples, fp_cost, 0.05, epochs);

    println!(
        "Calibrated on {} Layer-3 parameter samples ({} tracking, {} functional)",
        report.total_samples, report.tracking_samples, report.functional_samples
    );
    println!(
        "  Precision: {:.4} | Recall: {:.4} | F0.25: {:.4} | FP breakage: {}",
        report.precision, report.recall, report.f0_25, report.false_positives
    );
    println!(
        "  Conformal Band: uncertain>={:.2}, strip>={:.2} (abstained={})",
        report.recommended_uncertain_lower,
        report.recommended_strip_threshold,
        report.abstained_uncertain
    );
    println!("  Calibrated BIAS: {:.4}", report.calibrated_bias);
    Ok(())
}

pub(super) fn cmd_open(
    data_dir_override: Option<&Path>,
    url: &str,
    browser: Option<&str>,
    extra_args: &[String],
    dry_run: bool,
    json: bool,
) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    let cache = LearningCache::load_or_create(&dir, cfg.cache_capacity)?;
    let engine = CleaningEngine::new(cfg.clone(), cache)?;
    let plan = execute_cleaned_open(url, &cfg, &engine, browser, extra_args, dry_run)?;
    if json {
        let serialized =
            serde_json::to_string_pretty(&plan).map_err(|err| ShuddhiError::StorageCorruption {
                path: "stdout".to_owned(),
                reason: err.to_string(),
            })?;
        println!("{serialized}");
    } else if dry_run {
        println!(
            "Dry-run open -> {} {:?} {:?}",
            plan.browser.display(),
            plan.args,
            plan.cleaned_url
        );
    }
    Ok(())
}

pub(super) fn cmd_link_broker(
    data_dir_override: Option<&Path>,
    action: LinkBrokerAction,
) -> Result<()> {
    match action {
        LinkBrokerAction::Enable { browser, args } => {
            let mut cfg = RuntimeConfig::load_or_default(data_dir_override)?;
            let exe = resolve_shuddhi_exe()?;
            let msg = enable_link_broker(&exe, &mut cfg, browser.as_deref(), &args)?;
            println!("{msg}");
        }
        LinkBrokerAction::Disable => {
            let msg = disable_link_broker()?;
            println!("{msg}");
        }
        LinkBrokerAction::Status { json } => {
            let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
            let report = link_broker_status(&cfg);
            if json {
                let serialized = serde_json::to_string_pretty(&report).map_err(|err| {
                    ShuddhiError::StorageCorruption {
                        path: "stdout".to_owned(),
                        reason: err.to_string(),
                    }
                })?;
                println!("{serialized}");
            } else {
                println!("Shuddhi Link Broker ({})", report.os);
                println!("  Registered:   {}", report.registered);
                println!("  Detail:       {}", report.registration_detail);
                println!(
                    "  Target:       {}",
                    report
                        .configured_browser
                        .as_deref()
                        .unwrap_or("(auto-detect first non-Shuddhi browser)")
                );
                println!("  Domain Rules: {}", cfg.broker_domain_profiles.len());
                println!("  Detected Browsers:");
                for b in &report.detected_browsers {
                    println!("    - {} ({})", b.name, b.path.display());
                }
            }
        }
        LinkBrokerAction::Route {
            domain,
            browser,
            mode,
            profile,
            ephemeral,
            args,
            remove,
        } => {
            let mut cfg = RuntimeConfig::load_or_default(data_dir_override)?;
            let norm = domain.trim().to_ascii_lowercase();
            cfg.broker_domain_profiles
                .retain(|r| !r.domain.eq_ignore_ascii_case(&norm));
            if !remove {
                cfg.broker_domain_profiles
                    .push(crate::core::config::DomainBrowserRule {
                        domain: norm.clone(),
                        browser,
                        args,
                        profile_mode: mode.map(Into::into),
                        profile_name: profile,
                        ephemeral,
                    });
                cfg.save()?;
                println!("Saved smart domain browser route for '{norm}'.");
            } else {
                cfg.save()?;
                println!("Removed domain browser route for '{norm}'.");
            }
        }
    }
    Ok(())
}

pub(super) fn cmd_sync(data_dir_override: Option<&Path>, action: SyncAction) -> Result<()> {
    let mut cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    let mut cache = LearningCache::load_or_create(&dir, cfg.cache_capacity)?;

    match action {
        SyncAction::Export { out, format } => {
            let bundle = PortableRuleBundle::from_runtime_state(&cfg, &cache);
            let encoded = match format {
                SyncFormatArg::Toml => bundle.to_toml_string()?,
                SyncFormatArg::Json => bundle.to_json_string()?,
            };
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            crate::core::atomic_io::write_atomic_with_backup(&out, encoded.as_bytes())?;
            println!(
                "Exported portable sync bundle ({} user overrides) -> {}",
                bundle.user_overrides.len(),
                out.display()
            );
        }
        SyncAction::Import { input } => {
            let raw =
                std::fs::read_to_string(&input).map_err(|source| ShuddhiError::StorageIo {
                    path: input.display().to_string(),
                    source,
                })?;
            let trimmed = raw.trim_start();
            let bundle = if trimmed.starts_with('{') {
                PortableRuleBundle::from_json_str(&raw)?
            } else {
                PortableRuleBundle::from_toml_str(&raw)?
            };
            let policy = load_effective_policy()?;
            let applied = bundle.apply_to_state(&mut cfg, &mut cache, policy.as_ref())?;
            cfg.save()?;
            cache.save()?;
            println!(
                "Imported sync bundle ({applied} user overrides applied) from {}",
                input.display()
            );
        }
    }
    Ok(())
}

pub(super) fn cmd_policy(action: PolicyAction) -> Result<()> {
    match action {
        PolicyAction::Status { json } => {
            let policy = load_effective_policy()?;
            if json {
                let serialized = serde_json::to_string_pretty(&policy).map_err(|err| {
                    ShuddhiError::StorageCorruption {
                        path: "stdout".to_owned(),
                        reason: err.to_string(),
                    }
                })?;
                println!("{serialized}");
                return Ok(());
            }
            match policy {
                Some(p) => {
                    println!("Enterprise MDM Policy: ACTIVE");
                    if let Some(ref src) = p.source_description {
                        println!("  Source:             {src}");
                    }
                    println!("  Lock User Config:   {}", p.lock_user_overrides);
                    println!("  Forced Privacy:     {:?}", p.forced_privacy_mode);
                    println!("  Forced Preset:      {:?}", p.forced_preset);
                    println!("  Block Homographs:   {:?}", p.block_homograph_links);
                    println!(
                        "  Protected Params:   {}",
                        p.mandatory_protected_params.len()
                    );
                    println!(
                        "  Blocked Domains:    {}",
                        p.mandatory_blocked_domains.len()
                    );
                }
                None => {
                    println!("Enterprise MDM Policy: none installed (personal local mode active).");
                }
            }
        }
    }
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
