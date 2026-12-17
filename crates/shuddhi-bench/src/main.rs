use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use shuddhi_bench::{build_stratified_suite, run_benchmark};
use shuddhi_rules::RulePack;

#[derive(Debug, Parser)]
#[command(
    name = "shuddhi-bench",
    about = "Shuddhi URLBench zero-breakage & latency benchmark runner"
)]
struct BenchArgs {
    /// Output full JSON report instead of Markdown summary table.
    #[arg(long)]
    json: bool,
    /// Optional verified signed `rules.shuddhi` pack to validate for zero breakage regressions.
    #[arg(long)]
    verify_pack: Option<PathBuf>,
    /// Exit non-zero if any breakage case occurs (used in nightly rule-pack CI gate).
    #[arg(long)]
    fail_on_breakage: bool,
}

fn main() -> ExitCode {
    let args = BenchArgs::parse();
    let pack = match args.verify_pack {
        Some(ref p) => match RulePack::load_verified_file(p, None) {
            Ok(loaded) => Some(loaded),
            Err(err) => {
                eprintln!("Failed to load rule pack {}: {err}", p.display());
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let cases = build_stratified_suite();
    let report = run_benchmark(&cases, pack.as_ref());

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!(
            "# Shuddhi URLBench Report ({} stratified URLs)\n",
            report.total_cases
        );
        println!(
            "| Engine | Zero-Breakage Precision | Tracker Recall | F0.25 | Breakage Rate | p50 | p99 |"
        );
        println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: |");
        println!(
            "| **Shuddhi v0.3.0** | **{:.2}%** | **{:.2}%** | **{:.4}** | **{:.2}% ({})** | **{:.1} µs** | **{:.1} µs** |",
            report.precision_pct,
            report.recall_pct,
            report.f0_25,
            report.breakage_rate_pct,
            report.breakage_cases,
            report.p50_micros,
            report.p99_micros
        );
        println!(
            "| Static Blocklist Baseline | {:.2}% | {:.2}% | — | {:.2}% | — | — |",
            report.baseline_naive_precision_pct,
            report.baseline_naive_recall_pct,
            report.baseline_naive_breakage_rate_pct
        );
        println!(
            "\nTotal elapsed: {:.2} ms | Exact full-URL matches: {}/{}",
            report.total_ms, report.exact_match_cases, report.total_cases
        );
    }

    if args.fail_on_breakage && (report.breakage_cases > 0 || report.param_fp > 0) {
        eprintln!(
            "FAIL: detected {} breakage case(s) / {} FP removals: {:?}",
            report.breakage_cases, report.param_fp, report.sample_failures
        );
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
