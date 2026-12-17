mod clean;
mod pack_broker;
mod service;

use std::path::PathBuf;

use crate::core::error::{Result, ShuddhiError};
use crate::daemon::run_hidden_daemon;

use super::args::{CliArgs, CliCommand};

pub fn dispatch(args: CliArgs) -> Result<()> {
    let data_dir_override = args.data_dir.as_deref();
    let debug_unsafe_raw = args.debug_unsafe_raw;
    match args.command {
        None | Some(CliCommand::Daemon) => run_hidden_daemon(data_dir_override, debug_unsafe_raw),
        Some(CliCommand::Start) => service::cmd_start(data_dir_override, debug_unsafe_raw),
        Some(CliCommand::Stop) => service::cmd_stop(data_dir_override),
        Some(CliCommand::Status) => service::cmd_status(data_dir_override),
        Some(CliCommand::Install {
            no_start,
            add_to_path,
        }) => service::cmd_install(data_dir_override, no_start, add_to_path),
        Some(CliCommand::Uninstall { remove_from_path }) => {
            service::cmd_uninstall(data_dir_override, remove_from_path)
        }
        Some(CliCommand::Clean {
            input,
            json,
            offline,
            verify,
        }) => clean::cmd_clean(data_dir_override, &input, json, offline, verify),
        Some(CliCommand::Explain { url, json }) => {
            clean::cmd_explain(data_dir_override, &url, json)
        }
        Some(CliCommand::Undo) => clean::cmd_undo(data_dir_override),
        Some(CliCommand::Config {
            privacy,
            scope,
            notify,
            preset,
            persist_undo,
            undo_ttl_secs,
            trusted_pack_pubkey,
            proxy,
            ohttp_relay,
            suspicious_ephemeral,
        }) => clean::cmd_config(
            data_dir_override,
            privacy,
            scope,
            notify,
            preset,
            persist_undo,
            undo_ttl_secs,
            trusted_pack_pubkey,
            proxy,
            ohttp_relay,
            suspicious_ephemeral,
        ),
        Some(CliCommand::Memory { action }) => clean::cmd_memory(data_dir_override, action),
        Some(CliCommand::Pack { action }) => pack_broker::cmd_pack(data_dir_override, action),
        Some(CliCommand::Calibrate {
            corpus,
            fp_cost,
            epochs,
        }) => pack_broker::cmd_calibrate(&corpus, fp_cost, epochs),
        Some(CliCommand::Doctor { json }) => service::cmd_doctor(data_dir_override, json),
        Some(CliCommand::Completions { shell }) => clean::cmd_completions(shell),
        Some(CliCommand::NativeHost) => service::cmd_native_host(data_dir_override),
        Some(CliCommand::Open {
            url,
            browser,
            args,
            dry_run,
            json,
        }) => pack_broker::cmd_open(
            data_dir_override,
            &url,
            browser.as_deref(),
            &args,
            dry_run,
            json,
        ),
        Some(CliCommand::LinkBroker { action }) => {
            pack_broker::cmd_link_broker(data_dir_override, action)
        }
        Some(CliCommand::Sync { action }) => pack_broker::cmd_sync(data_dir_override, action),
        Some(CliCommand::Policy { action }) => pack_broker::cmd_policy(action),
        Some(CliCommand::Playground) => clean::cmd_playground(data_dir_override),
        Some(CliCommand::Update { check, json }) => {
            service::cmd_update(data_dir_override, check, json)
        }
    }
}

pub(super) fn resolve_shuddhi_exe() -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut candidates = Vec::new();
        if let Some(home) = dirs::home_dir() {
            candidates.push(home.join("Applications/Shuddhi.app/Contents/MacOS/shuddhi"));
        }
        candidates.push(PathBuf::from(
            "/Applications/Shuddhi.app/Contents/MacOS/shuddhi",
        ));
        for c in candidates {
            if c.is_file() {
                return Ok(c);
            }
        }
    }

    std::env::current_exe().map_err(|source| ShuddhiError::StorageIo {
        path: "current_exe".to_owned(),
        source,
    })
}
