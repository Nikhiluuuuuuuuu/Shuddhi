#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::process::ExitCode;

use clap::Parser;
use shuddhi::cli::{CliArgs, dispatch};

fn main() -> ExitCode {
    shuddhi::updater::cleanup_stale_old_binary();

    #[cfg(target_os = "windows")]
    attach_parent_console_if_needed();

    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let args = if raw_args.get(1).and_then(|s| s.to_str()).is_some_and(|s| {
        let low = s.to_ascii_lowercase();
        low.starts_with("https://") || low.starts_with("http://")
    }) {
        let mut rewritten = Vec::with_capacity(raw_args.len() + 1);
        rewritten.push(raw_args[0].clone());
        rewritten.push(std::ffi::OsString::from("open"));
        rewritten.extend_from_slice(&raw_args[1..]);
        CliArgs::parse_from(rewritten)
    } else {
        CliArgs::parse()
    };
    match dispatch(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("shuddhi error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Attaches to the parent console window on Windows when Shuddhi is invoked as a CLI command
/// (`shuddhi status`, `--help`, etc.) while keeping GUI/tray launches completely windowless.
#[cfg(target_os = "windows")]
fn attach_parent_console_if_needed() {
    let has_cli_arg = std::env::args_os()
        .nth(1)
        .map(|arg| arg != "daemon" && arg != "native-host")
        .unwrap_or(false);
    if !has_cli_arg {
        return;
    }

    use core::ffi::c_void;
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const CONOUT_UTF16: [u16; 8] = [
        b'C' as u16,
        b'O' as u16,
        b'N' as u16,
        b'O' as u16,
        b'U' as u16,
        b'T' as u16,
        b'$' as u16,
        0,
    ];

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn AttachConsole(dwProcessId: u32) -> i32;
        fn GetStdHandle(nStdHandle: u32) -> *mut c_void;
        fn SetStdHandle(nStdHandle: u32, hHandle: *mut c_void) -> i32;
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *const c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: *mut c_void,
        ) -> *mut c_void;
    }

    // SAFETY: Win32 console attachment with static constants; preserves existing piped handles and
    // binds `CONOUT$` only when an unredirected GUI invocation still lacks standard stream handles.
    unsafe {
        let out = GetStdHandle(STD_OUTPUT_HANDLE);
        let err = GetStdHandle(STD_ERROR_HANDLE);
        if out.is_null() && err.is_null() && AttachConsole(ATTACH_PARENT_PROCESS) != 0 {
            let need_out = GetStdHandle(STD_OUTPUT_HANDLE).is_null();
            let need_err = GetStdHandle(STD_ERROR_HANDLE).is_null();
            if need_out || need_err {
                let conout = CreateFileW(
                    CONOUT_UTF16.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    core::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    core::ptr::null_mut(),
                );
                if !conout.is_null() && (conout as isize) != -1 {
                    if need_out {
                        let _ = SetStdHandle(STD_OUTPUT_HANDLE, conout);
                    }
                    if need_err {
                        let _ = SetStdHandle(STD_ERROR_HANDLE, conout);
                    }
                }
            }
        }
    }
}
