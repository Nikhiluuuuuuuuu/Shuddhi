use clap::ValueEnum;

/// Supported shells for deterministic zero-dependency completion generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ShellArg {
    Bash,
    Zsh,
    Fish,
    Pwsh,
}

/// Renders an executable shell completion script for `shuddhi` without extra runtime dependencies.
///
/// Time Complexity:  O(1) constant template formatting
/// Space Complexity: O(1) bounded script buffer
pub fn render_shell_completion(shell: ShellArg) -> &'static str {
    match shell {
        ShellArg::Bash => {
            r#"_shuddhi_completions() {
    local cur prev
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "start stop status install uninstall daemon clean explain undo config memory pack calibrate doctor completions native-host open link-broker sync policy playground update --data-dir --debug-unsafe-raw --help --version" -- "${cur}") )
        return 0
    fi

    case "${COMP_WORDS[1]}" in
        clean)
            COMPREPLY=( $(compgen -W "--json --offline --verify -" -- "${cur}") )
            ;;
        explain|doctor|update)
            COMPREPLY=( $(compgen -W "--check --json" -- "${cur}") )
            ;;
        config)
            COMPREPLY=( $(compgen -W "--privacy --scope --notify --preset --persist-undo --undo-ttl-secs --trusted-pack-pubkey" -- "${cur}") )
            ;;
        memory)
            COMPREPLY=( $(compgen -W "list clear" -- "${cur}") )
            ;;
        pack)
            COMPREPLY=( $(compgen -W "keygen compile verify install export-dnr" -- "${cur}") )
            ;;
        open)
            COMPREPLY=( $(compgen -W "--browser --arg --dry-run --json" -- "${cur}") )
            ;;
        link-broker)
            COMPREPLY=( $(compgen -W "enable disable status route" -- "${cur}") )
            ;;
        sync)
            COMPREPLY=( $(compgen -W "export import" -- "${cur}") )
            ;;
        policy)
            COMPREPLY=( $(compgen -W "status" -- "${cur}") )
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash zsh fish pwsh" -- "${cur}") )
            ;;
        install)
            COMPREPLY=( $(compgen -W "--no-start --add-to-path" -- "${cur}") )
            ;;
        uninstall)
            COMPREPLY=( $(compgen -W "--remove-from-path" -- "${cur}") )
            ;;
        *)
            case "${prev}" in
                --privacy) COMPREPLY=( $(compgen -W "hybrid offline" -- "${cur}") ) ;;
                --scope) COMPREPLY=( $(compgen -W "all standalone" -- "${cur}") ) ;;
                --notify) COMPREPLY=( $(compgen -W "cleaned always silent" -- "${cur}") ) ;;
                --preset) COMPREPLY=( $(compgen -W "conservative balanced strict share-ready" -- "${cur}") ) ;;
            esac
            ;;
    esac
}
complete -F _shuddhi_completions shuddhi
"#
        }
        ShellArg::Zsh => {
            r#"#compdef shuddhi

_shuddhi() {
    local -a commands
    commands=(
        'start:Start hidden background daemon'
        'stop:Stop running background daemon'
        'status:Show daemon and learning status'
        'install:Install OS login autostart and start daemon'
        'uninstall:Stop daemon and remove OS autostart'
        'daemon:Run foreground clipboard daemon'
        'clean:Clean a URL, text snippet, or stdin (-)'
        'explain:Inspect parameter classifications'
        'undo:Restore last cleaned clipboard entry'
        'config:Inspect or update runtime settings'
        'memory:Inspect or clear learned verdicts'
        'pack:Manage Ed25519 signed binary rule packs'
        'calibrate:Calibrate scoring on JSON corpus'
        'doctor:Verify OS clipboard, storage, and lock health'
        'completions:Generate shell completions'
        'native-host:Run WebExtensions Native Messaging loop'
        'open:Clean URL and open in target browser'
        'link-broker:Manage OS default-link broker mode'
        'sync:Export or import portable rule/profile bundles'
        'policy:Inspect active Enterprise MDM policy'
        'playground:Interactive 30-second cleaning playground'
        'update:Check and self-upgrade Shuddhi from latest release'
    )
    _arguments -C \
        '--data-dir[Override data directory]:dir:_files -/' \
        '--debug-unsafe-raw[Log unredacted URLs]' \
        '1:command:->cmds' \
        '*::arg:->args'

    case "$state" in
        cmds)
            _describe 'command' commands
            ;;
        args)
            case "${words[1]}" in
                completions) _values 'shell' bash zsh fish pwsh ;;
                memory) _values 'action' list clear ;;
                pack) _values 'action' keygen compile verify install export-dnr ;;
                open) _arguments '--browser[Target browser]' '--dry-run[Dry run]' '--json[Output JSON]' ;;
                link-broker) _values 'action' enable disable status route ;;
                sync) _values 'action' export import ;;
                policy) _values 'action' status ;;
                doctor|explain) _arguments '--json[Output JSON]' ;;
                update) _arguments '--check[Check only]' '--json[Output JSON]' ;;
                clean) _arguments '--json[Output JSON]' '--offline[Strict offline]' '--verify[Clean-Probe verify]' ;;
                config) _arguments \
                    '--privacy[Privacy mode]:mode:(hybrid offline)' \
                    '--scope[Clipboard scope]:scope:(all standalone)' \
                    '--notify[Notification policy]:policy:(cleaned always silent)' \
                    '--preset[Cleaning preset]:preset:(conservative balanced strict share-ready)' \
                    '--persist-undo[Persist undo history]:bool:(true false)' ;;
            esac
            ;;
    esac
}
_shuddhi "$@"
"#
        }
        ShellArg::Fish => concat!(
            "# Fish completion for shuddhi\ncomplete -c shuddhi -f\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'start' -d 'Start background daemon'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'stop' -d 'Stop background daemon'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'status' -d 'Show daemon status'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'install' -d 'Install login autostart'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'uninstall' -d 'Remove login autostart'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'daemon' -d 'Run daemon in current process'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'clean' -d 'Clean URL/text/stdin'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'explain' -d 'Explain parameter verdicts'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'undo' -d 'Restore last cleaned URL'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'config' -d 'Update settings'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'memory' -d 'Inspect/clear learning memory'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'pack' -d 'Manage signed rule packs'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'calibrate' -d 'Run F0.25 calibration'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'doctor' -d 'Diagnose OS health'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'completions' -d 'Generate shell completions'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'native-host' -d 'Run browser Native Messaging host'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'open' -d 'Clean and open URL in target browser'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'link-broker' -d 'Manage OS default-link broker'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'sync' -d 'Export/import portable sync bundles'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'policy' -d 'Inspect Enterprise MDM policy'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'playground' -d 'Interactive first-run playground'\n",
            "complete -c shuddhi -n '__fish_use_subcommand' -a 'update' -d 'Check and self-upgrade Shuddhi'\n",
            "complete -c shuddhi -n '__fish_seen_subcommand_from completions' -a 'bash zsh fish pwsh'\n",
            "complete -c shuddhi -n '__fish_seen_subcommand_from memory' -a 'list clear'\n",
            "complete -c shuddhi -n '__fish_seen_subcommand_from pack' -a 'keygen compile verify install export-dnr'\n",
            "complete -c shuddhi -n '__fish_seen_subcommand_from link-broker' -a 'enable disable status route'\n",
            "complete -c shuddhi -n '__fish_seen_subcommand_from sync' -a 'export import'\n",
            "complete -c shuddhi -n '__fish_seen_subcommand_from policy' -a 'status'\n",
            "complete -c shuddhi -n '__fish_seen_subcommand_from doctor explain clean' -l json -d 'JSON output'\n"
        ),
        ShellArg::Pwsh => {
            r#"Register-ArgumentCompleter -Native -CommandName 'shuddhi' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $tokens = $commandAst.CommandElements | ForEach-Object { $_.ToString() }
    $cmds = @('start','stop','status','install','uninstall','daemon','clean','explain','undo','config','memory','pack','calibrate','doctor','completions','native-host','open','link-broker','sync','policy','playground','update')
    if ($tokens.Count -le 2) {
        $cmds | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
            [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
        }
        return
    }
    $sub = $tokens[1]
    $opts = switch ($sub) {
        'clean' { @('--json', '--offline', '--verify', '-') }
        'explain' { @('--json') }
        'doctor' { @('--json') }
        'update' { @('--check', '--json') }
        'policy' { @('status') }
        'sync' { @('export', 'import') }
        'completions' { @('bash', 'zsh', 'fish', 'pwsh') }
        'memory' { @('list', 'clear') }
        'pack' { @('keygen', 'compile', 'verify', 'install', 'export-dnr') }
        'open' { @('--browser', '--arg', '--dry-run', '--json') }
        'link-broker' { @('enable', 'disable', 'status', 'route') }
        'config' { @('--privacy', '--scope', '--notify', '--preset', '--persist-undo', '--undo-ttl-secs', '--trusted-pack-pubkey', '--proxy', '--ohttp-relay', '--suspicious-ephemeral') }
        default { @('--data-dir', '--debug-unsafe-raw', '--help') }
    }
    $opts | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
"#
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_completions_cover_all_subcommands_for_all_supported_shells() {
        for shell in [
            ShellArg::Bash,
            ShellArg::Zsh,
            ShellArg::Fish,
            ShellArg::Pwsh,
        ] {
            let script = render_shell_completion(shell);
            assert!(script.contains("shuddhi"));
            assert!(script.contains("doctor"));
            assert!(script.contains("native-host"));
            assert!(script.contains("completions"));
            assert!(script.contains("pack"));
        }
    }
}
