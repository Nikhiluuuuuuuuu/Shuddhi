#!/usr/bin/env bash
set -euo pipefail
# Alfred / shell launcher script wrapping `shuddhi clean --offline`
INPUT="${1:-}"
if [ -z "$INPUT" ]; then
  INPUT="$(pbpaste)"
fi
CLEANED="$(shuddhi clean --offline "$INPUT")"
printf '%s' "$CLEANED" | pbcopy
printf '%s' "$CLEANED"
