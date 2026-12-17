#!/usr/bin/env bash
set -euo pipefail
# Rofi / Vicinae quick URL purifier (`sh <url>` or clipboard selection)
INPUT="${1:-}"
if [ -z "$INPUT" ]; then
  if command -v wl-paste >/dev/null 2>&1; then
    INPUT="$(wl-paste -n 2>/dev/null || true)"
  elif command -v xclip >/dev/null 2>&1; then
    INPUT="$(xclip -o -selection clipboard 2>/dev/null || true)"
  fi
fi

[ -z "$INPUT" ] && exit 0
CLEANED="$(printf '%s' "$INPUT" | shuddhi clean --offline -)"

if command -v wl-copy >/dev/null 2>&1; then
  printf '%s' "$CLEANED" | wl-copy
elif command -v xclip >/dev/null 2>&1; then
  printf '%s' "$CLEANED" | xclip -i -selection clipboard
fi
printf '%s\n' "$CLEANED"
