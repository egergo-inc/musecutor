#!/bin/sh
# Next-UI guardrails (#613): server data reaches the DOM only through
# textContent, so HTML-string rendering APIs are banned outright in
# the embedded app, and the check-only tsc pass must stay clean.
set -eu
cd "$(dirname "$0")/.."
if grep -rnE 'innerHTML|outerHTML|insertAdjacentHTML|document\.write' \
    crates/server/assets/next/js/; then
  echo "next UI: HTML-string rendering is banned (textContent only)" >&2
  exit 1
fi
if [ "${1:-}" = "--grep-only" ]; then
  exit 0
fi
# Shell-quoting unit tests + POSIX round-trip (#850) and
# command-formatter unit tests (#844); node is
# already required for the tsc pass below.
node --test crates/server/assets/next/shell.test.mjs crates/server/assets/next/format.test.mjs
cd crates/server/assets/next
npm ci --ignore-scripts
npm run check
