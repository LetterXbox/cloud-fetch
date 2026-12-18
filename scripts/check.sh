#!/usr/bin/env bash
set -e

usage() {
    printf '%s\n' 'Usage: scripts/check.sh [--release]' \
        'Check guest shell syntax, run serial tests and Clippy.' \
        '  --release  Also build the release binary.' \
        '  --help     Show this help.'
}

case "$#:${1-}" in
    0:|1:--release) ;;
    1:--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac

cd "$(dirname "$0")/.."
failures=()
check() {
    printf '\n> %s\n' "$*"
    "$@" || failures+=("$*")
}

shell_shebang='^#![[:space:]]*([^[:space:]]*/)?(env[[:space:]]+(-S[[:space:]]+)?)?(ba|da|k|z)?sh([[:space:]]|$)'
while IFS= read -r -d '' file; do
    if [[ -z $file ]]; then
        failures+=("enumerate vm/ scripts")
        continue
    fi
    if ! first_line=$(head -n 1 "$file"); then
        failures+=("read $file")
        continue
    fi
    if [[ $first_line =~ $shell_shebang ]]; then
        check bash -n "$file"
    fi
done < <(find vm -type f -print0 || printf '\0')

check cargo test -- --test-threads=1
check cargo clippy --all-targets -- -D warnings
if [[ ${1-} == --release ]]; then
    check cargo build --release
fi

if (( ${#failures[@]} )); then
    printf '\nFailed checks:\n' >&2
    printf '  %s\n' "${failures[@]}" >&2
    exit 1
fi
printf '\nAll checks passed.\n'
