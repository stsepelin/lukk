#!/usr/bin/env bash
#
# One mutation run, held to the two things the score alone does not say.
#
# Usage: .github/scripts/run-mutation.sh [pest arguments, e.g. --everything --path=src/Lukk.php]
#
# - `--min=100` is the floor, here so the nightly shards and the pull-request job cannot drift apart.
# - A TIMEOUT fails the run. The plugin scores a mutant that ran out of time as caught, but a timeout
#   only says the tests did not finish: with the budget `patch-pest-mutate.php` sets (ten times the
#   suite plus a minute) one that still runs out is a mutation that hangs or a suite that got ten times
#   slower, and either deserves a look rather than a point.

set -euo pipefail
source "$(dirname "$0")/coverage-env.sh"
mkdir -p vendor/pestphp/pest-plugin-mutate/.temp/mutations

# Pest ignores --class whenever --everything is present.
all=true
for option in "$@"; do
    case "$option" in
        --class|--class=*|--everything) all=false ;;
    esac
done
if [[ "$all" == true ]]; then
    set -- --everything "$@"
fi

run_dir="$(mktemp -d)"
log="$run_dir/output"
plain="$run_dir/plain"
trap 'rm -f "$log" "$plain" "$run_dir/99-mutation.ini"; rmdir "$run_dir"' EXIT

# ParaTest starts fresh PHP processes. The parent's -d flag does not reach
# them, and 128M workers can die while serializing their coverage reports.
if php -r '$limit = ini_parse_quantity(ini_get("memory_limit")); exit($limit > 0 && $limit < 512 * 1024 * 1024 ? 0 : 1);'; then
    echo 'memory_limit=512M' > "$run_dir/99-mutation.ini"
    export PHP_INI_SCAN_DIR="${PHP_INI_SCAN_DIR:-}:$run_dir"
fi

# No memory limit: per-test coverage for the whole suite does not fit in PHP's stock 512M.
php -d memory_limit=-1 vendor/bin/pest --mutate --parallel --covered-only --min=100 "$@" 2>&1 | tee "$log"

# The summary reads `Mutations: 2 timeout, 310 tested`; colour codes sit between the words. Stripped into
# a file first, and matched without `-q`: under `pipefail`, a `grep -q` that exits on its match can kill
# the `sed` feeding it, and the pipeline's failure then reads as "no timeout".
sed $'s/\x1b\\[[0-9;]*m//g' "$log" > "$plain"

# No summary at all means the wording moved, and this check with it: say so instead of passing.
if ! grep -E 'Mutations:.* [0-9]+ tested' "$plain" > /dev/null; then
    echo "::error::No 'Mutations: … tested' summary in the output — run-mutation.sh can no longer tell whether a mutant timed out. Update it for this plugin version."
    exit 1
fi

if grep -E 'Mutations:.* [0-9]+ timeout' "$plain" > /dev/null; then
    echo "::error::Mutants timed out — listed above as TIMEOUT. A timeout is not a kill: run each with --id=<id> and see what it does."
    exit 1
fi
