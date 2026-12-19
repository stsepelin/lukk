#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/coverage-env.sh"
exec php -d memory_limit=-1 vendor/bin/pest --coverage "$@"
