#!/usr/bin/env bash
# EveryJS build wrapper - author: 0xiconic - MIT
# Delegates to the cross-platform Node builder so there is one code path.
set -euo pipefail
exec node "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/build.js" "$@"
