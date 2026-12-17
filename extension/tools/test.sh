#!/usr/bin/env bash
# EveryJS test suite - author: 0xiconic
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The test environment lives beside the extension folder, not inside it.
TESTS="$(cd "$ROOT/../test" && pwd)"
RC=0
echo "== syntax =="
while IFS= read -r js; do
  node --check "$js" >/dev/null 2>&1 && echo "  ok   ${js#$ROOT/}" || { echo "  FAIL ${js#$ROOT/}"; RC=1; }
done < <(find "$ROOT/src" -name '*.js' ! -name 'jszip.min.js' | sort)
echo "== manifests =="
for m in manifest.json manifest.firefox.json; do
  python3 -c "import json;json.load(open('$ROOT/$m'))" 2>/dev/null \
    && echo "  ok   $m" || { echo "  FAIL $m"; RC=1; }
done
for t in analyzer.test.js export.test.js sim.js docs.test.js; do
  echo "== $t =="
  node "$TESTS/$t" 2>&1 | tail -3 | sed 's/^/  /'
  [ "${PIPESTATUS[0]:-0}" -ne 0 ] && RC=1
done
echo
[ $RC -eq 0 ] && echo "ALL GREEN" || echo "FAILURES PRESENT"
exit $RC
