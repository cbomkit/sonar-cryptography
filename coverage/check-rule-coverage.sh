#!/usr/bin/env bash
# Exports the detection rules of this checkout and compares their coverage of the
# profiles in coverage/profiles with coverage/baseline.json. Arguments go to
# `cribrate check`, for example:
#
#   coverage/check-rule-coverage.sh            # gate: exit 1 if coverage was lost
#   coverage/check-rule-coverage.sh --update   # record the current coverage
#
# Exit status follows cribrate check: 0 passed, 1 coverage failed the policy, and
# 2 the check could not run, including a failed rule export.
#
# Needs JDK 21, Maven, Python 3, and cribrate on PATH (or CRIBRATE=/path/to/cribrate).
# The jca, ssl, and random profiles also measure JDK 17 and 25, found through
# JAVA_HOME_17 and JAVA_HOME_25. For hashlib, set CRIBRATE_PYTHON_3_11 through
# CRIBRATE_PYTHON_3_15 to the interpreters listed in profiles/python-hashlib.json.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
manifests="$root/target/rule-manifests"

# Each export compiles one language module; the exporter prints only its output path.
for module in java python go csharp cpp; do
  if ! python3 "$root/coverage/export-rule-manifest.py" --module "$module" \
    --output "$manifests/$module.json" > /dev/null; then
    echo "check-rule-coverage: exporting the $module rules failed" >&2
    exit 2
  fi
done

exec "${CRIBRATE:-cribrate}" check \
  --rules "$manifests" \
  --profiles "$root/coverage/profiles" \
  --baseline "$root/coverage/baseline.json" \
  "$@"
