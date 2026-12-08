#!/usr/bin/env bash
# Exact production Python coverage; fail on exclusions, missing modules or arcs.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
PYTHON=${PYTHON:-python3}
if [[ $(id -u) != 0 ]]; then
  echo "Exact coverage requires an isolated disposable root test environment for real UID-change fixtures" >&2
  exit 1
fi
export PYTHONPATH="qualification:.${PYTHONPATH:+:$PYTHONPATH}"
COVERAGE_INCLUDE='qualification/build_report.py,qualification/coverage_gate.py,qualification/evidence/*.py,qualification/comparison/*.py'
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export COVERAGE_FILE="$work/.coverage"
"$PYTHON" -m coverage erase
# Every test module is discovered; run independently for bounded resource use.
shopt -s nullglob
tests=(qualification/test_*.py)
(( ${#tests[@]} > 0 ))
for test in "${tests[@]}"; do
  "$PYTHON" -m coverage run --parallel-mode --branch --include="$COVERAGE_INCLUDE" -m unittest discover -s qualification -p "${test##*/}" -v
done
run_expected_coverage_failure() {
  local rc=0
  "$PYTHON" -m coverage run --parallel-mode --branch --include="$COVERAGE_INCLUDE" "$@" || rc=$?
  if [[ "$rc" != 1 ]]; then
    printf 'Expected instrumented CLI failure returned %s\n' "$rc" >&2
    exit 1
  fi
}
run_expected_coverage_failure -m qualification.evidence.collector --repo "$work/absent" --work "$work/absent" --out "$work/collector"
run_expected_coverage_failure -m qualification.evidence.integrity verify "$work/absent" "$work/manifest" --expected-context "$work/context"
run_expected_coverage_failure -m qualification.evidence.verify_ci --repo "$work/absent" --source "$work/absent"
"$PYTHON" -m coverage combine
mkdir -p qualification-coverage
"$PYTHON" -m coverage json -o qualification-coverage/coverage.json
"$PYTHON" -m coverage report --fail-under=100
"$PYTHON" qualification/coverage_gate.py qualification-coverage/coverage.json --full
