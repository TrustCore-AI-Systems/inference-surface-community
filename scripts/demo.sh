#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${repo_root}/src"

echo 'Step 1: Review a draft with a private network address.'
set +e
python3 -m trustcore_reverse_community "${repo_root}/examples/sample.md" --fail-on-findings --format text
draft_status=$?
set -e
if [[ "${draft_status}" -ne 2 ]]; then
    echo "Demo failed: expected review exit code 2, got ${draft_status}" >&2
    exit 1
fi

echo 'Step 2: Review the edited public note.'
python3 -m trustcore_reverse_community "${repo_root}/examples/review-after.md" --fail-on-findings --format text
echo 'Demo complete: the second document has no detected markers. Human review is still required.'
