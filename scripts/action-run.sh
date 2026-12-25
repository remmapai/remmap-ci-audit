#!/usr/bin/env bash
set -euo pipefail
ACTION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${ACTION_DIR}/src:${PYTHONPATH:-}"
TARGET="${INPUT_PATH:-.}"
PLATFORM="${INPUT_PLATFORM:-auto}"
FAIL_ON="${INPUT_FAIL_ON:-error}"
if [[ "${FAIL_ON}" == "never" ]]; then
  FAIL_ON="none"
fi
ARGS=(audit "${TARGET}" --platform "${PLATFORM}" --fail-on "${FAIL_ON}")
if [[ -n "${INPUT_BASELINE:-}" ]]; then
  ARGS+=(--baseline "${INPUT_BASELINE}")
fi
SARIF_FILE="${INPUT_SARIF_FILE:-}"
if [[ -n "${SARIF_FILE}" ]]; then
  python3 -m remmap_ci_audit "${ARGS[@]}" --format sarif --output "${SARIF_FILE}"
  python3 -m remmap_ci_audit "${ARGS[@]}"
else
  python3 -m remmap_ci_audit "${ARGS[@]}"
fi
