#!/usr/bin/env bash
# ==============================================================================
# Backward-compatible thin wrapper for `audit_gcp_posture.py` (STRICTLY READ-ONLY)
# ==============================================================================
# All logic lives in static Python (`audit_gcp_posture.py`) with zero inline
# heredocs, zero dynamic code generation, and zero mutating gcloud commands.
#
# Usage:
#   bash audit_gcp_posture.sh --project <PROJECT_ID> [--scope all|iam|perimeter|gke|data] [--anonymize] [--json]
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 -B "${SCRIPT_DIR}/audit_gcp_posture.py" "$@"
