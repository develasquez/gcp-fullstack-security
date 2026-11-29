#!/usr/bin/env bash
# ==============================================================================
# gcp-sec.sh — Unified Subcommand Dispatcher for `gcp-fullstack-security`
# ==============================================================================
# Run targeted static, live GCP posture, HTTP edge perimeter, forensic, or
# pre-deploy security gate analyses independently.
#
# Usage:
#   bash gcp-sec.sh <subcommand> [options]
# ==============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
gcp-fullstack-security CLI — Targeted Security Analysis Subcommands

STATIC REPOSITORY ANALYSIS:
  scan-repo       <path...> [flags]              Full static security scan (all rules)
  scan-secrets    <path...> [flags]              Hardcoded secrets, .env, .tfstate, ?reveal=true, process.env fallback
  scan-appsec     <path...> [flags]              Auth backdoors, JWT fallbacks, optionalAuthenticate, node:vm RCE, SSRF/TLS, CORS
  scan-iac        <path...> [flags]              Terraform, K8s manifests, Cloud Run YAML, Dockerfiles, Nginx, GitHub Actions

LIVE GCP POSTURE ANALYSIS (STRICTLY READ-ONLY):
  audit-gcp       --project <ID>                 Full live GCP security posture audit (all surfaces)
  audit-iam       --project <ID>                 IAM bindings, default SAs, project-wide secrets/tokenCreator, SA & API keys
  audit-perimeter --project <ID>                 Cloud Run & Jobs, ingress, allUsers, plaintext env secrets, LB IAP/WAF, API GW
  audit-gke       --project <ID>                 GKE control plane, public CIDRs, BinAuthz, NetPols, WI, Shielded Nodes, node SAs
  audit-data      --project <ID>                 Cloud SQL (Public IP, SSL, pgaudit, log_connections) & GCS (UBLA, PAP)

ACTIVE EDGE PROBES & FORENSICS (NON-DESTRUCTIVE):
  probe-edge      --url <https://host> [--run-url <https://*.run.app>]
                                                 Verify HTTP->HTTPS, IAP/WAF, /admin & /.env blocks, fuzzer UA block, headers
  forensics       --project <ID> [--days 14]     Mandiant-grade Cloud Logging & Audit Log threat hunt

WORKFLOW GATES & REPORTING:
  gate            --path <repo> --project <ID>   Combined Go/No-Go Pre-Deploy Security Gate (fails on CRITICAL)
  report          [--path <repo>] [--project <ID>]
                                                 Collect evidence bundle for the Markdown Security Posture Report
  ir              --project <ID> [--days 14]     Run immediate read-only Incident Response triage (posture + forensics)

Common flags for scan-* commands:
  --fail-on-critical   Exit 2 if any CRITICAL finding is detected
  --fail-on-high       Exit 2 if any CRITICAL or HIGH finding is detected
  --json               Emit machine-readable JSON output
  --exclude <substr>   Exclude paths matching substring (repeatable)
EOF
}

cmd_probe_edge() {
  local base_url=""
  local run_url=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --url|-u) base_url="${2:-}"; shift 2 ;;
      --run-url) run_url="${2:-}"; shift 2 ;;
      -h|--help) echo "Usage: $0 probe-edge --url https://app.example.com [--run-url https://svc-xyz.a.run.app]"; exit 0 ;;
      *) echo "Unknown option for probe-edge: $1" >&2; exit 1 ;;
    esac
  done

  if [[ -z "$base_url" ]]; then
    echo "[ERROR] --url is required (e.g. --url https://app.example.com)" >&2
    exit 1
  fi
  base_url="${base_url%/}"
  local http_url="${base_url/https:\/\//http:\/\/}"

  echo "=============================================================================="
  echo "EDGE PERIMETER PROBE (NON-DESTRUCTIVE HTTP/HTTPS)"
  echo "Target: ${base_url}"
  echo "Date:   $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  echo "=============================================================================="

  check_endpoint() {
    local label="$1"
    local url="$2"
    local ua="${3:-Mozilla/5.0 (SecurityAudit)}"
    local headers status loc iap hsts xcto
    headers="$(curl -sI --max-time 8 -A "$ua" "$url" 2>/dev/null | tr -d '\r')"
    status="$(echo "$headers" | head -n 1)"
    loc="$(echo "$headers" | grep -i '^location:' | head -n 1 | cut -d' ' -f2-)"
    iap="$(echo "$headers" | grep -i '^x-goog-iap-generated-response:' | head -n 1)"
    hsts="$(echo "$headers" | grep -i '^strict-transport-security:' | head -n 1)"
    xcto="$(echo "$headers" | grep -i '^x-content-type-options:' | head -n 1)"
    printf "%-30s | %s\n" "$label" "${status:-NO_RESPONSE}"
    [[ -n "$loc" ]]  && printf "    Location: %s\n" "${loc:0:120}"
    [[ -n "$iap" ]]  && printf "    IAP:      %s\n" "$iap"
    [[ -n "$hsts" ]] && printf "    HSTS:     %s\n" "$hsts"
    [[ -n "$xcto" ]] && printf "    XCTO:     %s\n" "$xcto"
  }

  check_endpoint "HTTPS Root (/)" "${base_url}/"
  check_endpoint "HTTP Root (port 80)" "${http_url}/"
  check_endpoint "Admin Plane (/admin/)" "${base_url}/admin/"
  check_endpoint "Auth Admin (/auth/admin/)" "${base_url}/auth/admin/"
  check_endpoint "Dotfile Probe (/.env)" "${base_url}/.env"
  check_endpoint "Git Metadata (/.git/config)" "${base_url}/.git/config"
  check_endpoint "Fuzzer UA (ffuf)" "${base_url}/" "Fuzz Faster U Fool v2.1.0"
  if [[ -n "$run_url" ]]; then
    check_endpoint "Direct *.run.app URL" "${run_url%/}/"
  fi
  echo "=============================================================================="
}

cmd_forensics() {
  local project_id=""
  local days="14"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --project|-p) project_id="${2:-}"; shift 2 ;;
      --days|-d) days="${2:-14}"; shift 2 ;;
      -h|--help) echo "Usage: $0 forensics --project <GCP_PROJECT_ID> [--days 14]"; exit 0 ;;
      *) echo "Unknown option for forensics: $1" >&2; exit 1 ;;
    esac
  done
  if [[ -z "$project_id" ]]; then
    project_id="$(gcloud config get-value project 2>/dev/null || true)"
  fi
  if [[ -z "$project_id" || "$project_id" == "(unset)" ]]; then
    echo "[ERROR] --project <PROJECT_ID> is required" >&2
    exit 1
  fi

  local freshness="${days}d"
  echo "=============================================================================="
  echo "MANDIANT-GRADE CLOUD LOGGING & AUDIT LOG FORENSIC HUNT (READ-ONLY)"
  echo "Project:   ${project_id}"
  echo "Freshness: ${freshness}"
  echo "Date:      $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  echo "=============================================================================="

  echo "--- [1/6] Cloud Run: Secret, Credential, Sandbox & Registration Activity ---"
  gcloud logging read \
    'resource.type="cloud_run_revision" AND (httpRequest.requestUrl=~"credentials|secrets|sandbox|custom-tools|register|/admin" OR textPayload=~"evalmachine|child_process|169\.254\.169\.254")' \
    --project="$project_id" --freshness="$freshness" --limit=100 \
    --format="table(timestamp,resource.labels.service_name,httpRequest.remoteIp,httpRequest.requestMethod,httpRequest.status,httpRequest.requestUrl)" 2>/dev/null || true

  echo "--- [2/6] GKE: Interactive pods.exec & Ad-Hoc pods.create (Non-System) ---"
  gcloud logging read \
    'logName:"cloudaudit.googleapis.com" AND protoPayload.serviceName="k8s.io" AND (protoPayload.methodName:"pods.exec" OR protoPayload.methodName="io.k8s.core.v1.pods.create") AND protoPayload.authenticationInfo.principalEmail!~"^system:"' \
    --project="$project_id" --freshness="$freshness" --limit=100 \
    --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.methodName,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)" 2>/dev/null || true

  echo "--- [3/6] IAM: Service Account Impersonation (GenerateAccessToken / SignJwt) ---"
  gcloud logging read \
    'logName:"cloudaudit.googleapis.com" AND (protoPayload.methodName="GenerateAccessToken" OR protoPayload.methodName="SignJwt")' \
    --project="$project_id" --freshness="$freshness" --limit=50 \
    --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.methodName,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)" 2>/dev/null || true

  echo "--- [4/6] Persistence: SetIamPolicy, CreateServiceAccount, SA Keys & API Keys ---"
  gcloud logging read \
    'logName:"cloudaudit.googleapis.com" AND (protoPayload.methodName:"SetIamPolicy" OR protoPayload.methodName:"CreateServiceAccount" OR protoPayload.methodName:"CreateKey")' \
    --project="$project_id" --freshness="$freshness" --limit=50 \
    --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.serviceName,protoPayload.methodName,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)" 2>/dev/null || true

  echo "--- [5/6] Secret Manager Access Events ---"
  gcloud logging read \
    'logName:"cloudaudit.googleapis.com" AND protoPayload.serviceName="secretmanager.googleapis.com"' \
    --project="$project_id" --freshness="$freshness" --limit=50 \
    --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.methodName,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)" 2>/dev/null || true

  echo "--- [6/6] External Non-Google IP Usage of Service Accounts ---"
  gcloud logging read \
    'logName:"cloudaudit.googleapis.com" AND protoPayload.authenticationInfo.principalEmail=~"gserviceaccount\.com$" AND protoPayload.requestMetadata.callerIp!="" AND NOT protoPayload.requestMetadata.callerIp=~"^(private|gce-internal-ip|10\.|34\.|35\.|2600:1900:)"' \
    --project="$project_id" --freshness="$freshness" --limit=50 \
    --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.methodName,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)" 2>/dev/null || true
}

cmd_gate() {
  local repo_path=""
  local project_id=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --path) repo_path="${2:-}"; shift 2 ;;
      --project|-p) project_id="${2:-}"; shift 2 ;;
      -h|--help) echo "Usage: $0 gate [--path /path/to/repo] [--project <GCP_PROJECT_ID>]"; exit 0 ;;
      *) echo "Unknown option for gate: $1" >&2; exit 1 ;;
    esac
  done

  local rc=0
  if [[ -n "$repo_path" ]]; then
    python3 -B "${SCRIPT_DIR}/audit_repo_security.py" "$repo_path" --scope all --fail-on-critical || rc=$?
  fi
  if [[ -n "$project_id" ]]; then
    bash "${SCRIPT_DIR}/audit_gcp_posture.sh" --project "$project_id" --scope all || rc=$?
  fi
  echo "Checklist: ${SKILL_DIR}/checklists/pre-deploy-security-gate.md"
  exit "$rc"
}

cmd_report() {
  local repo_path=""
  local project_id=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --path) repo_path="${2:-}"; shift 2 ;;
      --project|-p) project_id="${2:-}"; shift 2 ;;
      -h|--help) echo "Usage: $0 report [--path /path/to/repo] [--project <GCP_PROJECT_ID>]"; exit 0 ;;
      *) echo "Unknown option for report: $1" >&2; exit 1 ;;
    esac
  done

  echo "Collecting evidence bundle for Security Posture & Resolution Strategy Report..."
  [[ -n "$repo_path" ]] && python3 -B "${SCRIPT_DIR}/audit_repo_security.py" "$repo_path" --scope all || true
  [[ -n "$project_id" ]] && bash "${SCRIPT_DIR}/audit_gcp_posture.sh" --project "$project_id" --scope all || true
  echo ""
  echo "Protocol: ${SKILL_DIR}/references/08-security-posture-reporting.md"
  echo "Template: ${SKILL_DIR}/templates/security-posture-report-template.md"
}

cmd_ir() {
  local project_id=""
  local days="14"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --project|-p) project_id="${2:-}"; shift 2 ;;
      --days|-d) days="${2:-14}"; shift 2 ;;
      -h|--help) echo "Usage: $0 ir --project <GCP_PROJECT_ID> [--days 14]"; exit 0 ;;
      *) echo "Unknown option for ir: $1" >&2; exit 1 ;;
    esac
  done
  if [[ -z "$project_id" ]]; then
    echo "[ERROR] --project <PROJECT_ID> is required" >&2
    exit 1
  fi
  echo "Runbook:   ${SKILL_DIR}/references/07-logging-detection-incident-response.md"
  echo "Checklist: ${SKILL_DIR}/checklists/incident-containment-rotation.md"
  bash "${SCRIPT_DIR}/audit_gcp_posture.sh" --project "$project_id" --scope all || true
  cmd_forensics --project "$project_id" --days "$days"
}

SUBCMD="${1:-}"
if [[ -z "$SUBCMD" || "$SUBCMD" == "-h" || "$SUBCMD" == "--help" ]]; then
  usage
  exit 0
fi
shift

case "$SUBCMD" in
  scan-repo)       python3 -B "${SCRIPT_DIR}/audit_repo_security.py" --scope all "$@" ;;
  scan-secrets)    python3 -B "${SCRIPT_DIR}/audit_repo_security.py" --scope secrets "$@" ;;
  scan-appsec)     python3 -B "${SCRIPT_DIR}/audit_repo_security.py" --scope appsec "$@" ;;
  scan-iac)        python3 -B "${SCRIPT_DIR}/audit_repo_security.py" --scope iac "$@" ;;
  audit-gcp)       bash "${SCRIPT_DIR}/audit_gcp_posture.sh" --scope all "$@" ;;
  audit-iam)       bash "${SCRIPT_DIR}/audit_gcp_posture.sh" --scope iam "$@" ;;
  audit-perimeter) bash "${SCRIPT_DIR}/audit_gcp_posture.sh" --scope perimeter "$@" ;;
  audit-gke)       bash "${SCRIPT_DIR}/audit_gcp_posture.sh" --scope gke "$@" ;;
  audit-data)      bash "${SCRIPT_DIR}/audit_gcp_posture.sh" --scope data "$@" ;;
  probe-edge)      cmd_probe_edge "$@" ;;
  forensics)       cmd_forensics "$@" ;;
  gate)            cmd_gate "$@" ;;
  report)          cmd_report "$@" ;;
  ir)              cmd_ir "$@" ;;
  *)
    echo "[ERROR] Unknown subcommand: '$SUBCMD'" >&2
    echo ""
    usage
    exit 1
    ;;
esac
