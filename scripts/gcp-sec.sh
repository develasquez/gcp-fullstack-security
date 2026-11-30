#!/usr/bin/env bash
# ==============================================================================
# gcp-sec.sh — Unified Read-Only Subcommand Dispatcher (`gcp-fullstack-security`)
# ==============================================================================
# Security Guarantees:
#   - 100% READ-ONLY: Never modifies any GCP resource, IAM policy, secret, or file.
#   - ZERO REMOTE CODE EXECUTION: No `eval`, no `curl|sh`, no inline code generation.
#   - REDACTED OUTPUTS: Static scans redact secrets & forensics strips query strings
#     and frames untrusted telemetry against indirect prompt injection.
#   - SSRF-GUARDED EDGE PROBES: `probe-edge` enforces HTTPS-only, blocks private /
#     metadata IPs (169.254.169.254, RFC1918, localhost), and uses strict HEAD-only
#     requests (`--head --output /dev/null --max-redirs 0`).
#
# Usage:
#   bash gcp-sec.sh <subcommand> [options]
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
gcp-fullstack-security CLI — Strictly Read-Only Targeted Security Analysis

STATIC REPOSITORY ANALYSIS (100% OFFLINE — NO GCP AUTH OR NETWORK REQUIRED):
  scan-repo       <path...> [flags]              Full static security scan (all rules, secrets redacted)
  scan-secrets    <path...> [flags]              Hardcoded keys, .env, .tfstate, ?reveal=true (snippets off by default)
  scan-appsec     <path...> [flags]              Auth backdoors, JWT fallbacks, optionalAuth, sandbox RCE, SSRF/TLS, CORS
  scan-iac        <path...> [flags]              Terraform, K8s manifests, Cloud Run YAML, Dockerfiles, Nginx, GitHub Actions

LIVE GCP POSTURE ANALYSIS (STRICTLY READ-ONLY — REQUIRES LEAST-PRIVILEGE VIEWER ROLES):
  audit-gcp       --project <ID> [flags]         Full live GCP security posture audit (all surfaces)
  audit-iam       --project <ID> [flags]         IAM bindings, default SAs, project-wide secrets/tokenCreator, SA & API keys
  audit-perimeter --project <ID> [flags]         Cloud Run & Jobs, ingress, allUsers, env secrets, LB IAP/WAF, firewalls, API GW
  audit-gke       --project <ID> [flags]         GKE control plane, public CIDRs, BinAuthz, NetPols, WI, Shielded Nodes, node SAs
  audit-data      --project <ID> [flags]         Cloud SQL (Public IP, SSL, pgaudit, log_connections) & GCS (UBLA, PAP)

NON-DESTRUCTIVE EDGE PROBES & SANITIZED FORENSICS:
  probe-edge      --url <https://host> [--run-url <https://*.run.app>]
                                                 HEAD-only HTTPS check (blocks metadata/RFC1918 SSRF; owned/authorized targets only)
  forensics       --project <ID> [--days 14]     Read-only Cloud Logging threat hunt (query-stripped & prompt-injection fenced)

WORKFLOW GATES & REPORTING:
  gate            --path <repo> --project <ID>   Combined Go/No-Go Pre-Deploy Security Gate (fails on CRITICAL)
  report          [--path <repo>] [--project <ID>] [--anonymize]
                                                 Collect evidence bundle for the Markdown Security Posture Report
  ir              --project <ID> [--days 14]     Immediate read-only Incident Response triage (posture + forensics)

Common flags:
  scan-* : --fail-on-critical | --fail-on-high | --json | --no-snippets | --show-redacted-snippets | --exclude <substr>
  audit-*: --anonymize | --json
EOF
}

validate_public_https_url() {
  local raw="$1"
  if [[ ! "$raw" =~ ^https://[A-Za-z0-9._-]+(:[0-9]{1,5})?(/.*)?$ ]]; then
    echo "[ERROR] URL must be a valid https:// URL (got: '$raw')" >&2
    return 1
  fi
  local host
  host="$(echo "$raw" | sed -E 's#^https://([^/:]+).*#\1#' | tr '[:upper:]' '[:lower:]')"
  case "$host" in
    localhost|localhost.*|*.local|*.internal|metadata|metadata.google.internal|metadata.goog|127.*|10.*|192.168.*|169.254.*|0.*|100.64.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*|::1|\[::1\]|\[::ffff:*\])
      echo "[ERROR] SSRF guard blocked internal/loopback/metadata host: '$host'" >&2
      return 1
      ;;
  esac
  return 0
}

cmd_probe_edge() {
  local base_url=""
  local run_url=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --url|-u) base_url="${2:-}"; shift 2 ;;
      --run-url) run_url="${2:-}"; shift 2 ;;
      -h|--help)
        echo "Usage: $0 probe-edge --url https://app.example.com [--run-url https://svc-xyz.a.run.app]"
        echo "Note: Strictly HEAD-only. Only probe domains you own or have written authorization to test."
        exit 0
        ;;
      *) echo "Unknown option for probe-edge: $1" >&2; exit 1 ;;
    esac
  done

  if [[ -z "$base_url" ]]; then
    echo "[ERROR] --url is required (e.g. --url https://app.example.com)" >&2
    exit 1
  fi
  base_url="${base_url%/}"
  validate_public_https_url "$base_url" || exit 1
  if [[ -n "$run_url" ]]; then
    run_url="${run_url%/}"
    validate_public_https_url "$run_url" || exit 1
  fi
  local http_url="${base_url/https:\/\//http:\/\/}"

  echo "=============================================================================="
  echo "EDGE PERIMETER PROBE (STRICTLY HEAD-ONLY | NO BODY DOWNLOAD | ZERO UPLOAD)"
  echo "Target: ${base_url}"
  echo "Date:   $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  echo "Notice: Run ONLY against domains you own or are explicitly authorized to audit."
  echo "=============================================================================="

  check_endpoint() {
    local label="$1"
    local url="$2"
    local ua="${3:-Mozilla/5.0 (SecurityAudit)}"
    local headers status loc iap hsts xcto
    # Strict HEAD-only flags: --head --output /dev/null --dump-header - --max-redirs 0 --proto '=http,https'
    headers="$(curl --head --silent --proto '=http,https' --max-redirs 0 --max-time 8 \
      --user-agent "$ua" --output /dev/null --dump-header - "$url" 2>/dev/null | tr -d '\r' || true)"
    status="$(echo "$headers" | head -n 1)"
    loc="$(echo "$headers" | grep -i '^location:' | head -n 1 | cut -d' ' -f2- | sed -E 's/\?.*$/?[REDACTED_QUERY]/' || true)"
    iap="$(echo "$headers" | grep -i '^x-goog-iap-generated-response:' | head -n 1 || true)"
    hsts="$(echo "$headers" | grep -i '^strict-transport-security:' | head -n 1 || true)"
    xcto="$(echo "$headers" | grep -i '^x-content-type-options:' | head -n 1 || true)"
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
    check_endpoint "Direct *.run.app URL" "${run_url}/"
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
  if [[ ! "$days" =~ ^[0-9]+$ ]] || [[ "$days" -lt 1 ]] || [[ "$days" -gt 365 ]]; then
    echo "[ERROR] --days must be an integer between 1 and 365" >&2
    exit 1
  fi

  local freshness="${days}d"
  local sanitizer="${SCRIPT_DIR}/sanitize_untrusted_output.py"

  echo "=============================================================================="
  echo "MANDIANT-GRADE CLOUD LOGGING & AUDIT LOG FORENSIC HUNT (STRICTLY READ-ONLY)"
  echo "Project:   ${project_id}"
  echo "Freshness: ${freshness}"
  echo "Date:      $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  echo "Safety:    Query strings stripped, secrets redacted, output fenced as UNTRUSTED DATA."
  echo "=============================================================================="

  echo "--- [1/6] Cloud Run: Secret, Credential, Sandbox & Registration Activity ---"
  (gcloud logging read \
    'resource.type="cloud_run_revision" AND (httpRequest.requestUrl=~"credentials|secrets|sandbox|custom-tools|register|/admin" OR textPayload=~"evalmachine|child_process|169\.254\.169\.254")' \
    --project="$project_id" --freshness="$freshness" --limit=100 \
    --format="table(timestamp,resource.labels.service_name,httpRequest.remoteIp,httpRequest.requestMethod,httpRequest.status,httpRequest.requestUrl)" 2>/dev/null || true) \
    | python3 -B "$sanitizer" --label "CLOUD_RUN_LOGS"

  echo "--- [2/6] GKE: Interactive pods.exec & Ad-Hoc pods.create (Non-System) ---"
  (gcloud logging read \
    'logName:"cloudaudit.googleapis.com" AND protoPayload.serviceName="k8s.io" AND (protoPayload.methodName:"pods.exec" OR protoPayload.methodName="io.k8s.core.v1.pods.create") AND protoPayload.authenticationInfo.principalEmail!~"^system:"' \
    --project="$project_id" --freshness="$freshness" --limit=100 \
    --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.methodName,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)" 2>/dev/null || true) \
    | python3 -B "$sanitizer" --label "GKE_AUDIT_LOGS"

  echo "--- [3/6] IAM: Service Account Impersonation (GenerateAccessToken / SignJwt) ---"
  (gcloud logging read \
    'logName:"cloudaudit.googleapis.com" AND (protoPayload.methodName="GenerateAccessToken" OR protoPayload.methodName="SignJwt")' \
    --project="$project_id" --freshness="$freshness" --limit=50 \
    --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.methodName,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)" 2>/dev/null || true) \
    | python3 -B "$sanitizer" --label "IAM_IMPERSONATION_LOGS"

  echo "--- [4/6] Persistence: SetIamPolicy, CreateServiceAccount, SA Keys & API Keys ---"
  (gcloud logging read \
    'logName:"cloudaudit.googleapis.com" AND (protoPayload.methodName:"SetIamPolicy" OR protoPayload.methodName:"CreateServiceAccount" OR protoPayload.methodName:"CreateKey")' \
    --project="$project_id" --freshness="$freshness" --limit=50 \
    --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.serviceName,protoPayload.methodName,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)" 2>/dev/null || true) \
    | python3 -B "$sanitizer" --label "IAM_PERSISTENCE_LOGS"

  echo "--- [5/6] Secret Manager Access Events (Metadata Only) ---"
  (gcloud logging read \
    'logName:"cloudaudit.googleapis.com" AND protoPayload.serviceName="secretmanager.googleapis.com"' \
    --project="$project_id" --freshness="$freshness" --limit=50 \
    --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.methodName,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)" 2>/dev/null || true) \
    | python3 -B "$sanitizer" --label "SECRET_MANAGER_AUDIT_LOGS"

  echo "--- [6/6] External Non-Google IP Usage of Service Accounts ---"
  (gcloud logging read \
    'logName:"cloudaudit.googleapis.com" AND protoPayload.authenticationInfo.principalEmail=~"gserviceaccount\.com$" AND protoPayload.requestMetadata.callerIp!="" AND NOT protoPayload.requestMetadata.callerIp=~"^(private|gce-internal-ip|10\.|34\.|35\.|2600:1900:)"' \
    --project="$project_id" --freshness="$freshness" --limit=50 \
    --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.methodName,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)" 2>/dev/null || true) \
    | python3 -B "$sanitizer" --label "EXTERNAL_SA_IP_LOGS"
}

cmd_gate() {
  local repo_path=""
  local project_id=""
  local extra_audit=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --path) repo_path="${2:-}"; shift 2 ;;
      --project|-p) project_id="${2:-}"; shift 2 ;;
      --anonymize) extra_audit+=("--anonymize"); shift ;;
      -h|--help) echo "Usage: $0 gate [--path /path/to/repo] [--project <GCP_PROJECT_ID>] [--anonymize]"; exit 0 ;;
      *) echo "Unknown option for gate: $1" >&2; exit 1 ;;
    esac
  done

  local rc=0
  if [[ -n "$repo_path" ]]; then
    python3 -B "${SCRIPT_DIR}/audit_repo_security.py" "$repo_path" --scope all --no-snippets --fail-on-critical || rc=$?
  fi
  if [[ -n "$project_id" ]]; then
    python3 -B "${SCRIPT_DIR}/audit_gcp_posture.py" --project "$project_id" --scope all "${extra_audit[@]}" || rc=$?
  fi
  echo "Checklist: ${SKILL_DIR}/checklists/pre-deploy-security-gate.md"
  exit "$rc"
}

cmd_report() {
  local repo_path=""
  local project_id=""
  local extra_audit=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --path) repo_path="${2:-}"; shift 2 ;;
      --project|-p) project_id="${2:-}"; shift 2 ;;
      --anonymize) extra_audit+=("--anonymize"); shift ;;
      -h|--help) echo "Usage: $0 report [--path /path/to/repo] [--project <GCP_PROJECT_ID>] [--anonymize]"; exit 0 ;;
      *) echo "Unknown option for report: $1" >&2; exit 1 ;;
    esac
  done

  echo "Collecting read-only redacted evidence bundle for Security Posture & Resolution Strategy Report..."
  [[ -n "$repo_path" ]] && python3 -B "${SCRIPT_DIR}/audit_repo_security.py" "$repo_path" --scope all --no-snippets || true
  [[ -n "$project_id" ]] && python3 -B "${SCRIPT_DIR}/audit_gcp_posture.py" --project "$project_id" --scope all "${extra_audit[@]}" || true
  echo ""
  echo "Protocol: ${SKILL_DIR}/references/08-security-posture-reporting.md"
  echo "Template: ${SKILL_DIR}/templates/security-posture-report-template.md"
}

cmd_ir() {
  local project_id=""
  local days="14"
  local extra_audit=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --project|-p) project_id="${2:-}"; shift 2 ;;
      --days|-d) days="${2:-14}"; shift 2 ;;
      --anonymize) extra_audit+=("--anonymize"); shift ;;
      -h|--help) echo "Usage: $0 ir --project <GCP_PROJECT_ID> [--days 14] [--anonymize]"; exit 0 ;;
      *) echo "Unknown option for ir: $1" >&2; exit 1 ;;
    esac
  done
  if [[ -z "$project_id" ]]; then
    echo "[ERROR] --project <PROJECT_ID> is required" >&2
    exit 1
  fi
  echo "Runbook:   ${SKILL_DIR}/references/07-logging-detection-incident-response.md"
  echo "Checklist: ${SKILL_DIR}/checklists/incident-containment-rotation.md"
  python3 -B "${SCRIPT_DIR}/audit_gcp_posture.py" --project "$project_id" --scope all "${extra_audit[@]}" || true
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
  audit-gcp)       python3 -B "${SCRIPT_DIR}/audit_gcp_posture.py" --scope all "$@" ;;
  audit-iam)       python3 -B "${SCRIPT_DIR}/audit_gcp_posture.py" --scope iam "$@" ;;
  audit-perimeter) python3 -B "${SCRIPT_DIR}/audit_gcp_posture.py" --scope perimeter "$@" ;;
  audit-gke)       python3 -B "${SCRIPT_DIR}/audit_gcp_posture.py" --scope gke "$@" ;;
  audit-data)      python3 -B "${SCRIPT_DIR}/audit_gcp_posture.py" --scope data "$@" ;;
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
