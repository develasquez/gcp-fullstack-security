#!/usr/bin/env bash
# ==============================================================================
# GCP Full-Stack Live Security Posture Auditor (STRICTLY READ-ONLY)
# ==============================================================================
# Part of the `gcp-fullstack-security` skill.
# Audits a GCP project against the 15 Non-Negotiable Security Invariants using
# only read-only `gcloud` calls and standard `python3` (no `jq` required).
#
# Usage:
#   bash audit_gcp_posture.sh --project <PROJECT_ID> [--scope all|iam|perimeter|gke|data]
# ==============================================================================

set -uo pipefail

PROJECT_ID=""
SCOPE="all"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --project|-p)
      PROJECT_ID="${2:-}"
      shift 2
      ;;
    --scope|-s)
      SCOPE="${2:-all}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 --project <GCP_PROJECT_ID> [--scope all|iam|perimeter|gke|data]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

case "$SCOPE" in
  all|iam|perimeter|gke|data) ;;
  *)
    echo "[ERROR] Invalid --scope '$SCOPE'. Allowed: all, iam, perimeter, gke, data" >&2
    exit 1
    ;;
esac

if [[ -z "$PROJECT_ID" ]]; then
  PROJECT_ID="$(gcloud config get-value project 2>/dev/null || true)"
fi

if [[ -z "$PROJECT_ID" || "$PROJECT_ID" == "(unset)" ]]; then
  echo "[ERROR] No GCP project specified. Pass --project <PROJECT_ID> or set gcloud config." >&2
  exit 1
fi

if ! command -v gcloud >/dev/null 2>&1; then
  echo "[ERROR] gcloud CLI not found in PATH." >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 not found in PATH." >&2
  exit 1
fi

TMPDIR_AUDIT="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_AUDIT"' EXIT

echo "=============================================================================="
echo "GCP FULL-STACK SECURITY POSTURE AUDIT (READ-ONLY | SCOPE: ${SCOPE})"
echo "Project: ${PROJECT_ID}"
echo "Account: $(gcloud config get-value account 2>/dev/null || echo unknown)"
echo "Date:    $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
echo "=============================================================================="

# Initialize empty defaults for skipped scopes
echo '{}' > "${TMPDIR_AUDIT}/iam.json"
echo '[]' > "${TMPDIR_AUDIT}/cloudrun.json"
echo '[]' > "${TMPDIR_AUDIT}/cloudrun_jobs.json"
echo '{}' > "${TMPDIR_AUDIT}/cr_iam.json"
echo '[]' > "${TMPDIR_AUDIT}/gke.json"
echo '[]' > "${TMPDIR_AUDIT}/sql.json"
echo '[]' > "${TMPDIR_AUDIT}/backends.json"
echo '[]' > "${TMPDIR_AUDIT}/apikeys.json"
echo '[]' > "${TMPDIR_AUDIT}/buckets.json"
echo '[]' > "${TMPDIR_AUDIT}/workerpools.json"
echo '[]' > "${TMPDIR_AUDIT}/apigw.json"
echo '[]' > "${TMPDIR_AUDIT}/firewalls.json"
echo '[]' > "${TMPDIR_AUDIT}/wif_pools.json"
echo '{}' > "${TMPDIR_AUDIT}/sa_keys.json"

# Fetch only the JSON snapshots required by --scope
if [[ "$SCOPE" == "all" || "$SCOPE" == "iam" ]]; then
  gcloud projects get-iam-policy "$PROJECT_ID" --format=json > "${TMPDIR_AUDIT}/iam.json" 2>/dev/null || echo '{}' > "${TMPDIR_AUDIT}/iam.json"
  gcloud services api-keys list --project="$PROJECT_ID" --format=json > "${TMPDIR_AUDIT}/apikeys.json" 2>/dev/null || echo '[]' > "${TMPDIR_AUDIT}/apikeys.json"
  gcloud iam workload-identity-pools list --location=global --project="$PROJECT_ID" --format=json > "${TMPDIR_AUDIT}/wif_pools.json" 2>/dev/null || echo '[]' > "${TMPDIR_AUDIT}/wif_pools.json"
  gcloud iam service-accounts list --project="$PROJECT_ID" --format="value(email)" 2>/dev/null > "${TMPDIR_AUDIT}/sas.txt" || true
  if [[ -s "${TMPDIR_AUDIT}/sas.txt" ]]; then
    python3 - "$PROJECT_ID" "${TMPDIR_AUDIT}/sas.txt" "${TMPDIR_AUDIT}/sa_keys.json" <<'PY'
import json, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

project, sas_file, out_file = sys.argv[1], sys.argv[2], sys.argv[3]
emails = [l.strip() for l in open(sas_file) if l.strip()]

def fetch(email):
    p = subprocess.run(
        ["gcloud", "iam", "service-accounts", "keys", "list", f"--iam-account={email}", f"--project={project}", "--managed-by=user", "--format=json"],
        capture_output=True, text=True
    )
    if p.returncode == 0 and p.stdout.strip():
        try:
            arr = json.loads(p.stdout)
            if arr:
                return email, arr
        except Exception:
            pass
    return email, None

with ThreadPoolExecutor(max_workers=8) as ex:
    keys = {k: v for k, v in ex.map(fetch, emails) if v}
json.dump(keys, open(out_file, "w"))
PY
  fi
fi

if [[ "$SCOPE" == "all" || "$SCOPE" == "perimeter" ]]; then
  gcloud run services list --project="$PROJECT_ID" --platform=managed --format=json > "${TMPDIR_AUDIT}/cloudrun.json" 2>/dev/null || echo '[]' > "${TMPDIR_AUDIT}/cloudrun.json"
  gcloud run jobs list --project="$PROJECT_ID" --format=json > "${TMPDIR_AUDIT}/cloudrun_jobs.json" 2>/dev/null || echo '[]' > "${TMPDIR_AUDIT}/cloudrun_jobs.json"
  gcloud compute backend-services list --project="$PROJECT_ID" --format=json > "${TMPDIR_AUDIT}/backends.json" 2>/dev/null || echo '[]' > "${TMPDIR_AUDIT}/backends.json"
  gcloud compute firewall-rules list --project="$PROJECT_ID" --format=json > "${TMPDIR_AUDIT}/firewalls.json" 2>/dev/null || echo '[]' > "${TMPDIR_AUDIT}/firewalls.json"
  gcloud api-gateway gateways list --project="$PROJECT_ID" --format=json > "${TMPDIR_AUDIT}/apigw.json" 2>/dev/null || echo '[]' > "${TMPDIR_AUDIT}/apigw.json"

  python3 - "${TMPDIR_AUDIT}/cloudrun.json" > "${TMPDIR_AUDIT}/cr_targets.txt" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
if isinstance(data, list):
    for s in data:
        name = s.get("metadata", {}).get("name", "")
        region = s.get("metadata", {}).get("labels", {}).get("cloud.googleapis.com/location", "")
        if name and region:
            print(f"{name}\t{region}")
PY

  if [[ -s "${TMPDIR_AUDIT}/cr_targets.txt" ]]; then
    python3 - "$PROJECT_ID" "${TMPDIR_AUDIT}/cr_targets.txt" "${TMPDIR_AUDIT}/cr_iam.json" <<'PY'
import json, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

project, targets_file, out_file = sys.argv[1], sys.argv[2], sys.argv[3]
pairs = [tuple(l.strip().split("\t")) for l in open(targets_file) if l.strip()]

def fetch(pair):
    name, region = pair
    p = subprocess.run(
        ["gcloud", "run", "services", "get-iam-policy", name, f"--region={region}", f"--project={project}", "--format=json"],
        capture_output=True, text=True
    )
    if p.returncode == 0 and p.stdout.strip():
        try:
            return f"{region}/{name}", json.loads(p.stdout)
        except Exception:
            pass
    return f"{region}/{name}", {}

with ThreadPoolExecutor(max_workers=8) as ex:
    result = dict(ex.map(fetch, pairs))
json.dump(result, open(out_file, "w"))
PY
  fi
fi

if [[ "$SCOPE" == "all" || "$SCOPE" == "gke" ]]; then
  gcloud container clusters list --project="$PROJECT_ID" --format=json > "${TMPDIR_AUDIT}/gke.json" 2>/dev/null || echo '[]' > "${TMPDIR_AUDIT}/gke.json"
  gcloud builds worker-pools list --project="$PROJECT_ID" --region=global --format=json > "${TMPDIR_AUDIT}/workerpools.json" 2>/dev/null || echo '[]' > "${TMPDIR_AUDIT}/workerpools.json"
fi

if [[ "$SCOPE" == "all" || "$SCOPE" == "data" ]]; then
  gcloud sql instances list --project="$PROJECT_ID" --format=json > "${TMPDIR_AUDIT}/sql.json" 2>/dev/null || echo '[]' > "${TMPDIR_AUDIT}/sql.json"
  gcloud storage buckets list --project="$PROJECT_ID" --format=json > "${TMPDIR_AUDIT}/buckets.json" 2>/dev/null || echo '[]' > "${TMPDIR_AUDIT}/buckets.json"
fi

# Analyze everything and produce a crisp Mandiant-style posture report
python3 - "$PROJECT_ID" "$TMPDIR_AUDIT" <<'PY'
import json, os, sys

project = sys.argv[1]
d = sys.argv[2]

def load(name, default):
    try:
        return json.load(open(os.path.join(d, name)))
    except Exception:
        return default

iam = load("iam.json", {})
cloudrun = load("cloudrun.json", [])
cloudrun_jobs = load("cloudrun_jobs.json", [])
cr_iam = load("cr_iam.json", {})
gke = load("gke.json", [])
sql = load("sql.json", [])
backends = load("backends.json", [])
apikeys = load("apikeys.json", [])
buckets = load("buckets.json", [])
sa_keys = load("sa_keys.json", {})
apigw = load("apigw.json", [])
firewalls = load("firewalls.json", [])
wif_pools = load("wif_pools.json", [])

findings = []
def add(sev, area, msg):
    findings.append((sev, area, msg))

# 1. IAM Policy Audit
DANGEROUS_DEFAULT_SA_ROLES = {
    "roles/editor",
    "roles/owner",
    "roles/iam.serviceAccountTokenCreator",
    "roles/iam.serviceAccountKeyAdmin",
    "roles/iam.securityAdmin",
    "roles/resourcemanager.projectIamAdmin",
    "roles/secretmanager.secretAccessor",
    "roles/secretmanager.admin",
    "roles/storage.admin",
    "roles/container.admin",
    "roles/container.developer",
}
SA_PRIVESC_ROLES = {
    "roles/iam.serviceAccountKeyAdmin",
    "roles/iam.securityAdmin",
    "roles/resourcemanager.projectIamAdmin",
}
for b in iam.get("bindings", []):
    role = b.get("role", "")
    members = b.get("members", [])
    for m in members:
        if m in {"allUsers", "allAuthenticatedUsers"}:
            add("CRITICAL", "IAM-PUBLIC-PROJECT-MEMBER", f"Public principal `{m}` holds project-level role `{role}`!")
        if ("-compute@developer.gserviceaccount.com" in m or "@appspot.gserviceaccount.com" in m) and role in DANGEROUS_DEFAULT_SA_ROLES:
            add("CRITICAL", "IAM-DEFAULT-SA", f"Default SA `{m}` holds dangerous project role `{role}`")
        if role in {"roles/secretmanager.secretAccessor", "roles/secretmanager.admin"}:
            add("CRITICAL", "IAM-SECRET-PROJECTWIDE", f"`{m}` has project-wide `{role}` (bind per-secret instead!)")
        if role == "roles/iam.serviceAccountTokenCreator" and m.startswith("serviceAccount:"):
            add("CRITICAL", "IAM-TOKEN-CREATOR", f"Service Account `{m}` holds project-wide `roles/iam.serviceAccountTokenCreator` (enables off-GCP impersonation of ALL SAs!)")
        if role in SA_PRIVESC_ROLES and m.startswith("serviceAccount:") and "@cloudservices.gserviceaccount.com" not in m and "@gcp-sa-" not in m:
            add("CRITICAL", "IAM-SA-PRIVESC-ROLE", f"Service Account `{m}` holds privilege-escalation role `{role}` at project level")
        if role == "roles/iam.serviceAccountUser" and m.startswith("serviceAccount:"):
            add("HIGH", "IAM-PROJECTWIDE-ACTAS", f"Service Account `{m}` holds project-wide `roles/iam.serviceAccountUser` (`actAs` privilege escalation chain)")
        if role == "roles/owner" and m.startswith("group:"):
            add("HIGH", "IAM-GROUP-OWNER", f"Group `{m}` has permanent `roles/owner` (migrate to least-privilege + PAM JIT)")
        if role in {"roles/owner", "roles/editor"} and m.startswith("serviceAccount:") and "-compute@" not in m and "@appspot" not in m and "@cloudservices.gserviceaccount.com" not in m:
            add("HIGH", "IAM-SA-BROAD", f"Service Account `{m}` has broad project role `{role}`")

# 2. User-Managed Service Account Keys
for sa, klist in sa_keys.items():
    add("HIGH", "IAM-STATIC-SA-KEY", f"Service Account `{sa}` has {len(klist)} user-managed static JSON key(s) (migrate to WIF/ADC)")

# 3. Active API Keys
for k in apikeys if isinstance(apikeys, list) else []:
    name = k.get("displayName") or k.get("name", "unknown")
    restrictions = k.get("restrictions", {})
    targets = restrictions.get("apiTargets", [])
    if not restrictions or not targets:
        add("CRITICAL", "APIKEY-UNRESTRICTED", f"API Key `{name}` has NO API restrictions!")
    else:
        svcs = [t.get("service", "") for t in targets]
        if any("generativelanguage" in s or "aiplatform" in s for s in svcs):
            add("MEDIUM", "APIKEY-LLM-STATIC", f"Static LLM API Key `{name}` active for {svcs} (prefer Vertex AI IAM/ADC or revoke after demo)")

# 4. Cloud Run Audit
import re
SENSITIVE_ENV_RE = re.compile(r"(?:SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|TOKEN|MONGODB_URI|DATABASE_URL|POSTGRES_URL|STRIPE|SENDGRID)", re.I)
for svc in cloudrun if isinstance(cloudrun, list) else []:
    meta = svc.get("metadata", {})
    name = meta.get("name", "unknown")
    region = meta.get("labels", {}).get("cloud.googleapis.com/location", "unknown")
    ann = meta.get("annotations", {})
    t_ann = svc.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {})
    ingress = ann.get("run.googleapis.com/ingress", "all")
    sa = svc.get("spec", {}).get("template", {}).get("spec", {}).get("serviceAccountName", "")
    key = f"{region}/{name}"
    if not sa or "-compute@developer.gserviceaccount.com" in sa:
        add("CRITICAL", "CLOUDRUN-DEFAULT-SA", f"Cloud Run `{key}` uses default Compute Service Account (`{sa or 'default'}`)")
    if not t_ann.get("autoscaling.knative.dev/maxScale"):
        add("MEDIUM", "CLOUDRUN-NO-MAX-INSTANCES", f"Cloud Run `{key}` has no `max-instances` cap (Denial-of-Wallet risk)")
    for c in svc.get("spec", {}).get("template", {}).get("spec", {}).get("containers", []):
        for e in c.get("env", []) or []:
            ename = e.get("name", "")
            if SENSITIVE_ENV_RE.search(ename) and "value" in e and e.get("value") and "valueFrom" not in e:
                add("HIGH", "CLOUDRUN-PLAINTEXT-SECRET-ENV", f"Cloud Run `{key}` passes sensitive env `{ename}` as literal plaintext instead of Secret Manager `secretKeyRef`")
    policy = cr_iam.get(key, {})
    has_all_users = any(
        b.get("role") == "roles/run.invoker" and "allUsers" in b.get("members", [])
        for b in policy.get("bindings", [])
    )
    has_all_auth_users = any(
        b.get("role") == "roles/run.invoker" and "allAuthenticatedUsers" in b.get("members", [])
        for b in policy.get("bindings", [])
    )
    if has_all_auth_users:
        add("HIGH", "CLOUDRUN-ALL-AUTH-USERS", f"Cloud Run `{key}` grants `roles/run.invoker` to `allAuthenticatedUsers` (ANY Google account on the Internet!)")
    if ingress == "all" and has_all_users:
        add("HIGH", "CLOUDRUN-PUBLIC-DIRECT", f"Cloud Run `{key}` has `ingress=all` AND `allUsers` invoker (direct *.run.app exposure without LB/IAP/Cloud Armor)")
    elif ingress == "all":
        add("MEDIUM", "CLOUDRUN-INGRESS-ALL", f"Cloud Run `{key}` has `ingress=all` (prefer `internal` or `internal-and-cloud-load-balancing`)")

# 4b. Cloud Run Jobs Audit
for job in cloudrun_jobs if isinstance(cloudrun_jobs, list) else []:
    jmeta = job.get("metadata", {})
    jname = jmeta.get("name", "unknown")
    jreg = jmeta.get("labels", {}).get("cloud.googleapis.com/location", "unknown")
    jsa = job.get("spec", {}).get("template", {}).get("spec", {}).get("template", {}).get("spec", {}).get("serviceAccountName", "")
    if not jsa or "-compute@developer.gserviceaccount.com" in jsa:
        add("CRITICAL", "CLOUDRUN-JOB-DEFAULT-SA", f"Cloud Run Job `{jreg}/{jname}` uses default Compute Service Account (`{jsa or 'default'}`)")

# 5. GKE Audit
for c in gke if isinstance(gke, list) else []:
    cname = c.get("name", "unknown")
    man = c.get("masterAuthorizedNetworksConfig", {})
    if not man.get("enabled", False):
        add("CRITICAL", "GKE-NO-MAN", f"GKE `{cname}` has Master Authorized Networks DISABLED")
    if man.get("gcpPublicCidrsAccessEnabled", False):
        add("CRITICAL", "GKE-PUBLIC-CIDRS", f"GKE `{cname}` has `gcpPublicCidrsAccessEnabled: true` (Cloud Run/GCP egress can reach K8s API!)")
    if not c.get("workloadIdentityConfig", {}).get("workloadPool"):
        add("HIGH", "GKE-NO-WI", f"GKE `{cname}` does NOT have Workload Identity enabled")
    if not c.get("shieldedNodes", {}).get("enabled", False):
        add("HIGH", "GKE-NO-SHIELDED", f"GKE `{cname}` does NOT have Shielded Nodes enabled")
    binauth = c.get("binaryAuthorization", {}).get("evaluationMode", "DISABLED")
    if binauth in {"DISABLED", "", None}:
        add("HIGH", "GKE-NO-BINAUTHZ", f"GKE `{cname}` does NOT enforce Binary Authorization (pair with Distroless + naked-pod ValidatingAdmissionPolicy)")
    dp = c.get("networkConfig", {}).get("datapathProvider", "")
    np_enabled = c.get("networkPolicy", {}).get("enabled", False)
    if dp != "ADVANCED_DATAPATH" and not np_enabled:
        add("HIGH", "GKE-NO-NETPOL", f"GKE `{cname}` lacks Dataplane V2 and NetworkPolicy enforcement")
    for pool in c.get("nodePools", []):
        psa = pool.get("config", {}).get("serviceAccount", "default")
        if psa == "default" or "-compute@developer.gserviceaccount.com" in psa:
            add("CRITICAL", "GKE-NODE-DEFAULT-SA", f"GKE `{cname}` node pool `{pool.get('name')}` uses default Compute SA (`{psa}`)")

# 6. Cloud SQL Audit
for db in sql if isinstance(sql, list) else []:
    dname = db.get("name", "unknown")
    settings = db.get("settings", {})
    ipcfg = settings.get("ipConfiguration", {})
    if ipcfg.get("ipv4Enabled", False):
        add("CRITICAL", "SQL-PUBLIC-IP", f"Cloud SQL `{dname}` has Public IPv4 ENABLED")
    for net in ipcfg.get("authorizedNetworks", []) or []:
        if net.get("value") in {"0.0.0.0/0", "::/0"}:
            add("CRITICAL", "SQL-AUTHORIZED-ANY", f"Cloud SQL `{dname}` allows `{net.get('value')}` in authorizedNetworks (open to the entire Internet!)")
    ssl_mode = ipcfg.get("sslMode", "")
    req_ssl = ipcfg.get("requireSsl", False)
    if not req_ssl and ssl_mode not in {"ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"}:
        add("HIGH", "SQL-NO-SSL", f"Cloud SQL `{dname}` does not enforce TLS (`requireSsl={req_ssl}`, `sslMode={ssl_mode or 'unset'}`)")
    if not settings.get("backupConfiguration", {}).get("enabled", False):
        add("MEDIUM", "SQL-NO-BACKUPS", f"Cloud SQL `{dname}` does not have automated backups enabled")
    if not settings.get("deletionProtectionEnabled", False):
        add("MEDIUM", "SQL-NO-DELETION-PROTECTION", f"Cloud SQL `{dname}` does not have `deletionProtectionEnabled: true`")
    flags = {f.get("name"): f.get("value") for f in settings.get("databaseFlags", [])}
    if "POSTGRES" in db.get("databaseVersion", ""):
        if flags.get("cloudsql.enable_pgaudit") != "on":
            add("HIGH", "SQL-NO-PGAUDIT", f"Cloud SQL PostgreSQL `{dname}` lacks `cloudsql.enable_pgaudit=on` (data dumps leave zero query trail!)")
        if flags.get("log_connections") != "on":
            add("MEDIUM", "SQL-NO-LOG-CONNECTIONS", f"Cloud SQL PostgreSQL `{dname}` lacks `log_connections=on`")

# 7. Backend Services (IAP + Cloud Armor) & Legacy API Gateways
for be in backends if isinstance(backends, list) else []:
    bname = be.get("name", "unknown")
    iap_on = be.get("iap", {}).get("enabled", False)
    sec_pol = be.get("securityPolicy", "")
    if not iap_on and not sec_pol:
        add("HIGH", "LB-NO-IAP-NO-WAF", f"Backend Service `{bname}` has NEITHER IAP NOR Cloud Armor security policy attached")
for gw in apigw if isinstance(apigw, list) else []:
    gname = gw.get("name", "unknown").split("/")[-1]
    host = gw.get("defaultHostname", "")
    add("MEDIUM", "APIGW-REVIEW-EXPOSURE", f"GCP API Gateway `{gname}` (`{host}`) is active — verify auth/rate-limits or decommission if legacy")

# 7b. VPC Firewall Rules (Open Sensitive Ports to 0.0.0.0/0)
SENSITIVE_PORTS = {22, 3389, 5432, 3306, 6379, 27017, 8001, 9200}
for fw in firewalls if isinstance(firewalls, list) else []:
    if fw.get("disabled", False) or fw.get("direction") != "INGRESS":
        continue
    srcs = fw.get("sourceRanges", []) or []
    if "0.0.0.0/0" not in srcs and "::/0" not in srcs:
        continue
    fw_name = fw.get("name", "unknown")
    for allow in fw.get("allowed", []) or []:
        proto = allow.get("IPProtocol", "")
        ports = allow.get("ports", []) or []
        if proto == "all" or (proto in {"tcp", "udp"} and not ports):
            add("CRITICAL", "NET-FIREWALL-OPEN-PORT", f"VPC firewall `{fw_name}` exposes ALL ports ({proto}) to `0.0.0.0/0`!")
            continue
        exposed = []
        for pspec in ports:
            if "-" in str(pspec):
                try:
                    lo, hi = map(int, str(pspec).split("-", 1))
                    exposed.extend(sp for sp in SENSITIVE_PORTS if lo <= sp <= hi)
                except ValueError:
                    pass
            else:
                try:
                    pnum = int(pspec)
                    if pnum in SENSITIVE_PORTS:
                        exposed.append(pnum)
                except ValueError:
                    pass
        if exposed:
            add("CRITICAL", "NET-FIREWALL-OPEN-PORT", f"VPC firewall `{fw_name}` exposes sensitive port(s) {sorted(set(exposed))} to `0.0.0.0/0` (use IAP TCP Forwarding / private VPC)")

# 8. GCS Buckets
for bk in buckets if isinstance(buckets, list) else []:
    bname = bk.get("name", "unknown")
    ubla = bk.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {}).get("enabled", False)
    pap = bk.get("iamConfiguration", {}).get("publicAccessPrevention", "")
    if not ubla:
        add("MEDIUM", "GCS-NO-UBLA", f"GCS bucket `{bname}` does not enforce Uniform Bucket-Level Access")
    if pap != "enforced":
        add("MEDIUM", "GCS-NO-PAP", f"GCS bucket `{bname}` does not have `publicAccessPrevention: enforced`")

counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
for sev, _, _ in findings:
    counts[sev] = counts.get(sev, 0) + 1

print(f"Summary: CRITICAL={counts['CRITICAL']} | HIGH={counts['HIGH']} | MEDIUM={counts['MEDIUM']}")
print("-" * 78)
if not findings:
    print("[PASS] No posture findings detected across audited GCP surfaces.")
else:
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    for sev, area, msg in sorted(findings, key=lambda x: (order.get(x[0], 9), x[1])):
        print(f"[{sev}] ({area}) {msg}")
print("=" * 78)
sys.exit(2 if counts["CRITICAL"] > 0 else 0)
PY
