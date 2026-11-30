#!/usr/bin/env python3
"""
GCP Full-Stack Live Security Posture Auditor (STRICTLY READ-ONLY)
=================================================================
Part of the `gcp-fullstack-security` skill.

Security & Transparency Guarantees:
  - 100% READ-ONLY: Executes ONLY allowlisted read-only `gcloud` subcommands
    (`list`, `get-iam-policy`, `get-value`). Never mutates any GCP resource and
    NEVER reads secret payload values from Secret Manager.
  - ZERO DIRECT NETWORK IMPORTS: Does not import `urllib`, `http`, `socket`, or
    `requests`. All cloud calls go strictly through the local `gcloud` CLI using
    the caller's active identity (recommended: least-privilege read-only roles).
  - ZERO DYNAMIC CODE EXECUTION: Static Python only (no `eval`, `exec`, or
    runtime heredoc generation).
  - OPTIONAL ANONYMIZATION (`--anonymize`): Masks project IDs, account emails,
    and identifiers when generating shareable reports.

Usage:
  python3 -B audit_gcp_posture.py --project <PROJECT_ID> [--scope all|iam|perimeter|gke|data] [--anonymize] [--json]
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple


# Strict allowlist of read-only gcloud command prefixes executed by this auditor.
ALLOWED_GCLOUD_PREFIXES: Tuple[Tuple[str, ...], ...] = (
    ("config", "get-value"),
    ("projects", "get-iam-policy"),
    ("services", "api-keys", "list"),
    ("iam", "workload-identity-pools", "list"),
    ("iam", "service-accounts", "list"),
    ("iam", "service-accounts", "keys", "list"),
    ("run", "services", "list"),
    ("run", "services", "get-iam-policy"),
    ("run", "jobs", "list"),
    ("compute", "backend-services", "list"),
    ("compute", "firewall-rules", "list"),
    ("api-gateway", "gateways", "list"),
    ("container", "clusters", "list"),
    ("builds", "worker-pools", "list"),
    ("sql", "instances", "list"),
    ("storage", "buckets", "list"),
)

FORBIDDEN_GCLOUD_TOKENS = {
    "create",
    "update",
    "delete",
    "patch",
    "deploy",
    "destroy",
    "apply",
    "set-iam-policy",
    "add-iam-policy-binding",
    "remove-iam-policy-binding",
    "access",
    "disable",
    "enable",
}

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

SENSITIVE_ENV_RE = re.compile(
    r"(?:SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|TOKEN|MONGODB_URI|DATABASE_URL|POSTGRES_URL|STRIPE|SENDGRID)",
    re.IGNORECASE,
)

SENSITIVE_PORTS = {22, 3389, 5432, 3306, 6379, 27017, 8001, 9200}

PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,29}$")


def assert_readonly_gcloud_args(args: List[str]) -> None:
    """Enforce at runtime that only allowlisted read-only gcloud commands run."""
    if not any(tuple(args[: len(prefix)]) == prefix for prefix in ALLOWED_GCLOUD_PREFIXES):
        raise ValueError(f"Blocked non-allowlisted gcloud command: {' '.join(args[:4])}")
    for tok in args:
        if not tok.startswith("-") and tok in FORBIDDEN_GCLOUD_TOKENS:
            raise ValueError(f"Blocked forbidden mutating/secret token in gcloud args: {tok}")


def run_gcloud_text(args: List[str]) -> str:
    assert_readonly_gcloud_args(args)
    try:
        proc = subprocess.run(
            ["gcloud", *args],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def run_gcloud_json(args: List[str], default: Any) -> Any:
    raw = run_gcloud_text([*args, "--format=json"])
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def anon_token(value: str, prefix: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]
    return f"<{prefix}-{digest}>"


def anonymize_text(text: str, project_id: str) -> str:
    out = text.replace(project_id, "<REDACTED_PROJECT>")
    out = re.sub(
        r"\b[0-9]{6,}-compute@developer\.gserviceaccount\.com\b",
        "<PROJECT_NUM>-compute@developer.gserviceaccount.com",
        out,
    )
    out = re.sub(r"\b[0-9]{10,14}\b", "<PROJECT_NUM>", out)
    out = re.sub(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        lambda m: anon_token(m.group(0), "principal"),
        out,
    )
    out = re.sub(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        lambda m: m.group(0) if m.group(0) in {"0.0.0.0", "127.0.0.1"} else "<REDACTED_IP>",
        out,
    )
    return out


def fetch_iam_data(project_id: str) -> Tuple[Dict[str, Any], List[Any], List[Any], Dict[str, List[Any]]]:
    iam = run_gcloud_json(["projects", "get-iam-policy", project_id], {})
    apikeys = run_gcloud_json(["services", "api-keys", "list", f"--project={project_id}"], [])
    wif_pools = run_gcloud_json(
        ["iam", "workload-identity-pools", "list", "--location=global", f"--project={project_id}"],
        [],
    )
    sa_lines = run_gcloud_text(
        ["iam", "service-accounts", "list", f"--project={project_id}", "--format=value(email)"]
    )
    emails = [ln.strip() for ln in sa_lines.splitlines() if ln.strip()]

    sa_keys: Dict[str, List[Any]] = {}
    if emails:
        def fetch_keys(email: str) -> Tuple[str, Optional[List[Any]]]:
            arr = run_gcloud_json(
                [
                    "iam",
                    "service-accounts",
                    "keys",
                    "list",
                    f"--iam-account={email}",
                    f"--project={project_id}",
                    "--managed-by=user",
                ],
                [],
            )
            return (email, arr if isinstance(arr, list) and arr else None)

        with ThreadPoolExecutor(max_workers=8) as ex:
            for email, klist in ex.map(fetch_keys, emails):
                if klist:
                    sa_keys[email] = klist

    return iam, apikeys, wif_pools, sa_keys


def fetch_perimeter_data(
    project_id: str,
) -> Tuple[List[Any], List[Any], Dict[str, Dict[str, Any]], List[Any], List[Any], List[Any]]:
    cloudrun = run_gcloud_json(
        ["run", "services", "list", f"--project={project_id}", "--platform=managed"], []
    )
    cloudrun_jobs = run_gcloud_json(["run", "jobs", "list", f"--project={project_id}"], [])
    backends = run_gcloud_json(["compute", "backend-services", "list", f"--project={project_id}"], [])
    firewalls = run_gcloud_json(["compute", "firewall-rules", "list", f"--project={project_id}"], [])
    apigw = run_gcloud_json(["api-gateway", "gateways", "list", f"--project={project_id}"], [])

    pairs: List[Tuple[str, str]] = []
    if isinstance(cloudrun, list):
        for svc in cloudrun:
            name = svc.get("metadata", {}).get("name", "")
            region = svc.get("metadata", {}).get("labels", {}).get("cloud.googleapis.com/location", "")
            if name and region:
                pairs.append((name, region))

    cr_iam: Dict[str, Dict[str, Any]] = {}
    if pairs:
        def fetch_policy(pair: Tuple[str, str]) -> Tuple[str, Dict[str, Any]]:
            name, region = pair
            pol = run_gcloud_json(
                [
                    "run",
                    "services",
                    "get-iam-policy",
                    name,
                    f"--region={region}",
                    f"--project={project_id}",
                ],
                {},
            )
            return f"{region}/{name}", pol if isinstance(pol, dict) else {}

        with ThreadPoolExecutor(max_workers=8) as ex:
            cr_iam = dict(ex.map(fetch_policy, pairs))

    return cloudrun, cloudrun_jobs, cr_iam, backends, firewalls, apigw


def analyze_posture(
    scope: str,
    iam: Dict[str, Any],
    apikeys: List[Any],
    sa_keys: Dict[str, List[Any]],
    cloudrun: List[Any],
    cloudrun_jobs: List[Any],
    cr_iam: Dict[str, Dict[str, Any]],
    backends: List[Any],
    firewalls: List[Any],
    apigw: List[Any],
    gke: List[Any],
    sql: List[Any],
    buckets: List[Any],
) -> List[Tuple[str, str, str]]:
    findings: List[Tuple[str, str, str]] = []

    def add(sev: str, area: str, msg: str) -> None:
        findings.append((sev, area, msg))

    # 1. IAM Policy Audit
    if scope in {"all", "iam"}:
        for b in iam.get("bindings", []) if isinstance(iam, dict) else []:
            role = b.get("role", "")
            for m in b.get("members", []) or []:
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

        # 3. Active API Keys (metadata only — never accesses keyString)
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

    # 4. Cloud Run, Jobs, LB, API GW, VPC Firewalls
    if scope in {"all", "perimeter"}:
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
                    # Report ONLY env var name — NEVER print env var value!
                    if SENSITIVE_ENV_RE.search(ename) and "value" in e and e.get("value") and "valueFrom" not in e:
                        add("HIGH", "CLOUDRUN-PLAINTEXT-SECRET-ENV", f"Cloud Run `{key}` passes sensitive env `{ename}` as literal plaintext instead of Secret Manager `secretKeyRef`")
            policy = cr_iam.get(key, {})
            has_all_users = any(
                b.get("role") == "roles/run.invoker" and "allUsers" in (b.get("members") or [])
                for b in policy.get("bindings", []) or []
            )
            has_all_auth_users = any(
                b.get("role") == "roles/run.invoker" and "allAuthenticatedUsers" in (b.get("members") or [])
                for b in policy.get("bindings", []) or []
            )
            if has_all_auth_users:
                add("HIGH", "CLOUDRUN-ALL-AUTH-USERS", f"Cloud Run `{key}` grants `roles/run.invoker` to `allAuthenticatedUsers` (ANY Google account on the Internet!)")
            if ingress == "all" and has_all_users:
                add("HIGH", "CLOUDRUN-PUBLIC-DIRECT", f"Cloud Run `{key}` has `ingress=all` AND `allUsers` invoker (direct *.run.app exposure without LB/IAP/Cloud Armor)")
            elif ingress == "all":
                add("MEDIUM", "CLOUDRUN-INGRESS-ALL", f"Cloud Run `{key}` has `ingress=all` (prefer `internal` or `internal-and-cloud-load-balancing`)")

        for job in cloudrun_jobs if isinstance(cloudrun_jobs, list) else []:
            jmeta = job.get("metadata", {})
            jname = jmeta.get("name", "unknown")
            jreg = jmeta.get("labels", {}).get("cloud.googleapis.com/location", "unknown")
            jsa = job.get("spec", {}).get("template", {}).get("spec", {}).get("template", {}).get("spec", {}).get("serviceAccountName", "")
            if not jsa or "-compute@developer.gserviceaccount.com" in jsa:
                add("CRITICAL", "CLOUDRUN-JOB-DEFAULT-SA", f"Cloud Run Job `{jreg}/{jname}` uses default Compute Service Account (`{jsa or 'default'}`)")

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
                exposed: List[int] = []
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

    # 5. GKE Audit
    if scope in {"all", "gke"}:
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

    # 6. Cloud SQL & GCS Audit
    if scope in {"all", "data"}:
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

        for bk in buckets if isinstance(buckets, list) else []:
            bname = bk.get("name", "unknown")
            ubla = bk.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {}).get("enabled", False)
            pap = bk.get("iamConfiguration", {}).get("publicAccessPrevention", "")
            if not ubla:
                add("MEDIUM", "GCS-NO-UBLA", f"GCS bucket `{bname}` does not enforce Uniform Bucket-Level Access")
            if pap != "enforced":
                add("MEDIUM", "GCS-NO-PAP", f"GCS bucket `{bname}` does not have `publicAccessPrevention: enforced`")

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="GCP Full-Stack Live Security Posture Auditor (Strictly Read-Only)")
    parser.add_argument("--project", "-p", default="", help="Target GCP Project ID")
    parser.add_argument(
        "--scope",
        "-s",
        choices=["all", "iam", "perimeter", "gke", "data"],
        default="all",
        help="Targeted live GCP audit scope (default: all)",
    )
    parser.add_argument(
        "--anonymize",
        action="store_true",
        help="Mask project ID, principal emails, and IP addresses for safer sharing",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()

    if not shutil.which("gcloud"):
        print("[ERROR] gcloud CLI not found in PATH.", file=sys.stderr)
        return 1

    project_id = args.project.strip() or run_gcloud_text(["config", "get-value", "project"])
    if not project_id or project_id == "(unset)":
        print("[ERROR] No GCP project specified. Pass --project <PROJECT_ID> or set gcloud config.", file=sys.stderr)
        return 1
    if not PROJECT_ID_RE.match(project_id):
        print(f"[ERROR] Invalid GCP project ID format: {project_id!r}", file=sys.stderr)
        return 1

    account = run_gcloud_text(["config", "get-value", "account"]) or "unknown"
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    iam: Dict[str, Any] = {}
    apikeys: List[Any] = []
    sa_keys: Dict[str, List[Any]] = {}
    cloudrun: List[Any] = []
    cloudrun_jobs: List[Any] = []
    cr_iam: Dict[str, Dict[str, Any]] = {}
    backends: List[Any] = []
    firewalls: List[Any] = []
    apigw: List[Any] = []
    gke: List[Any] = []
    sql: List[Any] = []
    buckets: List[Any] = []

    if args.scope in {"all", "iam"}:
        iam, apikeys, _wif, sa_keys = fetch_iam_data(project_id)
    if args.scope in {"all", "perimeter"}:
        cloudrun, cloudrun_jobs, cr_iam, backends, firewalls, apigw = fetch_perimeter_data(project_id)
    if args.scope in {"all", "gke"}:
        gke = run_gcloud_json(["container", "clusters", "list", f"--project={project_id}"], [])
        _ = run_gcloud_json(["builds", "worker-pools", "list", f"--project={project_id}", "--region=global"], [])
    if args.scope in {"all", "data"}:
        sql = run_gcloud_json(["sql", "instances", "list", f"--project={project_id}"], [])
        buckets = run_gcloud_json(["storage", "buckets", "list", f"--project={project_id}"], [])

    findings = analyze_posture(
        scope=args.scope,
        iam=iam,
        apikeys=apikeys,
        sa_keys=sa_keys,
        cloudrun=cloudrun,
        cloudrun_jobs=cloudrun_jobs,
        cr_iam=cr_iam,
        backends=backends,
        firewalls=firewalls,
        apigw=apigw,
        gke=gke,
        sql=sql,
        buckets=buckets,
    )

    if args.anonymize:
        findings = [(sev, area, anonymize_text(msg, project_id)) for sev, area, msg in findings]
        display_project = "<REDACTED_PROJECT>"
        display_account = anon_token(account, "auditor")
    else:
        display_project = project_id
        display_account = account

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
    for sev, _, _ in findings:
        counts[sev] = counts.get(sev, 0) + 1

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    sorted_findings = sorted(findings, key=lambda x: (order.get(x[0], 9), x[1]))

    if args.as_json:
        payload = {
            "mode": "read-only",
            "scope": args.scope,
            "project": display_project,
            "account": display_account,
            "timestamp_utc": now_utc,
            "anonymized": args.anonymize,
            "summary": counts,
            "findings": [
                {"severity": sev, "rule_id": area, "message": msg}
                for sev, area, msg in sorted_findings
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        print("=" * 78)
        print(f"GCP FULL-STACK SECURITY POSTURE AUDIT (STRICTLY READ-ONLY | SCOPE: {args.scope})")
        print(f"Project: {display_project}")
        print(f"Account: {display_account}")
        print(f"Date:    {now_utc}")
        print("Notice:  TLP:AMBER infrastructure metadata — review before sharing externally.")
        print("=" * 78)
        print(f"Summary: CRITICAL={counts['CRITICAL']} | HIGH={counts['HIGH']} | MEDIUM={counts['MEDIUM']}")
        print("-" * 78)
        if not sorted_findings:
            print("[PASS] No posture findings detected across audited GCP surfaces.")
        else:
            for sev, area, msg in sorted_findings:
                print(f"[{sev}] ({area}) {msg}")
        print("=" * 78)

    return 2 if counts["CRITICAL"] > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
