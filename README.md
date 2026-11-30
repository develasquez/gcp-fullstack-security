# `gcp-fullstack-security` — Complete GCP Security Review, Subcommand & Mitigation Guide

A **Security-by-Design**, **Zero-Trust Google Cloud Platform (GCP)**, **Full-Stack DevSecOps**, and **Incident Response** skill.

It covers the entire cloud application lifecycle on GCP across **Node.js/TypeScript, Python, Go, Java (Spring Boot), Rust, and .NET Core**—Frontend, Gateways (Envoy/Nginx/Kong), Microservices/APIs, Auth/RBAC/IAP, Secret Management & KMS, Sandboxes & AI/LLM Agents, Cloud Run, GKE, Cloud SQL, Redis, GCS, Cloud Armor, IAM, Terraform, Docker, CI/CD, Git Hygiene, and Cloud Logging Forensics—enforcing **Defense in Depth** to break attack chains (*Kill Chains*) at every layer.

---

## Quick Installation

```bash
# Install via skills CLI (works with Antigravity, Claude Code, Codex, Cursor, etc.)
npx skills add develasquez/gcp-fullstack-security

# Recommended for teams/enterprise: clone and pin to a verified release tag or commit SHA
git clone https://github.com/develasquez/gcp-fullstack-security.git ~/.agents/skills/gcp-fullstack-security
cd ~/.agents/skills/gcp-fullstack-security
git checkout v1.4.0
shasum -a 256 -c SHA256SUMS
```

---

## Security Model, Transparency & Offline Mode

> **Full transparency manifest:** See [`SECURITY.md`](./SECURITY.md) and the automated safety proof suite [`tests/test_skill_safety.py`](./tests/test_skill_safety.py).

- **100% Read-Only Scripts:** Every executable script in `scripts/` is strictly read-only. Zero mutating `gcloud`/`kubectl`/`terraform` verbs, zero remote code downloads (`curl|sh`, `wget`), zero dynamic Python heredocs, zero `eval`, and **zero calls to `gcloud secrets versions access`**.
- **Mandatory Human-in-the-Loop (HITL):** Remediation commands in `references/` and `checklists/` are reference proposals only—never auto-executed. Agents must present the exact command, blast radius, and rollback plan and obtain explicit human approval before making any state change.
- **Zero Credential Leakage:** Static scans omit raw source snippets on secret findings by default and universally redact secrets, passwords, JWTs, OAuth tokens, and DB URIs across every rule category. Pass `--no-snippets` (on `scan-*`) or `--anonymize` (on `audit-*` / `report`) for safe sharing in tickets or chats. Forensic Cloud Logging strips URL query strings and frames output as untrusted data to defend against indirect prompt injection.
- **100% Offline / Static-Only Mode:** You can run `scan-repo`, `scan-secrets`, `scan-appsec`, and `scan-iac` plus all guides, checklists, and templates with **zero `gcloud` credentials and zero network access**:
  ```bash
  bash scripts/gcp-sec.sh scan-repo /path/to/repo --no-snippets --fail-on-critical
  ```
- **Least-Privilege Live Auditor IAM:** When running live `audit-*` or `forensics`, authenticate with a **read-only identity** (`roles/iam.securityReviewer`, `logging.viewer`, `run.viewer`, `container.viewer`, `cloudsql.viewer`, `compute.viewer`, `secretmanager.viewer`, `storage.legacyBucketReader`) — never `Owner` or `Editor`. Only run `probe-edge` (strictly `HEAD`-only, SSRF-guarded) against domains you own or have written authorization to audit.

---

## 1. Skill Structure

```text
gcp-fullstack-security/
├── README.md                                       # This manual: subcommands, what is reviewed, why, how to validate & mitigate
├── SECURITY.md                                     # Trust, permissions, capabilities manifest, HITL & least-privilege auditor guide
├── SHA256SUMS                                      # SHA-256 integrity checksums for all executable scripts
├── SKILL.md                                        # Operational skill definition, safety guardrails, 14 subcommands & 15 Invariants
├── references/                                     # 9 deep technical guides (Progressive Disclosure)
│   ├── 01-gcp-iam-perimeter-architecture.md        # Trust boundaries, IAM, Cloud Run, LB, IAP, Cloud Armor, Admin Planes
│   ├── 02-gke-cloudsql-storage-hardening.md        # GKE, Binary Authz, anti-LOTL, NetPols, Cloud SQL, Redis, GCS
│   ├── 03-auth-rbac-iap-patterns.md                # AuthN/AuthZ, JWT fail-fast, IAP ES256 + Envoy, RBAC, Nginx/Frontend
│   ├── 04-secrets-crypto-multitenancy.md           # Write-only APIs, AES-256-GCM + KMS + AAD, Vertex AI IAM, redaction
│   ├── 05-appsec-owasp-sandbox-ssrf-llm.md         # OWASP API/LLM, safe sandboxing, deep SSRF defense
│   ├── 06-git-cicd-iac-supplychain.md              # Git hygiene, Terraform GCS remote state, Distroless Docker, WIF, rollout
│   ├── 07-logging-detection-incident-response.md   # Data Access Audit Logs, SIEM alerts, Mandiant IR forensic playbooks
│   ├── 08-security-posture-reporting.md            # Markdown Security Posture & Resolution Strategy reporting protocol
│   └── 09-multilang-runtime-security.md            # Polyglot security patterns: Python, Go, Java, Rust, .NET Core & Node.js
├── checklists/                                     # Executable Go/No-Go and Incident Response checklists
│   ├── pre-deploy-security-gate.md
│   └── incident-containment-rotation.md
├── docs/
│   └── architecture/                               # High-res PNG + versioned HTML architecture & validation diagrams
│       ├── 00-reference-architecture-overview.{html,png}
│       ├── 01-edge-perimeter-iap-waf.{html,png}
│       ├── 02-iam-secrets-kms-ai.{html,png}
│       ├── 03-gke-antilolt-data-layer.{html,png}
│       ├── 04-cicd-gates-forensics-ir.{html,png}
│       └── icons/                                  # Official Google Cloud SVG icons used by the diagrams
├── templates/                                      # Ready-to-copy hardened configuration templates
│   ├── secure-gitignore-gcp
│   ├── secure-dockerfile.{node,python,go,java,rust,dotnet}
│   ├── envoy-iap-forwarding.yaml
│   ├── nginx-behind-gcp-lb.conf
│   ├── gke-default-deny-netpol.yaml
│   ├── k8s-block-naked-pods-vap.yaml
│   └── security-posture-report-template.md
├── scripts/                                        # Zero-dependency, 100% read-only security auditors & unified CLI
│   ├── gcp-sec.sh                                  # Unified subcommand dispatcher (14 targeted analysis subcommands)
│   ├── audit_repo_security.py                      # Offline static scanner (redacted outputs, --no-snippets)
│   ├── audit_gcp_posture.py                        # Pure static Python live read-only GCP auditor (allowlisted gcloud, --anonymize)
│   ├── audit_gcp_posture.sh                        # Thin backward-compatible wrapper invoking audit_gcp_posture.py
│   └── sanitize_untrusted_output.py                # Query-stripper, token redactor & untrusted-data framer for forensics
└── tests/
    └── test_skill_safety.py                        # Automated CI safety proof suite (read-only, zero-leakage, SSRF guard)
```

---

## 2. Visual Reference Architectures & Validation Map

The diagrams below illustrate the **Zero-Trust GCP Reference Architecture** and map every single component to the exact **Invariants (`I-01`..`I-15`)** and **subcommands** (`gcp-sec.sh <subcommand>`) that validate and harden that control. All diagrams are versioned as editable HTML with official Google Cloud SVG icons in [`docs/architecture/`](./docs/architecture/).

### 2.1 Master Reference Architecture — End-to-End Validation Map

Shows the full multi-project GCP trust boundary topology (`prod-app-core` vs `sec-ops-audit` vs isolated `sandbox-ai-labs`), tracing requests from Internet/CI/CD through Edge WAF/IAP, polyglot Cloud Run & GKE runtimes, IAM/Secret Manager/KMS, private databases, Vertex AI (ADC), and immutable audit logging.

![Reference Architecture — GCP Full-Stack Zero-Trust & Validation Map](./docs/architecture/00-reference-architecture-overview.png)

| Architectural Layer | Reference Security Controls | Validated By (`gcp-sec.sh`) | Invariants |
|---|---|---|---|
| **Supply Chain & CI/CD** | Private Git repos, WIF OIDC (0 JSON keys), Cloud Build Private Pool, signed `@sha256` distroless images | `scan-repo`, `scan-iac`, `gate` | `I-13`, `I-15` |
| **Edge, WAF & IAP** | Global HTTPS LB, Cloud Armor (OWASP CRS + `/admin` 403 + anti-fuzzer), IAP ES256, `ingress=internal-and-lb` | `probe-edge`, `audit-perimeter` | `I-04`, `I-08`, `I-14` |
| **Polyglot Compute & GKE** | Internal-only Cloud Run, Private GKE (`publicCIDRs=false`), Binary Authorization + Anti-LOTL VAP + NetPols | `scan-appsec`, `audit-gke` | `I-05`, `I-06`..`I-10` |
| **IAM, Secrets, Data & AI** | Dedicated SAs (0 default SA), per-secret IAM, KMS AAD, Private Cloud SQL (`pgaudit`/mTLS), Vertex AI ADC | `audit-iam`, `scan-secrets`, `audit-data` | `I-02`, `I-03`, `I-09`, `I-11`, `I-12` |
| **Isolated Sandbox & SecOps** | Zero-peering `sandbox-ai-labs` (gVisor, 0 IAM roles, SSRF block) + `sec-ops-audit` WORM logs, SIEM & IR | `forensics`, `ir`, `report` | `I-01`, `I-10`, `I-15` |

---

### 2.2 Area 1 — Edge Perimeter, IAP + Envoy Forwarding, WAF & Admin Plane Isolation

**Reference Scenario:** Defending a public SaaS + internal admin portal against automated fuzzers (`ffuf`, `/.env`), direct `*.run.app` bypasses, IAP header spoofing across internal Cloud Run hops, HTTP downgrade redirects behind HTTPS LBs, and exposed Keycloak/Kong/Actuator admin endpoints.

![Area 1 — Edge Perimeter, IAP + Envoy Forwarding, WAF & Admin Isolation](./docs/architecture/01-edge-perimeter-iap-waf.png)

- **How the skill validates it:**
  - `gcp-sec.sh probe-edge --url https://<host> --run-url https://<svc>.a.run.app` -> verifies `403` on `/admin/`, `/.env`, `/.git/config`, and `ffuf` UA; verifies `404`/`403` on direct `*.run.app`; checks HSTS, XCTO, and HTTP->HTTPS redirect.
  - `gcp-sec.sh audit-perimeter --project <ID>` -> checks Cloud Run `ingress`, `allUsers`/`allAuthenticatedUsers`, `--max-instances`, LB IAP/WAF policies, VPC firewall `0.0.0.0/0` open ports, and legacy `*.uc.gateway.dev` gateways.
  - `gcp-sec.sh scan-appsec` & `scan-iac` -> detects 1-click/demo login backdoors, `JWT_SECRET` fallbacks, `optionalAuthenticate`, unsigned `x-goog-authenticated-user-*`, missing `absolute_redirect off;` in Nginx, and exposed `/admin` or `/actuator/env`.

---

### 2.3 Area 2 — IAM Least Privilege, Multi-Tenant Secrets/KMS, Vertex AI & Safe Sandbox

**Reference Scenario:** Eliminating blast radius from default Compute SAs (`roles/editor` + `tokenCreator`), preventing plaintext secret exfiltration (`?reveal=true`, `process.env[var]` fallback), enforcing AES-256-GCM + tenant AAD encryption, using Vertex AI via ADC instead of static API keys, and isolating untrusted code execution from `prod-app-core`.

![Area 2 — IAM Least Privilege, Multi-Tenant Secrets/KMS, Vertex AI & Safe Sandbox](./docs/architecture/02-iam-secrets-kms-ai.png)

- **How the skill validates it:**
  - `gcp-sec.sh audit-iam --project <ID>` -> detects default SAs with dangerous roles, project-wide `secretAccessor`/`tokenCreator`/`serviceAccountKeyAdmin`/`securityAdmin`/`projectIamAdmin`, static SA JSON keys, and unrestricted or static LLM API keys.
  - `gcp-sec.sh scan-secrets <repo>` -> catches hardcoded keys (GCP, AWS, Stripe, GitHub, OpenAI, Anthropic, Slack, SendGrid, DB URIs, PEM, SA JSON), `.env`/`.tfstate`, `?reveal=true`/`?decrypt=true`, and dynamic host env lookups across all 6 runtimes.
  - `gcp-sec.sh scan-appsec <repo>` -> blocks `node:vm`/`vm2`, `${secret:*}` in LLM system prompts, and unvalidated SSRF URLs targeting `169.254.169.254`.

---

### 2.4 Area 3 — GKE Private Control Plane, 4-Layer Anti-LOTL & Private Data Tier

**Reference Scenario:** Preventing lateral movement from Cloud Run/GCP public egress into GKE (`gcpPublicCidrsAccessEnabled=false` via Cloud Build Private Worker Pool), neutralizing Living-off-the-Land (LOTL) database dumps using first-party images and `kubectl logs`, and hardening Cloud SQL, Memorystore Redis, and GCS inside a private VPC.

![Area 3 — GKE Private Control Plane, 4-Layer Anti-LOTL & Private Data Tier](./docs/architecture/03-gke-antilolt-data-layer.png)

- **How the skill validates it:**
  - `gcp-sec.sh audit-gke --project <ID>` -> audits Master Authorized Networks, `gcpPublicCidrsAccessEnabled`, Binary Authorization, Dataplane V2/NetworkPolicies, Workload Identity, Shielded Nodes, and Node Pool SAs.
  - `gcp-sec.sh audit-data --project <ID>` -> verifies Cloud SQL `ipv4Enabled=false`, zero `0.0.0.0/0` authorized networks, enforced TLS/mTLS, `cloudsql.enable_pgaudit=on`, `log_connections=on`, automated backups, deletion protection, and GCS UBLA + `publicAccessPrevention: enforced`.
  - `gcp-sec.sh scan-iac <repo>` -> catches `privileged: true`, `hostNetwork`, `runAsUser: 0`, `cluster-admin`, `pods/exec`, mutable `:latest` Dockerfiles, and insecure Terraform SQL/GKE settings.

---

### 2.5 Area 4 — DevSecOps Supply Chain Gates, Zero-Drift Rollout & Mandiant IR Forensics

**Reference Scenario:** Enforcing pre-push polyglot static gates, keyless GitHub Actions WIF, Build SA != Deploy SA separation, Go/No-Go pre-deploy gating, 100% zero-drift rollout verification, immutable WORM audit logs in a separate security project, 11 high-fidelity SIEM alerts, and 6-phase Mandiant Incident Response with automated Delta posture reporting.

![Area 4 — DevSecOps Supply Chain Gates, Zero-Drift Rollout & Mandiant IR Forensics](./docs/architecture/04-cicd-gates-forensics-ir.png)

- **How the skill validates it:**
  - `gcp-sec.sh gate --path <repo> --project <ID>` -> executes `scan-repo --fail-on-critical` + `audit-gcp` and fails CI (exit code `2`) on any CRITICAL finding.
  - `gcp-sec.sh forensics --project <ID> --days 14` -> executes 6 read-only Mandiant Cloud Logging threat-hunting queries (`credentials`/`secrets`/`sandbox`, GKE `pods.exec`/`pods.create`, `GenerateAccessToken`, `SetIamPolicy`/key creation, Secret Manager access, and off-GCP external IPs using Service Accounts).
  - `gcp-sec.sh ir` & `report` -> drives immediate read-only containment triage and compiles evidence for the TLP:AMBER Markdown Security Posture & 4-Wave Zero-Downtime Resolution Report.

---

## 3. Subcommand Reference (Modular Targeted Analysis)

All analyses can be executed independently through the unified CLI (`scripts/gcp-sec.sh`) or invoked by name through an AI agent (e.g., *"`gcp-fullstack-security audit-iam` on `<PROJECT_ID>`"*).

### 3.1 Complete Subcommand Matrix

| Group | Subcommand | Scope / What It Runs | Exact CLI Command | Exit Codes |
|---|---|---|---|---|
| **Static** | `scan-repo` | All static rules (secrets + AppSec + IaC + Docker + Nginx + Git) | `bash scripts/gcp-sec.sh scan-repo <path...> [--fail-on-critical] [--json]` | `0` clean, `2` threshold exceeded |
| **Static** | `scan-secrets` | Hardcoded API keys, PEM keys, SA JSON, `.env`, `.tfstate`, `?reveal=true`, `process.env` fallback | `bash scripts/gcp-sec.sh scan-secrets <path...> [--fail-on-critical]` | `0` clean, `2` threshold exceeded |
| **Static** | `scan-appsec` | 1-click backdoors, default admin emails, JWT fallbacks, `optionalAuthenticate`, `node:vm` RCE, cmd injection, `eval`, TLS bypass, HMAC timing, CORS `*` + creds, LLM prompt secrets | `bash scripts/gcp-sec.sh scan-appsec <path...> [--fail-on-critical]` | `0` clean, `2` threshold exceeded |
| **Static** | `scan-iac` | Terraform, K8s manifests, Cloud Run YAML, Dockerfiles, Nginx configs, GitHub Actions, `.terraform/` | `bash scripts/gcp-sec.sh scan-iac <path...> [--fail-on-critical]` | `0` clean, `2` threshold exceeded |
| **Live GCP** | `audit-gcp` | Full live **read-only** GCP posture audit across IAM, API Keys, Cloud Run, GKE, Cloud SQL, LB/WAF/IAP, API Gateway, and GCS | `bash scripts/gcp-sec.sh audit-gcp --project <ID>` | `0` clean, `2` CRITICAL found |
| **Live GCP** | `audit-iam` | Project IAM policy, default SAs, `tokenCreator`, project-wide `secretAccessor`/`actAs`, group owners, broad SA roles, static SA JSON keys, API keys | `bash scripts/gcp-sec.sh audit-iam --project <ID>` | `0` clean, `2` CRITICAL found |
| **Live GCP** | `audit-perimeter` | Cloud Run services & jobs (`ingress`, `allUsers`, default SA, plaintext env secrets, `--max-instances`), Load Balancer IAP/Cloud Armor, legacy API Gateways | `bash scripts/gcp-sec.sh audit-perimeter --project <ID>` | `0` clean, `2` CRITICAL found |
| **Live GCP** | `audit-gke` | GKE Master Authorized Networks, `gcpPublicCidrsAccessEnabled`, Binary Authorization, Dataplane V2/NetPols, Workload Identity, Shielded Nodes, Node Pool SAs | `bash scripts/gcp-sec.sh audit-gke --project <ID>` | `0` clean, `2` CRITICAL found |
| **Live GCP** | `audit-data` | Cloud SQL (Public IP, SSL mode, `pgaudit`, `log_connections`, deletion protection) & GCS buckets (UBLA, Public Access Prevention) | `bash scripts/gcp-sec.sh audit-data --project <ID>` | `0` clean, `2` CRITICAL found |
| **Edge Probe** | `probe-edge` | Non-destructive HTTP/HTTPS verification of root, port 80 redirect, `/admin/`, `/auth/admin/`, `/.env`, `/.git/config`, fuzzer UA (`ffuf`), security headers, and direct `*.run.app` URL | `bash scripts/gcp-sec.sh probe-edge --url https://app.example.com [--run-url https://svc.a.run.app]` | `0` completed |
| **Forensics** | `forensics` | Read-only 6-query Mandiant Cloud Logging threat hunt (Cloud Run secret/sandbox paths, GKE `pods.exec`/`pods.create`, `GenerateAccessToken`, `SetIamPolicy`/key creation, Secret Manager reads, off-GCP SA IPs) | `bash scripts/gcp-sec.sh forensics --project <ID> [--days 14]` | `0` completed |
| **Workflow** | `gate` | Combined Go/No-Go Pre-Deploy Security Gate (`scan-repo --fail-on-critical` + `audit-gcp` + pre-deploy checklist) | `bash scripts/gcp-sec.sh gate --path <repo> --project <ID>` | `0` GO, `2` NO-GO |
| **Workflow** | `report` | Collects static + live GCP evidence bundle and points to the reporting protocol & template for authoring `docs/security/security-posture-YYYY-MM-DD.md` | `bash scripts/gcp-sec.sh report [--path <repo>] [--project <ID>]` | `0` completed |
| **Workflow** | `ir` | Immediate read-only Incident Response triage combining `audit-gcp` + `forensics` + IR containment checklist | `bash scripts/gcp-sec.sh ir --project <ID> [--days 14]` | `0` completed |

### 3.2 Common CLI Examples

```bash
CLI="$HOME/.agents/skills/gcp-fullstack-security/scripts/gcp-sec.sh"

# Check only secrets before pushing code (fast CI pre-commit check)
bash "$CLI" scan-secrets ./my-service --fail-on-critical

# Audit only AppSec / Auth / Sandbox patterns in JSON format
bash "$CLI" scan-appsec ./my-service --json

# Audit only Terraform, Dockerfiles, Nginx, and Kubernetes manifests
bash "$CLI" scan-iac ./infra --fail-on-high

# Check only IAM & Service Account keys in a live GCP project (read-only)
bash "$CLI" audit-iam --project my-gcp-project

# Check only GKE & Data layers in production (read-only)
bash "$CLI" audit-gke --project my-prod-project
bash "$CLI" audit-data --project my-prod-project

# Probe public edge perimeter + direct Cloud Run URL
bash "$CLI" probe-edge --url https://app.example.com --run-url https://my-gw-xyz.a.run.app

# Run a 30-day Mandiant-grade Cloud Logging threat hunt
bash "$CLI" forensics --project my-gcp-project --days 30

# Run full Pre-Deploy Go/No-Go Security Gate
bash "$CLI" gate --path ./my-monorepo --project my-staging-project
```

---

## 4. Detailed Catalog of Review Aspects (The 15 Invariants)

Every review aspect below documents **What is reviewed**, **Why it matters (attack chain / MITRE / OWASP)**, **How it is validated**, and **How to mitigate**.

---

### I-01 — GCP Project Trust Boundaries
- **What is reviewed:** Whether business-critical workloads (production, PII, payments, regulated data) share a GCP project or the `default` VPC with labs, demos, PoCs, or AI/code-execution sandboxes.
- **Why it matters:** In GCP, the true isolation boundary for IAM, the Metadata Server, quotas, and networking is the **GCP Project** (not a namespace or Cloud Run service). A single vulnerability in an experimental app inside the same project enables lateral movement into production databases, GKE, or core secrets (`MITRE T1078.004`, `T1552.005`).
- **How it is validated:**
  - Run `gcp-sec.sh audit-gcp --project <PROJECT_ID>` to inventory all Cloud Run services, GKE clusters, Cloud SQL instances, and API Gateways sharing the project.
  - Verify zero VPC Peering or Shared VPC links between `sandbox/labs` and `prod-core` (`gcloud compute networks peerings list`).
- **How to mitigate:**
  - Separate projects by folder and trust tier (`prod-core`, `dev-core`, `sandbox-ai-labs`).
  - Route any required cross-project calls exclusively through an external API Gateway with scoped OAuth2 `client_credentials` and rate limiting.
  - Label temporary demos with `ttl=YYYY-MM-DD`, place them behind IAP, and destroy them upon completion.
  - Reference: [`references/01-gcp-iam-perimeter-architecture.md`](./references/01-gcp-iam-perimeter-architecture.md).

---

### I-02 — Total Ban on Default Service Accounts & Least-Privilege IAM
- **What is reviewed:**
  - Any Cloud Run service, Cloud Run Job, GKE Node Pool, Cloud Function, or VM running as `<PROJECT_NUM>-compute@developer.gserviceaccount.com` or `<PROJECT_ID>@appspot.gserviceaccount.com`.
  - Broad IAM roles (`roles/owner`, `roles/editor`, `roles/iam.serviceAccountTokenCreator`, project-wide `roles/iam.serviceAccountUser`, `roles/storage.admin`, `roles/container.admin`) bound to workload SAs or permanent engineering groups.
  - User-managed static Service Account JSON keys (`managed-by=user`).
- **Why it matters:** Default SAs typically carry `roles/editor`. A single SSRF to `169.254.169.254` or RCE hands the attacker an OAuth2 token with read/write authority over GKE, Cloud Run, and GCS—and with `iam.serviceAccountTokenCreator`, allows impersonating any other SA in the project (`GenerateAccessToken`, `MITRE T1550.001` / `T1098`).
- **How it is validated:**
  - Static (`scan-iac` / `scan-secrets`): `GCP-DEFAULT-COMPUTE-SA`, `GCP-IAM-OVERPRIVILEGED`, `SEC-GCP-SA-JSON`.
  - Live (`audit-iam` / `audit-perimeter` / `audit-gke`): `IAM-DEFAULT-SA`, `IAM-TOKEN-CREATOR`, `IAM-PROJECTWIDE-ACTAS`, `IAM-GROUP-OWNER`, `IAM-SA-BROAD`, `IAM-STATIC-SA-KEY`, `CLOUDRUN-DEFAULT-SA`, `CLOUDRUN-JOB-DEFAULT-SA`, `GKE-NODE-DEFAULT-SA`.
- **How to mitigate:**
  - Create **1 dedicated Service Account per microservice** with minimal roles (static frontends: `roles/logging.logWriter` only; sandboxes: **0 IAM roles**).
  - Enforce Organization Policies `constraints/iam.automaticIamGrantsForDefaultServiceAccounts` and `constraints/iam.disableServiceAccountKeyCreation`.
  - Replace permanent human `roles/owner` with **Privileged Access Manager (PAM)** Just-In-Time elevation.
  - Reference: [`references/01-gcp-iam-perimeter-architecture.md`](./references/01-gcp-iam-perimeter-architecture.md).

---

### I-03 — Granular Secret Manager IAM (Per-Secret Resource Binding)
- **What is reviewed:** Ensuring `roles/secretmanager.secretAccessor` is never granted at the project level (`projects add-iam-policy-binding`) and Cloud Run never stores secrets as plaintext `env.value` literals.
- **Why it matters:** A project-wide binding allows one compromised peripheral service to read every secret in the entire project (DB passwords, payment keys, encryption keys, IdP secrets — `MITRE T1555`). Plaintext Cloud Run env secrets are readable by anyone with `run.services.get`.
- **How it is validated:**
  - Static (`scan-iac`): `GCP-SECRET-ACCESSOR-PROJECTWIDE`, `DOCKER-SECRET-IN-LAYER`.
  - Live (`audit-iam` / `audit-perimeter`): `IAM-SECRET-PROJECTWIDE`, `CLOUDRUN-PLAINTEXT-SECRET-ENV`.
- **How to mitigate:**
  - Grant `roles/secretmanager.secretAccessor` exclusively via `gcloud secrets add-iam-policy-binding <SECRET_NAME>` to the exact consuming SA.
  - Mount secrets in Cloud Run exclusively through `secretKeyRef` (`--update-secrets`).
  - Reference: [`references/01-gcp-iam-perimeter-architecture.md`](./references/01-gcp-iam-perimeter-architecture.md).

---

### I-04 — Zero-Trust Cloud Run Perimeter, Cloud Armor, IAP & Admin Control Planes
- **What is reviewed:**
  - Cloud Run services exposed directly with `ingress=all` + `allUsers` on `*.run.app`.
  - Load Balancer Backend Services lacking both **IAP** and **Cloud Armor WAF**.
  - Public Internet exposure of admin control planes (**Keycloak `/admin/*`**, **Kong Admin API `/admin/*`**, Swagger, n8n), dotfiles (`/.env`, `/.git`), automated fuzzers (`ffuf`, `sqlmap`, `nuclei`), or legacy API Gateways (`*.uc.gateway.dev`).
  - Secondary alias domains or HTTP port 80 listeners bypassing IAP/WAF.
- **Why it matters:** Without an edge control (IAP or WAF), application endpoints face automated scanning, credential stuffing, fuzzing, and direct exploitation; exposing Keycloak or Kong `/admin/*` enables bulk `client-secret` theft, backdoor admin creation, and gateway route tampering (`OWASP API9`, `MITRE T1190`).
- **How it is validated:**
  - Static (`scan-iac`): `ADMIN-PLANE-EXPOSED`, `GCP-ALLUSERS-PUBLIC`.
  - Live (`audit-perimeter`): `CLOUDRUN-PUBLIC-DIRECT`, `CLOUDRUN-INGRESS-ALL`, `CLOUDRUN-NO-MAX-INSTANCES`, `LB-NO-IAP-NO-WAF`, `APIGW-REVIEW-EXPOSURE`.
  - Edge probe (`probe-edge --url https://<domain> --run-url https://<svc>.a.run.app`): confirms `*.run.app` -> `404`/`403`, `/admin/` -> `403`, `/.env` -> `403`, `ffuf` UA -> `403`, and IAP `302` or WAF headers on all aliases.
- **How to mitigate:**
  - Set Cloud Run Edge to `--ingress=internal-and-cloud-load-balancing`, remove `allUsers`, allow only `service-<NUM>@gcp-sa-iap.iam.gserviceaccount.com` behind Global External LB + IAP and/or Cloud Armor (OWASP CRS + `/admin` deny + anti-fuzzer + `/api/auth/*` rate limiting).
  - Set internal microservices to `--ingress=internal`, bounded `--max-instances`, and `roles/run.invoker` granted solely to the Gateway SA.
  - Decommission legacy API Gateways and orphaned demos.
  - Reference: [`references/01-gcp-iam-perimeter-architecture.md`](./references/01-gcp-iam-perimeter-architecture.md).

---

### I-05 — Hardened GKE Control Plane & Anti-LOTL (Living-off-the-Land) Defense
- **What is reviewed:**
  - `masterAuthorizedNetworksConfig.enabled` and **`gcpPublicCidrsAccessEnabled`** (must be `false`).
  - **Binary Authorization**, **Workload Identity**, **Shielded Nodes**, **Dataplane V2 / NetworkPolicies**, and dedicated Node Pool SAs.
  - Kubernetes RBAC permissions for `pods/exec`, ad-hoc `pods/create`, and `pods/log`, plus privileged containers (`privileged: true`, `hostNetwork: true`, `runAsUser: 0`) or shell-bearing images (`/bin/sh`, `curl`, `base64`).
- **Why it matters:** `gcpPublicCidrsAccessEnabled: true` opens the Kubernetes API server to all GCP public egress CIDRs (including Cloud Run). With `pods/create`, an attacker can reuse **your own private image** containing a shell, mount K8s Secrets via `secretKeyRef` (without `secrets/get`), dump databases, and exfiltrate them over **`stdout` (`kubectl logs`)**, bypassing every Egress NetworkPolicy (`MITRE T1609`, `T1610`, `T1041`).
- **How it is validated:**
  - Static (`scan-iac`): `GCP-GKE-PUBLIC-CIDRS`, `K8S-PRIVILEGED-OR-HOST-NS`.
  - Live (`audit-gke`): `GKE-NO-MAN`, `GKE-PUBLIC-CIDRS`, `GKE-NO-WI`, `GKE-NO-SHIELDED`, `GKE-NO-BINAUTHZ`, `GKE-NO-NETPOL`, `GKE-NODE-DEFAULT-SA`.
  - In-cluster: `kubectl get validatingadmissionpolicy,networkpolicy,pods -A`.
- **How to mitigate:**
  - First deploy a **Cloud Build Private Worker Pool** inside your VPC, then disable `gcpPublicCidrsAccessEnabled`.
  - Layer **4 anti-LOTL controls**: (1) Binary Authorization pinned to private Artifact Registry `@sha256` digests, (2) **shell-less Distroless images**, (3) **`ValidatingAdmissionPolicy`** blocking *naked pods* lacking `ownerReferences` ([`templates/k8s-block-naked-pods-vap.yaml`](./templates/k8s-block-naked-pods-vap.yaml)), and (4) RBAC removing `pods/exec` and ad-hoc `pods/create` outside controllers.
  - Enforce Default-Deny NetworkPolicies ([`templates/gke-default-deny-netpol.yaml`](./templates/gke-default-deny-netpol.yaml)) and 1 KSA -> 1 GSA Workload Identity per Deployment.
  - Reference: [`references/02-gke-cloudsql-storage-hardening.md`](./references/02-gke-cloudsql-storage-hardening.md).

---

### I-06 — Zero Login Backdoors, Zero 1-Click Login & Closed Registration
- **What is reviewed:** "1-Click / Quick / Demo / Dev / Auto Login" buttons and handlers (`demoLogin`, `devLogin`, `autoLogin`, `loginAsAdmin`), passwords embedded in HTML attributes (`data-password`, pre-filled `<input type="password" value="...">`), weak/default or master backdoor passwords (`password123`, `admin123`, `changeme`, `masterPassword`), auth bypass flags/headers (`SKIP_AUTH`, `BYPASS_AUTH`, `x-dev-user`, `x-bypass-auth`), silent SSO credential fallbacks, test admin emails (`admin@local.test`, `admin@localhost`), and open `POST /api/auth/register` endpoints in production.
- **Why it matters:** Any hardcoded demo account, auth bypass flag, or quick-login button grants administrative initial access in one click with zero exploit complexity (`MITRE T1078.001`, `OWASP API2`).
- **How it is validated:**
  - Static (`scan-appsec`): `AUTH-BACKDOOR-1CLICK`, `AUTH-HARDCODED-CRED-IN-HTML`, `AUTH-WEAK-HARDCODED-PASS`, `AUTH-BYPASS-FLAG-OR-HEADER`, `AUTH-SSO-CREDENTIAL-FALLBACK`, `AUTH-DEFAULT-ADMIN-EMAIL`.
  - Live: `POST /api/auth/register` must return `403 PUBLIC_REGISTRATION_DISABLED`.
- **How to mitigate:**
  - Remove all quick-login/demo paths and credential fallbacks in SSO handlers.
  - Disable self-registration by default in production (`ALLOW_PUBLIC_REGISTRATION=false`); onboard users via SSO/IAP or signed invites.
  - Hash passwords with Argon2id or bcrypt (`cost >= 12`) and purge/rotate legacy weak accounts in the DB.
  - Reference: [`references/03-auth-rbac-iap-patterns.md`](./references/03-auth-rbac-iap-patterns.md).

---

### I-07 — Fail-Fast Signing/Encryption Secrets & JWT Algorithm Pinning
- **What is reviewed:** Development fallback defaults for `JWT_SECRET` or `KMS_MASTER_KEY` (`process.env.JWT_SECRET || 'dev_secret'`, `${JWT_SECRET:-default}`), secrets shorter than 32 bytes, or `jwt.verify()` calls missing an explicit algorithm allowlist.
- **Why it matters:** A known fallback secret lets an attacker **forge `role: "owner"` JWTs completely offline**; missing algorithm pinning enables `alg: none` and RS256->HS256 confusion attacks (`OWASP API2`, `CWE-798`).
- **How it is validated:**
  - Static (`scan-appsec`): `AUTH-JWT-FALLBACK`, `CRYPTO-TIMING-COMPARE`.
  - Review container entrypoints and auth services to confirm `exit 1` / `throw Error` in production (`K_SERVICE` / `NODE_ENV=production`).
- **How to mitigate:**
  - Abort startup immediately if `JWT_SECRET`/`KMS_MASTER_KEY` is missing, matches a forbidden default, or has `< 32` characters.
  - Explicitly pass `algorithms: ['HS256']` (or `['ES256']`/`['RS256']`) and verify `iss`, `aud`, `exp`, and `nbf`.
  - Reference: [`references/03-auth-rbac-iap-patterns.md`](./references/03-auth-rbac-iap-patterns.md).

---

### I-08 — Deny-by-Default AuthN, Tenant Isolation, RBAC & IAP + Envoy
- **What is reviewed:**
  - Permissive middleware (`optionalAuthenticate`) on business, secret, sandbox, admin, or tenant routes.
  - Trusting client-supplied `workspaceId`/`role` without verifying against JWT/DB.
  - Google IAP verification behind Cloud Run + Envoy (trusting unsigned `x-goog-authenticated-user-email`, omitting `IAP_AUDIENCE`, or losing `x-goog-iap-jwt-assertion` on internal hops due to Cloud Run GFE header stripping).
- **Why it matters:** `optionalAuthenticate` exposes sensitive routes without a verified session; trusting unsigned headers or skipping `aud` validation enables identity spoofing and cross-project *Confused Deputy* attacks (`OWASP API1 BOLA`, `API5 BFLA`).
- **How it is validated:**
  - Static (`scan-appsec`): `AUTH-OPTIONAL-MIDDLEWARE`.
  - Live: Call protected routes without a token (`401`) and across tenants/roles (`403`); inspect `IAP_AUDIENCE` in IAM service env vars.
- **How to mitigate:**
  - Chain `authenticate` -> `enforceTenantWorkspace` -> `requireRole` on all protected routes.
  - In Envoy behind IAP ([`templates/envoy-iap-forwarding.yaml`](./templates/envoy-iap-forwarding.yaml)): copy `%REQ(x-goog-iap-jwt-assertion)%` to `x-app-iap-jwt-assertion` using `OVERWRITE_IF_EXISTS_OR_ADD` and `keep_empty_value: true`.
  - In backend IAM: verify the **ES256** signature against `https://www.gstatic.com/iap/verify/public_key-jwk`, plus `iss`, `exp`, and exact `IAP_AUDIENCE` (`/projects/<NUM>/global/backendServices/<ID>`).
  - Reference: [`references/03-auth-rbac-iap-patterns.md`](./references/03-auth-rbac-iap-patterns.md).

---

### I-09 — Strictly Write-Only Secret APIs, Multi-Tenant Crypto & Vertex AI via IAM
- **What is reviewed:**
  - `GET` endpoints returning plaintext secrets (`apiKey`, `serviceAccountJson`, `secretAccessKey`, `?reveal=true`).
  - Tenant secret resolvers falling back to host `process.env[name]`.
  - Internal vaults lacking authenticated encryption or multi-tenant AAD binding.
  - Static GCP/Gemini API keys where Vertex AI via IAM/ADC is supported.
- **Why it matters:** Plaintext read endpoints turn any hijacked session into instant credential theft (`MITRE T1555`); `process.env[name]` fallback leaks container `DATABASE_URL` and `JWT_SECRET` via `${secret:...}`; missing AAD permits ciphertext swapping across tenants or environments.
- **How it is validated:**
  - Static (`scan-secrets`): `SECRET-REVEAL-ENDPOINT`, `SECRET-PROCESS-ENV-FALLBACK`, `SEC-KEY-GCP`, `SEC-KEY-GEMINI-AQ`.
  - Live (`audit-iam`): `APIKEY-UNRESTRICTED`, `APIKEY-LLM-STATIC`; call `GET /api/.../credentials` to confirm only `isConfigured`, `maskedPreview`, and `version` are returned.
- **How to mitigate:**
  - Make every secret endpoint strictly **write-only** (remove `?reveal=true`).
  - Isolate infrastructure vs tenant secret namespaces (never fall back to `process.env`).
  - Use Envelope Encryption (`AES-256-GCM` + random 12-byte IV + Cloud KMS + **AAD** `workspace:env:key`).
  - Consume Vertex AI / Gemini via **Service Account + ADC (`roles/aiplatform.user`)** with zero static API keys.
  - Reference: [`references/04-secrets-crypto-multitenancy.md`](./references/04-secrets-crypto-multitenancy.md).

---

### I-10 — True Sandboxing (Zero `node:vm`) & Deep SSRF Defense
- **What is reviewed:**
  - Executing user code/plugins/tools with `vm.runInNewContext`, `vm.Script`, `eval`, or `new Function` inside the host process.
  - Outbound HTTP clients (`axios`, `fetch`, webhooks, scrapers, OpenAPI/MCP callers) accepting user URLs without SSRF checks or redirect blocking.
- **Why it matters:** `node:vm` is **not a security boundary**: a single line of JS escapes to the host process, spawns `child_process`, reads `process.env`, and queries `http://169.254.169.254/computeMetadata/v1/` to steal the GCP OAuth token (`MITRE T1059.007`, `T1552.005`, `OWASP API7`).
- **How it is validated:**
  - Static (`scan-appsec`): `RCE-NODE-VM`, `APPSEC-EVAL-FUNCTION`, `APPSEC-CMD-INJECTION`, `TLS-REJECT-UNAUTHORIZED-FALSE`.
  - Security tests: Attempt requests to `169.254.169.254`, `metadata.google.internal`, `[::ffff:169.254.169.254]`, `127.0.0.1`, `10.0.0.1`, and a `302` redirect to metadata -> all must fail closed.
- **How to mitigate:**
  - Isolate untrusted code in **Cloud Run Jobs (gVisor) / microVMs** with an empty SA (0 IAM roles), clean `env: {}`, and no internal/metadata access (or **QuickJS-WASM** for pure JS).
  - Enforce an SSRF validator that resolves DNS, blocks loopback/link-local (`169.254.0.0/16`)/RFC1918/CGNAT/IPv6-mapped ranges, pins the resolved IP (anti DNS rebinding), and sets `maxRedirects: 0`.
  - Reference: [`references/05-appsec-owasp-sandbox-ssrf-llm.md`](./references/05-appsec-owasp-sandbox-ssrf-llm.md).

---

### I-11 — AI / LLM Application & Agent Security
- **What is reviewed:** `${secret:...}` interpolation in system prompts, leakage of resolved secrets into traces/spans/errors, destructive tools lacking Human-in-the-Loop (HITL) approval, and unauthenticated or uncapped inference/WebSocket endpoints.
- **Why it matters:** **Prompt Injection** trivially extracts secrets embedded in prompts; unredacted observability spans persist credentials in logs/DBs; open LLM endpoints invite **LLMjacking / Denial-of-Wallet** (`OWASP LLM01`, `LLM02`, `LLM06`, `LLM10`).
- **How it is validated:**
  - Static (`scan-appsec`): `LLM-SECRET-IN-PROMPT`.
  - Functional tests: Confirm Pre-Flight Gate returns `422` when `${secret:*}` appears in a prompt, verify runtime redaction across plaintext/URL-encoded/Base64 in traces, and check Billing Budget alerts.
- **How to mitigate:**
  - Enforce an AST ban on `${secret:...}` in prompts (inject secrets only into tool auth headers at runtime).
  - Redact all resolved secrets in memory before logging, persisting spans, or returning errors.
  - Require authentication, per-tenant/session rate limits, token caps, HITL on destructive tools, and Cloud Billing Budgets.
  - Reference: [`references/05-appsec-owasp-sandbox-ssrf-llm.md`](./references/05-appsec-owasp-sandbox-ssrf-llm.md).

---

### I-12 — Hardened Databases (Cloud SQL / Redis / GCS) & Input/Output Validation
- **What is reviewed:**
  - Cloud SQL with Public IP (`ipv4Enabled: true`), disabled TLS (`requireSsl: false`), missing `deletionProtection`, missing `cloudsql.enable_pgaudit=on` or `log_connections=on`, or shared superusers across databases/services.
  - GCS buckets lacking Uniform Bucket-Level Access or Public Access Prevention.
  - Concatenated SQL, missing multi-tenant RLS, Mass Assignment, or BOPLA (returning raw DB rows).
- **Why it matters:** Without `pgaudit` and `log_connections`, a bulk dump of tens of thousands of rows leaves **zero forensic evidence** in `postgres.log`. Public IP or missing TLS exposes data externally; shared DB credentials let a peripheral tool read core tables (`OWASP API3`, `CIS GCP 6.x`).
- **How it is validated:**
  - Static (`scan-iac`): `GCP-CLOUDSQL-PUBLIC-OR-NOSSL`.
  - Live (`audit-data`): `SQL-PUBLIC-IP`, `SQL-NO-SSL`, `SQL-NO-DELETION-PROTECTION`, `SQL-NO-PGAUDIT`, `SQL-NO-LOG-CONNECTIONS`, `GCS-NO-UBLA`, `GCS-NO-PAP`.
- **How to mitigate:**
  - Configure Cloud SQL with Private IP only (`--no-assign-ip`), `--ssl-mode=TRUSTED_CLIENT_CERTIFICATE_REQUIRED` (or `ENCRYPTED_ONLY` + Cloud SQL Auth Proxy / IAM DB Auth), `deletionProtection`, `pgaudit=on`, and `log_connections=on`.
  - Create per-service non-superuser DB accounts, enforce **PostgreSQL RLS** (`FORCE ROW LEVEL SECURITY`), validate DTOs with `.strict()`, and serialize outputs via allowlists.
  - Enable Redis AUTH + TLS in a private VPC and GCS UBLA + `publicAccessPrevention: enforced`.
  - Reference: [`references/02-gke-cloudsql-storage-hardening.md`](./references/02-gke-cloudsql-storage-hardening.md).

---

### I-13 — Git Hygiene, Terraform IaC, Docker & Supply Chain
- **What is reviewed:**
  - Internal repositories set to `PUBLIC` on GitHub.
  - `.tfstate*`, `.terraform/`, `.env`, private keys (`*.pem`, `*.key`), API Keys, or SA JSON files present or tracked in Git.
  - Dockerfiles running as `root`, copying `.env`, baking secrets into `ARG`/`ENV`, or shipping unnecessary shells.
  - GitHub Actions pinned to mutable tags (`@vX`) or using SA JSON keys instead of WIF.
  - Duplicated security modules or unpinned dependencies.
- **Why it matters:** Public repos and leaked `.tfstate` files hand attackers the complete route map, credentials, and topology before they send a single request (`MITRE T1593.003`, `T1552.001`). Root containers with shells maximize RCE impact.
- **How it is validated:**
  - Static (`scan-secrets` / `scan-iac`): `IAC-TERRAFORM-DIR`, `IAC-TFSTATE-EXPOSED`, `GIT-TRACKED-ENV`, `GIT-TRACKED-KEYFILE`, `SEC-KEY-*`, `DOCKER-ROOT-USER`, `DOCKER-SECRET-IN-LAYER`, `DOCKER-COPY-ENV`, `CICD-MUTABLE-ACTION-TAG`.
  - GitHub visibility: `gh repo list <owner> --json name,visibility`.
- **How to mitigate:**
  - Default repos to `PRIVATE` + GitHub Secret Scanning & Push Protection + [hardened `.gitignore`](./templates/secure-gitignore-gcp).
  - Store Terraform state exclusively on an encrypted, versioned **remote GCS backend** (never local state or secret values in `.tf` vars).
  - Use multi-stage **Distroless `USER nonroot`** Dockerfiles ([`templates/secure-dockerfile.node`](./templates/secure-dockerfile.node)); authenticate GitHub Actions via **Workload Identity Federation (WIF)** and pin actions to full SHA-40 commits.
  - Follow the *Research-First* protocol to reuse audited official SDKs instead of duplicating crypto/security code.
  - Reference: [`references/06-git-cicd-iac-supplychain.md`](./references/06-git-cicd-iac-supplychain.md).

---

### I-14 — Frontend & Reverse Proxy Security (Nginx / CORS / Headers)
- **What is reviewed:**
  - `nginx.conf` missing `absolute_redirect off;` or `port_in_redirect off;` behind an HTTPS Load Balancer.
  - Missing Security Headers (HSTS, CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options`).
  - `CORS` wildcard `*` combined with `credentials: true`.
  - Secrets placed in client env vars (`VITE_*`, `NEXT_PUBLIC_*`) or unsanitized `innerHTML` XSS sinks.
- **Why it matters:** Without `absolute_redirect off;`, Nginx emits `302 http://...` redirects breaking HTTPS with mixed-content errors; wildcard CORS with credentials exposes authenticated sessions to arbitrary origins (`OWASP A05`, `A03`).
- **How it is validated:**
  - Static (`scan-iac` / `scan-appsec`): `NGINX-MISSING-ABSOLUTE-REDIRECT-OFF`, `NGINX-MISSING-SECURITY-HEADERS`, `APPSEC-CORS-WILDCARD-CREDS`.
  - Live (`probe-edge`): Inspects `Location`, HSTS, and `X-Content-Type-Options` headers on HTTP and HTTPS.
- **How to mitigate:**
  - Adopt [`templates/nginx-behind-gcp-lb.conf`](./templates/nginx-behind-gcp-lb.conf) (`absolute_redirect off;`, `port_in_redirect off;`, HSTS, CSP, `nosniff`, `DENY`).
  - Enforce explicit CORS allowlists and `HttpOnly; Secure; SameSite=Lax/Strict` cookies.
  - Reference: [`references/03-auth-rbac-iap-patterns.md`](./references/03-auth-rbac-iap-patterns.md).

---

### I-15 — 100% Rollout Verification (Zero Drift), Observability, Rotation & Posture Reporting
- **What is reviewed:**
  - Whether **100% of affected microservices** are actively serving traffic on the hardened revisions (zero Git-to-Cloud drift).
  - Active **Data Access Audit Logs** and real-time high-fidelity alerts (11 critical signals: `pods.exec`, `pods.create`, `GenerateAccessToken`, `SetIamPolicy`, key creation, anomalous Secret Manager reads, fuzzers/401 spikes, Billing/LLM spikes, off-GCP SA IPs, Keycloak/Kong `/admin` hits, and anomalous `pods.log`).
  - Full secret rotation and zero-persistence verification after any exposure.
  - Delivery of a **Markdown Security Posture & Resolution Strategy Report** after major changes or on demand.
- **Why it matters:** A fix committed to Git provides zero protection while old images remain deployed; without real-time alerts, intrusions go undetected for weeks; without rotation and persistence sweeps, previously captured tokens remain valid.
- **How it is validated:**
  - `gcloud run services list` confirming active revisions and 100% traffic split.
  - `gcp-sec.sh forensics --project <PROJECT_ID>` + [`checklists/incident-containment-rotation.md`](./checklists/incident-containment-rotation.md).
  - `gcp-sec.sh report` + [`references/08-security-posture-reporting.md`](./references/08-security-posture-reporting.md).
- **How to mitigate:**
  - Block security ticket closure until 100% live rollout is verified.
  - Enable WORM Log Sinks, Data Access Audit Logs, Cloud Monitoring/SIEM alerts, and Security Command Center (Event Threat Detection).
  - Execute remediation via the **4-Wave Zero-Downtime Plan** (Wave 0 Containment -> Wave 1 Eradication & Rotation -> Wave 2 Structural Hardening -> Wave 3 Continuous DevSecOps).

---

## 5. Automated Static Rules in `scripts/audit_repo_security.py`

| Subcommand / `--scope` | Rule IDs | Severity | What It Detects | Direct Mitigation |
|---|---|---|---|---|
| `scan-secrets` (`--scope secrets`) | `SEC-KEY-GCP`, `SEC-KEY-GEMINI-AQ`, `SEC-KEY-AWS`, `SEC-KEY-STRIPE`, `SEC-KEY-GITHUB`, `SEC-KEY-LLM-PROVIDER`, `SEC-KEY-SAAS-TOKEN`, `SEC-DB-URI-WITH-CREDS`, `SEC-PRIVATE-KEY`, `SEC-GCP-SA-JSON` | `CRITICAL` | Hardcoded GCP/Gemini/AWS/Stripe/GitHub/OpenAI/Anthropic/Slack/SendGrid keys, DB URIs with embedded passwords, PEM blocks, and SA JSON keys anywhere in the repo (including docs) | Revoke & rotate immediately, scrub Git history (`git filter-repo`), migrate to Secret Manager + ADC/WIF |
| `scan-secrets` (`--scope secrets`) | `IAC-TFSTATE-EXPOSED`, `GIT-TRACKED-ENV`, `GIT-TRACKED-KEYFILE`, `SECRET-REVEAL-ENDPOINT`, `SECRET-PROCESS-ENV-FALLBACK` | `CRITICAL` / `HIGH` | Exposed `.tfstate`, real `.env`, `.pem/.key/.p12` files, plaintext secret reveal params (`?reveal=true`, `?decrypt=true`, `?plaintext=true`, raw `res.json` secret fields), dynamic `process.env[var]` / `os.getenv(var)` host lookups | Apply `secure-gitignore-gcp`, use remote GCS state, make secret APIs write-only, isolate namespaces |
| `scan-appsec` (`--scope appsec`) | `RCE-NODE-VM`, `RCE-UNSAFE-DESERIALIZATION`, `AUTH-BACKDOOR-1CLICK`, `AUTH-HARDCODED-CRED-IN-HTML`, `AUTH-WEAK-HARDCODED-PASS`, `AUTH-BYPASS-FLAG-OR-HEADER`, `AUTH-SSO-CREDENTIAL-FALLBACK`, `AUTH-DEFAULT-ADMIN-EMAIL`, `AUTH-JWT-FALLBACK`, `AUTH-JWT-UNVERIFIED-OR-ALG-NONE`, `AUTH-OPTIONAL-MIDDLEWARE`, `AUTH-UNVERIFIED-IAP-HEADER`, `LLM-SECRET-IN-PROMPT`, `APPSEC-SSRF-UNSAFE-URL`, `APPSEC-SQL-INJECTION`, `APPSEC-CMD-INJECTION`, `APPSEC-XSS-SINK`, `APPSEC-EVAL-FUNCTION`, `TLS-REJECT-UNAUTHORIZED-FALSE`, `APPSEC-CORS-WILDCARD-CREDS`, `CRYPTO-WEAK-PASSWORD-HASH`, `CRYPTO-TIMING-COMPARE` | `CRITICAL` / `HIGH` / `MEDIUM` | Polyglot (**Node.js, Python, Go, Java, Rust, .NET Core**): unsafe sandboxes (`node:vm`, `vm2`), unsafe deserialization (`pickle`, `yaml.load`, Java `ObjectInputStream`/`XMLDecoder`, .NET `BinaryFormatter`/`TypeNameHandling`), login backdoors/HTML passwords/bypass flags/SSO fallbacks, signing/KMS secret fallbacks (`@Value`, `env::var`, `Configuration["Jwt:Key"]`, `os.getenv`), unverified JWT (`jwt.ParseUnverified`, `dangerous_insecure_decode`, `ValidateIssuerSigningKey=false`), optional auth / Spring `.permitAll()` on `/admin`, unsigned IAP headers, LLM prompt secrets, SSRF/metadata URLs, SQLi interpolation (`fmt.Sprintf`, `sqlx::query(&format!)`, `FromSqlRaw($")`, `createNativeQuery` +), OS command injection (`Runtime.exec`, `exec.Command("sh","-c")`, `Command::new("sh")`, `UseShellExecute=true`, `shell=True`), XSS sinks, disabled TLS (`TrustAllStrategy`, `danger_accept_invalid_certs`, `DangerousAcceptAnyServerCertificateValidator`, `InsecureSkipVerify`, `verify=False`), wildcard CORS + creds (`CorsLayer::permissive()`, `AllowAnyOrigin+AllowCredentials`, `@CrossOrigin`), MD5/SHA-1 password hashing, non-constant HMAC compare | See [`references/09-multilang-runtime-security.md`](./references/09-multilang-runtime-security.md) for idiomatic mitigations across Python, Go, Java, Rust, .NET Core, and Node.js |
| `scan-iac` (`--scope iac`) | `IAC-TERRAFORM-DIR`, `GCP-DEFAULT-COMPUTE-SA`, `GCP-GKE-PUBLIC-CIDRS`, `K8S-PRIVILEGED-OR-HOST-NS`, `ADMIN-PLANE-EXPOSED`, `GCP-SECRET-ACCESSOR-PROJECTWIDE`, `GCP-IAM-OVERPRIVILEGED`, `GCP-ALLUSERS-PUBLIC`, `GCP-CLOUDSQL-PUBLIC-OR-NOSSL`, `DOCKER-SECRET-IN-LAYER`, `DOCKER-COPY-ENV`, `DOCKER-ROOT-USER`, `DOCKER-MUTABLE-LATEST-TAG`, `NGINX-MISSING-ABSOLUTE-REDIRECT-OFF`, `NGINX-MISSING-SECURITY-HEADERS`, `CICD-MUTABLE-ACTION-TAG` | `CRITICAL` / `HIGH` / `MEDIUM` | `.terraform/` dirs, default Compute/App Engine SAs, GKE public CIDRs, privileged/root pods or `cluster-admin`/`pods/exec` RBAC, exposed `/admin` or Actuator, project-wide Secret Manager IAM (CLI & Terraform), priv-esc IAM roles (`editor`, `tokenCreator`, `serviceAccountKeyAdmin`, `securityAdmin`, `projectIamAdmin`), `allUsers`/`allAuthenticatedUsers`, public/no-SSL/`0.0.0.0/0` Cloud SQL, root/`:latest`/leaky Dockerfiles, Nginx missing `absolute_redirect off;`/headers, mutable GitHub Actions tags (`@vX`/`@main`/`@latest`) | Dedicated SAs, Private Worker Pool + `gcpPublicCidrsAccessEnabled=false`, Pod Security `restricted`, block `/admin`, per-secret bindings, Distroless `USER nonroot` pinned by digest, `nginx-behind-gcp-lb.conf`, SHA-40 pinned Actions |

---

## 6. Live Read-Only GCP Checks in `scripts/audit_gcp_posture.py`

*(100% read-only static Python execution with an explicit read-only `gcloud` allowlist; modifies zero GCP resources, supports `--anonymize` and `--json`, and exits with code `2` if any `CRITICAL` finding is detected.)*

| Subcommand / `--scope` | Check IDs | Severity | What It Validates Live | Direct Mitigation |
|---|---|---|---|---|
| `audit-iam` (`--scope iam`) | `IAM-PUBLIC-PROJECT-MEMBER`, `IAM-DEFAULT-SA`, `IAM-SECRET-PROJECTWIDE`, `IAM-TOKEN-CREATOR`, `IAM-SA-PRIVESC-ROLE`, `IAM-PROJECTWIDE-ACTAS`, `IAM-GROUP-OWNER`, `IAM-SA-BROAD`, `IAM-STATIC-SA-KEY`, `APIKEY-UNRESTRICTED`, `APIKEY-LLM-STATIC` | `CRITICAL` / `HIGH` / `MEDIUM` | Public `allUsers`/`allAuthenticatedUsers` at project level, dangerous roles on default SAs, project-wide `secretAccessor`/`secretmanager.admin`/`tokenCreator`/`serviceAccountUser`, SA priv-esc roles (`serviceAccountKeyAdmin`/`securityAdmin`/`projectIamAdmin`), group owners, SAs with `editor/owner`, user-managed SA JSON keys, unrestricted or static LLM API keys | Dedicated least-privilege SAs, per-secret IAM bindings, self-only `tokenCreator`, remove priv-esc roles, PAM JIT, WIF, Vertex AI via IAM/ADC |
| `audit-perimeter` (`--scope perimeter`) | `CLOUDRUN-DEFAULT-SA`, `CLOUDRUN-JOB-DEFAULT-SA`, `CLOUDRUN-PLAINTEXT-SECRET-ENV`, `CLOUDRUN-ALL-AUTH-USERS`, `CLOUDRUN-PUBLIC-DIRECT`, `CLOUDRUN-INGRESS-ALL`, `CLOUDRUN-NO-MAX-INSTANCES`, `LB-NO-IAP-NO-WAF`, `NET-FIREWALL-OPEN-PORT`, `APIGW-REVIEW-EXPOSURE` | `CRITICAL` / `HIGH` / `MEDIUM` | Default Compute SA on Cloud Run/Jobs, plaintext secrets in `env`, `allAuthenticatedUsers` or `ingress=all` + `allUsers`, missing `--max-instances`, LB backends without IAP or Cloud Armor, VPC firewall rules exposing SSH/RDP/DB/Admin ports (`22`/`3389`/`5432`/`3306`/`6379`/`27017`/`8001`/`9200`/`all`) to `0.0.0.0/0`, active legacy API Gateways | Dedicated SAs, `secretKeyRef`, `ingress=internal-and-cloud-load-balancing` + IAP/Cloud Armor, bounded `--max-instances`, close `0.0.0.0/0` firewall rules (use IAP TCP Forwarding), decommission legacy gateways |
| `audit-gke` (`--scope gke`) | `GKE-NO-MAN`, `GKE-PUBLIC-CIDRS`, `GKE-NODE-DEFAULT-SA`, `GKE-NO-WI`, `GKE-NO-SHIELDED`, `GKE-NO-BINAUTHZ`, `GKE-NO-NETPOL` | `CRITICAL` / `HIGH` | Master Authorized Networks, `gcpPublicCidrsAccessEnabled`, default SA on node pools, Workload Identity, Shielded Nodes, Binary Authorization, Dataplane V2/NetworkPolicy | Cloud Build Private Worker Pool -> disable public CIDRs, minimal node SA, enable WI + Shielded + BinAuthz + Distroless + VAP naked pods + Dataplane V2 |
| `audit-data` (`--scope data`) | `SQL-PUBLIC-IP`, `SQL-AUTHORIZED-ANY`, `SQL-NO-SSL`, `SQL-NO-PGAUDIT`, `SQL-NO-LOG-CONNECTIONS`, `SQL-NO-BACKUPS`, `SQL-NO-DELETION-PROTECTION`, `GCS-NO-UBLA`, `GCS-NO-PAP` | `CRITICAL` / `HIGH` / `MEDIUM` | Cloud SQL Public IPv4, `0.0.0.0/0` authorized networks, unforced TLS, missing `pgaudit`/`log_connections`/automated backups/`deletionProtection`, GCS buckets missing Uniform Access or Public Access Prevention | `--no-assign-ip`, remove `0.0.0.0/0`, `--ssl-mode=ENCRYPTED_ONLY` (or mTLS), enable `cloudsql.enable_pgaudit=on`, `log_connections=on`, automated backups, `--deletion-protection`, GCS UBLA + `publicAccessPrevention: enforced` |

---

## 7. Security Posture Reporting Protocol

After any major security change—or whenever `gcp-sec.sh report` is requested—the skill requires generating a structured Markdown report (`docs/security/security-posture-YYYY-MM-DD.md`) based on [`templates/security-posture-report-template.md`](./templates/security-posture-report-template.md) containing:

1. **Executive Summary (BLUF)** and **Before -> After Delta Scorecard** (`CRITICAL / HIGH / MEDIUM`).
2. **Live Verified Evidence** (outputs from `gcp-sec.sh scan-repo`, `audit-gcp`, `probe-edge`, and 100% active rollout status).
3. **Prioritized Open Findings (`P0 -> P3`)** mapped to OWASP / MITRE ATT&CK with concrete business impact.
4. **4-Wave Zero-Downtime Resolution Strategy** with operational prerequisites, validation criteria, and safe rollback plans.
5. **TLP:AMBER Hygiene**: Zero raw secrets, tokens, private keys, or real PII/PHI anywhere in the document.
