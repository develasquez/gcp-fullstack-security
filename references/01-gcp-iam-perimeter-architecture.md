# 01 — GCP IAM, Trust Boundaries & Perimeter Architecture

> **[HITL EXECUTION NOTICE]** All mutating `gcloud` commands shown in this reference (`update`, `create`, `add-iam-policy-binding`, `remove-iam-policy-binding`) are **documentation-only remediation examples** and are NEVER executed automatically by any script in `scripts/`. Present exact commands, blast radius, and rollback plans and obtain explicit human approval before modifying live GCP resources.

> **Lesson from real-world GCP intrusions:** A single vulnerability in an auxiliary or experimental application (such as an AI agent orchestrator or a demo app) can escalate into a full compromise of business-critical workloads (GKE, IdP, PostgreSQL, Redis, payments) due to three structural flaws: (1) sharing the same GCP project and `default` VPC, (2) running Cloud Run services under `<PROJECT_NUMBER>-compute@developer.gserviceaccount.com` with `roles/editor`, `roles/iam.serviceAccountTokenCreator`, project-wide `roles/secretmanager.secretAccessor`, and `roles/storage.admin`, and (3) exposing Cloud Run publicly with `ingress=all` and `allUsers` without IAP or Cloud Armor.

---

## 1. GCP Project Trust Boundaries

The **GCP Project** is the true security boundary for IAM, quotas, billing, Metadata Server, and networking. Never mix trust tiers inside the same project:

```text
GCP Organization
├── Folder: Production
│   ├── prod-<app>-core         (GKE / Core Cloud Run, Cloud SQL, IdP, Payments, PII)
│   └── prod-<app>-data         (BigQuery, Analytics, Pipelines)
├── Folder: Non-Production
│   ├── stg-<app>-core
│   └── dev-<app>-core
└── Folder: Labs & AI Sandboxes (ZERO peering / ZERO shared IAM with Core)
    ├── sandbox-ai-agents       (agent orchestrators, dynamic code execution, demos)
    └── lab-llm-experiments     (vLLM, AI Studio applets, PoCs)
```

### Cross-project isolation rules
1. **No VPC Peering or Shared VPC** between `Labs/Sandbox` projects and `Core` projects.
2. If an agent or service in `sandbox-ai-agents` must consume data from `core`, it MUST do so **exclusively through an external API Gateway** authenticated with least-privilege OAuth2 `client_credentials` (explicit scopes) and strict rate limiting.
3. **Orphaned / temporary demo services**: Every demo workload (`vllm-*`, AI Studio applets, test apps) MUST carry a `ttl=YYYY-MM-DD` label, run in a `sandbox-*` project with a minimal SA, stay behind IAP (never `allUsers` without explicit approval), and be destroyed as soon as the demo ends.

---

## 2. Zero-Trust IAM & Complete Elimination of Default Service Accounts

### 2.1 Prohibition of Default Service Accounts
Never allow any workload to run as:
- `<PROJECT_NUMBER>-compute@developer.gserviceaccount.com`
- `<PROJECT_ID>@appspot.gserviceaccount.com`

**Why (MITRE T1552.005 + T1078.004):** By default, GCP grants `roles/editor` to the Compute Engine default SA. A single SSRF to the Metadata Server (`169.254.169.254`) or RCE yields an OAuth2 token with read/write control over GKE, Cloud Run, Cloud SQL, and GCS—and if `iam.serviceAccountTokenCreator` is also attached, it enables impersonating any other Service Account in the project via `GenerateAccessToken`.

### 2.2 Mandatory Pattern: 1 Dedicated Service Account per Microservice

| Workload | Dedicated Service Account | Allowed Roles (Least Privilege) | FORBIDDEN Roles |
|---|---|---|---|
| Static Frontend (Nginx SPA) | `sa-fe-static@<proj>.iam.gserviceaccount.com` | `roles/logging.logWriter` only | Any DB, Secret Manager, GKE, or GCS access |
| API Gateway (Envoy) | `sa-gateway@<proj>.iam.gserviceaccount.com` | `roles/run.invoker` (on target microservices only), `roles/logging.logWriter`, `roles/monitoring.metricWriter`, `secretAccessor` **only** on its `jwt-secret` | `roles/editor`, project-wide `secretAccessor` |
| Auth / IAM Service | `sa-auth-iam@<proj>.iam.gserviceaccount.com` | `roles/cloudsql.client` (or `datastore.user`), `roles/logging.logWriter`, `secretAccessor` **only** on `jwt-secret` and `db-auth-pass` | `iam.serviceAccountTokenCreator`, `container.*`, `storage.admin` |
| Agent Runtime / AI Service | `sa-agent-runtime@<proj>.iam.gserviceaccount.com` | `roles/aiplatform.user`, `roles/logging.logWriter`, `secretAccessor` **only** on its specific secrets | `roles/editor`, `container.*`, `iam.serviceAccountTokenCreator`, secrets of other products |
| GKE Node Pool SA | `sa-gke-nodes@<proj>.iam.gserviceaccount.com` | `roles/logging.logWriter`, `roles/monitoring.metricWriter`, `roles/artifactregistry.reader`, `roles/stackdriver.resourceMetadata.writer` | `roles/editor`, `secretAccessor`, `storage.admin` |
| Sandbox / Untrusted Code Runner | `sa-sandbox-zero@<proj>.iam.gserviceaccount.com` | **NONE** (0 IAM roles in the project) | ALL |

### 2.3 Secret Manager: Per-Secret Binding (NEVER Project-Wide)

```bash
# FORBIDDEN (exposes ALL secrets in the project to a single compromised service):
# gcloud projects add-iam-policy-binding $PROJECT_ID \
#   --member="serviceAccount:sa-app@$PROJECT_ID.iam.gserviceaccount.com" \
#   --role="roles/secretmanager.secretAccessor"

# MANDATORY (bound exclusively on the individual secret resource):
gcloud secrets add-iam-policy-binding app_jwt-secret \
  --project="$PROJECT_ID" \
  --member="serviceAccount:sa-auth-iam@$PROJECT_ID.iam.gserviceaccount.com" \
  --role="roles/secretmanager.secretAccessor"
```

### 2.4 Human IAM Governance & Organization Policies

**Recommended Organization / Folder Policies:**
- `constraints/iam.disableServiceAccountKeyCreation` = `true` (eliminates stealable static JSON keys).
- `constraints/iam.automaticIamGrantsForDefaultServiceAccounts` = `true` (prevents automatic `roles/editor` grants on default SAs).
- `constraints/storage.uniformBucketLevelAccess` = `true` and `constraints/storage.publicAccessPrevention` = `true`.
- `constraints/compute.requireShieldedVm` = `true`.
- `constraints/sql.restrictPublicIp` = `true`.
- `constraints/iam.allowedPolicyMemberDomains` = restricted to your Organization Workspace ID (prevents accidental `allUsers` on unauthorized resources).

**Human Accounts:**
- **Zero permanent `roles/owner` on engineering groups** (e.g., `group:tech-team@...`). Keep at most 2 break-glass accounts protected with hardware MFA.
- Use **Privileged Access Manager (PAM)** for Just-In-Time (JIT) temporary elevation (1–4 hours with justification and approval) when engineers need admin or production debug access.
- Audit external/legacy principals holding `roles/editor` or `roles/owner` monthly and revoke immediately when a project concludes.

---

## 3. Zero-Trust Perimeter for Cloud Run (Load Balancer + Cloud Armor + IAP)

### 3.1 Hardened Reference Topology

```text
Internet
  │
  ▼
Global External Application Load Balancer (HTTPS + TLS 1.2+ + Managed Cert)
  ├── Cloud Armor Security Policy (OWASP ModSecurity CRS + Rate Limit + Bot/Geo)
  ├── Identity-Aware Proxy (IAP) [Mandatory for internal apps, admin, dev, staging, demos]
  │
  ▼ (Serverless NEG — sole invoker: service-<NUM>@gcp-sa-iap.iam.gserviceaccount.com)
Cloud Run Edge: Frontend / Envoy Gateway
  • --ingress=internal-and-cloud-load-balancing  (Blocks direct *.run.app access with HTTP 404)
  • --no-allow-unauthenticated                   (ZERO allUsers)
  • --service-account=sa-gateway@...
  │
  ▼ (Direct VPC Egress + OIDC ID Token S2S)
Cloud Run Internal Microservices (auth, designer, runtime, management, rag)
  • --ingress=internal                           (Unreachable from Internet and LB)
  • --no-allow-unauthenticated                   (roles/run.invoker ONLY for sa-gateway)
  • --service-account=sa-<microservice>@...
```

### 3.2 Exact Commands to Lock Down Cloud Run Behind IAP (Zero `allUsers`)

```bash
PROJECT_ID="my-gcp-project"
PROJECT_NUM=$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')
IAP_SA="service-${PROJECT_NUM}@gcp-sa-iap.iam.gserviceaccount.com"

# 1. Restrict ingress on Edge services (Frontend and Gateway)
gcloud run services update my-fe \
  --region=us-central1 --project="$PROJECT_ID" \
  --ingress=internal-and-cloud-load-balancing \
  --service-account="sa-fe-static@${PROJECT_ID}.iam.gserviceaccount.com"

# 2. Remove allUsers and allow ONLY the IAP Service Agent to invoke Cloud Run
gcloud run services remove-iam-policy-binding my-fe \
  --region=us-central1 --project="$PROJECT_ID" \
  --member="allUsers" --role="roles/run.invoker" 2>/dev/null || true

gcloud run services add-iam-policy-binding my-fe \
  --region=us-central1 --project="$PROJECT_ID" \
  --member="serviceAccount:${IAP_SA}" --role="roles/run.invoker"

# 3. Enable IAP on the Load Balancer Backend Service
gcloud compute backend-services update my-fe-backend \
  --global --project="$PROJECT_ID" \
  --iap=enabled

# 4. Authorize specific users/groups in IAP
gcloud iap web add-iam-policy-binding \
  --resource-type=backend-services \
  --service=my-fe-backend \
  --project="$PROJECT_ID" \
  --member="group:app-users@example.com" \
  --role="roles/iap.httpsResourceAccessor"

# 5. Internal microservices: ALWAYS ingress=internal and invoker granted ONLY to Gateway SA
gcloud run services update my-backend-svc \
  --region=us-central1 --project="$PROJECT_ID" \
  --ingress=internal \
  --service-account="sa-backend-svc@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud run services add-iam-policy-binding my-backend-svc \
  --region=us-central1 --project="$PROJECT_ID" \
  --member="serviceAccount:sa-gateway@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/run.invoker"
```

### 3.3 Mandatory Live Verification (Zero-Trust Smoke Test)
Run `bash ~/.agents/skills/gcp-fullstack-security/scripts/gcp-sec.sh probe-edge --url https://<public-domain> --run-url https://<service>-<hash>.a.run.app` and verify:
1. `https://<service>-<hash>.a.run.app/` -> **MUST return `404`** (blocked by ingress) or **`403`** (IAM).
2. `https://<public-domain>/` (when IAP is active) -> **MUST return `302`** to `accounts.google.com` with header `x-goog-iap-generated-response: true`.
3. Test **both HTTP and HTTPS** and **every alias domain** attached to the Load Balancer (e.g., temporary `*.nip.io` domains and secondary custom domains—attackers routinely enter through unaudited secondary aliases).

---

## 4. Cloud Armor WAF (For Public / SaaS Applications)

When an application **must** be publicly accessible (not behind IAP), **Cloud Armor is mandatory** on the Load Balancer Backend Service:

```bash
POLICY="app-waf-policy"
gcloud compute security-policies create "$POLICY" --project="$PROJECT_ID"

# Preconfigured OWASP ModSecurity CRS rules (SQLi, XSS, LFI, RCE, Scanner Detection)
gcloud compute security-policies rules create 1000 --security-policy="$POLICY" \
  --expression="evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 1})" --action=deny-403
gcloud compute security-policies rules create 1010 --security-policy="$POLICY" \
  --expression="evaluatePreconfiguredWaf('xss-v33-stable', {'sensitivity': 1})" --action=deny-403
gcloud compute security-policies rules create 1020 --security-policy="$POLICY" \
  --expression="evaluatePreconfiguredWaf('rce-v33-stable', {'sensitivity': 1})" --action=deny-403
gcloud compute security-policies rules create 1030 --security-policy="$POLICY" \
  --expression="evaluatePreconfiguredWaf('lfi-v33-stable', {'sensitivity': 1})" --action=deny-403
gcloud compute security-policies rules create 1040 --security-policy="$POLICY" \
  --expression="evaluatePreconfiguredWaf('scannerdetection-v33-stable', {'sensitivity': 1})" --action=deny-403

# Strict Rate Limiting on /api/auth/* (anti brute-force / credential stuffing)
gcloud compute security-policies rules create 2000 --security-policy="$POLICY" \
  --expression="request.path.startsWith('/api/auth/')" \
  --action=throttle --rate-limit-threshold-count=20 --rate-limit-threshold-interval-sec=60 \
  --conform-action=allow --exceed-action=deny-429 --enforce-on-key=IP

# Global per-IP Rate Limiting
gcloud compute security-policies rules create 2100 --security-policy="$POLICY" \
  --src-ip-ranges="*" --action=throttle \
  --rate-limit-threshold-count=300 --rate-limit-threshold-interval-sec=60 \
  --conform-action=allow --exceed-action=deny-429 --enforce-on-key=IP

# Attach to the backend service
gcloud compute backend-services update my-gw-backend --global --security-policy="$POLICY"
```

### 4.1 Mandatory Rules for Admin Control Planes (Keycloak / Kong / n8n / OpenAPI)
> **Common cloud intrusion pattern:** When admin planes are reachable from the public Internet (`iam.example.com/admin/*` or `api.example.com/admin/*`), attackers bulk-download `client-secret` values from Keycloak Admin, create backdoor admin accounts, abuse `impersonation`, enumerate the entire Kong Admin API (`/admin/services`, `/admin/routes`, `/admin/plugins`, `/admin/certificates`, `/admin/consumers` returning HTTP 200), fuzz paths with `Fuzz Faster U Fool (ffuf)`, and probe legacy API Gateways (`*.uc.gateway.dev`).

1. **Never expose Keycloak or Kong `/admin/*` on the public Internet**:
   - **Keycloak**: The public Ingress / Cloud Armor policy MUST block `/admin*` (`403`), exposing publicly only `/realms/<app>/protocol/openid-connect/*` and `/resources/*`. Access Keycloak administration strictly via internal VPC, dedicated IAP, or `kubectl port-forward` with PAM. Disable `password` grant on the `master` realm from public networks and disable `impersonation` unless strictly required.
   - **Kong API Gateway**: Never mount the **Admin API (`:8001` / `/admin`)** on the same public Ingress/domain as the data plane (`api.*`). Bind it exclusively to `127.0.0.1` or a private management network.
2. **Cloud Armor anti-fuzzer, anti-dotfile, and `/admin` deny rules**:
```bash
# Block Keycloak/Kong Admin APIs from the public Internet (Note: Cloud Armor CEL regex forbids capture groups!)
gcloud compute security-policies rules create 900 --security-policy="$POLICY" \
  --expression="request.path.lower().startsWith('/admin') || request.path.lower().startsWith('/auth/admin')" \
  --action=deny-403

# Block known fuzzers and sensitive file probes (.env, .git, .aws, gcloud)
gcloud compute security-policies rules create 910 --security-policy="$POLICY" \
  --expression="request.headers['user-agent'].lower().matches('ffuf|fuzz faster|zgrab|sqlmap|nuclei|nikto|masscan|gobuster|dirbuster')" \
  --action=deny-403

gcloud compute security-policies rules create 915 --security-policy="$POLICY" \
  --expression="request.path.lower().matches('^/[.]env|^/[.]git|^/[.]aws|^/[.]svn|^/[.]config/gcloud|^/xmlrpc[.]php|^/wp-admin|^/wp-login|^/credentials[.]json|^/secrets[.]json')" \
  --action=deny-403
```
3. **Inventory and decommission legacy backdoors**: Audit and remove legacy **GCP API Gateways (`*.uc.gateway.dev`)**, orphaned Cloud Run services (survey apps, legacy utilities, AI Studio demos), and secondary alias domains lacking IAP/WAF.

---

## 5. VPC, Egress Control, Off-GCP Stolen Bearer Tokens & Billing Guardrails

1. **Defense against off-GCP use of stolen Metadata Server OAuth Tokens**:
   - An OAuth2 token stolen from the Cloud Run/GCE Metadata Server is a **bearer token valid from any external Internet IP** for ~1 hour (an attacker operating from an external host such as `203.0.113.x` can use a stolen default Compute SA token to impersonate CI deployers, infrastructure managers, or GKE workload SAs).
   - Mitigations: (a) **zero `roles/iam.serviceAccountTokenCreator`** and **zero unnecessary project-wide `iam.serviceAccounts.actAs`**, (b) **VPC Service Controls (VPC-SC)** in *Dry-Run -> Enforced* mode to reject IAM/Secret Manager/GCS/BigQuery calls originating outside the perimeter, and (c) an immediate SIEM alert whenever a **Service Account calls GCP APIs from a non-Google external IP**.
2. **Direct VPC Egress with `--vpc-egress=all-traffic`** on Cloud Run when controlled outbound traffic is required via **Cloud NAT** (provides a fixed egress IP, VPC Flow Logs visibility, and egress firewall rules that block reverse shells to arbitrary IPs).
3. **Forbid the `default` VPC in production**: Create a custom-mode VPC with regional private subnets, Private Google Access enabled, and no permissive `default-allow-ssh`/`default-allow-rdp`/`default-allow-internal` rules open to `0.0.0.0/0`.
4. **Cloud Billing Budgets & Quotas**: Configure budgets with alerts at 25%, 50%, 80%, and 100%, plus explicit Vertex AI / Gemini quotas to cap **LLMjacking** or **Denial-of-Wallet** damage.
5. **Cloud Run `--max-instances` and zero plaintext secrets in `env`**: Every Cloud Run service must enforce a bounded `--max-instances` cap and mount all sensitive variables via `--set-secrets` (`secretKeyRef`), **never** as plaintext `--set-env-vars` (readable by anyone with `run.services.get`).
