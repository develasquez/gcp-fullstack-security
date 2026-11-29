# Pre-Deploy Security Gate (Go / No-Go Checklist)

Run before **any** deployment to Staging or Production on GCP, or before pushing a new service/repository. **Any single unmet critical (`[P0]`) item = NO-GO.**

---

## 1. Git, Repository & Supply Chain
- [ ] **[P0]** All private product, infrastructure, and IaC repositories are set to `PRIVATE` visibility on GitHub.
- [ ] **[P0]** `gcp-sec.sh scan-repo <path> --fail-on-critical` passed with **0 CRITICAL findings**.
- [ ] **[P0]** Zero `.env`, `.terraform/`, `*.tfstate*`, `*.pem`, `*.key`, Service Account JSON files, or API Keys in the working tree or Git history.
- [ ] **[P0]** Terraform uses an encrypted remote GCS backend (never local state).
- [ ] **[P1]** Dockerfiles use multi-stage builds, minimal/distroless base images, and `USER nonroot` (UID != 0), with zero secrets in `ARG`/`ENV`/`COPY`.
- [ ] **[P1]** Dependencies are lockfile-pinned (`package-lock.json` / `uv.lock`) with zero fixable CRITICAL CVEs.
- [ ] **[P1]** Shared security code (auth, rbac, secrets) is synchronized with **0 drift** across all repositories/services.

## 2. Authentication, RBAC, IAP & Frontend
- [ ] **[P0]** Zero "1-Click Quick Login" buttons, zero `password123` defaults in frontend/seeds, and zero silent credential fallbacks on SSO buttons.
- [ ] **[P0]** Public self-registration (`POST /api/auth/register`) is disabled by default in production (`ALLOW_PUBLIC_REGISTRATION=false`).
- [ ] **[P0]** `JWT_SECRET` and encryption keys enforce **fail-fast** validation (`exit 1` if missing, known default, or `< 32` chars) in both Envoy/Gateway and backend services.
- [ ] **[P0]** Zero `optionalAuthenticate` on sensitive routes (credentials, secrets, sandbox, agents, RAG, admin, versions).
- [ ] **[P0]** All business routes enforce `authenticate` + `enforceTenantWorkspace` + `requireRole/Capability` server-side (never UI-only hiding).
- [ ] **[P0]** When using IAP behind Cloud Run + Envoy: Envoy overwrites the forwarded header with `OVERWRITE_IF_EXISTS_OR_ADD` + `keep_empty_value: true`, and backend verifies the ES256 signature (Google JWKs), `iss`, `exp`, and exact `IAP_AUDIENCE`.
- [ ] **[P1]** `nginx.conf` sets `absolute_redirect off;`, `port_in_redirect off;`, and Security Headers (HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`).
- [ ] **[P1]** CORS enforces a strict origin allowlist (never `*` paired with `credentials: true`).

## 3. Secrets, Cryptography & Multi-Tenancy
- [ ] **[P0]** All secret/credential endpoints are **strictly write-only** (never return `apiKey`, `serviceAccountJson`, `secretAccessKey`, or support `?reveal=true`).
- [ ] **[P0]** Zero fallback to `process.env[name]` when resolving tenant/user secrets.
- [ ] **[P0]** Internal secrets are encrypted with AES-256-GCM + multi-tenant AAD (`workspace:env:key`) using KMS/Secret Manager keys.
- [ ] **[P0]** Vertex AI / Gemini is consumed via **IAM / ADC (`roles/aiplatform.user`)** with zero static API Keys (absent an explicitly approved, restricted exception).
- [ ] **[P0]** Pre-Flight Validation Gate blocks deployments with missing env bindings (`422`) or `${secret:*}` inside LLM prompts.
- [ ] **[P1]** Automatic runtime secret redaction is active across logs, `execution_traces`, `execution_spans`, and errors (plaintext, URL-encoded, and Base64).

## 4. AppSec, Sandboxing, SSRF & AI/LLM
- [ ] **[P0]** No endpoint executes untrusted user code in `vm.runInNewContext` / `eval` / `new Function` inside the host process holding secrets.
- [ ] **[P0]** Every user- or agent-controlled HTTP client (webhooks, API caller, MCP, scrapers) enforces SSRF protection (blocks `169.254.0.0/16`, `metadata.google.internal`, `127.0.0.0/8`, `::1`, `::ffff:169.254.169.254`, RFC1918, DNS rebinding, and `maxRedirects: 0`).
- [ ] **[P0]** All inputs are validated with `.strict()` schemas (anti Mass Assignment / SQLi / NoSQLi / Command Injection) and outputs serialized via allowlists.
- [ ] **[P1]** LLM endpoints (`/api/agents/run`, `/ws/*`, `/api/widget/*`) enforce auth/signed tokens, rate limiting, token caps, and Cloud Billing Budgets.

## 5. GCP IAM, Networking, Cloud Run, GKE & Data
- [ ] **[P0]** `gcp-sec.sh audit-gcp --project <PROJECT_ID>` passed with zero CRITICAL findings.
- [ ] **[P0]** Workload runs in the correct trust-tier GCP project (labs/sandboxes isolated from Core/Production).
- [ ] **[P0]** **Zero** Cloud Run services, Cloud Run Jobs, or GKE Node Pools running as `<num>-compute@developer.gserviceaccount.com` or `@appspot.gserviceaccount.com`.
- [ ] **[P0]** Dedicated least-privilege Service Accounts (zero `roles/editor`, zero `roles/iam.serviceAccountTokenCreator`, zero `roles/storage.admin`, zero project-wide `secretAccessor`).
- [ ] **[P0]** Cloud Run Edge enforces `ingress=internal-and-cloud-load-balancing` + IAP (or Cloud Armor WAF for public SaaS) with zero `allUsers` when IAP is enabled.
- [ ] **[P0]** Internal Cloud Run services enforce `ingress=internal` with `roles/run.invoker` granted exclusively to the Gateway/caller SA.
- [ ] **[P0]** Admin Control Planes (**Keycloak `/admin/*`**, **Kong `/admin/*`**, n8n, Swagger) are blocked from the public Internet (`403`) and reachable only via internal VPC / IAP.
- [ ] **[P0]** If using GKE: 1:1 Workload Identity, Shielded Nodes, Dataplane V2 + Default-Deny NetworkPolicies, Binary Authorization + **shell-less distroless images** + **`ValidatingAdmissionPolicy` blocking naked pods**, `gcpPublicCidrsAccessEnabled: false` (via Cloud Build Private Worker Pool), and no ad-hoc `pods/exec` or `pods/create`.
- [ ] **[P0]** If using Cloud SQL: Private IP (`ipv4Enabled: false`), `REQUIRE_SSL=true` (`TRUSTED_CLIENT_CERTIFICATE_REQUIRED` or `ENCRYPTED_ONLY`), least-privilege DB users separated per database/microservice, `pgaudit` + `log_connections=on`, and backups/PITR + `deletionProtection` enabled.
- [ ] **[P0]** Zero plaintext secret literals in Cloud Run `env` (only Secret Manager `secretKeyRef`) and bounded `--max-instances` set.
- [ ] **[P1]** GCS buckets enforce Uniform Bucket-Level Access and `publicAccessPrevention: enforced`.

## 6. Live Rollout Verification
- [ ] **[P0]** **100% of affected microservices** are deployed on the new revisions serving 100% of traffic (zero stale images).
- [ ] **[P0]** Live perimeter probe (`gcp-sec.sh probe-edge`) passed:
  - Direct `*.run.app` -> `404` / `403`.
  - All domains (HTTP and HTTPS, `*.nip.io`, and custom domains) -> `302` IAP (or active WAF).
  - Protected API routes without a valid JWT -> `401` / `403`.
- [ ] **[P1]** Data Access Audit Logs, critical alerts (`pods.exec`, `GenerateAccessToken`, `SetIamPolicy`, key creation), and Billing Budgets are active.
- [ ] **[P1]** **Markdown Security Posture & Resolution Strategy Report** generated (`docs/security/security-posture-YYYY-MM-DD.md`) with Before->After Delta, live evidence, and zero-downtime wave plan containing zero secrets/PII.
