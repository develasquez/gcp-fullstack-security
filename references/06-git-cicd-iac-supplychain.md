# 06 — Git Hygiene, Terraform IaC, Docker, CI/CD & Supply Chain Security

> **Lesson from real-world Git/IaC incidents:** (1) Public GitHub repositories hand attackers trivial reconnaissance of `/api/*` routes, default secrets, and test credentials; (2) committing `.terraform/providers/` binaries and `terraform.tfstate*` files (which store plaintext secrets and sensitive outputs) exposes the full cloud architecture; (3) duplicating security packages instead of reusing audited SDKs creates patch drift; and (4) leaving Cloud Run services running pre-patch images after committing fixes to Git keeps the vulnerability live until 100% rollout completes.

---

## 1. Git Repository Hygiene & Leak Prevention

### Mandatory Rules
1. **`PRIVATE` visibility by default**: Create every product, microservice, infrastructure, IaC, SDD, or workspace repository with `gh repo create --private`. Only intentionally public repositories (workshops/OSS libraries) may be `PUBLIC`, and only after auditing for **0 secrets, 0 internal domains, 0 client data, and 0 test credentials**.
2. **Hardened `.gitignore` from Commit #1**: Use [../templates/secure-gitignore-gcp](../templates/secure-gitignore-gcp) covering `.env*` (except `.env.example`), `.terraform/`, `*.tfstate*`, `*.tfvars`, `*.pem`, `*.key`, `*.p12`, `*service-account*.json`, `*credentials*.json`, `*.sqlite`, `*.dump`.
3. **Automated pre-push & CI scanning**:
   - Run `bash ~/.agents/skills/gcp-fullstack-security/scripts/gcp-sec.sh scan-repo . --fail-on-critical` before every push.
   - Enable **GitHub Secret Scanning + Push Protection** and **Gitleaks** in CI.
4. **If a secret or `.tfstate` ever reaches Git (even if deleted in a later commit)**:
   - Treat the secret as **immediately compromised** and **ROTATE IT** (deleting the file in a subsequent commit does NOT erase Git history).
   - Rewrite history with `git filter-repo` (or BFG) prior to pushing; if already pushed to a public repo, rotation is 100% mandatory and non-negotiable.
5. **Branch Protection on `main`**: Require Pull Requests, at least 1 reviewer, passing security gates (lint + tests + scanner), and block `--force` pushes.

---

## 2. Secure Terraform & Infrastructure as Code (IaC)

### Golden Rule of Terraform State
**NEVER store `terraform.tfstate` locally or in Git.** State files contain Cloud SQL passwords, Secret Manager values (if managed via Terraform), keys, and exact resource topology in plaintext.

### Mandatory Remote GCS Backend
```hcl
terraform {
  backend "gcs" {
    bucket = "tfstate-<org>-<env>-<project-id>" # Dedicated bucket with Versioning + Uniform Access + Public Access Prevention
    prefix = "infra/core"
  }
}
```
- **Avoid passing production secret values through Terraform variables whenever possible**: Create the `google_secret_manager_secret` *container* resource via Terraform, and manage *secret versions* out-of-band (CLI / secure rotation pipeline) so plaintext values never land in `.tfstate`.
- Mark every sensitive variable with `sensitive = true`.
- Run **Checkov** or **Trivy config / tfsec** (plus `gcp-sec.sh scan-iac`) in CI to catch `allUsers`, `ipv4_enabled = true`, `require_ssl = false`, `compute@developer.gserviceaccount.com`, or `roles/editor` before `terraform apply`.

---

## 3. Hardened Docker & Containers

Use [../templates/secure-dockerfile.node](../templates/secure-dockerfile.node) and verify these 7 rules in **every** `Dockerfile`:
1. **Multi-stage builds**: Keep compilers, `git`, `tsc`, and `devDependencies` out of the final runtime image.
2. **Minimal / Distroless base pinned by digest**: Prefer `gcr.io/distroless/nodejs22-debian12:nonroot` or `node:22-alpine` pinned via `@sha256:...`.
3. **Mandatory Non-Root User**: `USER nonroot` or `USER 10001:10001`. Never run application containers as `root`.
4. **Zero secrets in Docker layers**: Never pass tokens or passwords through `ARG`, `ENV`, or `COPY .env`. For private registry auth during build, use BuildKit `--mount=type=secret,id=npmrc,target=/root/.npmrc`.
5. **Strict `.dockerignore`**: Exclude `.git`, `.env*`, `node_modules`, `*.pem`, `*.key`, `*.tfstate*`, `tests/`, `docs/`.
6. **No post-exploitation tooling in runtime images**: Distroless removes `sh`, `bash`, `curl`, `wget`, and `nc`, drastically limiting post-exploitation impact if an RCE occurs.
7. **Vulnerability scanning**: Enable Artifact Registry Container Scanning and fail CI on fixable `CRITICAL` CVEs (Trivy).

---

## 4. Secure CI/CD (Cloud Build & GitHub Actions)

### Prohibition of Static Service Account JSON Keys
**NEVER** download a Service Account JSON key for GitHub Actions or GitLab CI.
Use **Workload Identity Federation (WIF)** to authenticate GitHub Actions against GCP with short-lived OIDC tokens scoped to exact repo and ref (`attribute.repository == 'owner/repo'` and `attribute.ref == 'refs/heads/main'`).

### Separation of Duties in CI/CD Identities
| Identity | Allowed Permissions | Forbidden |
|---|---|---|
| **Build SA** (Cloud Build / CI) | Read source, build & push images to Artifact Registry (`artifactregistry.writer`), `logging.logWriter` | Production deploy, reading prod secrets, `container.admin` |
| **Deploy SA** (CD) | Update Cloud Run / GKE Deployments + `iam.serviceAccountUser` **only** on specific Runtime SAs (never project-wide!) | `roles/owner`, `roles/editor`, `pods/exec`, reading prod secret values |
| **Runtime SA** (Microservice) | Exact runtime dependencies only | `artifactregistry.writer`, `run.admin`, `container.*` |

### Cloud Build Private Worker Pools
To deploy to **private GKE** or run migrations against **private Cloud SQL** (no public IP), configure a **Cloud Build Private Worker Pool** inside your VPC:
- Allows disabling `gcpPublicCidrsAccessEnabled` on GKE without breaking pipelines.
- Keeps all migration and deployment traffic strictly within the private network.

---

## 5. Supply Chain, Senior Architect Research-First Protocol & Zero Deployment Drift

### 5.1 Senior Architect Research-First Protocol
Before authoring any security, authentication, crypto, or cloud SDK module:
1. **Audit existing dependencies and official packages** in the workspace and ecosystem (e.g., audited secret/identity/KMS packages, `jose`, `zod`, `helmet`, `ipaddr.js`).
2. **Verify real signatures and exported APIs** by reading package types/source rather than guessing.
3. **Never duplicate cryptographic or secret-driver code**: Duplication leads to missed security patches and subtle divergence.

### 5.2 Canonical Synchronization Across Polyrepos / Monorepos
When a shared security package exists (`shared/auth`, `shared/rbac`, `shared/secrets`):
- Maintain a **single canonical source of truth** (versioned package in Artifact Registry npm/PyPI or verified via an automated drift check).
- Never patch a security bug in a single microservice while leaving stale copies in sibling services.

### 5.3 Full Rollout Invariant (Zero Deployment Drift)
**A security patch in Git is NOT a mitigation until it is deployed and serving 100% of traffic across EVERY affected service.**
- After any security commit, list **every** service consuming the changed code and explicitly verify:
  - Active revision serving 100% of traffic,
  - Deployment timestamp strictly newer than the patch commit,
  - Live configuration of env vars, Secret Manager refs, Service Account, and ingress on every service.
- Commit lockfiles (`package-lock.json` / `pnpm-lock.yaml` / `uv.lock`), install with `npm ci`, enable Dependabot / Renovate, and fail builds on `npm audit --audit-level=high`.
