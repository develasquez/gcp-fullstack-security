# 08 — Security Posture & Resolution Strategy Reporting Protocol

This protocol defines **when**, **how**, and to **what standard** the agent MUST generate a **Markdown (`.md`) Security Posture & Resolution Strategy Report** under `gcp-fullstack-security`.

---

## 1. Mandatory Report Triggers

The agent **MUST generate and deliver** the `.md` report in either of these two scenarios:

1. **After Major Changes (Automatic — Without Waiting to Be Asked)**:
   - Creation or deployment of a new microservice, public API, frontend, or AI/LLM agent on GCP.
   - Changes to authentication, RBAC, Google IAP, Identity Platform, Keycloak, Kong/Envoy, or secret/KMS management.
   - Changes to project IAM, Service Accounts, Cloud Armor WAF, VPC/Ingress, GKE (Admission Policies, NetworkPolicies, Control Plane), or Cloud SQL.
   - Broad security patch rollouts, incident containment, or forensic audits.
2. **On User Demand**:
   - Whenever the user invokes the `report` subcommand or requests a security posture report, gap assessment, remediation roadmap, or code/GCP audit.

---

## 2. Location, Naming & Delta History

- **Recommended path inside repository/workspace**: `docs/security/security-posture-YYYY-MM-DD.md` (respect existing project conventions such as `security-reports/` when present; if no workspace is active, save to the project or artifact directory and link via `file://`).
- **Historical traceability**: If a prior report (`security-posture-*.md`) exists, the agent **MUST read the latest previous report** first to calculate an accurate **Posture Delta (Before -> After)** highlighting resolved findings, open items, and any regressions.
- **Zero-Leak Reporting Rule (TLP:AMBER)**:
  - **NEVER** include raw secret values, API Keys, passwords, JWT/OAuth tokens, PEM private keys, or real user/patient PII/PHI inside the report.
  - Record only resource names, non-sensitive IDs/UUIDs, aggregate counts, truncated fingerprints, and redacted snippets (`[REDACTED]`).
  - Run `gcp-sec.sh report` (which defaults to `--no-snippets` for static scans) and pass `--anonymize` whenever the report may be shared in external tickets, chats, or stakeholder reviews.
  - After generating the `.md` report, self-scan the generated report with `gcp-sec.sh scan-secrets <report.md> --fail-on-critical` to verify **0 credential patterns** exist in the final file.

---

## 3. Evidence Collection Procedure (Write Facts, Not Opinions)

Before drafting the report, run the applicable evidence collectors (`gcp-sec.sh report` or individual subcommands) and base every metric on live output:

1. **Static Code & IaC Audit** (when repositories are in scope):
   ```bash
   bash ~/.agents/skills/gcp-fullstack-security/scripts/gcp-sec.sh scan-repo <REPO_PATHS> --json
   ```
2. **Live Read-Only GCP Posture Audit** (when a GCP project is in scope):
   ```bash
   bash ~/.agents/skills/gcp-fullstack-security/scripts/gcp-sec.sh audit-gcp --project <PROJECT_ID>
   ```
3. **Live Edge Perimeter & Admission Verification**:
   - `bash ~/.agents/skills/gcp-fullstack-security/scripts/gcp-sec.sh probe-edge --url https://<domain> --run-url https://<svc>.a.run.app`
   - Confirm 100% traffic serving on latest Cloud Run revisions (`gcloud run services list`) and GKE pods/Admission Policies (`kubectl get validatingadmissionpolicy,pods -A`).
4. **Cross-check against all 15 Invariants in `SKILL.md`**: Grade each domain as `PASS`, `PARTIAL`, `FAIL`, or `N/A`.

---

## 4. Resolution Strategy Principles (Zero-Downtime & Dependency-Ordered)

A posture report must never be a passive list of issues: **at least 40% of the document must be an actionable Resolution Strategy**, structured into **4 Waves** respecting operational dependencies so remediation never causes outages:

| Wave | Horizon | Objective | Safe Anti-Downtime Ordering Examples |
|---|---|---|---|
| **Wave 0 — Immediate Containment** | `0–24h` | Stop external access, persistence, and active abuse. | Enable IAP / Cloud Armor, remove backdoor accounts, revoke leaked keys, block `/admin` at the edge. |
| **Wave 1 — Eradication & Coordinated Rotation** | `Days 1–3` | Eliminate root causes, shrink blast radius, rotate exposed credentials. | **First** grant minimal node/runtime roles to the SA, **then** revoke `roles/editor`; **first** scope `tokenCreator` to self-only, **then** remove project-wide binding; deploy **100%** of microservices; rotate secrets in maintenance windows and destroy old versions. |
| **Wave 2 — Structural Hardening** | `Weeks 1–2` | Remove underlying architectural weaknesses. | **First** provision a Cloud Build Private Worker Pool in the VPC, **then** disable `gcpPublicCidrsAccessEnabled` on GKE; separate GCP projects (Core vs Labs/AI); migrate node pools to a dedicated SA; enforce Binary Authorization + Dataplane V2 NetworkPolicies. |
| **Wave 3 — Continuous DevSecOps Maturity** | `Month 1+` | Prevent regressions via permanent automation. | Enforce `gcp-sec.sh gate` + Gitleaks + Trivy in CI/CD, WIF in GitHub Actions (0 JSON keys), Cloud Monitoring / SCC alerts to Chat/Slack, Canary Secrets, and quarterly IAM Recommender reviews. |

Every remediation item in the report MUST specify:
- **What changes** (exact resource + command/PR),
- **Anti-downtime prerequisite** (what to verify before applying so apps/CI never break),
- **Live verification criterion** (exact command/probe proving closure),
- **Safe rollback plan** (how to revert without reopening the vulnerability).

---

## 5. Mandatory Template

Always structure reports using [../templates/security-posture-report-template.md](../templates/security-posture-report-template.md), adapting only conditional sections (e.g., mark GKE or Cloud SQL as `N/A` in the scorecard if unused by the architecture).
