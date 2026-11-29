# Incident Containment, Forensic & Rotation Checklist (Mandiant IR)

Execute immediately upon any suspicion of a leaked API Key, accidental public repository, unauthorized access, RCE, or anomalous GCP/GKE activity.

---

## Phase 1 — Immediate Containment (0–15 min)
- [ ] **Preserve evidence**: Keep Cloud Logging / Audit Logs intact before restarting or deleting any resources.
- [ ] **Close the Cloud Run perimeter**: Set edge services to `--ingress=internal-and-cloud-load-balancing`, enable IAP on **all** Load Balancer backend services, remove `allUsers` invoker, and leave only `service-<PROJECT_NUM>@gcp-sa-iap.iam.gserviceaccount.com`.
- [ ] **Probe ALL alias domains** (HTTP + HTTPS, `*.nip.io`, custom domains, and `*.run.app` URLs) with `gcp-sec.sh probe-edge`.
- [ ] **Privatize exposed GitHub repositories** (`gh repo edit <owner>/<repo> --visibility private --accept-visibility-change-consequences`).
- [ ] **Revoke compromised or temporary API Keys** (`gcloud services api-keys delete ...`) without creating new static keys.

## Phase 2 — Cloud Logging Forensics (15–60 min)
- [ ] Run `gcp-sec.sh forensics --project <PROJECT_ID> --days 14` (or execute the 5 queries in [../references/07-logging-detection-incident-response.md](../references/07-logging-detection-incident-response.md) across the last 14–30 days).
- [ ] Determine exact exposure window (`T_start` -> `T_contained`), attacker IPs/User-Agents, and endpoints reached with HTTP 200.
- [ ] Map **which Service Account** ran the exposed service and **every effective IAM permission** it held (Secret Manager, GKE, Cloud SQL, GCS, `GenerateAccessToken` impersonation).
- [ ] Confirm with log evidence (never assumptions) whether any of the following occurred:
  - [ ] API Key / secret vault exfiltration
  - [ ] Sandbox RCE / escape
  - [ ] Service Account impersonation (`GenerateAccessToken` / `SignJwt`)
  - [ ] GKE Control Plane access (`pods.exec` / `pods.create`)
  - [ ] GCS reads/writes or Cloud SQL / Redis dumps

## Phase 3 — Eradication & Blast-Radius Severing
- [ ] Migrate **every** affected service off `<num>-compute@developer.gserviceaccount.com` onto dedicated least-privilege Service Accounts.
- [ ] Revoke `roles/editor`, `roles/iam.serviceAccountTokenCreator`, `roles/storage.admin`, and project-wide `roles/secretmanager.secretAccessor` from the default Compute SA.
- [ ] Patch all root causes in code (write-only secrets, remove backdoors/1-click login, disable public registration, fail-fast JWT, remove `optionalAuthenticate`, isolate sandbox + SSRF).
- [ ] **Deploy 100% of affected microservices** (verify via `gcloud run services list` that ZERO services still run pre-patch images).

## Phase 4 — Coordinated Secret Rotation (Assume Full Blast-Radius Compromise)
- [ ] Rotate `JWT_SECRET` (instantly invalidates all prior sessions/tokens).
- [ ] Rotate database credentials (Cloud SQL / PostgreSQL / MongoDB) and Redis AUTH.
- [ ] Rotate IdP / Keycloak secrets (client secrets + admin password) and revoke all active sessions.
- [ ] Rotate reachable third-party keys (Stripe, SendGrid/SMTP, Gemini/OpenAI/Anthropic, ERPs, webhooks).
- [ ] Evaluate rotating and re-encrypting encryption keys (`KMS_MASTER_KEY`, `crypto-secret-key`) if the attacker reached the service or Secret Manager.
- [ ] Restart all pods/revisions to load the new secret versions and **disable/destroy compromised versions** in Secret Manager.
- [ ] Audit `users` and `api_keys` tables in the database: delete accounts created during exposure and rotate any legacy weak passwords (`password123`).

## Phase 5 — Persistence Sweep (Zero Persistence Verification)
- [ ] **GCP IAM**: Review recent `SetIamPolicy` events, new Service Accounts, new SA Keys, and new API Keys.
- [ ] **GKE**: Inspect `kubectl get pods,deployments,daemonsets,statefulsets,jobs,cronjobs,clusterrolebindings,rolebindings -A` — confirm zero unknown workloads, zero unauthorized external images, and zero added `cluster-admin` bindings.
- [ ] **Database / IdP (Keycloak/Auth)**: Audit users created during exposure (`POST /admin/realms/*/users`), role-mappings, password resets, and `impersonation`; delete any backdoor accounts, revoke all sessions, and clear weak passwords (`password123`).
- [ ] **Admin Control Planes**: Verify **Keycloak `/admin/*`** and **Kong `/admin/*`** return `403` from the public Internet and confirm zero malicious plugins/routes/consumers were added in Kong.
- [ ] **Cloud Run / Functions / API Gateways / Scheduler / Compute**: Confirm zero attacker-created services, functions, jobs, or VMs; decommission orphaned demos and legacy API Gateways (`*.uc.gateway.dev`).
- [ ] **Billing**: Inspect Vertex AI / Gemini / Compute / Egress usage for anomalous spikes during the incident window.

## Phase 6 — Post-Incident Structural Hardening
- [ ] Separate GCP projects (Production Core vs Labs/AI Sandboxes).
- [ ] Provision a Cloud Build Private Worker Pool and disable `gcpPublicCidrsAccessEnabled` on GKE.
- [ ] Enable Binary Authorization, Dataplane V2 Default-Deny NetworkPolicies, Cloud SQL `REQUIRE_SSL` + `pgaudit`, and real-time Cloud Monitoring / SCC alerts.
- [ ] Run `gcp-sec.sh gate --path <repo> --project <PROJECT_ID>` confirming 0 CRITICAL findings.
