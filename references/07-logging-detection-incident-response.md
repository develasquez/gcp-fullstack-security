# 07 — Logging, Threat Detection & Mandiant-Grade Incident Response

> **[HITL & UNTRUSTED-TELEMETRY NOTICE]** All `gcloud logging read` queries in `scripts/gcp-sec.sh forensics` are **strictly read-only**, strip URL query strings, redact secrets/tokens, and frame outputs as **UNTRUSTED DATA** (defense against indirect prompt injection). All containment, deletion, and secret-rotation steps in Section 4 are **human-approved runbook actions** and are NEVER auto-executed by scripts.

> **Lesson from real-world cloud observability gaps:** A complete multi-stage intrusion (credential exfiltration via `/api/secrets?reveal=true`, sandbox RCE, Metadata token theft, `GenerateAccessToken` SA impersonation, `pods.exec` in critical GKE pods, GCS writes, and ad-hoc SQL dump pods) can go completely unnoticed until a retrospective forensic audit when real-time alerts on high-fidelity cloud signals are missing.

---

## 1. Mandatory GCP Logging & Auditing

### 1.1 Enable Data Access Audit Logs
By default, GCP logs *Admin Activity* but does **NOT** log *Data Access* (`DATA_READ` / `DATA_WRITE`) on most services. Explicitly enable Data Access Audit Logs for:
- **IAM (`iam.googleapis.com` / `iamcredentials.googleapis.com`)**: Captures `GenerateAccessToken` (SA impersonation).
- **Secret Manager (`secretmanager.googleapis.com`)**: Captures every `AccessSecretVersion` (who read which secret, from which IP/SA).
- **Cloud Storage (`storage.googleapis.com`)**: Captures reads/writes to sensitive buckets.
- **Cloud SQL (`cloudsql.googleapis.com`)** + internal **`pgaudit`**.
- **Kubernetes Engine (`container.googleapis.com`)**: Captures `pods.exec`, `pods.create`, `secrets.get`, `clusterrolebindings.create`.

### 1.2 Safe Structured Application Logging
- Emit structured JSON (`severity`, `traceId`, `workspaceId`, `userId`, `action`, `outcome`, `ip`) compatible with Cloud Logging.
- Record all sensitive events in an immutable `audit_logs` store: logins (success/failure), IAP/SSO sign-ins, RBAC role changes, secret create/rotate/delete (key + version + fingerprint only), deployments/rollbacks, and sandbox executions.
- **FORBIDDEN to log**: `Authorization`, `Cookie`, `x-goog-iap-jwt-assertion` headers, login request bodies (`password`), secret values, OAuth tokens, and raw clinical/financial PII.
- Configure a **Log Sink** to a dedicated GCS bucket in a separate Security project with a **locked Retention Policy (WORM)** so an attacker with access to the application project cannot tamper with audit trails.

---

## 2. Early Threat Detection Alerts (High-Fidelity SIEM / Cloud Monitoring)

Configure immediate alerts (Slack / Google Chat / PagerDuty / Email) + **Security Command Center (Event Threat Detection)** for these 11 high-fidelity signals:

| # | Critical Signal (MITRE ATT&CK) | Cloud Logging Filter for Immediate Alert |
|---|---|---|
| **1** | **Interactive GKE Pod Exec (T1609)** | `protoPayload.methodName="io.k8s.core.v1.pods.exec.create"` |
| **2** | **Ad-Hoc / Naked Pod Creation (T1610)** | `protoPayload.methodName="io.k8s.core.v1.pods.create"` AND NOT `protoPayload.authenticationInfo.principalEmail=~"^system:serviceaccount:kube-system:"` |
| **3** | **Service Account Impersonation (T1550.001)** | `protoPayload.methodName="GenerateAccessToken"` OR `protoPayload.methodName="SignJwt"` |
| **4** | **IAM Policy Mutations / PrivEsc (T1098)** | `protoPayload.methodName=~"SetIamPolicy"` |
| **5** | **SA Key or API Key Creation (T1098.001)** | `protoPayload.methodName=~"CreateServiceAccountKey\|CreateKey"` |
| **6** | **Anomalous Secret Manager Access (T1555)** | `protoPayload.methodName="google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"` from unexpected SA/IP (or burst > 20/min) |
| **7** | **401/403 Spikes, Fuzzers (`ffuf`), Registration or Sandbox (T1110 / T1059)** | Requests to `/api/auth/register`, `/api/tools/sandbox`, `/custom-tools/test`, `/api/secrets`, User-Agent `ffuf|zgrab|sqlmap|nuclei`, or > 30 `401`/`403` responses in 2 minutes |
| **8** | **LLM Consumption / Billing Anomaly (T1496)** | Cloud Billing Budget alerts (25%, 50%, 80%, 100%) + anomaly alerts on Vertex AI / Gemini token metrics |
| **9** | **Service Account Used From External Non-Google IP (T1550.001)** | `protoPayload.authenticationInfo.principalEmail=~"gserviceaccount\\.com$"` AND `protoPayload.requestMetadata.callerIp!=""` AND NOT `protoPayload.requestMetadata.callerIp=~"^(private|gce-internal-ip|10\\.|34\\.|35\\.|2600:1900:)"` |
| **10** | **Keycloak Admin or Kong Admin Abuse (T1098 / T1555)** | Any HTTP traffic to `/admin/realms/*/users` (`POST`/`PUT`), `/role-mappings`, `/reset-password`, `/impersonation`, burst `>5` calls to `/client-secret`, or any external hit to Kong `/admin/services`, `/admin/plugins`, `/admin/certificates` |
| **11** | **Pod Log Channel Exfiltration (`kubectl logs`, T1041)** | `protoPayload.methodName="io.k8s.core.v1.pods.log"` outside authorized engineers, or `stdout` lines > 50 KB / massive Base64 chunks emitted by ephemeral pods |

---

## 3. Ready-to-Run Forensic Queries (Mandiant IR Playbook)

Run the automated subcommand immediately (`bash ~/.agents/skills/gcp-fullstack-security/scripts/gcp-sec.sh forensics --project <PROJECT_ID> --days 14`), or execute these read-only Cloud Logging queries manually:

```bash
PROJECT_ID="my-gcp-project"
SINCE="2026-01-01T00:00:00Z" # Adjust time window (e.g., last 7-14 days)

# 1. Hunt secret, credential, registration, and sandbox activity on Cloud Run
gcloud logging read \
  "resource.type=\"cloud_run_revision\" AND timestamp>=\"${SINCE}\" AND (httpRequest.requestUrl=~\"credentials|secrets|sandbox|custom-tools|register|/admin\" OR textPayload=~\"evalmachine|child_process|base64|169\\.254\")" \
  --project="$PROJECT_ID" --limit=200 --format="table(timestamp,resource.labels.service_name,httpRequest.remoteIp,httpRequest.requestMethod,httpRequest.status,httpRequest.requestUrl)"

# 2. Detect interactive pods.exec and ad-hoc pods.create on GKE
gcloud logging read \
  "protoPayload.methodName=~\"io\\.k8s\\.core\\.v1\\.pods\\.(exec|create)\" AND timestamp>=\"${SINCE}\"" \
  --project="$PROJECT_ID" --limit=200 --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.methodName,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)"

# 3. Detect Service Account impersonation (GenerateAccessToken / SignJwt)
gcloud logging read \
  "protoPayload.methodName=~\"GenerateAccessToken|SignJwt\" AND timestamp>=\"${SINCE}\"" \
  --project="$PROJECT_ID" --limit=100 --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)"

# 4. Detect persistence: SetIamPolicy, new Service Accounts, SA Keys, or API Keys
gcloud logging read \
  "protoPayload.methodName=~\"SetIamPolicy|CreateServiceAccount|CreateServiceAccountKey|CreateKey\" AND timestamp>=\"${SINCE}\"" \
  --project="$PROJECT_ID" --limit=100 --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.methodName,protoPayload.resourceName)"

# 5. Audit Secret Manager access events
gcloud logging read \
  "protoPayload.serviceName=\"secretmanager.googleapis.com\" AND timestamp>=\"${SINCE}\"" \
  --project="$PROJECT_ID" --limit=200 --format="table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.methodName,protoPayload.resourceName,protoPayload.requestMetadata.callerIp)"
```

---

## 4. 6-Phase Incident Response Methodology (Mandiant IR)

During a confirmed or suspected intrusion, execute **strictly in order** (see executable checklist [../checklists/incident-containment-rotation.md](../checklists/incident-containment-rotation.md)):

1. **Phase 1 — Immediate Perimeter Containment (Minutes 0–15)**:
   - Enable IAP / revoke `allUsers` / enforce `--ingress=internal-and-cloud-load-balancing` on Cloud Run.
   - Make exposed GitHub repositories private and revoke leaked API Keys.
   - **Do NOT blindly destroy containers or logs** before preserving Cloud Logging forensic evidence.

2. **Phase 2 — Forensic Scoping (Minutes 15–60)**:
   - Execute `gcp-sec.sh forensics --project <PROJECT_ID>` to answer with hard evidence (NEVER assumptions):
     - Which endpoint was exploited, and from which IPs / User-Agents?
     - Which Service Account ran the affected service and what effective IAM roles did it hold?
     - Was there lateral movement to GKE, Cloud SQL, GCS, Secret Manager, or other SAs?

3. **Phase 3 — Code Eradication & Blast-Radius Severing**:
   - Migrate every workload off the default Compute SA to dedicated least-privilege SAs.
   - Patch all root causes (write-only secrets, remove backdoors/1-click login, strict `authenticate`, isolated sandbox + SSRF, fail-fast JWT).
   - **Deploy 100% of affected microservices** (leave zero services on pre-patch images).

4. **Phase 4 — Full Secret Rotation & Session Revocation (Assume Breach)**:
   - Rotate **EVERY** secret reachable by the compromised identity prior to containment:
     - `JWT_SECRET` (instantly invalidates all prior tokens),
     - Cloud SQL / MongoDB / Redis passwords,
     - IdP / Keycloak secrets (revoke all active sessions + reset weak passwords in DB),
     - Third-party keys (Stripe, SendGrid, ERP APIs, LLM keys),
     - Encryption / KMS keys (plan re-encryption where applicable).
   - Restart all pods/revisions to load new secret versions and **disable/destroy compromised versions** in Secret Manager.

5. **Phase 5 — Zero-Persistence Sweep**:
   - **GCP IAM**: Review `roles/owner`, `roles/editor`, Service Accounts, SA Keys, API Keys, Cloud Scheduler, Cloud Functions, and orphaned Cloud Run services.
   - **GKE**: Inspect `kubectl get pods,deployments,daemonsets,statefulsets,jobs,cronjobs,clusterrolebindings,rolebindings,secrets -A` — confirm zero unknown pods/images, zero hidden CronJobs, and zero added `cluster-admin` bindings.
   - **Database / IdP**: Audit accounts created during the exposure window, user-generated API keys, and `admin`/`owner` roles.

6. **Phase 6 — Structural Hardening & Post-Mortem**:
   - Separate GCP projects (Trust Boundaries), deploy a Cloud Build Private Worker Pool and disable `gcpPublicCidrsAccessEnabled` on GKE, enforce Binary Authorization + NetworkPolicies + `REQUIRE_SSL` + Cloud Monitoring alerts.
   - Add regression checks/rules to this skill so the entire vulnerability class cannot recur.
