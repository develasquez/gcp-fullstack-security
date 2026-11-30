# 02 — GKE, Cloud SQL, Redis & Cloud Storage Hardening

> **[HITL EXECUTION NOTICE]** All mutating `gcloud`, `kubectl`, and SQL commands shown in this reference are **documentation-only remediation examples** and are NEVER executed automatically by any script in `scripts/`. Present exact commands and obtain explicit human approval before modifying live clusters, databases, or buckets.

> **Lesson from real-world GKE intrusions:** Using a stolen default Compute SA token from Cloud Run (GCP public egress IP), an attacker can reach a GKE public Control Plane if `gcpPublicCidrsAccessEnabled` is `true` (even when `masterAuthorizedNetworks` is enabled). From there, they can execute `kubectl exec` (`pods.exec`) inside critical pods (IdP, payments, crypto, core backend, Redis) and deploy ad-hoc ephemeral pods to dump PostgreSQL databases.

---

## 1. Google Kubernetes Engine (GKE) Hardening

### 1.1 Private Control Plane & The `gcpPublicCidrsAccessEnabled` Trap

**Why `gcpPublicCidrsAccessEnabled: true` is dangerous:**
Even when `masterAuthorizedNetworksConfig.enabled: true` restricts access to your office IPs, enabling `gcpPublicCidrsAccessEnabled: true` opens the Kubernetes API Server to the **entire GCP public egress CIDR space**—including Cloud Run services, Cloud Functions, and VMs inside your project (or even other GCP projects).

**Zero-downtime hardening sequence (without breaking CI/CD):**
1. **FIRST**, create a **Cloud Build Private Worker Pool** attached to your VPC via Private Service Access with private connectivity to the GKE Control Plane.
2. Migrate all `cloudbuild.yaml` triggers to specify `options.pool.name` targeting the Private Worker Pool.
3. Restrict human administrative access exclusively to fixed corporate IPs or a **private Bastion via IAP TCP Forwarding** (`gcloud compute start-iap-tunnel`).
4. **THEN**, disable `gcpPublicCidrsAccessEnabled` (and ideally the public control-plane endpoint altogether on private clusters):

```bash
gcloud container clusters update "$CLUSTER_NAME" \
  --region="$REGION" --project="$PROJECT_ID" \
  --enable-master-authorized-networks \
  --no-enable-master-global-access \
  --no-enable-gcp-public-cidrs-access
```

### 1.2 Binary Authorization + Defense Against Living-off-the-Land (LOTL) with First-Party Images
> **Critical forensic lesson (Living-off-the-Land / LOTL):** A skilled attacker is not stopped merely by blocking public images (`postgres:16-alpine` / `redis-stack-server`). They can launch ad-hoc pods reusing **your own private image** (`<region>-docker.pkg.dev/<project>/<repo>/<app-core>`), override `command: ["sh", "-c", "echo <base64> | base64 -d | node"]`, import `/usr/src/app/node_modules/pg` bundled inside the image, dump databases using `zlib + Base64`, and **exfiltrate data via `stdout` (`kubectl logs`)**, completely bypassing any Egress NetworkPolicy. Furthermore, any ad-hoc pod can mount Kubernetes Secrets via `env.valueFrom.secretKeyRef` without holding `secrets.get`!

Therefore **Binary Authorization alone is NOT sufficient**. Combine 4 layered controls:
1. **Binary Authorization** (`--binauthz-evaluation-mode=PROJECT_SINGLETON_POLICY_ENFORCE`) restricted exclusively to your private Artifact Registry with CI/CD-signed attestations (forbid `:latest`, require `@sha256:...`).
2. **Shell-less Distroless Images** ([../templates/secure-dockerfile.node](../templates/secure-dockerfile.node)): Removing `/bin/sh`, `bash`, `base64`, and `curl` from production images breaks the `sh -c "echo <b64> | base64 -d | node"` LOTL pattern.
3. **Kubernetes `ValidatingAdmissionPolicy` Blocking Naked Pods** ([../templates/k8s-block-naked-pods-vap.yaml](../templates/k8s-block-naked-pods-vap.yaml)): Reject at admission any `Pod` without `ownerReferences` (blocks ad-hoc pods outside CI/CD-managed `Deployment`/`Job` controllers), and block `privileged`, `runAsUser: 0`, `hostNetwork`, and `allowPrivilegeEscalation`.
4. **Treat `pods/create` as equivalent to `secrets/get`**: Any identity with `pods/create` in a namespace can read every K8s Secret in that namespace by mounting it via `secretKeyRef` or volumes. Restrict `pods/create` exclusively to `ReplicaSet`/`Job` controllers (never human users or app SAs), and avoid storing master secrets in plain K8s Secrets (use the **Secret Manager CSI Driver** with 1:1 Workload Identity per KSA).

### 1.3 Dataplane V2 + Kubernetes NetworkPolicies (Default-Deny)
Enable **GKE Dataplane V2** (`--enable-dataplane-v2`, native eBPF) and apply a **Default-Deny Ingress and Egress** policy in **every namespace** (see [../templates/gke-default-deny-netpol.yaml](../templates/gke-default-deny-netpol.yaml)):

- **Ingress**: Only the API Gateway (Kong/Envoy/Ingress Controller) can reach backend microservices; only authorized microservices can reach Redis and PostgreSQL.
- **Egress**: Allow only:
  - Internal DNS (`kube-dns`, UDP/TCP 53).
  - Explicit internal dependencies (Cloud SQL private IP:5432, Redis:6379, IdP).
  - Restricted Internet egress (only for services that genuinely call external APIs such as Stripe/SendGrid, ideally routed through a monitored egress proxy or Cloud NAT). **Blocking arbitrary egress prevents reverse shells and direct dump exfiltration (`curl`/`nc`/`base64`).**

### 1.4 1:1 Workload Identity + Shielded Nodes + Pod Security Standards
1. **Workload Identity Federation for GKE** (mandatory):
   - Disables access to the node Compute Metadata Server (replaced by the GKE Metadata Server).
   - **1 KSA (Kubernetes ServiceAccount) -> 1 exclusive GSA (Google ServiceAccount)** per Deployment (`payments-svc`, `crypto-svc`, `core-api`, `mailer-svc`). Never share a single `gke-shared-sa` across all workloads.
   - For pods that do not need GCP or Kubernetes API access: set `automountServiceAccountToken: false`.
2. **Shielded GKE Nodes**: `--enable-shielded-nodes`, Secure Boot, and Integrity Monitoring enabled; minimal Node Pool SA (logging, monitoring, `artifactregistry.reader` only).
3. **Pod Security Standards (`restricted`)** enforced at the namespace level:
   ```yaml
   apiVersion: v1
   kind: Namespace
   metadata:
     name: core-prod
     labels:
       pod-security.kubernetes.io/enforce: restricted
       pod-security.kubernetes.io/audit: restricted
       pod-security.kubernetes.io/warn: restricted
   ```
   And on every container:
   ```yaml
   securityContext:
     runAsNonRoot: true
     runAsUser: 10001
     allowPrivilegeEscalation: false
     readOnlyRootFilesystem: true
     capabilities:
       drop: ["ALL"]
     seccompProfile:
       type: RuntimeDefault
   ```

### 1.5 Kubernetes RBAC: Forbid Ad-Hoc `pods/exec` and `pods/create` in Production
- **No application or runtime Service Account** should hold Kubernetes permissions (`container.*`).
- Even CI/CD deployers (`ci-deployer`) must be scoped strictly to updating `deployments`, `configmaps`, `services`, and `hpas` inside their target namespaces—**NEVER `pods/exec`, `pods/attach`, `pods/portforward`, or namespace-wide `secrets` read** unless strictly justified.
- Disable permanent `cluster-admin` bindings; use PAM + audit logging for every administrative action.

---

## 2. Cloud SQL Hardening (PostgreSQL / MySQL)

| Control | Anti-Pattern | Mandatory Standard |
|---|---|---|
| Network | Public IP (`ipv4Enabled: true`) or `0.0.0.0/0` in authorized networks | **Private IP only** (`--no-assign-ip`, Private Services Access in a custom VPC). |
| Transit TLS | `requireSsl: false` / `ALLOW_UNENCRYPTED_AND_ENCRYPTED` (allowing attackers to connect with `ssl: { rejectUnauthorized: false }` without a client cert) | **`--ssl-mode=TRUSTED_CLIENT_CERTIFICATE_REQUIRED`** (mTLS) or **`ENCRYPTED_ONLY`** + **Cloud SQL Auth Proxy** / Language Connectors with **IAM DB Auth** (blocks password-only connections even from inside the VPC). |
| Identity & DB Isolation | Shared superuser or multiple databases (`app_core`, `idp`, ops/automation tools) sharing credentials on the same instance | **One DB user per microservice and per database** without `SUPERUSER`, `CREATEROLE`, `BYPASSRLS`, or `pg_execute_server_program`; isolate ops tools from core/sensitive instances. |
| Multi-Tenancy | Filtering `workspace_id` only in application code (prone to BOLA/IDOR) | **PostgreSQL Row-Level Security (RLS)** enabled and forced (`FORCE ROW LEVEL SECURITY`) on multi-tenant tables + `SET LOCAL app.current_tenant_id = ...` per transaction. |
| Forensic Auditing | Missing `log_connections` and `pgaudit` (a bulk dump from ephemeral pods can exfiltrate tens of thousands of rows leaving **zero trace** in `postgres.log` other than `autovacuum`) | Enable **`cloudsql.enable_pgaudit=on`**, **`pgaudit.log=ddl,role,read`** (or scoped by sensitive role/table), **`log_connections=on`**, and **`log_disconnections=on`**. |
| Resilience | No PITR or deletion protection | Automated daily backups + **Point-in-Time Recovery (PITR)** + Deletion Protection (`--deletion-protection`) in production + CMEK where regulated. |

### Example: Hardening a Cloud SQL PostgreSQL Instance
```bash
gcloud sql instances patch "$SQL_INSTANCE" --project="$PROJECT_ID" \
  --no-assign-ip \
  --ssl-mode=ENCRYPTED_ONLY \
  --deletion-protection \
  --database-flags="^:^cloudsql.iam_authentication=on:cloudsql.enable_pgaudit=on:pgaudit.log=ddl,role:log_connections=on:log_disconnections=on"
```

### Example: Multi-Tenant PostgreSQL Row-Level Security (RLS)
```sql
ALTER TABLE environment_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE environment_bindings FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_policy ON environment_bindings
  USING (workspace_id = current_setting('app.workspace_id', true)::uuid)
  WITH CHECK (workspace_id = current_setting('app.workspace_id', true)::uuid);
```

---

## 3. Memorystore for Redis / Firestore / MongoDB

### Memorystore for Redis
- Always deploy inside a private VPC (Private Service Access).
- Enable **AUTH** (`--enable-auth`) and **In-Transit Encryption (TLS)** (`--transit-encryption-mode=SERVER_AUTHENTICATION`).
- Store the AUTH string in Secret Manager with per-secret IAM bindings granted only to consuming microservices.
- **Never store plaintext secrets or unhashed session tokens in Redis**; prefix keys by `tenant:{workspaceId}:...` and set explicit TTLs.

### Firestore / Cloud Datastore
- When direct client access is used (Firebase SDK), author and audit strict rules in `firestore.rules` (delegating to a specialist rules auditor where available).
- In backend-only mode (Server SDK), grant `roles/datastore.user` **only** to services that persist data there and always enforce `workspace_id` filters on every query.

---

## 4. Cloud Storage (GCS) & Artifact Registry

### Cloud Storage (GCS)
```bash
# Create a hardened bucket (Uniform Bucket-Level Access + Public Access Prevention + Versioning)
gcloud storage buckets create "gs://${BUCKET_NAME}" \
  --project="$PROJECT_ID" \
  --location="$REGION" \
  --uniform-bucket-level-access \
  --public-access-prevention

gcloud storage buckets update "gs://${BUCKET_NAME}" --versioning

# Bind IAM strictly at the bucket level (NEVER project-wide roles/storage.admin!)
gcloud storage buckets add-iam-policy-binding "gs://${BUCKET_NAME}" \
  --member="serviceAccount:sa-docs@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/storage.objectUser"
```

**Rules for user file uploads in GCS:**
- Use **V4 Signed URLs** enforcing exact `content-type`, bounded `x-goog-content-length-range`, and short expiration (<= 5 minutes).
- **Never serve user-uploaded files from the same origin/domain as the main web app** (prevents Stored XSS and cookie theft). Use a dedicated sandbox domain or force `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`.
- Validate true file types via **magic bytes** (never trust client extensions or `Content-Type`) and scan uploads for malware in clinical/enterprise apps.

### Artifact Registry
- Maintain private repositories per project/environment.
- Enable automatic **Artifact Analysis (Container Scanning)** on push.
- Grant `roles/artifactregistry.writer` exclusively to the CI build SA; runtime workloads (GKE/Cloud Run) receive `roles/artifactregistry.reader` only.
- Enforce cleanup policies and immutable tags (`--immutable-tags`) in production to prevent silent image tag overwrites.
