# Visual Reference Architectures (`docs/architecture/`)

All architecture diagrams in this directory are maintained as **versionable HTML sources** (`*.html`) using official Google Cloud SVG icons (`icons/`) and rendered to high-resolution `2x` Retina PNGs (`*.png`) with automatic DOM layout validation.

## Diagram Index

| Diagram | HTML Source | Rendered PNG | Focus & Subcommands |
|---|---|---|---|
| **Master Overview** | [`00-reference-architecture-overview.html`](./00-reference-architecture-overview.html) | [`00-reference-architecture-overview.png`](./00-reference-architecture-overview.png) | End-to-end Zero-Trust GCP reference architecture (`prod-app-core`, `sec-ops-audit`, isolated `sandbox-ai-labs`) mapped to all 15 Invariants & 14 subcommands |
| **Area 1 — Edge & Perimeter** | [`01-edge-perimeter-iap-waf.html`](./01-edge-perimeter-iap-waf.html) | [`01-edge-perimeter-iap-waf.png`](./01-edge-perimeter-iap-waf.png) | Global HTTPS LB, Cloud Armor WAF, IAP + Envoy forwarding, Cloud Run ingress, Nginx headers, Admin Plane isolation (`probe-edge`, `audit-perimeter`, `scan-appsec`, `scan-iac`) |
| **Area 2 — IAM, Secrets & AI** | [`02-iam-secrets-kms-ai.html`](./02-iam-secrets-kms-ai.html) | [`02-iam-secrets-kms-ai.png`](./02-iam-secrets-kms-ai.png) | Dedicated SAs, per-secret IAM, Write-Only Vault, KMS AAD encryption, Vertex AI ADC, isolated gVisor sandbox + socket SSRF (`audit-iam`, `scan-secrets`, `scan-appsec`) |
| **Area 3 — GKE & Data Tier** | [`03-gke-antilolt-data-layer.html`](./03-gke-antilolt-data-layer.html) | [`03-gke-antilolt-data-layer.png`](./03-gke-antilolt-data-layer.png) | Private GKE Control Plane, 4-Layer Anti-LOTL (BinAuthz + Distroless + VAP + RBAC), Dataplane V2 NetPols, Private Cloud SQL (`pgaudit`/mTLS/RLS), Redis & GCS (`audit-gke`, `audit-data`, `scan-iac`) |
| **Area 4 — CI/CD & Mandiant IR** | [`04-cicd-gates-forensics-ir.html`](./04-cicd-gates-forensics-ir.html) | [`04-cicd-gates-forensics-ir.png`](./04-cicd-gates-forensics-ir.png) | Private Git, WIF OIDC, Polyglot Static Gate, Go/No-Go Gate, 100% Zero-Drift Rollout, WORM Audit Logs, 11 SIEM alerts, 6-Phase IR & Posture Reporting (`scan-repo`, `gate`, `forensics`, `ir`, `report`) |

## Regenerating PNGs After Editing HTML

```bash
RENDER="$HOME/.agents/skills/architecture-diagram/scripts/render.py"
for f in \
  00-reference-architecture-overview \
  01-edge-perimeter-iap-waf \
  02-iam-secrets-kms-ai \
  03-gke-antilolt-data-layer \
  04-cicd-gates-forensics-ir; do
  python3 -B "$RENDER" "docs/architecture/$f.html" "docs/architecture/$f.png" 2
done
```

Icon provenance is tracked in [`icons/manifest-gcp.json`](./icons/manifest-gcp.json).
