# 03 — Authentication, RBAC, Google IAP, Gateway & Frontend Security

> **Lesson from real-world Auth/Gateway incidents:** Initial attacker access can require **zero exploitation effort** when 5 flaws chain together: (1) "1-Click Quick Login" buttons with `password123` and hidden credential fallbacks inside the SSO button handler; (2) `POST /api/auth/register` left open to the public in production; (3) development fallbacks for `JWT_SECRET` in Envoy and Node (`default_development_secret_key_32_bytes!`); (4) `optionalAuthenticate` mounted on critical routes (`/api/models/providers/credentials`, `/api/secrets`, `/api/tools/sandbox/test`); and (5) when enabling IAP, Cloud Run's Google Front End (GFE) strips `x-goog-iap-jwt-assertion` on the internal hop between Envoy and the IAM service, while Nginx redirects to `http://` if `absolute_redirect off;` is missing.

---

## 1. Strict Prohibition of Login Backdoors & Hardcoded Demo Accounts

### Forbidden Anti-Patterns (Hard Reject)
- "1-Click Quick Login", "Demo Admin Login", or "Test Role Quick Login" buttons in HTML/JS/React/Angular/Vue.
- Hardcoded passwords (`password123`, `admin123`, `test1234`) in frontend code, production seeds, or SSO button fallbacks.
- Hardcoded admin emails in input placeholders or defaults (`admin@local.test`, `founder@company.com`).
- Silent credential fallbacks inside SSO handlers (`if (!iapSession) return performLogin('admin@...', 'password123')`).

### Mandatory Standard
- The SSO button executes real authentication only (cryptographically verified IAP session or real OIDC/OAuth2 flow via Google Identity Platform / Keycloak / Auth0). On failure, surface a clear error—**never fall back to local credential login**.
- Local development seeds may ONLY run when `NODE_ENV === 'development' && !process.env.K_SERVICE && ALLOW_DEV_SEEDS === 'true'`, generating ephemeral random passwords to stdout that never exist in Staging or Production.
- **Database hygiene**: Whenever quick-login UI is removed, immediately audit the `users` and `api_keys` tables/collections in the database to deactivate or rotate every account carrying legacy weak passwords.

---

## 2. Closed Self-Registration in Production & Password Hygiene

```typescript
// CORRECT — Fail-closed in production / Cloud Run
const isProdRuntime =
  process.env.NODE_ENV === 'production' || Boolean(process.env.K_SERVICE);

if (isProdRuntime && process.env.ALLOW_PUBLIC_REGISTRATION !== 'true') {
  return res.status(403).json({
    error: 'PUBLIC_REGISTRATION_DISABLED',
    message: 'Self-registration is disabled. Sign in with SSO or request an invitation.'
  });
}
```

### Password & Session Standard (OWASP ASVS v4)
- **Hashing**: `argon2id` (recommended: memory >= 64 MiB, iterations >= 3, parallelism 1) or `bcrypt` (cost >= 12). Never MD5, SHA-1, or unsalted SHA-256.
- **Anti-Brute-Force**: Rate-limit `/api/auth/login` per IP and per account (e.g., 5 failures / 15 min) + progressive delay + Cloud Armor throttling.
- **Anti-Enumeration**: Return a generic message (`Invalid credentials`) regardless of whether the email exists, using constant-time verification.
- **Tokens**:
  - Short-lived JWT Access Token (**15 minutes**).
  - Opaque Refresh Token (256 random bits), stored hashed (SHA-256) in DB/Redis, with **Refresh Token Rotation** and reuse detection (if an already-rotated refresh token is replayed, revoke the entire session family).

---

## 3. JWT Fail-Fast & Algorithm Pinning

### Fatal Anti-Pattern (Offline JWT Forgery)
```typescript
// FORBIDDEN — Allows forging tokens with role='owner' offline
const JWT_SECRET = process.env.JWT_SECRET || 'my_dev_secret_key_32_bytes!';
```
```bash
# FORBIDDEN inside container entrypoint scripts
JWT_SECRET="${JWT_SECRET:-default_dev_secret}"
```

### Mandatory Pattern (Fail-Fast in Runtime & Gateway)
```typescript
// CORRECT — Node.js / TypeScript
const FORBIDDEN_DEFAULTS = new Set([
  'default_development_secret_key_32_bytes!',
  'changeme',
  'secret',
  'development',
]);

export function getJwtSecret(): string {
  const secret = process.env.JWT_SECRET?.trim() || '';
  const isProd = process.env.NODE_ENV === 'production' || Boolean(process.env.K_SERVICE);

  if (isProd) {
    if (!secret || secret.length < 32 || FORBIDDEN_DEFAULTS.has(secret)) {
      throw new Error('FATAL: JWT_SECRET missing, default, or < 32 chars in production.');
    }
  }
  return secret;
}
```
```bash
# CORRECT — Envoy / Container Shell Entrypoint
if [ -n "${K_SERVICE:-}" ] || [ "${NODE_ENV:-}" = "production" ]; then
  if [ -z "${JWT_SECRET:-}" ] || [ "${#JWT_SECRET}" -lt 32 ] || \
     [ "${JWT_SECRET}" = "default_development_secret_key_32_bytes!" ]; then
    echo "FATAL: Invalid or missing JWT_SECRET in production runtime" >&2
    exit 1
  fi
fi
```

### Secure JWT Verification
- Always pin explicit algorithms (`algorithms: ['HS256']`, `['RS256']`, or `['ES256']`) in `jwt.verify()` (blocks `alg: none` and RS256->HS256 algorithm confusion).
- Always validate `iss`, `aud`, `exp`, and `nbf`.
- Never accept bearer tokens via REST query strings (`?token=...`), which leak into Load Balancer logs, Envoy logs, browser history, and `Referer` headers. For WebSockets, use a short-lived single-use ticket (TTL 30s) minted via authenticated POST or an `HttpOnly` cookie.

---

## 4. Canonical Google IAP Pattern Behind Cloud Run + Envoy

### The Real Cloud Run Gotcha
When the Global External Application Load Balancer authenticates a user via **Google Cloud IAP**, it injects the signed `x-goog-iap-jwt-assertion` header toward the first Cloud Run service (Envoy Gateway).
**HOWEVER**, when Envoy performs an internal HTTPS hop to another Cloud Run service (`auth-iam-service`), Cloud Run's **Google Front End (GFE) automatically strips `x-goog-iap-jwt-assertion`** because the internal service does not have IAP attached directly!

### End-to-End Secure Solution (Anti-Spoofing + Anti-Confused-Deputy)

1. **In Envoy Gateway ([../templates/envoy-iap-forwarding.yaml](../templates/envoy-iap-forwarding.yaml))**:
   Copy `%REQ(x-goog-iap-jwt-assertion)%` to an internal header `x-app-iap-jwt-assertion` using `OVERWRITE_IF_EXISTS_OR_ADD` + `keep_empty_value: true`.
   - **Why `OVERWRITE_IF_EXISTS_OR_ADD` + `keep_empty_value: true` is CRITICAL**: If an external attacker attempts to forge `x-app-iap-jwt-assertion`, Envoy **always overwrites it** with the real `x-goog-iap-jwt-assertion` value (or empty string if traffic did not pass through IAP).

2. **In Backend IAM (`auth.service.ts` / `auth.middleware.ts`)**:
   - Read the JWT from `x-goog-iap-jwt-assertion` or the Envoy-forwarded header (`x-app-iap-jwt-assertion`).
   - **NEVER trust `x-goog-authenticated-user-email` without cryptographically verifying the JWT signature!**
   - Cryptographically verify the IAP JWT:
     1. Fetch official Google IAP JWKs from `https://www.gstatic.com/iap/verify/public_key-jwk` (in-memory cache 1h + on-demand refresh on unknown `kid` for zero-downtime key rotation).
     2. Pin algorithm strictly to **`ES256`**.
     3. Validate `iss === 'https://cloud.google.com/iap'`.
     4. Validate `exp` and `iat` (with small clock skew <= 60s).
     5. **MANDATORY in production: validate `aud` against an allowlisted `IAP_AUDIENCE`** in the exact format `/projects/<PROJECT_NUMBER>/global/backendServices/<BACKEND_SERVICE_ID>` matching your exact backend services (blocks **Confused Deputy** attacks where a valid IAP JWT from a different GCP project is replayed here!).

```typescript
// Conceptual example of strict IAP_AUDIENCE validation
const allowedAudiences = (process.env.IAP_AUDIENCE || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

if (isProd && allowedAudiences.length === 0) {
  throw new Error('FATAL: IAP_AUDIENCE must be configured in production');
}
// Verify JWT with jose / jsonwebtoken:
// { algorithms: ['ES256'], issuer: 'https://cloud.google.com/iap', audience: allowedAudiences }
```

---

## 5. Deny-by-Default RBAC & Multi-Tenant Enforcement

### Ban on `optionalAuthenticate` on Business Routes
- **Rule**: No `/api/*` route dealing with business data, credentials, secrets, agents, RAG, sandboxes, versions, connectors, or infrastructure may use `optionalAuthenticate`.
- Mount `authenticate` at the router/prefix level by default and declare **an explicit minimal allowlist** solely for genuinely public endpoints (`/healthz`, `/api/auth/login`, `/api/auth/iap-session`, `/api/auth/refresh`).

### Mandatory Middleware Chain
Every multi-tenant resource route MUST chain in strict order:
```text
authenticate (verified JWT / IAP)
  -> enforceTenantWorkspace (verifies real userId membership in workspaceId via DB/cache)
    -> requireRole / requireCapability (e.g. architect/admin/owner, secrets:write:production)
      -> validateRequestSchema (Zod/Joi .strict())
        -> Controller
```

### Role & Capability Separation (Enterprise Reference)
| Role | Rank | Typical Permissions | Critical Restriction |
|---|---|---|---|
| `viewer` | 10 | Read-only access to workflows/dashboards | Zero access to secrets or deployments |
| `operator` | 20 | Execute runtime workflows/daily operations | Zero code or secret modification |
| `creator` | 25 | Design workflows, reference `${env:KEY}` / `${secret:KEY}` by name | **403** on per-environment values/secrets panel |
| `architect` | 30 | Configure `env` and `secret` in `draft`/`dev`/`staging`, deploy | **Read-only metadata** on `production` secrets |
| `admin` / `owner` | 40 / 50 | IAM management, `secrets:write:production`, provider credentials, audit | Secrets remain strictly **write-only** in API |

**Golden Rule:** The frontend hides controls purely for UX (*Progressive Disclosure*). Real security is **always** enforced on the backend; if an unauthorized user calls the API directly with `curl`, the backend MUST return `403 Forbidden`.

---

## 6. Nginx, Reverse Proxy & Frontend Security (OWASP Web)

### 6.1 Nginx Behind an HTTPS Load Balancer ([../templates/nginx-behind-gcp-lb.conf](../templates/nginx-behind-gcp-lb.conf))
- **ALWAYS include `absolute_redirect off;`** and `port_in_redirect off;` in `nginx.conf`. Without this, Nginx behind a TLS-terminating Cloud Load Balancer emits `302 Location: http://...`, causing Mixed Content errors and `Unsafe attempt to load URL http://... from frame with URL https://...`.

### 6.2 Mandatory Security Headers (at LB, Gateway, or Nginx)
```nginx
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), camera=(), payment=(), usb=()" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self';" always;
```
*(Enable `microphone=(self)` only if the app uses live voice; use nonces in `script-src` if inline scripts are required; avoid `unsafe-eval`.)*

### 6.3 Frontend Anti-XSS, Cookies, CSRF, CORS & Open Redirect
1. **XSS**: Forbid `innerHTML`, `outerHTML`, `document.write`, `dangerouslySetInnerHTML`, and `v-html` with user input or LLM output without strict sanitization (`DOMPurify.sanitize()`). Prefer `textContent` and safe framework bindings.
2. **Token Storage**: Prefer `HttpOnly; Secure; SameSite=Lax` (or `Strict`) cookies for refresh/session tokens over `localStorage` (which any XSS exfiltrates in one line). When using cookies, defend mutations (`POST/PUT/PATCH/DELETE`) against **CSRF** by validating `Origin`/`Referer` against an allowlist plus a CSRF token or custom header (`X-Requested-With` / `Authorization`).
3. **Strict CORS**:
   - **FORBIDDEN**: `Access-Control-Allow-Origin: *` paired with `Access-Control-Allow-Credentials: true`, or blindly reflecting `req.headers.origin` without matching an exact `ALLOWED_ORIGINS` allowlist.
4. **Open Redirect**: Validate `?redirect=` / `?next=` parameters by requiring relative paths starting with `/` (and NOT `//` or `/\`), rejecting absolute URLs to external hosts.
5. **Zero Secrets in Client Bundles**: Never place secrets in `VITE_*`, `NEXT_PUBLIC_*`, `REACT_APP_*`, or public `/config.js` payloads. Everything shipped to the browser is public.
