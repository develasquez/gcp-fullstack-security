# 09 — Polyglot Runtime Security Patterns (Python, Go, Java, Rust, .NET Core & Node.js)

All 15 Non-Negotiable Security Invariants apply equally across every backend runtime deployed on GCP (Cloud Run, GKE, Cloud Functions, GCE). This guide maps each security control to idiomatic, production-hardened patterns in **Python**, **Go**, **Java (Spring Boot)**, **Rust**, **.NET Core (ASP.NET Core)**, and **Node.js**.

---

## 1. Security Primitive Matrix Across All 6 Stacks

| Control | Python (FastAPI / Django) | Go (`net/http` / Gin / Chi) | Java (Spring Boot 3+) | Rust (Axum / Actix) | .NET Core (ASP.NET Core 8+) | Node.js (Express / Fastify) |
|---|---|---|---|---|---|---|
| **Password Hashing** | `argon2-cffi` (`PasswordHasher`) or `bcrypt` | `golang.org/x/crypto/argon2` or `bcrypt` (cost >= 12) | `Argon2PasswordEncoder` or `BCryptPasswordEncoder(12)` | `argon2` crate (`Argon2::default()`) | `PasswordHasher<T>` (PBKDF2 SHA-512) or `Konscious.Security.Cryptography` Argon2id | `argon2` (`argon2id`) or `bcrypt` (cost >= 12) |
| **Pinned JWT Verify** | `PyJWT` (`jwt.decode(..., algorithms=["ES256"], audience=..., issuer=...)`) | `golang-jwt/jwt/v5` (`jwt.WithValidMethods([]string{"ES256"})`) | `nimbus-jose-jwt` / `Spring Security OAuth2 Resource Server` (explicit JWS algorithm) | `jsonwebtoken` (`Validation::new(Algorithm::ES256)`, `set_audience`, `set_issuer`) | `Microsoft.IdentityModel.JsonWebTokens` (`ValidAlgorithms`, `ValidateIssuerSigningKey = true`, `ValidateAudience = true`) | `jose` (`jwtVerify` with `algorithms`, `issuer`, `audience`) |
| **Constant-Time Compare** | `hmac.compare_digest(a, b)` | `crypto/subtle.ConstantTimeCompare(a, b) == 1` | `MessageDigest.isEqual(a, b)` | `subtle::ConstantTimeEq` (`bool::from(a.ct_eq(b))`) | `CryptographicOperations.FixedTimeEquals(a, b)` | `crypto.timingSafeEqual(a, b)` |
| **Strict Input Validation** | `Pydantic v2` (`model_config = ConfigDict(extra="forbid")`) | `go-playground/validator` + `json.NewDecoder(...).DisallowUnknownFields()` | Bean Validation (`@Valid`) + Jackson `DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES` | `serde` (`#[serde(deny_unknown_fields)]`) + `validator` crate | `System.Text.Json` (`JsonUnmappedMemberHandling.Disallow`) + FluentValidation | `Zod` (`.strict()`) |
| **Safe SQL Queries** | Parameterized (`psycopg` `%s`, SQLAlchemy `bindparam`) | `db.QueryContext(ctx, "SELECT ... WHERE id=$1", id)` / `sqlc` | `PreparedStatement`, Spring Data JPA named params (`:id`) | `sqlx::query!` / `sqlx::query("... $1").bind(id)` | EF Core LINQ / `FromSqlInterpolated` / `SqlParameter` | Parameterized (`$1`, `?`), Prisma/Drizzle |
| **Safe Subprocess** | `subprocess.run(["cmd", arg], shell=False)` | `exec.CommandContext(ctx, "cmd", arg)` (NEVER `sh -c`) | `new ProcessBuilder("cmd", arg).start()` (NEVER `Runtime.exec(String)`) | `Command::new("cmd").arg(arg)` (NEVER `sh -c`) | `ProcessStartInfo { UseShellExecute = false, ArgumentList = { arg } }` | `execFile("cmd", [arg], { shell: false })` |
| **Safe Serialization** | `json.loads`, `yaml.safe_load` (NEVER `pickle`/`yaml.load`) | `encoding/json` (NEVER `gob` on untrusted input) | Jackson without `enableDefaultTyping` (NEVER `ObjectInputStream`/`XMLDecoder`) | `serde_json` (memory-safe, no arbitrary gadget chains) | `System.Text.Json` (NEVER `BinaryFormatter` or `TypeNameHandling.All/Auto`) | `JSON.parse` (NEVER `node-serialize`/`eval`) |
| **Hardened Container** | [secure-dockerfile.python](../templates/secure-dockerfile.python) | [secure-dockerfile.go](../templates/secure-dockerfile.go) | [secure-dockerfile.java](../templates/secure-dockerfile.java) | [secure-dockerfile.rust](../templates/secure-dockerfile.rust) | [secure-dockerfile.dotnet](../templates/secure-dockerfile.dotnet) | [secure-dockerfile.node](../templates/secure-dockerfile.node) |
| **Lockfile & SCA Audit** | `uv.lock` / hashed `requirements.txt` + `pip-audit` | `go.sum` + `govulncheck ./...` | Gradle lockfile / Maven Enforcer + OWASP Dependency-Check | `Cargo.lock` (`--locked`) + `cargo audit` & `cargo deny` | `packages.lock.json` (`--locked-mode`) + `dotnet list package --vulnerable` | `package-lock.json` (`npm ci`) + `npm audit` |

---

## 2. Fail-Fast Signing Secrets & Pinned JWT / Google IAP Verification

### Python (FastAPI + `google-auth` IAP verification)
```python
import os
from google.oauth2 import id_token
from google.auth.transport import requests as grequests

def get_required_secret(name: str) -> str:
    val = os.getenv(name, "").strip()
    is_prod = os.getenv("ENV") == "production" or bool(os.getenv("K_SERVICE"))
    if is_prod and (len(val) < 32 or val.lower() in {"changeme", "secret", "development"}):
        raise RuntimeError(f"FATAL: {name} missing, weak, or default in production")
    return val

def verify_iap_jwt(iap_jwt: str) -> dict:
    expected_aud = os.environ["IAP_AUDIENCE"]  # /projects/<NUM>/global/backendServices/<ID>
    return id_token.verify_token(
        iap_jwt,
        grequests.Request(),
        audience=expected_aud,
        certs_url="https://www.gstatic.com/iap/verify/public_key-jwk",
    )
```

### Go (`google.golang.org/api/idtoken` + Fail-Fast Startup)
```go
func mustSecret(name string) string {
    v := strings.TrimSpace(os.Getenv(name))
    if (os.Getenv("K_SERVICE") != "" || os.Getenv("ENV") == "production") && len(v) < 32 {
        log.Fatalf("FATAL: %s missing or < 32 chars in production", name)
    }
    return v
}

// Verify Google IAP JWT (ES256 + issuer + exact IAP_AUDIENCE)
payload, err := idtoken.Validate(ctx, iapJWT, os.Getenv("IAP_AUDIENCE"))
if err != nil {
    http.Error(w, "unauthorized", http.StatusUnauthorized)
    return
}
```

### Java (Spring Boot 3 — Fail-Fast + OAuth2 / IAP JWK Verification)
```java
// application.yml — NEVER provide a hardcoded default like ${JWT_SECRET:dev_secret}!
// spring.security.oauth2.resourceserver.jwt.jwk-set-uri: https://www.gstatic.com/iap/verify/public_key-jwk
// Validate exact IAP_AUDIENCE via OAuth2TokenValidator<Jwt> + JwtValidators.createDefaultWithIssuer("https://cloud.google.com/iap")
// Deny-by-default SecurityFilterChain:
http
  .csrf(Customizer.withDefaults()) // only disable for pure stateless Bearer APIs
  .authorizeHttpRequests(auth -> auth
      .requestMatchers("/healthz").permitAll()
      .requestMatchers("/admin/**", "/actuator/**").denyAll() // expose actuator only on internal management port!
      .anyRequest().authenticated()
  );
```
> **Spring Boot critical guardrail:** Bind `management.server.port=9090` and `management.server.address=127.0.0.1` so `/actuator/env`, `/actuator/heapdump`, and `/actuator/beans` are NEVER reachable on the public Ingress/Load Balancer port!

### Rust (Axum + `jsonwebtoken` Fail-Fast & Pinned Algorithm)
```rust
fn must_secret(name: &str) -> String {
    let val = std::env::var(name).unwrap_or_default().trim().to_string();
    let is_prod = std::env::var("K_SERVICE").is_ok() || std::env::var("APP_ENV").as_deref() == Ok("production");
    if is_prod && val.len() < 32 {
        panic!("FATAL: {name} missing or < 32 bytes in production");
    }
    val
}

// Always pin algorithm explicitly; NEVER call dangerous_insecure_decode()
let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
validation.set_issuer(&["https://cloud.google.com/iap"]);
validation.set_audience(&[expected_iap_audience]);
let token_data = jsonwebtoken::decode::<Claims>(&iap_jwt, &decoding_key, &validation)?;
```

### .NET Core (ASP.NET Core 8+ — Fail-Fast & Strict `TokenValidationParameters`)
```csharp
var jwtKey = builder.Configuration["Jwt:Key"]?.Trim();
var isProd = !builder.Environment.IsDevelopment() || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("K_SERVICE"));
if (isProd && (string.IsNullOrEmpty(jwtKey) || jwtKey.Length < 32))
    throw new InvalidOperationException("FATAL: Jwt:Key missing or < 32 chars in production.");

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options => {
        options.TokenValidationParameters = new TokenValidationParameters {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            RequireSignedTokens = true,
            ValidAlgorithms = new[] { SecurityAlgorithms.EcdsaSha256 }, // or HmacSha256
        };
    });

// Deny-by-default fallback policy (eliminates forgotten [Authorize] attributes!)
builder.Services.AddAuthorizationBuilder()
    .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
```

---

## 3. Deep SSRF Defense (Socket-Level IP Validation + No Redirects)

To neutralize **DNS Rebinding** and **HTTP 302 Redirect bypasses** toward `169.254.169.254`, enforce IP filtering at the **connection/dialer layer** and disable automatic redirects:

- **Go (`net.Dialer` `Control` hook — Gold Standard against DNS Rebinding):**
  ```go
  safeTransport := &http.Transport{
      DialContext: (&net.Dialer{
          Timeout: 5 * time.Second,
          Control: func(network, address string, c syscall.RawConn) error {
              host, _, err := net.SplitHostPort(address)
              if err != nil { return err }
              ip := net.ParseIP(host)
              if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
                  return fmt.Errorf("SSRF_BLOCKED: restricted IP %s", host)
              }
              return nil
          },
      }).DialContext,
  }
  client := &http.Client{
      Transport: safeTransport,
      Timeout:   10 * time.Second,
      CheckRedirect: func(req *http.Request, via []*http.Request) error {
          return http.ErrUseLastResponse // block open redirects to metadata
      },
  }
  ```
- **Python (`httpx` / `ipaddress`):** Resolve with `socket.getaddrinfo()`, verify every returned IP satisfies `ip.is_global` (rejects RFC1918, `169.254.0.0/16`, `127.0.0.0/8`, `::1`, IPv4-mapped IPv6), pin the IP in a custom transport, and set `follow_redirects=False` and `verify=True`.
- **Java (`HttpClient` / `OkHttp`):** Implement a custom `Dns` resolver checking `!addr.isAnyLocalAddress() && !addr.isLoopbackAddress() && !addr.isLinkLocalAddress() && !addr.isSiteLocalAddress() && !addr.isMulticastAddress()`, plus `followRedirects(HttpClient.Redirect.NEVER)`.
- **Rust (`reqwest`):** Provide a custom `reqwest::dns::Resolve` rejecting non-global IPs (`!ip.is_loopback() && !ip.is_private() && !ip.is_link_local()`), set `.redirect(reqwest::redirect::Policy::none())`, and NEVER call `.danger_accept_invalid_certs(true)`.
- **.NET Core (`SocketsHttpHandler`):** Use `SocketsHttpHandler.ConnectCallback` to resolve DNS, validate every `IPAddress` against loopback/RFC1918/`169.254.0.0/16`/IPv6-mapped ranges before `socket.ConnectAsync(ip, port)`, and set `AllowAutoRedirect = false`.

---

## 4. Official GCP SDKs via ADC / Workload Identity (Zero Static Keys)

Across all 6 stacks, authenticate to **Secret Manager**, **Cloud SQL**, **Cloud Storage**, and **Vertex AI** exclusively through **Application Default Credentials (ADC)** bound to the dedicated Cloud Run SA or GKE Workload Identity SA:

| Stack | Secret Manager SDK | Vertex AI / Gemini SDK (IAM/ADC) | Cloud SQL Connector (IAM Auth + TLS) |
|---|---|---|---|
| **Python** | `google-cloud-secret-manager` | `google-genai` (`Client(vertexai=True, project=..., location=...)`) | `cloud-sql-python-connector` (`enable_iam_auth=True`) |
| **Go** | `cloud.google.com/go/secretmanager` | `google.golang.org/genai` (`Backend: genai.BackendVertexAI`) | `cloud.google.com/go/cloudsqlconn` (`WithIAMAuthN()`) |
| **Java** | `com.google.cloud:google-cloud-secretmanager` | `com.google.genai:google-genai` (Vertex AI ADC mode) | `cloud-sql-jdbc-socket-factory` (`enableIamAuth=true`) |
| **Rust** | `google-cloud-secretmanager` / `gcp_auth` (ADC token) | Vertex AI REST/gRPC with `gcp_auth` ADC Bearer token | Cloud SQL Auth Proxy sidecar (`--auto-iam-authn`) + `sqlx` |
| **.NET Core** | `Google.Cloud.SecretManager.V1` | `Google.Cloud.AIPlatform.V1` / `Google.GenAI` (ADC) | Cloud SQL Auth Proxy sidecar (`--auto-iam-authn`) + `Npgsql` |
| **Node.js** | `@google-cloud/secret-manager` | `@google/genai` (`{ vertexai: true, project, location }`) | `@google-cloud/cloud-sql-connector` (`authType: IAM`) |

---

## 5. Stack-Specific Anti-Patterns Caught Automatically by `gcp-sec.sh scan-appsec`

- **Python**: `pickle.loads`, `marshal.loads`, `yaml.load(...)` without `SafeLoader`, `subprocess.*(..., shell=True)`, `os.system()`, `requests.get(..., verify=False)`, `os.getenv("JWT_SECRET", "default")`, `os.getenv(dynamic_var)`, FastAPI `allow_origins=["*"]` + `allow_credentials=True`, f-string SQL queries.
- **Go**: `InsecureSkipVerify: true`, `jwt.ParseUnverified()`, `jwt.SigningMethodNone`, `exec.Command("sh", "-c", ...)`, `db.Query(fmt.Sprintf("SELECT ..."))`, Gin `AllowAllOrigins: true` + `AllowCredentials: true`, `os.Getenv(dynamicSecretName)`.
- **Java (Spring Boot)**: `ObjectInputStream`/`readObject`, `XMLDecoder`, `XStream.fromXML`, `Runtime.getRuntime().exec()`, `TrustAllStrategy`/`NoopHostnameVerifier`, `@CrossOrigin(origins="*", allowCredentials="true")`, `@Value("${jwt.secret:default}")`, public `/actuator/env` & `/actuator/heapdump`, string-concatenated `createStatement`/`createNativeQuery`/`jdbcTemplate`.
- **Rust**: `danger_accept_invalid_certs(true)`, `danger_accept_invalid_hostnames(true)`, `dangerous_insecure_decode`, `insecure_disable_signature_validation`, `Command::new("sh")` / `bash` with `"-c"`, `sqlx::query(&format!(...))`, `env::var("JWT_SECRET").unwrap_or("...")`, `CorsLayer::permissive()` / `Any` + `allow_credentials(true)`.
- **.NET Core (C#)**: `BinaryFormatter`/`SoapFormatter`/`LosFormatter`, `Newtonsoft.Json` `TypeNameHandling.All`/`Auto`, `DangerousAcceptAnyServerCertificateValidator`, `ServerCertificateCustomValidationCallback = ... => true`, `ValidateIssuerSigningKey = false` / `RequireSignedTokens = false`, `FromSqlRaw($"...")` / `ExecuteSqlRaw($"...")`, `AllowAnyOrigin()` + `AllowCredentials()`, `Process.Start` with `UseShellExecute = true`.
