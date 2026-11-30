#!/usr/bin/env python3
"""
GCP Full-Stack Security Static Repository Auditor
=================================================
Zero-dependency Python 3 static security scanner enforcing the 15 Non-Negotiable
Security Invariants of the `gcp-fullstack-security` skill.

Detects:
  - Hardcoded GCP/Gemini API keys, AWS/Stripe/GitHub keys, PEM private keys, GCP SA JSON
  - Tracked/present .tfstate, .tfstate.backup, .terraform/providers, .env, *.pem, *.key
  - Node.js vm.runInNewContext / vm.runInContext / vm.Script sandbox escapes
  - 1-Click / Quick / Demo / Dev login backdoors, hardcoded credentials in HTML, weak default passwords, auth bypass flags/headers, SSO credential fallbacks
  - JWT_SECRET / KMS fallback defaults in TypeScript/JS/Shell
  - optionalAuthenticate usage on API routes
  - process.env fallback inside secret managers & ?reveal=true / plaintext credential leaks
  - Missing `absolute_redirect off;` in nginx.conf
  - Insecure CORS (`*` with credentials), Dockerfile running as root, secrets in ENV/ARG
  - IaC / Deployment anti-patterns: -compute@developer.gserviceaccount.com, allUsers,
    gcpPublicCidrsAccessEnabled: true, roles/editor, roles/iam.serviceAccountTokenCreator,
    ipv4_enabled = true, require_ssl = false

Usage:
  python3 audit_repo_security.py /path/to/repo [--scope all|secrets|appsec|iac] [--fail-on-critical] [--fail-on-high] [--json]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Tuple


SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".venv",
    "venv",
    "__pycache__",
    "coverage",
    ".pytest_cache",
    ".mypy_cache",
}

TEXT_EXTENSIONS = {
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte",
    ".py", ".go", ".java", ".kt", ".rs", ".cs", ".rb",
    ".sh", ".bash", ".zsh", ".yaml", ".yml", ".json", ".tf", ".tfvars", ".hcl",
    ".html", ".htm", ".css", ".conf", ".tpl", ".env", ".sql", ".md", ".txt",
    ".toml", ".ini", ".cfg", ".properties", ".xml", ".csproj", ".gradle", ".dockerfile",
}

CODE_EXTENSIONS = {
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte",
    ".py", ".go", ".java", ".kt", ".rs", ".cs",
    ".sh", ".bash", ".html", ".htm",
}
IAC_EXTENSIONS = {".tf", ".tfvars", ".hcl", ".yaml", ".yml", ".sh", ".bash", ".tpl", ".json", ".properties"}
DOC_EXTENSIONS = {".md", ".txt"}


@dataclass
class Finding:
    severity: str  # CRITICAL, HIGH, MEDIUM
    rule_id: str
    file: str
    line: int
    message: str
    snippet: str = ""


SECRET_PATTERNS: List[Tuple[str, str, re.Pattern[str], str]] = [
    (
        "CRITICAL",
        "SEC-KEY-GCP",
        re.compile(r"\bAIzaSy[0-9A-Za-z_-]{33}\b"),
        "Google/GCP/Gemini API Key detected in source",
    ),
    (
        "CRITICAL",
        "SEC-KEY-GEMINI-AQ",
        re.compile(r"\bAQ\.[0-9A-Za-z_-]{30,}\b"),
        "Google AI Studio / Gemini API Key (AQ.*) detected in source",
    ),
    (
        "CRITICAL",
        "SEC-KEY-AWS",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "AWS Access Key ID detected in source",
    ),
    (
        "CRITICAL",
        "SEC-KEY-STRIPE",
        re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{20,}\b"),
        "Stripe Secret Key detected in source",
    ),
    (
        "CRITICAL",
        "SEC-KEY-GITHUB",
        re.compile(r"\b(?:ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{40,}|gho_[0-9A-Za-z]{36})\b"),
        "GitHub Personal Access / OAuth Token detected in source",
    ),
    (
        "CRITICAL",
        "SEC-KEY-LLM-PROVIDER",
        re.compile(r"\b(?:sk-ant-api03-[0-9A-Za-z_-]{20,}|sk-proj-[0-9A-Za-z_-]{20,})\b"),
        "LLM Provider API Key (OpenAI / Anthropic) detected in source",
    ),
    (
        "CRITICAL",
        "SEC-KEY-SAAS-TOKEN",
        re.compile(r"\b(?:xox[baprs]-[0-9A-Za-z-]{10,}|SG\.[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{20,})\b"),
        "SaaS Secret Token (Slack / SendGrid) detected in source",
    ),
    (
        "CRITICAL",
        "SEC-DB-URI-WITH-CREDS",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^:\s/'\"<>]+:[^@\s/$'\"{}<>]{6,}@(?!(?:localhost|127\.0\.0\.1|example\.com|your-host)\b)[A-Za-z0-9_.-]+"),
        "Hardcoded database/cache connection URI with embedded credentials detected",
    ),
    (
        "CRITICAL",
        "SEC-PRIVATE-KEY",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "PEM Private Key block detected in source",
    ),
]

CODE_PATTERNS: List[Tuple[str, str, re.Pattern[str], str]] = [
    (
        "CRITICAL",
        "RCE-NODE-VM",
        re.compile(r"\b(?:vm\.(?:runInNewContext|runInContext|runInThisContext|Script)|new\s+(?:NodeVM|VM))\s*\("),
        "Unsafe JS sandbox (`node:vm` / `vm2`) used — NOT a security boundary (trivial RCE escape to host process/env)",
    ),
    (
        "CRITICAL",
        "RCE-UNSAFE-DESERIALIZATION",
        re.compile(
            r"(?:\b(?:pickle\.loads|marshal\.loads|yaml\.load\s*\([^)]*(?!SafeLoader)|unserialize\s*\()|"
            r"\b(?:ObjectInputStream|XMLDecoder)\b|\bXStream\s*\(\s*\)\.fromXML|"
            r"\b(?:BinaryFormatter|SoapFormatter|LosFormatter)\b|TypeNameHandling\.(?:All|Auto|Objects|Arrays)\b)"
        ),
        "Unsafe deserialization (Python pickle/yaml.load, Java ObjectInputStream/XMLDecoder/XStream, .NET BinaryFormatter/TypeNameHandling, Node unserialize) — RCE risk",
    ),
    (
        "CRITICAL",
        "AUTH-BACKDOOR-1CLICK",
        re.compile(
            r"(?:\b(?:btn-?quick-?login|quick[-_]?login|demo[-_]?login|dev[-_]?login|"
            r"auto[-_]?login|one[-_]?click[-_]?login|instant[-_]?login|fast[-_]?login|"
            r"bypass[-_]?login|test[-_]?login|loginAsAdmin|loginAsDemo|loginAsTest|"
            r"handleQuickLogin|handleDemoLogin|handleDevLogin|performQuickLogin)\b|"
            r"Acceso R[aá]pido 1-Click|Inicio R[aá]pido|Quick Login|1-Click Login|Demo Admin Login)",
            re.IGNORECASE,
        ),
        "1-Click / quick / demo / dev / auto login backdoor detected — remove and enforce real authentication",
    ),
    (
        "CRITICAL",
        "AUTH-HARDCODED-CRED-IN-HTML",
        re.compile(
            r"(?:\bdata-(?:password|passwd|pass|pwd)\s*=\s*['\"][^'\"{}\s]{3,}['\"]|"
            r"<input\b[^>]*\btype\s*=\s*['\"]password['\"][^>]*\b(?:defaultValue|value)\s*=\s*['\"][^'\"{}\s]{3,}['\"]|"
            r"<input\b[^>]*\b(?:defaultValue|value)\s*=\s*['\"][^'\"{}\s]{3,}['\"][^>]*\btype\s*=\s*['\"]password['\"])",
            re.IGNORECASE,
        ),
        "Hardcoded password embedded in HTML/JSX attribute (`data-password` or pre-filled password input)",
    ),
    (
        "CRITICAL",
        "AUTH-WEAK-HARDCODED-PASS",
        re.compile(
            r"(?:['\"]password123['\"]|"
            r"\b(?:password|passwd|pwd|adminPassword|defaultPassword|demoPassword)\s*(?:[:=]|={2,3})\s*['\"](?:password123|admin123|admin|password|123456|12345678|123456789|test1234?|demo1234?|changeme|qwerty(?:123)?|letmein|welcome123|root123|secret123|p@ssw0rd|pass1234?)['\"]|"
            r"\b(?:backdoorPassword|masterPassword|overridePassword|magicPassword)\s*(?:[:=]|={2,3})\s*['\"][^'\"]{3,}['\"])",
            re.IGNORECASE,
        ),
        "Weak default or backdoor master password hardcoded in source",
    ),
    (
        "CRITICAL",
        "AUTH-BYPASS-FLAG-OR-HEADER",
        re.compile(
            r"(?:\b(?:SKIP_AUTH|DISABLE_AUTH|BYPASS_AUTH|AUTH_BYPASS|NO_AUTH_CHECK|MOCK_AUTH|DEV_AUTO_LOGIN)\b|"
            r"['\"]x-(?:dev-user|mock-user|bypass-auth|debug-user|fake-user|skip-auth)['\"])",
            re.IGNORECASE,
        ),
        "Authentication bypass flag or unverified impersonation header detected",
    ),
    (
        "CRITICAL",
        "AUTH-SSO-CREDENTIAL-FALLBACK",
        re.compile(
            r"(?:\b(?:ssoFallbackLogin|iapFallbackLogin|fallbackToLocalLogin|fallbackPassword)\b|"
            r"if\s*\(\s*!\s*(?:iap|sso)[A-Za-z0-9_]*\s*\).{0,80}(?:performLogin|signInWithPassword|loginWithPassword)\s*\()",
            re.IGNORECASE,
        ),
        "Silent SSO/IAP fallback to local credential login detected — SSO must fail closed",
    ),
    (
        "CRITICAL",
        "AUTH-DEFAULT-ADMIN-EMAIL",
        re.compile(
            r"(?:admin@local\.test|"
            r"\b(?:email|defaultEmail|adminEmail|defaultValue|data-email)\s*[:=]\s*['\"](?:admin@localhost|root@localhost|admin@example\.com|demo@example\.com|test@test\.com|demo@demo\.com|owner@local\.test|superuser@local\.test)['\"])",
            re.IGNORECASE,
        ),
        "Hardcoded default/test admin email detected in auth/UI code",
    ),
    (
        "CRITICAL",
        "AUTH-JWT-FALLBACK",
        re.compile(
            r"(?:\b(?:JWT_SECRET|JWT_PRIVATE_KEY|SESSION_SECRET|COOKIE_SECRET|KMS_MASTER_KEY|ENCRYPTION_KEY|SIGNING_SECRET|AUTH_SECRET|NEXTAUTH_SECRET|APP_SECRET|TOKEN_SECRET)\s*(?:\|\||\?\?|:-)\s*['\"][^'\"]+['\"]|"
            r"\bos\.(?:getenv|environ\.get)\s*\(\s*['\"](?:JWT_SECRET|SESSION_SECRET|KMS_MASTER_KEY|ENCRYPTION_KEY|AUTH_SECRET|SECRET_KEY)['\"]\s*,\s*['\"][^'\"]+['\"]|"
            r"\b(?:std::)?env::var\s*\(\s*['\"](?:JWT_SECRET|SESSION_SECRET|KMS_MASTER_KEY|ENCRYPTION_KEY|AUTH_SECRET)['\"]\s*\)\.unwrap_or(?:_else)?\s*\([^)]*['\"][^'\"]+['\"]|"
            r"@Value\s*\(\s*['\"]\$\{(?:jwt\.secret|security\.jwt\.secret|app\.jwt\.secret|kms\.master\.key):[^}'\"]+\}['\"]\s*\)|"
            r"Configuration\s*\[\s*['\"](?:Jwt:Key|Jwt:Secret|Auth:Secret)['\"]\s*\]\s*\?\?\s*['\"][^'\"]+['\"]|"
            r"default_development_secret)",
            re.IGNORECASE,
        ),
        "Predictable signing/encryption secret fallback detected (Node/Python/Go/Java/Rust/.NET/Shell) — must fail-fast in production",
    ),
    (
        "CRITICAL",
        "AUTH-JWT-UNVERIFIED-OR-ALG-NONE",
        re.compile(
            r"(?:(?!.*algorithms)\bjwt\.decode\s*\(|"
            r"algorithms\s*[:=]\s*\[[^\]]*['\"]none['\"]|"
            r"verify_signature['\"]?\s*[:=]\s*False|"
            r"ignoreExpiration\s*:\s*true|"
            r"\bjwt\.ParseUnverified\s*\(|jwt\.SigningMethodNone\b|"
            r"\bdangerous_insecure_decode\b|\binsecure_disable_signature_validation\b|"
            r"\bValidateIssuerSigningKey\s*=\s*false\b|\bRequireSignedTokens\s*=\s*false\b|\bValidateLifetime\s*=\s*false\b)",
            re.IGNORECASE,
        ),
        "Unverified JWT decode / `alg: none` / disabled signature or expiration verification (Node/Python/Go/Rust/.NET)",
    ),
    (
        "CRITICAL",
        "AUTH-OPTIONAL-MIDDLEWARE",
        re.compile(
            r"(?:\b(?:optionalAuthenticate|optionalAuth|maybeAuth|softAuth|tryAuthenticate|authOptional|skipAuthMiddleware)\b|"
            r"(?:antMatchers|requestMatchers)\s*\([^)]*['\"](?:/admin|/api/secrets|/actuator)[^)]*\)\.permitAll\s*\()"
        ),
        "Permissive optional auth middleware or public `.permitAll()` on sensitive route — enforce strict authentication",
    ),
    (
        "HIGH",
        "AUTH-UNVERIFIED-IAP-HEADER",
        re.compile(r"['\"]x-goog-authenticated-user-(?:email|id)['\"]", re.IGNORECASE),
        "Direct use of `x-goog-authenticated-user-*` header — NEVER trust without cryptographically verifying `x-goog-iap-jwt-assertion` (ES256 + IAP_AUDIENCE)",
    ),
    (
        "CRITICAL",
        "SECRET-REVEAL-ENDPOINT",
        re.compile(
            r"(?:req\.query\.(?:reveal|decrypt|plaintext|showSecret|includeSecrets)\b|"
            r"(?:reveal|decrypt|plaintext|showSecret|includeSecrets)\s*===?\s*['\"]?true['\"]?|"
            r"\?(?:reveal|decrypt|plaintext|showSecret|includeSecrets)=true|"
            r"res\.(?:json|send)\s*\([^)]*\b(?:serviceAccountJson|secretAccessKey|decryptedSecret|plainSecret|privateKey)\b)",
            re.IGNORECASE,
        ),
        "Plaintext secret reveal parameter or response field detected — secret APIs MUST be strictly write-only",
    ),
    (
        "HIGH",
        "SECRET-PROCESS-ENV-FALLBACK",
        re.compile(
            r"(?:process\.env\s*\[\s*[A-Za-z0-9_]*(?:secret|key|name|var|env)[A-Za-z0-9_]*\s*\]|"
            r"os\.(?:getenv|environ\.get|Getenv)\s*\(\s*[A-Za-z0-9_]*(?:secret|key|name)[A-Za-z0-9_]*\s*(?:,|\))|"
            r"(?:System\.getenv|Environment\.GetEnvironmentVariable|(?:std::)?env::var)\s*\(\s*[A-Za-z0-9_]*(?:secret|key|name)[A-Za-z0-9_]*\s*\))",
            re.IGNORECASE,
        ),
        "Dynamic host env lookup (`process.env`/`os.getenv`/`os.Getenv`/`System.getenv`/`env::var`/`Environment.GetEnvironmentVariable`) — risk of host secret exfiltration",
    ),
    (
        "HIGH",
        "LLM-SECRET-IN-PROMPT",
        re.compile(
            r"(?:systemInstruction|systemPrompt|system_prompt|agentInstructions|role\s*:\s*['\"]system['\"]).{0,140}(?:\$\{secret:|\{\{\s*secret\.|process\.env\.[A-Z0-9_]*(?:SECRET|KEY|TOKEN))",
            re.IGNORECASE,
        ),
        "Potential secret interpolation inside LLM system prompt (Prompt Injection exfiltration risk)",
    ),
    (
        "HIGH",
        "APPSEC-SSRF-UNSAFE-URL",
        re.compile(
            r"(?:169\.254\.169\.254|metadata\.google\.internal|"
            r"\b(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|requests\.(?:get|post|put|delete|request)|httpx\.(?:get|post|put|delete))\s*\(\s*(?:req\.(?:body|query|params)|request\.(?:args|json|form))\.|"
            r"\bhttp\.(?:Get|Post)\s*\(\s*r\.URL\.Query\(\)|"
            r"\breqwest::get\s*\(\s*&?(?:query|params|payload)\.)",
            re.IGNORECASE,
        ),
        "Potential SSRF vector (direct metadata reference or unvalidated user-controlled URL passed straight to HTTP client)",
    ),
    (
        "HIGH",
        "APPSEC-SQL-INJECTION",
        re.compile(
            r"(?:\.(?:query|raw|execute)\s*\(\s*(?:`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|f['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*\{)|"
            r"\b(?:Query|Exec|QueryRow|QueryContext|ExecContext)\s*\([^)]*fmt\.Sprintf\s*\(\s*['\"`][^'\"`]*(?:SELECT|INSERT|UPDATE|DELETE)\b|"
            r"\b(?:executeQuery|executeUpdate|createNativeQuery|jdbcTemplate\.query)\s*\(\s*['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*['\"]\s*\+|"
            r"\bsqlx::query(?:_as)?\s*\(\s*&?\s*format!\s*\(\s*['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)\b|"
            r"\b(?:FromSqlRaw|ExecuteSqlRaw|SqlCommand)\s*\(\s*\$\"[^\"]*(?:SELECT|INSERT|UPDATE|DELETE)\b)",
            re.IGNORECASE,
        ),
        "String-interpolated/concatenated SQL query detected (Node/Python/Go/Java/Rust/.NET) — use parameterized queries",
    ),
    (
        "HIGH",
        "APPSEC-CORS-WILDCARD-CREDS",
        re.compile(
            r"(?:origin\s*:\s*(?:['\"]\*['\"]|true)\s*,?.{0,80}credentials\s*:\s*true|"
            r"credentials\s*:\s*true\s*,?.{0,80}origin\s*:\s*(?:['\"]\*['\"]|true)|"
            r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\].{0,80}allow_credentials\s*=\s*True|"
            r"AllowAllOrigins\s*:\s*true.{0,80}AllowCredentials\s*:\s*true|"
            r"@CrossOrigin\s*\([^)]*origins\s*=\s*['\"]\*['\"][^)]*allowCredentials\s*=\s*['\"]true['\"]|"
            r"CorsLayer::permissive\s*\(\s*\)|allow_origin\s*\(\s*Any\s*\).{0,80}allow_credentials\s*\(\s*true\s*\)|"
            r"(?:AllowAnyOrigin\s*\(\s*\)|SetIsOriginAllowed\s*\([^)]*=>\s*true\s*\)).{0,80}AllowCredentials\s*\(\s*\))",
            re.IGNORECASE,
        ),
        "Insecure CORS: wildcard/permissive origin combined with credentials (Node/Python/Go/Java/Rust/.NET)",
    ),
    (
        "HIGH",
        "APPSEC-CMD-INJECTION",
        re.compile(
            r"(?:\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)|"
            r"\b(?:spawn|spawnSync|execFile)\s*\([^)]*shell\s*:\s*true|"
            r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True|"
            r"\bos\.(?:system|popen)\s*\(|"
            r"\bexec\.Command(?:Context)?\s*\([^)]*['\"](?:/bin/)?(?:sh|bash)['\"]\s*,\s*['\"]-c['\"]|"
            r"\bRuntime\.getRuntime\s*\(\s*\)\.exec\s*\(|"
            r"\bCommand::new\s*\(\s*['\"](?:/bin/)?(?:sh|bash|cmd)['\"]\s*\)|"
            r"\bUseShellExecute\s*=\s*true\b)",
            re.IGNORECASE,
        ),
        "Potential OS Command Injection (Node/Python/Go/Java/Rust/.NET shell invocation) — pass arg arrays directly with shell disabled",
    ),
    (
        "HIGH",
        "APPSEC-XSS-SINK",
        re.compile(
            r"(?!.*(?:DOMPurify|sanitize))(?:\bdangerouslySetInnerHTML\b|\bv-html\s*=|\.(?:innerHTML|outerHTML)\s*=|\bdocument\.write\s*\()"
        ),
        "Unsanitized DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`/`v-html`/`document.write`) without visible DOMPurify/sanitization",
    ),
    (
        "MEDIUM",
        "APPSEC-EVAL-FUNCTION",
        re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),
        "Dynamic code execution (`eval` / `new Function`) detected — review carefully for injection/XSS",
    ),
    (
        "HIGH",
        "TLS-REJECT-UNAUTHORIZED-FALSE",
        re.compile(
            r"(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
            r"InsecureSkipVerify\s*:\s*true|\bverify\s*=\s*False\b|"
            r"\b(?:TrustAllStrategy|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER)\b|"
            r"\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)|"
            r"\bDangerousAcceptAnyServerCertificateValidator\b|"
            r"ServerCertificateCustomValidationCallback\s*=\s*[^;\n]*=>\s*true\b|"
            r"\bcurl\b[^\n]*\s(?:-k|--insecure)\b)"
        ),
        "TLS certificate verification disabled (Node/Python/Go/Java/Rust/.NET/curl) — vulnerable to MITM",
    ),
    (
        "HIGH",
        "CRYPTO-WEAK-PASSWORD-HASH",
        re.compile(
            r"(?:\bhashlib\.(?:md5|sha1)\s*\([^)]*pass|"
            r"\b(?:MD5|SHA1)\.Create\s*\(\s*\).{0,60}pass|"
            r"MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)['\"]\s*\).{0,60}pass|"
            r"\b(?:md5|sha1)\.Sum\s*\([^)]*pass|"
            r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\).{0,60}pass)",
            re.IGNORECASE,
        ),
        "Weak hash algorithm (MD5/SHA-1) used on password — use Argon2id or bcrypt (cost >= 12)",
    ),
    (
        "HIGH",
        "CRYPTO-TIMING-COMPARE",
        re.compile(
            r"\b(?:signature|hmac|digest|webhookSig|expectedSig)\s*={2,3}\s*(?!(?:null|undefined|true|false|None|nil|['\"]['\"])\b)[a-zA-Z0-9_.\[\]]+"
        ),
        "Non-constant-time signature/HMAC comparison (`==`/`===`) — use `timingSafeEqual` / `hmac.compare_digest` / `subtle.ConstantTimeCompare` / `MessageDigest.isEqual` / `FixedTimeEquals`",
    ),
]

IAC_PATTERNS: List[Tuple[str, str, re.Pattern[str], str]] = [
    (
        "CRITICAL",
        "GCP-DEFAULT-COMPUTE-SA",
        re.compile(r"(?:-compute@developer\.gserviceaccount\.com|@appspot\.gserviceaccount\.com)"),
        "Default GCP Service Account (Compute or App Engine) referenced — replace with dedicated least-privilege SA",
    ),
    (
        "CRITICAL",
        "GCP-GKE-PUBLIC-CIDRS",
        re.compile(r"gcp_public_cidrs_access_enabled\s*=\s*true|gcpPublicCidrsAccessEnabled\s*:\s*true|--enable-gcp-public-cidrs-access"),
        "GKE `gcpPublicCidrsAccessEnabled` is true — allows Cloud Run/GCP egress IPs to reach K8s API",
    ),
    (
        "CRITICAL",
        "K8S-PRIVILEGED-OR-HOST-NS",
        re.compile(
            r"\b(?:privileged|hostNetwork|hostPID|hostIPC|allowPrivilegeEscalation)\s*:\s*true\b|"
            r"\brunAsUser\s*:\s*0\b|"
            r"name\s*:\s*['\"]?cluster-admin['\"]?|"
            r"resources\s*:\s*\[\s*['\"]pods/exec['\"]"
        ),
        "Insecure Kubernetes securityContext (`privileged`/`hostNetwork`/`runAsUser: 0`) or dangerous RBAC (`cluster-admin`/`pods/exec`)",
    ),
    (
        "CRITICAL",
        "ADMIN-PLANE-EXPOSED",
        re.compile(
            r"(?:path|prefix|paths)\s*:\s*(?:\[\s*)?['\"]?(?:/(?:auth/)?admin(?:/|\b|['\"])|/actuator(?:/env|/heapdump|/beans))|"
            r"KONG_ADMIN_LISTEN\s*[:=]\s*['\"]?0\.0\.0\.0",
            re.IGNORECASE,
        ),
        "Potential public Admin Control Plane exposure (Keycloak `/admin`, Kong Admin API on `0.0.0.0`, or Spring Actuator) — isolate to internal VPC/IAP",
    ),
    (
        "HIGH",
        "GCP-IAM-OVERPRIVILEGED",
        re.compile(
            r"roles/(?:editor|owner|iam\.serviceAccountTokenCreator|iam\.serviceAccountKeyAdmin|iam\.securityAdmin|resourcemanager\.projectIamAdmin|storage\.admin|container\.admin|secretmanager\.admin)\b"
        ),
        "Over-privileged or privilege-escalation GCP IAM role in IaC/scripts",
    ),
    (
        "HIGH",
        "GCP-ALLUSERS-PUBLIC",
        re.compile(
            r"(?:--allow-unauthenticated|member\s*[:=]\s*['\"]?(?:allUsers|allAuthenticatedUsers)\b|"
            r"^\s*-\s*['\"]?(?:allUsers|allAuthenticatedUsers)\b|"
            r"--member=?['\"]?(?:allUsers|allAuthenticatedUsers)\b)"
        ),
        "Public unauthenticated / any-Google-account exposure (`allUsers` / `allAuthenticatedUsers` / `--allow-unauthenticated`) — verify Cloud Armor WAF or replace with IAP",
    ),
    (
        "CRITICAL",
        "GCP-SECRET-ACCESSOR-PROJECTWIDE",
        re.compile(
            r"(?:projects\s+add-iam-policy-binding.*roles/secretmanager\.(?:secretAccessor|admin)|"
            r"google_project_iam_(?:member|binding).*roles/secretmanager\.(?:secretAccessor|admin))"
        ),
        "Project-wide Secret Manager access binding — bind per-secret (`google_secret_manager_secret_iam_member` / `gcloud secrets add-iam-policy-binding`) instead",
    ),
    (
        "HIGH",
        "GCP-CLOUDSQL-PUBLIC-OR-NOSSL",
        re.compile(
            r"(?:ipv4_enabled\s*=\s*true|require_ssl\s*=\s*false|"
            r"ssl_mode\s*=\s*['\"]ALLOW_UNENCRYPTED_AND_ENCRYPTED['\"]|"
            r"--authorized-networks=0\.0\.0\.0/0)"
        ),
        "Insecure Cloud SQL configuration (public IP, disabled/optional TLS, or `0.0.0.0/0` authorized network)",
    ),
    (
        "MEDIUM",
        "CICD-MUTABLE-ACTION-TAG",
        re.compile(r"^\s*-?\s*uses\s*:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@(?:v\d+(?:\.\d+)*|main|master|latest)\s*$"),
        "GitHub Action pinned to mutable tag/branch (`@vX`/`@main`/`@latest`) instead of immutable 40-char commit SHA",
    ),
]


def is_git_repo(root: Path) -> bool:
    return (root / ".git").exists()


def get_tracked_files(root: Path) -> Optional[set[str]]:
    if not is_git_repo(root):
        return None
    try:
        res = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True,
            check=True,
        )
        return {p for p in res.stdout.decode("utf-8", errors="replace").split("\x00") if p}
    except Exception:
        return None


def iter_files(root: Path, exclude_patterns: List[str]) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        # Check for .terraform directory explicitly BEFORE pruning!
        if ".terraform" in dirnames:
            yield Path(dirpath) / ".terraform"
            dirnames.remove(".terraform")

        dirnames[:] = [
            d for d in dirnames
            if d not in SKIP_DIRS and not any(ex in os.path.join(rel_dir, d) for ex in exclude_patterns)
        ]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(root))
            if any(ex in rel for ex in exclude_patterns):
                continue
            yield fpath


def is_text_candidate(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower in {"dockerfile", "makefile", "jenkinsfile", ".gitignore", ".dockerignore"}:
        return True
    if "dockerfile" in name_lower or name_lower.startswith("nginx"):
        return True
    return path.suffix.lower() in TEXT_EXTENSIONS


ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
GENERIC_SECRET_REDACT_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bya29\.[0-9A-Za-z._-]{20,}\b"), "[REDACTED_OAUTH]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}"), r"\1 [REDACTED_AUTH]"),
    (re.compile(r"(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://)[^:\s/'\"<>]+:[^@\s'\"<>]+@"), r"\1[REDACTED_CREDS]@"),
    (re.compile(r"(?i)(https?://[^\s?]+)\?[^\s\"'<>]+"), r"\1?[REDACTED_QUERY]"),
    # Redact fallback string literals BEFORE generic key=value assignment rules
    (re.compile(r"(?i)(\b(?:JWT_SECRET|JWT_PRIVATE_KEY|SESSION_SECRET|COOKIE_SECRET|KMS_MASTER_KEY|ENCRYPTION_KEY|SIGNING_SECRET|AUTH_SECRET|NEXTAUTH_SECRET|APP_SECRET|TOKEN_SECRET|SECRET_KEY)[^\n]{0,30}?(?:\|\||\?\?|:-|unwrap_or(?:_else)?\s*\(|,)\s*)['\"][^'\"]+['\"]"), r"\1'[REDACTED]'"),
    (re.compile(r"(?i)(@Value\s*\(\s*['\"]\$\{(?:jwt\.secret|security\.jwt\.secret|app\.jwt\.secret|kms\.master\.key):)[^}'\"]+(\}['\"]\s*\))"), r"\1[REDACTED]\2"),
    (re.compile(r"(?i)\b(data-(?:password|passwd|pass|pwd))\s*=\s*['\"][^'\"]+['\"]"), r'\1="[REDACTED]"'),
    (re.compile(r"(?i)\b([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|PWD|TOKEN|API_?KEY|PRIVATE_?KEY|MASTER_?KEY)[A-Z0-9_]*)\s*([:=])\s*(?!\[REDACTED)['\"]?[^\s'\",;)}\]]+['\"]?"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)(\|\||\?\?)\s*['\"][^'\"]{4,}['\"]"), r"\1 '[REDACTED]'"),
]


def redact_snippet(line: str, max_len: int = 120) -> str:
    """Universally redact credentials/tokens and strip control chars from any snippet."""
    clean = ANSI_ESCAPE_RE.sub("", line.strip())
    clean = CTRL_CHARS_RE.sub("", clean)
    for _sev, _rid, rx, _msg in SECRET_PATTERNS:
        clean = rx.sub("[REDACTED_SECRET]", clean)
    for rx, repl in GENERIC_SECRET_REDACT_PATTERNS:
        clean = rx.sub(repl, clean)
    return clean[:max_len]


def audit_dockerfile(rel: str, text: str, findings: List[Finding], include_secret_snippets: bool = False) -> None:
    lines = text.splitlines()
    has_user = any(re.match(r"^\s*USER\s+(?!root\b|0\b)\S+", ln, re.IGNORECASE) for ln in lines)
    if not has_user:
        findings.append(
            Finding(
                severity="HIGH",
                rule_id="DOCKER-ROOT-USER",
                file=rel,
                line=1,
                message="Dockerfile does not specify a non-root `USER` directive",
            )
        )
    for idx, ln in enumerate(lines, 1):
        if re.match(r"^\s*FROM\s+\S+:latest(?:\s|$)", ln, re.IGNORECASE):
            findings.append(
                Finding(
                    severity="MEDIUM",
                    rule_id="DOCKER-MUTABLE-LATEST-TAG",
                    file=rel,
                    line=idx,
                    message="Dockerfile base image uses mutable `:latest` tag — pin to an explicit version or `@sha256:` digest",
                    snippet=redact_snippet(ln),
                )
            )
        if re.match(r"^\s*(?:ENV|ARG)\s+\S*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)\S*\s*=\s*\S+", ln, re.IGNORECASE):
            findings.append(
                Finding(
                    severity="CRITICAL",
                    rule_id="DOCKER-SECRET-IN-LAYER",
                    file=rel,
                    line=idx,
                    message="Secret-like value baked into Dockerfile `ENV`/`ARG` layer",
                    snippet=redact_snippet(ln) if include_secret_snippets else "",
                )
            )
        if re.match(r"^\s*(?:COPY|ADD)\s+.*\.env\b", ln, re.IGNORECASE) and ".env.example" not in ln:
            findings.append(
                Finding(
                    severity="CRITICAL",
                    rule_id="DOCKER-COPY-ENV",
                    file=rel,
                    line=idx,
                    message="Dockerfile copies `.env` file into image layer",
                    snippet=redact_snippet(ln),
                )
            )


def audit_nginx(rel: str, text: str, findings: List[Finding]) -> None:
    if "server" in text and "listen" in text:
        if not re.search(r"\babsolute_redirect\s+off\s*;", text):
            findings.append(
                Finding(
                    severity="HIGH",
                    rule_id="NGINX-MISSING-ABSOLUTE-REDIRECT-OFF",
                    file=rel,
                    line=1,
                    message="Nginx config missing `absolute_redirect off;` — causes http:// 302 downgrade behind GCP HTTPS Load Balancer",
                )
            )
        if not re.search(r"X-Content-Type-Options", text, re.IGNORECASE):
            findings.append(
                Finding(
                    severity="MEDIUM",
                    rule_id="NGINX-MISSING-SECURITY-HEADERS",
                    file=rel,
                    line=1,
                    message="Nginx config missing security headers (`X-Content-Type-Options`, HSTS, CSP)",
                )
            )


SECRET_CODE_RULE_IDS = {
    "SECRET-REVEAL-ENDPOINT",
    "SECRET-PROCESS-ENV-FALLBACK",
}


def scan_path(
    root: Path,
    exclude_patterns: List[str],
    scope: str = "all",
    no_snippets: bool = False,
    show_redacted_snippets: bool = False,
) -> List[Finding]:
    findings: List[Finding] = []
    tracked = get_tracked_files(root) if root.is_dir() else None
    check_secrets = scope in {"all", "secrets"}
    check_appsec = scope in {"all", "appsec"}
    check_iac = scope in {"all", "iac"}

    for fpath in iter_files(root, exclude_patterns):
        rel = fpath.name if fpath == root else str(fpath.relative_to(root))
        name = fpath.name
        name_lower = name.lower()

        # 1. Dangerous files / directories
        if fpath.is_dir() and name == ".terraform":
            if check_secrets or check_iac:
                is_tr = tracked is None or any(t.startswith(rel + "/") for t in tracked)
                if is_tr:
                    findings.append(
                        Finding(
                            severity="CRITICAL",
                            rule_id="IAC-TERRAFORM-DIR",
                            file=rel,
                            line=0,
                            message="`.terraform/` provider binary directory present/tracked — purge from Git & add to `.gitignore`",
                        )
                    )
            continue

        if not fpath.is_file():
            continue

        is_tracked_file = tracked is None or rel in tracked

        if re.search(r"\.tfstate(?:\.backup)?$", name_lower):
            if check_secrets or check_iac:
                findings.append(
                    Finding(
                        severity="CRITICAL" if is_tracked_file else "HIGH",
                        rule_id="IAC-TFSTATE-EXPOSED",
                        file=rel,
                        line=0,
                        message="Terraform state file found (contains plaintext secrets) — migrate to remote GCS backend & remove",
                    )
                )
            continue

        if check_secrets and (name_lower == ".env" or name_lower.startswith(".env.")) and not name_lower.endswith((".example", ".template", ".sample")):
            if is_tracked_file:
                findings.append(
                    Finding(
                        severity="CRITICAL",
                        rule_id="GIT-TRACKED-ENV",
                        file=rel,
                        line=0,
                        message="Real `.env` file is tracked in Git — remove from history, rotate secrets & ignore in `.gitignore`",
                    )
                )

        if check_secrets and fpath.suffix.lower() in {".pem", ".key", ".p12", ".pfx", ".jks"} and is_tracked_file:
            findings.append(
                Finding(
                    severity="CRITICAL",
                    rule_id="GIT-TRACKED-KEYFILE",
                    file=rel,
                    line=0,
                    message=f"Private key/certificate file `{name}` is tracked in Git",
                )
            )

        # Skip very large files (> 2MB) for content scan
        try:
            if fpath.stat().st_size > 2 * 1024 * 1024:
                continue
        except OSError:
            continue

        if not is_text_candidate(fpath):
            continue

        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        # 2. GCP Service Account JSON detection
        if check_secrets and fpath.suffix.lower() == ".json" and '"type"' in text and '"service_account"' in text and '"private_key"' in text:
            findings.append(
                Finding(
                    severity="CRITICAL",
                    rule_id="SEC-GCP-SA-JSON",
                    file=rel,
                    line=1,
                    message="GCP Service Account JSON private key detected — delete & replace with Workload Identity / ADC",
                )
            )

        # 3. Dockerfile & Nginx specialized audits
        if check_iac and ("dockerfile" in name_lower or fpath.suffix.lower() == ".dockerfile"):
            audit_dockerfile(rel, text, findings, include_secret_snippets=(show_redacted_snippets and not no_snippets))
        if check_iac and ("nginx" in name_lower and fpath.suffix.lower() in {".conf", ".tpl"}):
            audit_nginx(rel, text, findings)

        # 4. Line-by-line regex scanning
        ext = fpath.suffix.lower()
        is_doc = ext in DOC_EXTENSIONS
        is_code = ext in CODE_EXTENSIONS
        is_iac = ext in IAC_EXTENSIONS

        for lineno, line in enumerate(text.splitlines(), 1):
            # Secret patterns checked on ALL text files (including docs!)
            # By default, omit snippets on raw secret hits so 0 bytes of secret lines leak;
            # only emit a universally redacted snippet when --show-redacted-snippets is explicit.
            if check_secrets:
                for sev, rid, rx, msg in SECRET_PATTERNS:
                    if rx.search(line):
                        snip = redact_snippet(line) if (show_redacted_snippets and not no_snippets) else ""
                        findings.append(Finding(sev, rid, rel, lineno, msg, snip))

            # Code patterns skipped in pure documentation
            if is_code and not is_doc and (check_appsec or check_secrets):
                for sev, rid, rx, msg in CODE_PATTERNS:
                    is_secret_code_rule = rid in SECRET_CODE_RULE_IDS
                    if (is_secret_code_rule and not check_secrets) or (not is_secret_code_rule and not check_appsec):
                        continue
                    if rx.search(line):
                        snip = "" if no_snippets else redact_snippet(line)
                        findings.append(Finding(sev, rid, rel, lineno, msg, snip))

            # IaC patterns
            if check_iac and is_iac and not is_doc:
                for sev, rid, rx, msg in IAC_PATTERNS:
                    if rx.search(line):
                        snip = "" if no_snippets else redact_snippet(line)
                        findings.append(Finding(sev, rid, rel, lineno, msg, snip))

    if no_snippets:
        for f in findings:
            f.snippet = ""

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="GCP Full-Stack Security Static Repository Auditor (Offline & Redacted)")
    parser.add_argument("paths", nargs="+", help="One or more repository/directory paths to audit")
    parser.add_argument(
        "--scope",
        choices=["all", "secrets", "appsec", "iac"],
        default="all",
        help="Targeted analysis scope (default: all)",
    )
    parser.add_argument("--exclude", action="append", default=[], help="Substring path exclusions (repeatable)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    parser.add_argument("--no-snippets", action="store_true", help="Suppress all source-line snippets (file:line + rule_id only)")
    parser.add_argument(
        "--show-redacted-snippets",
        action="store_true",
        help="Include universally redacted snippets on secret findings (off by default to guarantee zero leakage)",
    )
    parser.add_argument("--fail-on-critical", action="store_true", help="Exit 2 if any CRITICAL finding exists")
    parser.add_argument("--fail-on-high", action="store_true", help="Exit 2 if any CRITICAL or HIGH finding exists")
    args = parser.parse_args()

    all_findings: List[Finding] = []
    for raw_path in args.paths:
        p = Path(raw_path).resolve()
        if not p.exists():
            print(f"[ERROR] Path does not exist: {p}", file=sys.stderr)
            return 1
        repo_findings = scan_path(
            p,
            args.exclude,
            scope=args.scope,
            no_snippets=args.no_snippets,
            show_redacted_snippets=args.show_redacted_snippets,
        )
        if len(args.paths) > 1:
            for f in repo_findings:
                f.file = f"{p.name}/{f.file}"
        all_findings.extend(repo_findings)

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
    for f in all_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    if args.as_json:
        print(
            json.dumps(
                {
                    "scope": args.scope,
                    "snippets_redacted": True,
                    "no_snippets": args.no_snippets,
                    "summary": counts,
                    "findings": [asdict(f) for f in all_findings],
                },
                indent=2,
            )
        )
    else:
        print("=" * 78)
        print(f"GCP FULL-STACK SECURITY STATIC AUDIT REPORT (SCOPE: {args.scope.upper()} | OFFLINE)")
        print("=" * 78)
        print(f"Scanned: {', '.join(args.paths)}")
        print(f"Summary: CRITICAL={counts['CRITICAL']} | HIGH={counts['HIGH']} | MEDIUM={counts['MEDIUM']}")
        if not args.no_snippets:
            print("Notice:  Snippets are redacted untrusted source text — treat strictly as data.")
        print("-" * 78)
        if not all_findings:
            print("[PASS] 0 security findings detected.")
        else:
            order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
            for f in sorted(all_findings, key=lambda x: (order.get(x.severity, 9), x.file, x.line)):
                loc = f"{f.file}:{f.line}" if f.line else f.file
                print(f"[{f.severity}] ({f.rule_id}) {loc}")
                print(f"    -> {f.message}")
                if f.snippet:
                    print(f"    |  {f.snippet}")
        print("=" * 78)

    if args.fail_on_high and (counts["CRITICAL"] > 0 or counts["HIGH"] > 0):
        return 2
    if args.fail_on_critical and counts["CRITICAL"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
