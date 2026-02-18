# OWASP ASVS v5.0.0 — Level 1 & 2 Checklist for Static Code Audit

Reference: https://github.com/OWASP/ASVS/tree/v5.0.0
Only L1 and L2 requirements. L3 excluded (too stringent for standard audits).
Grouped by what's testable via static code analysis.

## STATIC ANALYSIS CHECKS (verify in code)

### V1 — Encoding & Sanitization
- 1.2.1 [L1] Output encoding context-appropriate (HTML elements, attributes, CSS, headers)
- 1.2.2 [L1] URL encoding for dynamic URLs, block javascript:/data: protocols
- 1.2.3 [L1] JS/JSON output encoding when building dynamic JS content
- 1.2.4 [L1] Parameterized queries for SQL/HQL/NoSQL (no string concatenation)
- 1.2.5 [L1] OS command injection protection (parameterized OS calls)
- 1.2.6 [L2] LDAP injection protection
- 1.2.7 [L2] XPath injection protection
- 1.2.9 [L2] Regex special char escaping for user input in regex
- 1.3.1 [L1] HTML sanitization for WYSIWYG/user HTML input
- 1.3.2 [L1] No eval() or dynamic code execution with user input
- 1.3.3 [L2] Dangerous context sanitization (allowlist chars, length limits)
- 1.3.5 [L2] Sanitize user-supplied template/Markdown/CSS/BBCode
- 1.3.6 [L2] SSRF protection (allowlist protocols/domains/ports)
- 1.3.7 [L2] Template injection protection (no user input in template construction)
- 1.3.11 [L2] SMTP/IMAP injection protection
- 1.5.1 [L1] XML parser restrictive config (disable external entities/XXE)
- 1.5.2 [L2] Safe deserialization (allowlist types, no insecure deserializers with untrusted data)

### V2 — Validation & Business Logic
- 2.2.1 [L1] Input validated against allow-list/expected structure for security decisions
- 2.2.2 [L1] Input validation at trusted service layer (not client-side only)
- 2.3.1 [L1] Business logic flows enforce sequential steps (no step skipping)
- 2.3.3 [L2] Database transactions for business operations (atomic commit/rollback)
- 2.3.4 [L2] Race condition protection for limited resources (locking)
- 2.4.1 [L2] Anti-automation/rate limiting for sensitive operations

### V3 — Web Frontend Security
- 3.2.1 [L1] Context validation for direct resource requests (Sec-Fetch-* or CSP sandbox)
- 3.2.2 [L1] Safe text rendering (createTextNode/textContent, not innerHTML for text)
- 3.3.1 [L1] Cookie 'Secure' attribute set
- 3.3.2 [L2] Cookie 'SameSite' attribute appropriate per purpose
- 3.3.4 [L2] Session cookies have 'HttpOnly' attribute
- 3.4.1 [L1] HSTS header (Strict-Transport-Security, min 1 year)
- 3.4.2 [L1] CORS Access-Control-Allow-Origin validated against allowlist (not wildcard with sensitive data)
- 3.4.3 [L2] Content-Security-Policy with object-src 'none', base-uri 'none'
- 3.4.4 [L2] X-Content-Type-Options: nosniff on all responses
- 3.4.5 [L2] Referrer-Policy set to prevent sensitive data leakage
- 3.4.6 [L2] frame-ancestors CSP directive (replaces X-Frame-Options)
- 3.5.1 [L1] CSRF protection (anti-forgery tokens or non-safelisted headers)
- 3.5.2 [L1] CORS preflight cannot be bypassed for sensitive functionality
- 3.5.3 [L1] Sensitive operations use POST/PUT/PATCH/DELETE (not GET)

### V4 — API & Web Service
- 4.1.1 [L1] Same access controls for API and UI (no hidden API bypasses)
- 4.2.1 [L1] RESTful methods enforced per endpoint (405 for disallowed methods)
- 4.2.2 [L1] JSON schema validation for API input
- 4.2.3 [L1] Batch/array parameter limits to prevent mass assignment
- 4.3.1 [L1] Content-Type header validated server-side
- 4.3.2 [L2] HTTP methods limited to expected set per endpoint
- 4.3.3 [L2] Content-Type matches expected data format
- 4.4.1 [L1] GraphQL: depth/amount limits to prevent DoS
- 4.4.2 [L2] GraphQL: authorization per field/node (not just query level)

### V5 — File Handling
- 5.1.1 [L1] File upload size limits enforced
- 5.1.2 [L1] File type validation (magic bytes, not just extension)
- 5.1.3 [L1] Uploaded files not directly executable from upload directory
- 5.1.4 [L2] File storage outside web root or with access controls
- 5.2.1 [L1] Filename from user input not used directly (prevent path traversal)
- 5.2.2 [L1] File metadata (EXIF) stripped or validated
- 5.3.1 [L1] Served files use correct Content-Type and Content-Disposition
- 5.3.2 [L2] Direct file URL access requires authorization check

### V6 — Authentication
- 6.1.1 [L1] Passwords min 8 chars, max ≥64 chars
- 6.1.2 [L1] Allow all printable Unicode chars in passwords (including spaces)
- 6.1.3 [L1] Password field allows paste and browser password managers
- 6.2.1 [L1] Anti-automation for credential stuffing/brute force (rate limiting, CAPTCHA, lockout)
- 6.2.2 [L1] Weak password check against breached password list (top 3000+)
- 6.2.3 [L2] Password change requires current password verification
- 6.2.4 [L2] Credential recovery doesn't reveal if account exists
- 6.3.1 [L1] Passwords hashed with approved algorithm (bcrypt, scrypt, argon2)
- 6.3.2 [L1] Unique salt per password hash
- 6.3.3 [L2] Password hash work factor configured for brute-force resistance
- 6.4.1 [L1] Generic error messages for auth failures (no user enumeration)
- 6.4.2 [L1] Secure auth credential transmission (HTTPS only)
- 6.5.1 [L1] MFA recovery codes single-use
- 6.5.2 [L2] MFA supports TOTP/WebAuthn (not just SMS)
- 6.6.1 [L1] Authentication lookup secrets hashed before storage
- 6.6.2 [L2] Lookup secrets have sufficient entropy (≥112 bits)

### V7 — Session Management
- 7.1.1 [L1] Session tokens generated server-side (not client)
- 7.1.2 [L1] Session tokens ≥128 bits entropy
- 7.1.3 [L1] Session tokens stored securely (not in URL, logs, or HTML)
- 7.2.1 [L1] Session invalidated on logout
- 7.2.2 [L1] Absolute session timeout (configurable, default reasonable)
- 7.2.3 [L2] Idle session timeout
- 7.2.4 [L2] User can view and revoke active sessions
- 7.3.1 [L1] New session token after authentication (prevent fixation)
- 7.3.2 [L1] Session token invalidated after password change
- 7.3.3 [L2] Non-revocable tokens (JWT) short-lived (<24h for sensitive)

### V8 — Authorization
- 8.1.1 [L1] Access controls enforced server-side (trusted layer)
- 8.1.2 [L1] All data/functionality has access control (deny by default)
- 8.1.3 [L1] Principle of least privilege
- 8.2.1 [L1] No IDOR: indirect references or authorization checks on direct references
- 8.3.1 [L2] Admin functions have proper RBAC (not just hidden URLs)

### V9 — Self-contained Tokens (JWT)
- 9.1.1 [L2] JWT validated with known trusted key (not from jwt header)
- 9.1.2 [L2] JWT algorithm explicitly set (no 'none' or symmetric when asymmetric expected)
- 9.2.1 [L2] JWT claims validated (iss, aud, exp, nbf)
- 9.2.2 [L2] JWT not sole session mechanism if revocation needed

### V11 — Cryptography
- 11.1.1 [L1] No custom/deprecated crypto (use standard algorithms)
- 11.1.2 [L1] Approved crypto algorithms only (AES-128+, RSA-2048+, SHA-256+)
- 11.1.3 [L2] Random values from CSPRNG (not Math.random/rand())
- 11.1.4 [L2] Crypto keys not hardcoded in source
- 11.2.1 [L1] No deprecated hash functions for security (MD5, SHA1 for passwords/tokens)
- 11.2.2 [L2] Key rotation mechanism exists

### V12 — Secure Communication
- 12.1.1 [L1] TLS for all connections (no plaintext fallback)
- 12.1.2 [L1] TLS 1.2+ only (no SSL, TLS 1.0/1.1)
- 12.1.3 [L2] Strong cipher suites only (no weak ciphers)
- 12.2.1 [L1] All external connections use TLS (outbound API calls, DB, cache)

### V13 — Configuration
- 13.1.1 [L1] No secrets in source code or config files committed to VCS
- 13.1.2 [L1] Debug/dev features disabled in production
- 13.1.3 [L1] Security headers on all responses
- 13.1.4 [L2] Server version headers suppressed
- 13.2.1 [L1] Dependencies up to date, no known critical CVEs
- 13.2.2 [L1] Unnecessary features/frameworks/components removed
- 13.3.1 [L2] Admin interfaces not publicly accessible (or with extra auth)
- 13.3.2 [L2] Application does not expose detailed error messages to users

### V14 — Data Protection
- 14.1.1 [L1] Sensitive data identified and classified
- 14.1.2 [L1] Sensitive data not in URL parameters
- 14.2.1 [L1] Sensitive data not cached in responses (Cache-Control: no-store)
- 14.2.2 [L1] Autocomplete disabled for sensitive form fields
- 14.3.1 [L1] Sensitive data not in server logs
- 14.3.2 [L2] PII anonymized/pseudonymized where full data not needed
- 14.4.1 [L1] Sensitive data encrypted at rest (or compensating controls)

### V15 — Secure Coding & Architecture
- 15.1.1 [L2] Application uses centralized security controls (not per-feature reimplementation)
- 15.1.2 [L2] Components communicate securely (authenticated, encrypted)
- 15.2.1 [L1] Source code free from backdoors, Easter eggs, undocumented features
- 15.2.2 [L2] Third-party code reviewed for security (no known malicious packages)
- 15.3.1 [L2] Application fails securely (errors don't bypass security controls)

### V16 — Security Logging & Error Handling
- 16.1.1 [L1] Auth events logged (login, failed login, logout)
- 16.1.2 [L1] Access control failures logged
- 16.1.3 [L2] Input validation failures logged
- 16.1.4 [L2] Logs contain sufficient context (who, what, when, where)
- 16.2.1 [L1] Logs don't contain sensitive data (passwords, tokens, PII)
- 16.2.2 [L1] Logs protected from tampering
- 16.2.3 [L2] Logs stored securely with access controls
- 16.3.1 [L1] Errors don't reveal stack traces or sensitive info to users
- 16.3.2 [L2] Exception handling covers all code paths (no unhandled exceptions leak data)

## CONFIG/RUNTIME CHECKS (verify in config files or infra)

### V10 — OAuth & OIDC (if applicable)
- 10.1.1 [L1] OAuth flows use authorization code + PKCE (not implicit)
- 10.2.1 [L1] Redirect URIs validated against allowlist
- 10.3.1 [L1] Token storage is secure (not localStorage for sensitive tokens)
- 10.4.1 [L2] Scopes are minimal and well-defined
- 10.5.1 [L2] Refresh token rotation implemented

### V17 — WebRTC (if applicable)
- Only check if WebRTC is detected in the codebase
- 17.1.1 [L2] TURN server credentials not hardcoded
- 17.2.1 [L2] Media streams encrypted (SRTP/DTLS)
