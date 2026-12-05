# Vaultly release readiness

This checklist distinguishes implemented behavior from release requirements. A checked item is not a substitute for an independent security review.

## Current implementation snapshot

- [x] Eight browser-based utility tools are present.
- [x] Password Manager local MVP encrypts vault JSON with AES-256-GCM.
- [x] Password Manager derives a key using PBKDF2-HMAC-SHA-256 with 600,000 iterations and a random salt.
- [x] Vault ciphertext uses a fresh 96-bit IV on each save.
- [x] Vault auto-locks after five minutes of inactivity and immediately when the document becomes hidden; lock clears credential form fields.
- [x] OSINT performs passive RDAP and DNS-over-HTTPS lookups (A, AAAA, MX, TXT, NS, CAA and a separate `_dmarc` TXT query); SPF/DMARC TXT markers are surfaced.
- [x] Remote OSINT requests have a ten-second timeout.
- [x] Regex evaluation runs in a Web Worker with a 250 ms termination timeout.
- [x] Node.js smoke tests cover module presence, vault crypto invariants, JWT parsing, domain validation, OSINT request boundaries, SPF/DMARC parsing, vault-entry validation and regex-worker behavior.
- [ ] CI must be rerun after the current hardening changes; the last observed branch-head run passed before these changes.
- [x] README describes the local-only and provider data-transfer boundaries.
- [ ] Browser-level interaction and accessibility tests have been run.
- [ ] A full manual test has been completed in current Chrome, Firefox and Safari.
- [ ] Dependency and static-analysis review has been completed.
- [ ] Independent cryptographic and application security review has been completed.

## Password Manager release blockers

1. No Recovery Key or recovery workflow exists.
2. No authenticated export/import backup exists; clearing site data can destroy the vault.
3. PBKDF2 is currently used instead of the planned Argon2id KDF.
4. No DEK/KEK separation or key rotation exists.
5. Vault metadata and ciphertext are stored in localStorage; XSS on the origin could access the encrypted blob and potentially capture a password at unlock time.
6. No independent audit, formal threat model validation, or cross-browser cryptographic test has been completed.

Do not describe the MVP as audited, production-grade, zero-knowledge, or resistant to a compromised browser.

## OSINT limitations

1. The browser sends the submitted domain to rdap.org and Google Public DNS.
2. RDAP/DNS results may be incomplete, cached, redacted, or unavailable.
3. SPF and DMARC are currently marker checks, not policy validation.
4. No passive subdomain discovery, certificate transparency, ASN enrichment, or reputation feeds are currently implemented.
5. Do not add server-side URL fetching without SSRF protections, outbound egress restrictions, strict timeouts, DNS/IP revalidation and rate limiting.

## Next engineering sequence

1. Run Node syntax checks and the smoke test suite in CI.
2. Add browser-level tests for create/unlock/wrong-password/lock/edit/delete/auto-lock and OSINT error states.
3. Add a versioned encrypted export/import format with explicit integrity checks and clear warnings.
4. Design a reviewed DEK/KEK + Argon2id + Recovery Key migration before replacing the current vault format.
5. Expand OSINT with DNS NS/CAA/MX detail, certificate transparency and ASN ownership, keeping every provider and transmitted field visible.
6. Add CSP, security headers, accessibility checks and dependency scanning to the deployment workflow.
7. Perform a release review before publishing a production-ready claim.
