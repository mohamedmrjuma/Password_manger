# VAULTLY — Cybersecurity Toolkit

Vaultly is a browser-first cybersecurity toolkit for learners and security professionals. It brings practical network, web-security, cryptography, developer and OSINT utilities into one responsive workspace.

> **Current status:** Early MVP. The initial toolkit utilities run locally in the browser. The Password Manager is a local encrypted-vault MVP. OSINT currently performs passive domain registration and DNS lookups (A, AAAA, MX, TXT, NS, CAA and DMARC TXT) through RDAP and Google Public DNS. Further network intelligence and advanced analysis remain roadmap items. Do not treat tool cards or roadmap entries as proof of capability.

## Product principles
- Local-first: core tools process inputs in the browser and do not upload them.
- Safe by default: passive analysis and learning utilities; no anonymous arbitrary scanning or exploit execution.
- Transparent: each tool explains its purpose, limitations and execution model.
- Accessible: responsive layouts, keyboard navigation, clear errors and copyable results.
- Modular: new tools follow a shared registry and documented tool contract.

## Available tools (MVP)
| Tool | Category | Execution |
|---|---|---|
| Hash Generator | Cryptography | Browser Web Crypto (SHA-256/384/512) |
| Base64 Encoder/Decoder | Developer | Browser |
| URL Encoder/Decoder | Web Security | Browser |
| JWT Inspector | Web Security | Browser decode only; no signature verification |
| Password Generator | Cryptography | Browser crypto randomness |
| IPv4 Subnet Calculator | Network | Browser |
| JSON Formatter | Developer | Browser |
| Regex Tester | Developer | Browser JavaScript RegExp in a timed Web Worker |
| Password Manager | Core | Local AES-256-GCM encrypted vault; PBKDF2 key derivation |
| OSINT Domain Footprint | OSINT | Passive RDAP + Google Public DNS lookups with request timeouts |

Base64 and URL encoding are not encryption. Hashing is not encryption. JWT decoding does not validate a token's signature, issuer or audience.

## Run locally
Run a static HTTP server from the repository root with Python: python -m http.server 8000. Then open http://localhost:8000.

## Architecture
The current MVP uses HTML, CSS and vanilla JavaScript for a simple static deployment. Local cryptographic operations use the Web Crypto API. The Password Manager stores only encrypted vault ciphertext in browser localStorage. OSINT lookups call fixed public RDAP and DNS-over-HTTPS provider endpoints directly from the browser.

The target architecture is React + TypeScript + Vite for the frontend and FastAPI for bounded passive lookup services. See docs/architecture-v2.md.

## Documentation
- docs/product-spec.md — product specification
- docs/tool-catalog.md — platform tool catalogue
- docs/tool-specifications.md — detailed MVP tool behavior
- docs/architecture-v2.md — target architecture
- docs/security-model.md — security model and safe-use policy
- docs/roadmap-v2.md — implementation roadmap

## Password Manager status and limitations
The current Password Manager is a browser-local MVP. It encrypts the vault JSON with AES-256-GCM and derives the encryption key from a master password using PBKDF2-HMAC-SHA-256 (600,000 iterations) and a random salt. The encrypted blob is stored in localStorage. There is no account sync, server storage, recovery key, independent security audit, or cross-device recovery. Clearing browser storage can permanently destroy the vault. Do not use it as the sole storage location for critical credentials. The FastAPI account/vault backend remains a separate legacy scaffold and is not connected to this frontend. It is not ready for public deployment: API rate limiting and a checked-in initial Alembic schema migration are still outstanding.

## OSINT status and limitations
The OSINT Domain Footprint module requests domain registration data from rdap.org and DNS answers from Google Public DNS, including a separate TXT lookup for `_dmarc.<domain>`. It extracts basic SPF and DMARC TXT markers but does not validate complete policies or assess deliverability. The entered domain is transmitted to those providers. It is passive: no port scans, crawling, exploitation or mailbox probing. Provider availability, redaction, caching and rate limits affect results.
## Security and privacy
- Local tools are designed to execute in the browser; they do not call the Vaultly API.
- Do not paste secrets into JWT Inspector or share screenshots of generated passwords.
- Remote lookups, when introduced, must disclose the destination provider and transmitted fields.
- Server-side URL/domain lookups require strict SSRF protections, DNS/IP validation, redirect limits, egress controls, timeouts and rate limits.
- A tool is not considered production-ready until validation, tests, error handling, privacy review and security review are complete.

## Deployment
The static MVP can be deployed to GitHub Pages from the development branch (root folder) after Pages is configured. A static deployment does not provide server-side network tools, accounts or persistent saved reports.

## Development branch
Current development branch: codex/vaultly-development. The main branch is intentionally preserved while the redesign and tool implementations are evaluated.

## License
No license has been selected yet. Do not assume the project is open for reuse until a license is added.
