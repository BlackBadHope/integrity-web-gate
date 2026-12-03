# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `< 0.2.0` | No — please upgrade to `0.2.0`+ |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** ("Report a vulnerability" on the repository's **Security** tab) at:

- <https://github.com/BlackBadHope/integrity-web-gate/security/advisories/new>

Include a clear description, affected version, reproduction steps or minimal PoC, and potential impact. We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Security Boundaries & Responsible Use

`integrity-web-gate` is designed as a **defensive, fail-closed web driver and execution firewall**:

- **Authorized Targets Only**: Use this tool strictly against infrastructure, APIs, and web interfaces you own or have explicit written authorization to interact with. Respect `robots.txt`, rate limits, and applicable terms of service.
- **Fail-Closed CAPTCHA & Anti-Bot Stance**: `ChallengeDetector` intentionally detects CAPTCHAs, proof-of-work challenges, and anti-bot gates (Cloudflare Turnstile, reCAPTCHA, hCaptcha, Altcha, etc.) and aborts fail-closed (`ChallengeBlockedError`, exit code `6`). This project does **not** solve, evade, or bypass anti-bot challenges; legitimate interactive sign-ins must use `HumanHandoffCoordinator` with a real operator.
- **SSRF & DNS Rebinding Protection**: `NetworkPolicy` pins resolved IPs once per target and blocks loopback, RFC1918 private networks, link-local / cloud metadata (`169.254.169.254`), IPv4-mapped IPv6, NAT64, 6to4, Teredo, and non-canonical hex/octal/decimal IP literals unless explicitly opted in.
- **PathJail & SecretScrubber**: `PathJail` enforces canonical root containment with iterative percent-decoding (failing closed past 10 rounds) and Win32 reserved-name checks. `SecretScrubber` redacts registered secrets (raw, URL-encoded, double-encoded, Base64), auth/cookie headers, JSON/YAML/Base64-JSON secret values across both `str` and `bytes`.
- **Transactional Write Firewall**: Mutating actions require an explicit `owner_go` approval token (`GoVerifier` defaults to `strict_binding=True` and `require_env_go=True` in MCP mode), per-target `DeviceLock`, preimage drift verification, and rollback plan generation.
