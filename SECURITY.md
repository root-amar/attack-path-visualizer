# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Architecture & Data Privacy

**Attack Path Visualizer** is designed as a client-side, local-first analysis workspace:

- **100% Browser-Local Processing:** Nmap XML (`-oX`) parsing, normalization, graph generation, attack-surface analysis, analyst annotations, findings, and report generation run inside browser memory and `localStorage`.
- **No Backend Server or External Telemetry:** The application does not include API routes, server actions, or a backend database (`src/` makes no outbound network requests or `process.env` reads), and scan data is not uploaded to or stored on a remote server.
- **Read-Only Passive Analysis:** The tool never executes network scans, probes, credential checks, or exploitation payloads.
- **Upload & Storage Controls:**
  - Browser XML uploads enforce a `50 MB` file-size limit before reading file contents into memory.
  - Imported text fields and backup records are validated and stripped of unsafe ASCII control characters before persistence (`finding-validation.ts`, `annotation-storage.ts`, `backup-manager.ts`).
  - Browser `localStorage` retains up to `10` recent scan sessions (`scan-storage.ts`); clearing browser site data removes unexported assessments.
  - Note: While the application contains no backend transmission, local browser extensions, shared workstations, or browser storage inspection on the user's own device remain outside the app's control. Use **Export Backup JSON** carefully and protect exported files containing sensitive network data.

## Authorized Use Only

Only import Nmap scan reports generated against systems you own or have explicit written authorization to assess.

## Reporting a Vulnerability

Please **do not** disclose unpatched security vulnerabilities—or attach confidential Nmap scan outputs—in public GitHub issues or pull requests.

To report a security issue privately:

1. Check the repository's **Security** tab on GitHub (`https://github.com/root-amar/attack-path-visualizer/security`) and use **Report a vulnerability** (GitHub Private Vulnerability Reporting) if enabled.
2. If private vulnerability reporting is not available on that tab, open a minimal, non-sensitive public issue titled `[Security] Request private contact channel` without including vulnerability details, reproduction payloads, or target data so a private communication channel can be arranged.

When submitting a report, please include:

- A clear description of the issue and potential impact.
- Minimal reproduction steps using synthetic or sanitized sample XML/JSON data (never real target scan outputs).
- Browser/Node.js version and affected commit or release tag (`v0.1.0`).
