# Changelog

All notable changes to **Attack Path Visualizer** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-20

### Added

- **Client-Side Nmap XML (`-oX`) Parser & Normalizer:** Validates XML syntax with `fast-xml-parser` and normalizes hosts, IPv4/IPv6 addresses, MAC/NIC vendors, hostnames, OS fingerprints, and port/service telemetry into a typed `ScanSession` model.
- **Interactive Network Topology Map:** React Flow (`@xyflow/react`) workspace with status, service, port, IP, and hostname filters, anti-overlap radial/arc spacing, **Fit** / **Reset View** controls, minimap, and node/relationship inspection panels.
- **Evidence-Based Attack-Surface Analysis:** Categorizes open services across `remote-administration`, `identity-directory`, `web-application`, `database-exposure`, and `network-service`; computes evidence-completeness confidence (`High`, `Medium`, `Low`, `Insufficient Evidence`); and records missing evidence and scope limitations without fabricating exploit chains or inferred peer-to-peer hops.
- **Analyst Annotations & Security Findings:** Local timestamped analyst notes on hosts, services, and attack-surface candidates plus full findings CRUD with severity justification, lifecycle status tracking, traceable evidence links, and remediation/verification steps.
- **Assessment Report Builder & Backup Recovery:** Customizable live report preview, print/PDF output (`@media print`), structured JSON report export, and versioned (`schemaVersion: 1`) backup export/restore with duplicate-ID collision handling and transactional `localStorage` rollback.
- **Unified Cross-View Search & Synthetic Sample:** Keyboard-accessible search across hosts, ports, services, attack-surface candidates, and findings, plus a clearly labeled **Synthetic Lab Sample** (`examples/synthetic-lab-scan.xml`) for safe evaluation.
- **Documentation, Release & CI Foundations:** Added `CONTRIBUTING.md`, `SECURITY.md`, `README.md` walkthrough GIF and production screenshots, Open Graph / Twitter metadata (`public/og-preview.png`), application favicon (`src/app/favicon.ico`), and GitHub Actions CI (`.github/workflows/ci.yml`).

### Fixed

- Hardened Nmap XML parsing and normalization against non-object `<nmaprun>` roots, empty `<host/>` entries, invalid timestamps, out-of-range ports and confidence values, duplicate ports, and host deduplication errors.
- Preserved finding-to-annotation evidence references and rolled back `localStorage` keys if backup restoration fails midway.
- Validated Nmap XML file size (`50 MB`) and `.xml` extension before `FileReader` reads files into memory, reset file input values to allow re-selecting the same file, surfaced `localStorage` persistence failures in `ImportView` instead of navigating as if saved, and cleaned up scan-associated findings, annotations, and active UI state when deleting scans (including the final stored scan).
- Removed internal development milestone labels (`Phase 3` / `Phase 4`) from user-facing views, evidence labels, and exported JSON/PDF assessment reports.

### Security

- Resolved transitive `devDependencies` advisories (`cross-spawn` and `minimatch`) via compatible lockfile updates (`npm audit`: `0` vulnerabilities).
