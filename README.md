# Attack Path Visualizer

**Local-first Nmap XML (`-oX`) analyzer with interactive network topology, evidence-based attack-surface analysis, and PDF/JSON security reports — running 100% locally in your browser.**

[Live Demo](https://attack-path-visualizer-steel.vercel.app/) · [Demo](#demo) · [Screenshots](#screenshots) · [Quick Start](#getting-started) · [Architecture](#architecture) · [Roadmap](#roadmap) · [Contributing](./CONTRIBUTING.md) · [MIT License](./LICENSE)

![Attack Path Visualizer social preview showing Nmap XML to Network Topology and Attack-Surface Analysis, Local-First, and PDF/JSON Reports](public/og-preview.png)

---

## Why Attack Path Visualizer?

Reading large Nmap XML files by hand is slow, and uploading client or lab scan data to third-party web tools is often not an option. **Attack Path Visualizer** gives you a standalone, local-first workspace that parses, visualizes, analyzes, and reports on Nmap `-oX` output entirely in browser memory and `localStorage`—with zero backend server and zero external telemetry.

### Who It's For

- **Penetration testers & security analysts** organizing authorized network reconnaissance into structured findings and assessment reports.
- **Security students & CTF players** turning lab Nmap scans into clear topology maps and reproducible documentation.
- **Blue-team & lab engineers** reviewing exposed services and evidence gaps offline without transmitting sensitive scan artifacts.

---

## Demo

End-to-end walkthrough running on a production build with the built-in **Synthetic Lab Sample** (`synthetic-authorized-lab-scan.xml`): loading the scan, exploring the network topology, inspecting a host's discovered services, reviewing attack-surface candidates, documenting a finding with traceable evidence, and previewing the assessment report.

![Attack Path Visualizer walkthrough showing synthetic Nmap XML import, network topology, host inspection, attack-surface analysis, findings, and report preview](docs/assets/attack-path-visualizer-demo.gif)

---

## Key Features

- **Hardened Client-Side Nmap XML Parsing (`-oX`):** Uses `fast-xml-parser` to validate and normalize hosts, IPv4/IPv6 addresses, MAC/vendors, hostnames, OS fingerprints, and port/service banners. Handles malformed `<nmaprun>` roots, empty `<host/>` entries, invalid timestamps, out-of-range ports and confidence values, duplicate ports, and host deduplication.
- **Interactive Network Topology:** React Flow (`@xyflow/react`) graph with filtering by status, service, port, IP, or hostname; anti-overlap radial/arc layout; viewport fit and reset controls; and node/relationship-link inspection.
- **Evidence-Based Attack-Surface Analysis:** Groups open services into five categories (`remote-administration`, `identity-directory`, `web-application`, `database-exposure`, `network-service`), scores evidence completeness (`High`, `Medium`, `Low`, `Insufficient Evidence`), and explicitly documents missing evidence and limitations rather than inventing exploit paths.
- **Analyst Annotations:** Add, edit, and delete timestamped local notes on hosts, services, and attack-surface candidates—visually separated from imported `nmap-xml` evidence.
- **Security Findings & Remediation:** Full CRUD workflow with analyst-justified severity, lifecycle statuses (`Open`, `In Progress`, `Resolved`, `Accepted Risk`, `Not Applicable`), traceable evidence links, and remediation/verification steps.
- **Assessment Reports & Export:** Live report preview with editable cover metadata, print-ready PDF output (`@media print`), and structured JSON export.
- **Versioned Backup & Recovery:** Exports and restores self-contained `schemaVersion: 1` JSON backups with validation, duplicate-ID detection, safe new-ID copying (remapping annotation IDs and preserving finding evidence links), and rollback if storage writes fail.
- **Unified Cross-View Search:** Keyboard-accessible search across hosts, IPs, hostnames, ports, services, attack-surface candidates, and findings.

---

## How It Works

```mermaid
flowchart LR
    A["Nmap XML (-oX) or Synthetic Lab Sample"] --> B["nmap-parser.ts & normalizer.ts"]
    B --> C["ScanSession (browser localStorage)"]
    C --> D["Network Map (graph-builder.ts)"]
    C --> E["Attack Paths (attack-path-analyzer.ts)"]
    C --> F["Findings & Notes (finding / annotation storage)"]
    C --> G["Unified Search (workspace-search.ts)"]
    D --> H["Reports (Print/PDF & JSON)"]
    E --> H
    F --> H
    C --> I["Versioned Backup & Restore (schemaVersion: 1)"]
    F --> I
```

Every stage runs locally in the browser. Imported `nmap-xml` observations stay explicitly separated from analyst notes, severity justifications, and findings, and the analyzer never fabricates lateral-movement edges from a shared scan file.

---

## Screenshots

All screenshots below were captured from a production build using the built-in **Synthetic Lab Sample** (`synthetic-authorized-lab-scan.xml`)—no real target or personal data is shown.

### Overview & Assessment Summary
Scan telemetry cards (`3 / 3` hosts, `11` open ports, `13` services, `3` OS guesses), assessment progress, documented finding summary, backup export, and scan execution profile.

![Attack Path Visualizer Overview showing telemetry metrics, assessment progress, severity counts, and scan execution profile](docs/assets/screenshots/overview-dashboard.png)

### Interactive Network Topology Map
Fitted React Flow graph showing the scan scope hub, discovered hosts, open service nodes, filter controls, and minimap.

![Attack Path Visualizer Network Map showing fitted React Flow topology graph, filters, and minimap](docs/assets/screenshots/network-topology.png)

### Host Details & Discovered Services
Discovered Hosts inventory paired with the Host Inspection panel for `10.10.110.5` (`dc01.corp.local`), displaying hardware/MAC details, inferred OS fingerprint, and open services.

![Attack Path Visualizer Discovered Hosts and Host Inspection panel displaying OS fingerprint and discovered ports and services](docs/assets/screenshots/host-details-services.png)

### Evidence-Based Attack-Surface Analysis
Categorized attack-surface candidates with evidence-confidence justification, ordered inspection steps, and explicit scan limitations.

![Attack Path Visualizer Attack Paths view displaying candidate surfaces, High evidence confidence justification, and ordered analysis steps](docs/assets/screenshots/attack-surface-analysis.png)

### Security Findings & Remediation
Findings workspace showing a documented synthetic finding (`Medium`, `Open`), severity justification, affected hosts, traceable Nmap XML evidence references, and remediation guidance.

![Attack Path Visualizer Findings workspace displaying a documented finding with severity justification and traceable evidence references](docs/assets/screenshots/security-findings.png)

### Assessment Report & Export
Assessment Report Builder with customizable cover metadata, **Export JSON** and **Print / Save PDF** controls, synthetic-data notice, and executive summary.

![Attack Path Visualizer Assessment Report Builder showing Export JSON, Print or Save PDF buttons, cover metadata, and executive summary](docs/assets/screenshots/assessment-report-export.png)

---

## Technology Stack

| Layer | Technology | Version |
|---|---|---|
| Framework | Next.js (App Router, Webpack build) | `16.4.6` |
| UI Library | React / React DOM | `19.3.0` |
| Language | TypeScript | `^5` |
| Styling | Tailwind CSS | `^4.0.0` |
| Icons | Lucide React (`lucide-react`) | `^1.67.0` |
| Graph Visualization | React Flow (`@xyflow/react`) | `^12.4.4` |
| XML Parsing | `fast-xml-parser` | `^5.12.1` |
| Testing | Vitest | `^4.1.12` |

---

## Getting Started

Try it immediately in the browser via the [live demo](https://attack-path-visualizer-steel.vercel.app/) and click **Load Synthetic Lab Sample**—no Nmap scan required.

### Prerequisites

- **Node.js:** `>= 20.x` (tested on Node.js `v24.13.0`)
- **npm:** `>= 10.x`

### Installation & Local Development

```bash
git clone https://github.com/root-amar/attack-path-visualizer.git
cd attack-path-visualizer
npm install
npm run dev
```

Open `http://localhost:3000` in your browser.

### Testing & Verification

```bash
npm test            # Run unit test suite (vitest run)
npx tsc --noEmit    # TypeScript type-checking
npm run lint        # Run ESLint
npm run build       # Production build (next build --webpack)
npm audit           # Check dependency advisories
```

---

## Usage Guide

1. **Import an Nmap XML Report:** Run `nmap -sV -O -p- -T4 -oX lab-scan.xml <target-subnet>` only against systems you own or have explicit written authorization to assess. Upload the XML file in **Import Scans**, or click **Load Synthetic Lab Sample** to explore the workflow safely.
2. **Inspect Hosts & Services:** Review discovered IPs, hostnames, MAC/vendor details, OS guesses, and exposed ports in **Discovered Hosts** and **Exposed Services**.
3. **Explore the Network Topology:** Open **Network Map** to filter by status, service, port, IP, or hostname; inspect host/service nodes and link metadata; and use **Fit** or **Reset View**.
4. **Review Attack-Surface Candidates:** Open **Attack Paths** to inspect categorized exposure candidates, ordered analysis steps, evidence confidence (`High`, `Medium`, `Low`, `Insufficient Evidence`), and missing-evidence limitations.
5. **Record Analyst Observations:** Add, edit, or delete timestamped local notes on hosts, services, or attack-surface candidates (visually separated from Nmap XML evidence).
6. **Create Security Findings:** Open **Findings** to document findings with analyst-justified severity, lifecycle status (`Open`, `In Progress`, `Resolved`, `Accepted Risk`, `Not Applicable`), and technical/business impact.
7. **Associate Evidence:** Link findings directly to active scan hosts, services, OS fingerprints, attack-surface candidates, and local analyst notes.
8. **Document Remediation:** Record corrective actions, configuration changes, hardening guidance, and post-remediation verification steps.
9. **Generate Assessment Reports:** Open **Reports** to customize cover metadata, preview the full report, click **Export JSON**, or click **Print / Save PDF**.
10. **Export & Restore Backups:** Use **Export Backup JSON** / **Restore Backup (.json)** in **Overview** or **Import Scans** to save and restore an assessment safely (with duplicate-ID detection, annotation ID remapping, and evidence-link preservation).

---

## Architecture

```text
attack-path-visualizer/
├── .github/
│   └── workflows/
│       └── ci.yml                          # CI workflow (tests, tsc, ESLint, production build)
├── docs/
│   └── assets/
│       ├── attack-path-visualizer-demo.gif # Production walkthrough demo GIF
│       └── screenshots/                    # Production UI captures (synthetic lab sample)
├── examples/
│   └── synthetic-lab-scan.xml              # Standalone synthetic Nmap XML (-oX) example
├── public/
│   ├── og-preview.png                      # Open Graph & social preview card (1280x640)
│   └── screenshots/                        # Earlier static screenshot assets
├── src/
│   ├── app/
│   │   ├── favicon.ico                     # Browser tab icon
│   │   ├── globals.css                    # Dark charcoal theme + @media print PDF styles
│   │   ├── layout.tsx                     # Root HTML layout, Open Graph & Twitter metadata
│   │   └── page.tsx                       # Entry point rendering AppShell
│   ├── components/
│   │   ├── analysis/
│   │   │   └── AnalystNotesSection.tsx    # Local timestamped analyst notes
│   │   ├── graph/                         # React Flow nodes & DetailsPanel
│   │   ├── layout/
│   │   │   └── AppShell.tsx               # Sidebar navigation, unified search, session state
│   │   └── views/
│   │       ├── OverviewView.tsx           # Scan telemetry & assessment coverage summary
│   │       ├── NetworkMapView.tsx         # Interactive React Flow topology explorer
│   │       ├── AttackPathsView.tsx        # Evidence-based attack-surface analysis
│   │       ├── FindingsView.tsx           # Security findings & remediation CRUD
│   │       ├── ReportsView.tsx            # Print/PDF & JSON assessment report builder
│   │       ├── HostsView.tsx              # Searchable/sortable host inventory
│   │       ├── ServicesView.tsx           # Cross-host port & service matrix
│   │       ├── ImportView.tsx             # Nmap XML uploader & JSON backup/restore
│   │       └── EmptyStateView.tsx         # Initial onboarding & synthetic sample trigger
│   ├── lib/
│   │   ├── analysis/attack-path-analyzer.ts
│   │   ├── findings/
│   │   │   ├── evidence-resolver.ts       # Resolves finding refs against active ScanSession
│   │   │   └── finding-validation.ts      # Input sanitization & stored record validation
│   │   ├── fixtures/
│   │   │   └── sample-scans.ts            # Clearly labeled synthetic Nmap XML fixture
│   │   ├── graph/graph-builder.ts         # ScanSession -> React Flow nodes & edges
│   │   ├── parser/
│   │   │   ├── nmap-parser.ts             # fast-xml-parser validation & parsing
│   │   │   ├── normalizer.ts              # Raw XML -> normalized ScanSession
│   │   │   └── xml-upload.ts              # Pre-read file validation & XML import helper
│   │   ├── reports/report-generator.ts    # Structured report & JSON serialization
│   │   ├── search/workspace-search.ts     # Unified cross-view search
│   │   ├── storage/
│   │   │   ├── scan-storage.ts            # localStorage ScanSession persistence
│   │   │   ├── annotation-storage.ts      # localStorage analyst notes
│   │   │   ├── finding-storage.ts         # Scan-isolated finding persistence
│   │   │   ├── backup-manager.ts          # Versioned JSON backup export & safe restore
│   │   │   └── storage-utils.ts           # Shared storage keys & rollback helper
│   │   └── utils/download-json.ts         # Browser-local JSON download helper
│   └── types/                             # TypeScript models (nmap, network, graph, attack-path, finding, backup)
├── CHANGELOG.md
├── CONTRIBUTING.md
└── SECURITY.md
```

Unit tests live alongside each core module under `src/lib/*/__tests__/`.

---

## Deployment

Attack Path Visualizer uses the standard Next.js App Router configuration (`next.config.ts` sets only `reactStrictMode: true`; `output: 'export'` is **not** configured). Running `npm run build` produces the standard `.next/` production output intended to be served by `npm run start` (`next start`) or a Next.js-compatible hosting platform (such as Vercel).

- **Install Command:** `npm install`
- **Build Command:** `npm run build` (`next build --webpack`)
- **Start Command:** `npm run start` (`next start`)
- **Static Export:** Not currently configured. Hosting on a pure static file server (without Next.js runtime/platform support) would require configuring `output: 'export'` in `next.config.ts` and verifying the resulting `out/` build.
- **Environment & Backend Requirements:** No environment variables (`process.env`), API routes, server actions, or backend database are used in `src/`.
- **Persistence After Deployment:** All scan sessions, analyst annotations, and findings remain 100% local to each user's browser `localStorage`—no assessment data is stored on or transmitted to the hosting server.

---

## Security and Privacy

- **100% Client-Side Processing:** All XML parsing, analysis, findings, annotations, and reporting execute locally in browser memory and `localStorage`.
- **No Active Scanning or Exploitation:** Read-only analysis tool; never executes network probes, exploits, or credential attacks.
- **No External Transmission:** Scan files, findings, and analyst notes are never transmitted to remote servers.
- **Strict Separation of Evidence & Interpretation:** Imported `nmap-xml` observations are explicitly distinguished from analyst-entered notes, severity justifications, and findings.

---

## Limitations

- **Passive Port/Banner Telemetry Only:** Nmap port and service discovery does not confirm CVE exploitability, authentication strength, or patch status.
- **No Inferred Multi-Host Lateral Movement:** Host-to-host peer connections are never invented from a shared Nmap scan without supporting routing or credential evidence.
- **Browser Storage Scope:** Persistence uses `localStorage` and retains up to 10 recent scan sessions (`scan-storage.ts`). Clearing browser site data removes unbacked-up assessments—use **Export Backup JSON** to preserve or transfer assessments across browsers or machines.
- **50 MB XML Guard:** Browser XML upload enforces a 50 MB limit to protect tab memory.

---

## Roadmap

Planned improvements under consideration (contributions welcome—open an issue first to discuss scope):

- **Community Templates:** Add issue and pull request templates under `.github/`.
- **Expanded Nmap XML Coverage:** Parse additional Nmap metadata such as NSE `<script>` outputs while preserving strict separation from analyst conclusions.
- **Larger Scan Storage:** Explore an optional IndexedDB storage adapter to reduce `localStorage` quota and session-count constraints.
- **Multi-Scan Comparison:** Diff two imported scans of the same target scope to highlight newly exposed or closed services.

---

## Contributing & License

- **Contributions:** Issues and pull requests that improve Nmap XML compatibility, evidence traceability, accessibility, documentation, or test coverage are welcome. Please read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [MIT License](./LICENSE) (`Copyright (c) 2026 0XAMAR`).

---

## Author & Related Links

- **Author:** Amar P. (`0xAMAR`)
- **Live Application:** [attack-path-visualizer-steel.vercel.app](https://attack-path-visualizer-steel.vercel.app/)
- **Portfolio Showcase:** [root-amar.vercel.app/projects/attack-path-visualizer](https://root-amar.vercel.app/projects/attack-path-visualizer)
- **GitHub Profile:** [github.com/root-amar](https://github.com/root-amar)
- **Related Repositories:** [INE Labs](https://github.com/root-amar/INE) · [TryHackMe Walkthroughs](https://github.com/root-amar/tryhackme-walkthroughs) · [Pentest Garage Walkthroughs](https://github.com/root-amar/pentest-garage-walkthroughs) · [Portfolio Source](https://github.com/root-amar/amar-portfolio)
