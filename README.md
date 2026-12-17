# Attack Path Visualizer by 0XAMAR

A standalone, client-side cybersecurity assessment workspace for parsing authentic Nmap XML (`-oX`) scan reports, exploring network topology, evaluating evidence-based attack surfaces, documenting security findings, and generating assessment reports.

---

## Project Overview

Attack Path Visualizer is built for security analysts, penetration testers, and students who need a structured, local-first workspace to turn dense Nmap XML scan documents into actionable assessment documentation without sending sensitive target data to external servers.

All parsing, graph generation, analysis, findings management, backup/recovery, and reporting run **100% locally in the browser**.

---

## Key Features

- **Client-Side Nmap XML Parsing (`-oX`):** Validates and normalizes hosts, IPv4/IPv6 addresses, MAC/vendors, hostnames, OS fingerprints, and port/service banners using `fast-xml-parser`.
- **Interactive Network Topology:** React Flow (`@xyflow/react`) visualization with status/service/port/IP/hostname filtering, adaptive anti-overlap spacing, viewport reset/fit, node inspection, and relationship link inspection.
- **Evidence-Based Attack-Surface Analysis:** Categorizes observed open services (`remote-administration`, `identity-directory`, `web-application`, `database-exposure`, `network-service`), assigns evidence-strength confidence (`High`, `Medium`, `Low`, `Insufficient Evidence`), and explicitly lists missing evidence and limitations.
- **Analyst Annotations:** Add, edit, and delete timestamped local notes on Hosts, Services, and Attack Paths—visually separated from imported Nmap XML evidence.
- **Security Findings & Remediation:** Full CRUD findings workflow with analyst-justified severity, lifecycle status tracking, traceable evidence references, and customizable remediation/verification steps.
- **Assessment Reports & Export:** Live report preview with customizable cover metadata, print-ready PDF output (`@media print`), and structured JSON export.
- **Assessment Backup & Recovery:** Versioned (`schemaVersion: 1`) JSON backup export and validated restore with duplicate-ID detection and safe new-ID copying.
- **Unified Cross-View Search:** Keyboard-accessible search across hosts, IPs, hostnames, ports, services, attack-surface candidates, and findings.

---

## Technology Stack

- **Framework:** Next.js `16.4.6` (App Router, Webpack build)
- **Language:** TypeScript `^5`
- **UI & Styling:** React `19.3.0`, Tailwind CSS `^4.0.0`, Lucide Icons (`lucide-react`)
- **Graph Visualization:** React Flow (`@xyflow/react ^12.4.4`)
- **XML Parsing:** `fast-xml-parser ^5.12.1`
- **Testing:** Vitest `^4.1.12`

---

## Architecture

```text
attack-path-visualizer/
├── src/
│   ├── app/
│   │   ├── globals.css                    # Dark charcoal theme + @media print PDF styles
│   │   ├── layout.tsx                     # Root HTML layout & metadata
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
│   │   ├── graph/graph-builder.ts         # ScanSession -> React Flow nodes & edges
│   │   ├── parser/
│   │   │   ├── nmap-parser.ts             # fast-xml-parser validation & parsing
│   │   │   └── normalizer.ts              # Raw XML -> normalized ScanSession
│   │   ├── reports/report-generator.ts    # Structured report & JSON serialization
│   │   ├── search/workspace-search.ts     # Unified cross-view search
│   │   ├── storage/
│   │   │   ├── scan-storage.ts            # localStorage ScanSession persistence
│   │   │   ├── annotation-storage.ts      # localStorage analyst notes
│   │   │   ├── finding-storage.ts         # Scan-isolated finding persistence
│   │   │   └── backup-manager.ts          # Versioned JSON backup export & safe restore
│   │   └── utils/download-json.ts         # Browser-local JSON download helper
│   └── types/                             # TypeScript models (nmap, network, graph, attack-path, finding, backup)
```

---

## Getting Started

### Prerequisites

- **Node.js:** `>= 20.x` (tested on Node.js `v24.13.0`)
- **npm:** `>= 10.x`

### Installation

```bash
git clone https://github.com/root-amar/attack-path-visualizer.git
cd attack-path-visualizer
npm install
```

### Development

```bash
npm run dev
```

Open `http://localhost:3000` in your browser.

### Testing & Verification

```bash
npx vitest run      # Run unit test suite
npx tsc --noEmit    # TypeScript verification
npx eslint .        # Linting
npm run build       # Production build (next build --webpack)
npm audit           # Dependency advisory check
```

---

## Usage Guide

1. **Import an Nmap XML Report:** Run `nmap -sV -O -oX scan.xml <target>` on an authorized environment and upload `scan.xml` in **Import Scans** (or load the clearly labeled **Synthetic Lab Sample**).
2. **Inspect Hosts & Services:** Review discovered IPs, hostnames, MAC/vendor info, OS guesses, and exposed ports in **Discovered Hosts** and **Exposed Services**.
3. **Explore the Network Topology:** Open **Network Map** to filter by status, service, port, IP, or hostname; inspect host/service nodes and link metadata; and reset or fit the viewport.
4. **Review Attack-Surface Candidates:** Open **Attack Paths** to inspect evidence-backed surface candidates, ordered steps, evidence confidence (`High`, `Medium`, `Low`, `Insufficient Evidence`), and missing-evidence limitations.
5. **Record Analyst Observations:** Add, edit, or remove timestamped local notes on Hosts, Services, or Attack Paths (visually separated from Nmap XML evidence).
6. **Create Security Findings:** Open **Findings** to document findings with analyst-justified severity, lifecycle status (`Open`, `In Progress`, `Resolved`, `Accepted Risk`, `Not Applicable`), and technical/business impact.
7. **Associate Evidence:** Link findings directly to active scan hosts, services, OS fingerprints, Phase 3 candidates, and local analyst notes.
8. **Document Remediation:** Record corrective actions, configuration changes, hardening guidance, and post-remediation verification steps.
9. **Generate Assessment Reports:** Open **Reports** to customize cover metadata, preview the full report, export structured JSON, or print/save as PDF.
10. **Export & Restore Assessment Backups:** Use **Export Backup JSON** / **Restore Backup (.json)** in **Overview** or **Import Scans** to back up and safely restore an assessment (with duplicate-ID detection and safe new-ID copying).

---

## Visual Preview

### Overview & Assessment Summary
![Attack Path Visualizer Overview showing discovered hosts, open ports, OS distribution, and assessment progress](public/screenshots/overview.png)

### Interactive Network Topology Map
![Attack Path Visualizer Network Map showing React Flow topology graph, filters, and node inspection](public/screenshots/network-map.png)

### Evidence-Based Attack-Surface Analysis
![Attack Path Visualizer Attack Paths view displaying ordered analysis steps, evidence confidence, and limitations](public/screenshots/attack-paths.png)

### Security Findings & Assessment Report
![Attack Path Visualizer Findings and Report workspace showing documented findings, evidence references, and print-ready report](public/screenshots/findings-report.png)

---

## Deployment

Attack Path Visualizer builds to a static Next.js App Router bundle (`/` and `/_not-found`) with **zero required environment variables** and **no backend database**.

- **Build Command:** `npm run build` (`next build --webpack`)
- **Start Command:** `npm run start`
- **Install Command:** `npm install`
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
- **No Inferred Multi-Host Lateral Movement:** Host-to-host peer connections are never invented from a shared Nmap scan without supporting routing/credential evidence.
- **Browser Storage Scope:** Persistence uses `localStorage`; clearing browser site data removes unbacked-up assessments. Use **Export Backup JSON** to preserve or transfer assessments across browsers/machines.
- **50 MB XML Guard:** Browser XML upload enforces a 50 MB limit to protect tab memory.

---

## Contributing & License

- **Contributions:** Issues and pull requests that improve Nmap XML compatibility, evidence traceability, accessibility, or test coverage are welcome.
- **License:** Licensed under the [MIT License](./LICENSE) (`Copyright (c) 2026 0XAMAR`).

---

## Author, Portfolio & Related Repositories

- **Author:** Amar P. (`0XAMAR`) — Penetration Tester & Security Researcher
- **Live Application:** [https://attack-path-visualizer-steel.vercel.app/](https://attack-path-visualizer-steel.vercel.app/)
- **Portfolio Showcase:** [https://root-amar.vercel.app/projects/attack-path-visualizer](https://root-amar.vercel.app/projects/attack-path-visualizer)
- **GitHub Profile:** [https://github.com/root-amar](https://github.com/root-amar)
- **Related Repositories:** [INE Labs](https://github.com/root-amar/INE) · [TryHackMe Walkthroughs](https://github.com/root-amar/tryhackme-walkthroughs) · [Pentest Garage Walkthroughs](https://github.com/root-amar/pentest-garage-walkthroughs) · [Portfolio Source](https://github.com/root-amar/amar-portfolio)
