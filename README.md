# Attack Path Visualizer

A standalone, client-side cybersecurity utility for parsing authentic Nmap XML (`-oX`) scan reports, normalizing host and service telemetry, and visualizing network exposure as an interactive topology graph.

---

## Problem Being Solved

Raw Nmap XML output is dense and difficult to navigate when assessing multi-host subnets. Security practitioners often need a fast, local way to:

- Inspect discovered hosts, OS fingerprints, and open/filtered ports without uploading sensitive scan data to external servers.
- Visualize host-to-service relationships across a scanned target range.
- Search and filter exposed services, banners, and host metadata in one workspace.

Attack Path Visualizer processes Nmap XML files entirely in the browser—no scan data is transmitted to remote servers, and no fabricated vulnerabilities or unverified metrics are generated.

---

## Main Features

- **100% Client-Side Nmap XML Parsing:** Parses authentic Nmap `-oX` XML files locally using `fast-xml-parser` with entity expansion disabled and array normalization for repeatable tags (`host`, `address`, `port`, `hostname`, `osmatch`, `cpe`).
- **Overview Dashboard:** Displays quantitative telemetry derived directly from the active scan (discovered hosts, open/filtered ports, identified services, OS guesses, top open ports, and scan execution arguments).
- **Interactive Network Map:** Built with `@xyflow/react` (React Flow), featuring a central Target Subnet hub, Host nodes, and Service nodes, with zoom/pan controls, minimap, host filtering, open-ports toggle, and a slide-over `DetailsPanel` for inspecting selected hosts or services.
- **Hosts Inventory View:** Searchable and sortable table of discovered hosts (IP address, hostnames, MAC/vendor, OS accuracy, open port counts) with direct inspection.
- **Services Matrix View:** Cross-host table of exposed ports and services filterable by port state (`open`, `filtered`, `closed`), protocol (`tcp`, `udp`), service name, product, version, host IP, or port.
- **Import & Session Management:** Drag-and-drop XML uploader (with 50 MB browser safety limit), `localStorage` persistence for up to 10 recent scan sessions, session switching/deletion, and a clearly labeled **Synthetic Lab Sample** for offline demonstration.

---

## Technology Stack

- **Framework:** Next.js 16 (App Router)
- **Language:** TypeScript
- **UI & Styling:** React 19, Tailwind CSS v4, Lucide Icons (`lucide-react`)
- **Graph Visualization:** React Flow (`@xyflow/react`)
- **XML Parsing:** `fast-xml-parser`
- **Testing:** Vitest

---

## Architecture & Folder Structure

```text
attack-path-visualizer/
├── src/
│   ├── app/
│   │   ├── globals.css          # Dark theme tokens, scrollbars, React Flow styles
│   │   ├── layout.tsx           # Root HTML layout & metadata
│   │   └── page.tsx             # Entry point rendering AppShell
│   ├── components/
│   │   ├── graph/               # React Flow custom nodes & DetailsPanel
│   │   │   ├── DetailsPanel.tsx
│   │   │   ├── HostNode.tsx
│   │   │   ├── NetworkHubNode.tsx
│   │   │   └── ServiceNode.tsx
│   │   ├── layout/
│   │   │   └── AppShell.tsx     # Sidebar navigation, top bar, session state
│   │   └── views/               # Tab views & empty state
│   │       ├── EmptyStateView.tsx
│   │       ├── HostsView.tsx
│   │       ├── ImportView.tsx
│   │       ├── NetworkMapView.tsx
│   │       ├── OverviewView.tsx
│   │       └── ServicesView.tsx
│   ├── lib/
│   │   ├── fixtures/
│   │   │   └── sample-scans.ts  # Synthetic lab XML & test fixtures
│   │   ├── graph/
│   │   │   ├── graph-builder.ts # Converts ScanSession to React Flow nodes/edges
│   │   │   └── __tests__/graph-builder.test.ts
│   │   ├── parser/
│   │   │   ├── nmap-parser.ts   # XML validation & fast-xml-parser wrapper
│   │   │   ├── normalizer.ts    # Raw Nmap XML -> normalized ScanSession
│   │   │   └── __tests__/nmap-parser.test.ts
│   │   └── storage/
│   │       └── scan-storage.ts  # localStorage persistence (max 10 sessions)
│   └── types/
│       ├── graph.ts             # React Flow node data & selection types
│       ├── index.ts             # Barrel exports
│       ├── network.ts           # Normalized ScanSession, Host, Service models
│       └── nmap.ts              # Raw Nmap XML schema interfaces
├── eslint.config.mjs
├── next.config.ts
├── package.json
├── tsconfig.json
└── vitest.config.ts
```

---

## Installation

```bash
git clone <repository-url>
cd attack-path-visualizer
npm install
```

---

## Development

Start the local development server:

```bash
npm run dev
```

Open `http://localhost:3000` in your browser.

To generate an Nmap XML scan against an **authorized lab environment**:

```bash
nmap -sV -O -p- -T4 -oX lab-scan.xml <target-subnet>
```

> **Authorized Use Only:** Only scan networks and hosts that you own or have explicit written authorization to assess.

---

## Testing & Verification

Run the Vitest unit test suite:

```bash
npm test
# or
npx vitest run
```

Run TypeScript type checking, linting, and production build:

```bash
npx tsc --noEmit
npm run lint
npm run build
```

---

## Supported Input Formats

- **Nmap XML (`-oX`):** Standard Nmap XML output containing `<nmaprun>` root elements, `<host>`, `<address>`, `<hostnames>`, `<ports>`, `<service>`, `<osmatch>`, and `<runstats>` metadata.
- **File size limit:** Enforced at 50 MB in the browser uploader to prevent tab memory exhaustion.

---

## Known Limitations

- **Passive Read-Only Telemetry (Phase 1):** Does not perform active network scanning, banner grabbing, or exploitation from the browser.
- **No Vulnerability Inference:** Displays only observed ports, services, and OS guesses present in the Nmap XML; does not map CVEs or fabricate risk scores.
- **Browser Storage Cap:** Stores up to 10 recent scan sessions in `localStorage` (subject to browser `localStorage` quota limits).
- **Windows Production Build:** Configured with `next build --webpack` in `package.json` for reliable Windows builds.

---

## Future Improvements

- Automated attack-path chaining and lateral-movement graph heuristics based on verified service/credential findings.
- NSE script (`<script>`) output parsing and structured inspection in `DetailsPanel`.
- Multi-scan diffing to compare port/service changes across time.
- Exportable SVG/PNG topology snapshots and normalized JSON reports.
