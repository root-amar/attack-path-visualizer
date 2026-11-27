import { ScanSession, DiscoveredHost, DiscoveredService } from '@/types/network';
import {
  AttackPath,
  AttackPathAnalysisResult,
  AttackPathStep,
  ConfidenceLevel,
  AnalysisStatus,
  ScanEvidenceItem,
  UnmatchedHostReport,
} from '@/types/attack-path';

interface SurfaceRule {
  category: AttackPath['category'];
  titlePrefix: string;
  relevance: string;
  matches: (svc: DiscoveredService) => boolean;
}

const SURFACE_RULES: SurfaceRule[] = [
  {
    category: 'remote-administration',
    titlePrefix: 'Remote Administration Surface',
    relevance:
      'Exposed remote administration services provide direct interactive or management entry points if valid credentials, weak authentication policies, or unpatched service flaws exist.',
    matches: (svc) => {
      const name = svc.serviceName.toLowerCase();
      return (
        [22, 23, 3389, 5900, 5901, 5985, 5986].includes(svc.port) ||
        ['ssh', 'telnet', 'ms-wbt-server', 'rdp', 'vnc', 'wsman', 'winrm'].some((k) =>
          name.includes(k)
        )
      );
    },
  },
  {
    category: 'identity-directory',
    titlePrefix: 'Directory, Identity & File-Sharing Surface',
    relevance:
      'Directory, authentication, and SMB/RPC services expose domain topology, naming metadata, and session negotiation surfaces that require credential and configuration verification.',
    matches: (svc) => {
      const name = svc.serviceName.toLowerCase();
      return (
        [88, 135, 139, 389, 445, 636, 2049, 3268, 3269].includes(svc.port) ||
        ['kerberos', 'ldap', 'msrpc', 'microsoft-ds', 'netbios-ssn', 'smb', 'nfs'].some((k) =>
          name.includes(k)
        )
      );
    },
  },
  {
    category: 'web-application',
    titlePrefix: 'Web & HTTP Application Surface',
    relevance:
      'HTTP/HTTPS listeners expose application routes, headers, TLS configurations, and backend APIs that warrant targeted application-layer assessment.',
    matches: (svc) => {
      const name = svc.serviceName.toLowerCase();
      return (
        [80, 443, 8000, 8080, 8443, 8888].includes(svc.port) ||
        ['http', 'https', 'http-proxy', 'http-alt', 'ssl/http'].some((k) => name.includes(k))
      );
    },
  },
  {
    category: 'database-exposure',
    titlePrefix: 'Database & Data-Store Surface',
    relevance:
      'Network-reachable database listeners expose authentication and query interfaces that are typically intended for segmented internal access.',
    matches: (svc) => {
      const name = svc.serviceName.toLowerCase();
      return (
        [1433, 1521, 3306, 5432, 6379, 27017].includes(svc.port) ||
        ['mysql', 'postgresql', 'ms-sql', 'oracle', 'redis', 'mongod'].some((k) =>
          name.includes(k)
        )
      );
    },
  },
];

function formatServiceEvidenceSummary(svc: DiscoveredService): string {
  const details = [svc.product, svc.version].filter(Boolean).join(' ');
  const confPart =
    svc.confidence !== undefined ? `, conf: ${svc.confidence}/10` : '';
  const methodPart = svc.method ? `, method: ${svc.method}` : '';
  const tunnelPart = svc.tunnel ? `, tunnel: ${svc.tunnel}` : '';
  return `Port ${svc.port}/${svc.protocol} ${svc.state} — ${svc.serviceName}${
    details ? ` (${details})` : ''
  }${tunnelPart}${methodPart}${confPart}`;
}

function evaluateEvidenceConfidence(
  host: DiscoveredHost,
  services: DiscoveredService[]
): {
  confidence: ConfidenceLevel;
  status: AnalysisStatus;
  justification: string;
  missingEvidence: string[];
} {
  const missingEvidence: string[] = [];

  if (host.status !== 'up') {
    missingEvidence.push(`Host status is "${host.status}" rather than confirmed "up".`);
  }
  if (!host.primaryHostname) {
    missingEvidence.push('No DNS/PTR hostname recorded for host.');
  }
  if (!host.osGuess) {
    missingEvidence.push('No OS fingerprint present in Nmap scan.');
  }

  const hasProbedService = services.some(
    (s) => s.method === 'probed' || (s.confidence !== undefined && s.confidence >= 8)
  );
  const servicesWithVersion = services.filter((s) => Boolean(s.version));
  const servicesWithProduct = services.filter((s) => Boolean(s.product));
  const unknownServiceNames = services.filter(
    (s) => !s.serviceName || s.serviceName === 'unknown'
  );

  if (servicesWithProduct.length === 0) {
    missingEvidence.push('Service product banners were not detected for the matched ports.');
  }
  if (servicesWithVersion.length === 0) {
    missingEvidence.push('Exact software versions were not reported for the matched ports.');
  }
  if (unknownServiceNames.length > 0) {
    missingEvidence.push(
      `${unknownServiceNames.length} port(s) lack identified service names (reported as "unknown").`
    );
  }

  if (host.status !== 'up' && !hasProbedService && servicesWithProduct.length === 0) {
    return {
      confidence: 'Insufficient Evidence',
      status: 'Insufficient Evidence',
      justification:
        'Host reachability is unconfirmed and matched ports lack probed service or banner corroboration.',
      missingEvidence,
    };
  }

  if (
    host.status === 'up' &&
    hasProbedService &&
    (servicesWithVersion.length > 0 || (servicesWithProduct.length > 0 && Boolean(host.osGuess)))
  ) {
    return {
      confidence: 'High',
      status: 'Candidate Surface',
      justification:
        'Host is confirmed up with probed service detection and corroborating product, version, or OS fingerprint evidence.',
      missingEvidence,
    };
  }

  if (host.status === 'up' && (servicesWithProduct.length > 0 || unknownServiceNames.length < services.length)) {
    return {
      confidence: 'Medium',
      status: 'Requires Verification',
      justification:
        'Host is up and service names are present, but exact version strings, probe confirmation, or OS corroboration is incomplete.',
      missingEvidence,
    };
  }

  return {
    confidence: 'Low',
    status: 'Requires Verification',
    justification:
      'Open port state was observed, but service identification relies on port-table inference without probed banners or version details.',
    missingEvidence,
  };
}

function buildEvidenceAndStepsForSurface(
  host: DiscoveredHost,
  rule: SurfaceRule,
  matchedServices: DiscoveredService[]
): AttackPath {
  const evidence: ScanEvidenceItem[] = [];
  const steps: AttackPathStep[] = [];

  // 1. Host Reachability Evidence
  const hostEvId = `ev-${host.ip}-status`;
  evidence.push({
    id: hostEvId,
    kind: 'host-status',
    source: 'nmap-xml',
    hostIp: host.ip,
    summary: `Host ${host.ip}${host.primaryHostname ? ` (${host.primaryHostname})` : ''} status: ${host.status}${
      host.statusReason ? ` via ${host.statusReason}` : ''
    }`,
  });

  // 2. OS Fingerprint Evidence (only if observed)
  let osEvId: string | undefined;
  if (host.osGuess) {
    osEvId = `ev-${host.ip}-os`;
    evidence.push({
      id: osEvId,
      kind: 'os-fingerprint',
      source: 'nmap-xml',
      hostIp: host.ip,
      summary: `OS fingerprint: ${host.osGuess.name} (${host.osGuess.accuracy}% accuracy)`,
    });
  }

  // 3. Service Evidence
  const serviceEvIds: string[] = [];
  for (const svc of matchedServices) {
    const evId = `ev-${svc.id}`;
    serviceEvIds.push(evId);
    evidence.push({
      id: evId,
      kind: 'open-port',
      source: 'nmap-xml',
      hostIp: host.ip,
      serviceId: svc.id,
      summary: formatServiceEvidenceSummary(svc),
      rawDetail: svc.extraInfo,
    });
  }

  // 4. Note any filtered ports on the host as contextual evidence (not open paths)
  const filteredServices = host.services.filter((s) => s.state === 'filtered');
  if (filteredServices.length > 0) {
    evidence.push({
      id: `ev-${host.ip}-filtered-summary`,
      kind: 'filtered-port',
      source: 'nmap-xml',
      hostIp: host.ip,
      summary: `${filteredServices.length} filtered port(s) observed on ${host.ip} (${filteredServices
        .slice(0, 4)
        .map((s) => `${s.port}/${s.serviceName}`)
        .join(', ')})`,
    });
  }

  // Step 1: Target Discovery
  steps.push({
    stepNumber: 1,
    title: 'Confirm Target Host Reachability',
    observation: `Nmap reported ${host.ip}${
      host.primaryHostname ? ` (${host.primaryHostname})` : ''
    } as "${host.status}"${host.statusReason ? ` (${host.statusReason})` : ''}.${
      host.osGuess
        ? ` Inferred OS: ${host.osGuess.name} (${host.osGuess.accuracy}% accuracy).`
        : ''
    }`,
    analyticalRelevance:
      'Establishes that the target responded to discovery probes within the scanned scope.',
    hostIp: host.ip,
    evidenceIds: osEvId ? [hostEvId, osEvId] : [hostEvId],
  });

  // Step 2..N: One step per observed open service in this surface (capped cleanly if many)
  matchedServices.forEach((svc, idx) => {
    const details = [svc.product, svc.version].filter(Boolean).join(' ');
    steps.push({
      stepNumber: idx + 2,
      title: `Inspect Exposed ${svc.serviceName.toUpperCase()} (${svc.port}/${svc.protocol})`,
      observation: `Observed open ${svc.protocol.toUpperCase()} port ${svc.port} running ${svc.serviceName}${
        details ? ` — ${details}` : ' (no product/version banner reported)'
      }.`,
      analyticalRelevance:
        'Requires manual protocol verification, authentication policy review, and patch-level validation outside passive port discovery.',
      hostIp: host.ip,
      serviceId: svc.id,
      evidenceIds: [`ev-${svc.id}`],
    });
  });

  const evalResult = evaluateEvidenceConfidence(host, matchedServices);
  const hostLabel = host.primaryHostname ? `${host.ip} (${host.primaryHostname})` : host.ip;
  const portList = matchedServices.map((s) => `${s.port}/${s.serviceName}`).join(', ');

  const limitations: string[] = [
    'Nmap port and banner discovery does not prove vulnerability, weak credentials, or exploitability.',
    'Host-to-host lateral movement is not inferred because Nmap XML does not capture credentials or routing trust.',
    ...evalResult.missingEvidence,
  ];

  return {
    id: `path-${host.ip}-${rule.category}`,
    title: `${rule.titlePrefix} on ${hostLabel}`,
    category: rule.category,
    startingHostIp: host.ip,
    startingHostname: host.primaryHostname,
    relatedHostIps: [host.ip],
    relatedServiceIds: matchedServices.map((s) => s.id),
    steps,
    evidence,
    relevance: `${rule.relevance} Observed endpoints: ${portList}.`,
    confidence: evalResult.confidence,
    confidenceJustification: evalResult.justification,
    limitations,
    missingEvidence: evalResult.missingEvidence,
    status: evalResult.status,
  };
}

/**
 * Analyzes an imported ScanSession to produce strictly evidence-backed attack surface paths.
 * Never invents CVEs, credentials, exploit success, or unsupported host-to-host edges.
 */
export function analyzeAttackPaths(session: ScanSession): AttackPathAnalysisResult {
  const paths: AttackPath[] = [];
  const unmatchedHosts: UnmatchedHostReport[] = [];

  for (const host of session.hosts) {
    if (host.status === 'down') {
      unmatchedHosts.push({
        hostIp: host.ip,
        hostname: host.primaryHostname,
        reason: 'Host reported as down; no active network exposure observed.',
      });
      continue;
    }

    const openServices = host.services.filter((s) => s.state === 'open');
    if (openServices.length === 0) {
      const nonOpenCount = host.filteredPortsCount + host.closedPortsCount;
      unmatchedHosts.push({
        hostIp: host.ip,
        hostname: host.primaryHostname,
        reason:
          nonOpenCount > 0
            ? `No open ports observed (${host.filteredPortsCount} filtered, ${host.closedPortsCount} closed). Insufficient evidence to establish an exposed attack surface.`
            : 'No open ports or services reported in scan output.',
      });
      continue;
    }

    const assignedServiceIds = new Set<string>();

    for (const rule of SURFACE_RULES) {
      const matched = openServices.filter(
        (svc) => !assignedServiceIds.has(svc.id) && rule.matches(svc)
      );
      if (matched.length > 0) {
        matched.forEach((s) => assignedServiceIds.add(s.id));
        paths.push(buildEvidenceAndStepsForSurface(host, rule, matched));
      }
    }

    // Any remaining open services not covered by specific categories
    const remaining = openServices.filter((svc) => !assignedServiceIds.has(svc.id));
    if (remaining.length > 0) {
      const fallbackRule: SurfaceRule = {
        category: 'network-service',
        titlePrefix: 'Exposed Network Service Surface',
        relevance:
          'Open network ports outside standard administrative, directory, web, or database categories require manual banner and protocol inspection.',
        matches: () => true,
      };
      paths.push(buildEvidenceAndStepsForSurface(host, fallbackRule, remaining));
    }
  }

  return {
    scanId: session.meta.id,
    generatedAt: new Date().toISOString(),
    paths,
    unmatchedHosts,
    methodologyNote:
      'Analysis is derived strictly from imported Nmap XML facts. Confidence reflects scan evidence completeness (probe method, banner/version detail, OS corroboration), not exploit probability.',
  };
}
