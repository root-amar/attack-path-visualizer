import { ScanSession } from '@/types/network';
import { AttackPathAnalysisResult } from '@/types/attack-path';
import { SecurityFinding } from '@/types/finding';

export type SearchResultCategory = 'host' | 'service' | 'attack-path' | 'finding';

export interface WorkspaceSearchResult {
  id: string;
  category: SearchResultCategory;
  title: string;
  subtitle: string;
  hostIp?: string;
  serviceId?: string;
  attackPathId?: string;
  findingId?: string;
}

/**
 * Case-insensitive search scoped strictly to the active assessment's
 * hosts, services, Phase 3 attack-surface candidates, and Phase 4 findings.
 */
export function searchWorkspace(
  session: ScanSession | null,
  analysis: AttackPathAnalysisResult | null,
  findings: SecurityFinding[],
  rawQuery: string,
  limit = 20
): WorkspaceSearchResult[] {
  if (!session) return [];
  const q = rawQuery.trim().toLowerCase();
  if (!q) return [];

  const results: WorkspaceSearchResult[] = [];

  // 1. Hosts (IP, IPv6, hostnames)
  for (const host of session.hosts) {
    const ipMatch = host.ip.toLowerCase().includes(q);
    const ipv6Match = host.ipv6?.toLowerCase().includes(q) ?? false;
    const hostnameMatch = host.hostnames.some((name) => name.toLowerCase().includes(q));

    if (ipMatch || ipv6Match || hostnameMatch) {
      results.push({
        id: `search-host-${host.ip}`,
        category: 'host',
        title: host.primaryHostname ? `${host.ip} (${host.primaryHostname})` : host.ip,
        subtitle: `Status: ${host.status} · ${host.openPortsCount} open port(s)${
          host.osGuess ? ` · ${host.osGuess.name}` : ''
        }`,
        hostIp: host.ip,
      });
    }
  }

  // 2. Services (port, serviceName, product, version)
  for (const host of session.hosts) {
    for (const svc of host.services) {
      const portMatch = svc.port.toString().includes(q);
      const nameMatch = svc.serviceName.toLowerCase().includes(q);
      const productMatch = svc.product?.toLowerCase().includes(q) ?? false;
      const versionMatch = svc.version?.toLowerCase().includes(q) ?? false;

      if (portMatch || nameMatch || productMatch || versionMatch) {
        const banner = [svc.product, svc.version].filter(Boolean).join(' ');
        results.push({
          id: `search-svc-${svc.id}`,
          category: 'service',
          title: `${svc.hostIp}:${svc.port}/${svc.protocol} — ${svc.serviceName}`,
          subtitle: `State: ${svc.state}${banner ? ` · ${banner}` : ''}`,
          hostIp: svc.hostIp,
          serviceId: svc.id,
        });
      }
    }
  }

  // 3. Attack-surface candidates (Phase 3)
  if (analysis) {
    for (const path of analysis.paths) {
      const titleMatch = path.title.toLowerCase().includes(q);
      const ipMatch = path.startingHostIp.toLowerCase().includes(q);
      const catMatch = path.category.toLowerCase().includes(q);

      if (titleMatch || ipMatch || catMatch) {
        results.push({
          id: `search-path-${path.id}`,
          category: 'attack-path',
          title: path.title,
          subtitle: `Confidence: ${path.confidence} · ${path.relatedServiceIds.length} service(s)`,
          hostIp: path.startingHostIp,
          attackPathId: path.id,
        });
      }
    }
  }

  // 4. Security findings (Phase 4)
  for (const finding of findings) {
    const idMatch = finding.id.toLowerCase().includes(q);
    const titleMatch = finding.title.toLowerCase().includes(q);
    const descMatch = finding.description.toLowerCase().includes(q);
    const hostMatch = finding.affectedHostIps.some((ip) => ip.toLowerCase().includes(q));

    if (idMatch || titleMatch || descMatch || hostMatch) {
      results.push({
        id: `search-fnd-${finding.id}`,
        category: 'finding',
        title: `${finding.id}: ${finding.title}`,
        subtitle: `Severity: ${finding.severity} · Status: ${finding.status}`,
        findingId: finding.id,
      });
    }
  }

  return results.slice(0, limit);
}
