import { describe, it, expect } from 'vitest';
import { parseNmapXml } from '@/lib/parser/nmap-parser';
import { normalizeNmapScan } from '@/lib/parser/normalizer';
import { analyzeAttackPaths } from '@/lib/analysis/attack-path-analyzer';
import { searchWorkspace } from '@/lib/search/workspace-search';
import { SYNTHETIC_LAB_SCAN_XML } from '@/lib/fixtures/sample-scans';
import { SecurityFinding } from '@/types/finding';

describe('Phase 5: Unified Cross-View Workspace Search', () => {
  it('should search case-insensitively across hosts, services, ports, attack paths, and findings', () => {
    const parsed = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parsed.data!, 'synthetic-lab.xml');
    const analysis = analyzeAttackPaths(session);

    const findings: SecurityFinding[] = [
      {
        id: 'FND-TEST-1',
        scanId: session.meta.id,
        title: 'Unencrypted HTTP Management Panel',
        description: 'HTTP listener observed on port 80.',
        severity: 'Medium',
        severityJustification: 'Plaintext web management observed.',
        confidence: 'High',
        status: 'Open',
        basis: 'scan-evidence',
        affectedHostIps: ['10.10.110.25'],
        affectedServiceIds: ['10.10.110.25:tcp:80'],
        relatedAttackPathIds: [],
        evidenceRefs: [],
        technicalImpact: 'Credentials may be exposed in transit.',
        remediation: { recommendedAction: 'Enforce HTTPS.' },
        createdAt: '2026-01-01T00:00:00Z',
        updatedAt: '2026-01-01T00:00:00Z',
      },
    ];

    // Search by hostname (case-insensitive)
    const hostRes = searchWorkspace(session, analysis, findings, 'WEB01');
    expect(hostRes.some((r) => r.category === 'host' && r.hostIp === '10.10.110.25')).toBe(true);
    expect(hostRes.some((r) => r.category === 'attack-path')).toBe(true);

    // Search by port number
    const portRes = searchWorkspace(session, analysis, findings, '3389');
    expect(portRes.some((r) => r.category === 'service' && r.hostIp === '10.10.110.5')).toBe(true);

    // Search by finding title
    const findingRes = searchWorkspace(session, analysis, findings, 'management panel');
    expect(
      findingRes.some((r) => r.category === 'finding' && r.findingId === 'FND-TEST-1')
    ).toBe(true);
  });

  it('should return empty array for blank queries, null session, or unmatched queries', () => {
    const parsed = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parsed.data!, 'synthetic-lab.xml');
    const analysis = analyzeAttackPaths(session);

    expect(searchWorkspace(null, null, [], 'ssh')).toEqual([]);
    expect(searchWorkspace(session, analysis, [], '   ')).toEqual([]);
    expect(searchWorkspace(session, analysis, [], 'nonexistent-host-xyz')).toEqual([]);
  });
});
