import { describe, it, expect } from 'vitest';
import { parseNmapXml } from '../../parser/nmap-parser';
import { normalizeNmapScan } from '../../parser/normalizer';
import { analyzeAttackPaths } from '../attack-path-analyzer';
import { SYNTHETIC_LAB_SCAN_XML, EMPTY_HOSTS_XML } from '@/lib/fixtures/sample-scans';
import { ScanSession } from '@/types/network';

describe('Evidence-Based Attack Path Analyzer', () => {
  it('should derive evidence-backed paths for hosts with open services in synthetic scan', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!, 'synthetic-lab.xml');

    const result = analyzeAttackPaths(session);

    expect(result.scanId).toBe(session.meta.id);
    expect(result.paths.length).toBeGreaterThan(0);

    // Every path must trace back to an authentic host and valid service IDs
    const hostMap = new Map(session.hosts.map((h) => [h.ip, h]));
    for (const path of result.paths) {
      const host = hostMap.get(path.startingHostIp);
      expect(host).toBeDefined();
      expect(path.relatedHostIps).toEqual([path.startingHostIp]);

      const hostServiceIds = new Set(host!.services.map((s) => s.id));
      for (const svcId of path.relatedServiceIds) {
        expect(hostServiceIds.has(svcId)).toBe(true);
      }

      // Every step's evidenceIds must exist in path.evidence with source 'nmap-xml'
      const evMap = new Map(path.evidence.map((e) => [e.id, e]));
      for (const step of path.steps) {
        expect(step.evidenceIds.length).toBeGreaterThan(0);
        for (const evId of step.evidenceIds) {
          const ev = evMap.get(evId);
          expect(ev).toBeDefined();
          expect(ev?.source).toBe('nmap-xml');
        }
      }
    }
  });

  it('should classify High confidence when probed service, version/product, and OS are present', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!);
    const result = analyzeAttackPaths(session);

    const webPath = result.paths.find(
      (p) => p.startingHostIp === '10.10.110.25' && p.category === 'web-application'
    );
    expect(webPath).toBeDefined();
    expect(webPath?.confidence).toBe('High');
    expect(webPath?.status).toBe('Candidate Surface');
  });

  it('should downgrade confidence and note missing evidence when service versions and OS are missing', () => {
    const partialSession: ScanSession = {
      meta: {
        id: 'scan-partial',
        scanner: 'nmap',
        nmapVersion: '7.94',
        args: 'nmap 192.0.2.50',
        importedAt: '2026-01-01T00:00:00Z',
        totalHosts: 1,
        upHosts: 1,
        downHosts: 0,
      },
      hosts: [
        {
          id: '192.0.2.50',
          ip: '192.0.2.50',
          hostnames: [],
          status: 'up',
          osMatches: [],
          services: [
            {
              id: '192.0.2.50:tcp:22',
              hostIp: '192.0.2.50',
              port: 22,
              protocol: 'tcp',
              state: 'open',
              serviceName: 'ssh',
              method: 'table',
              confidence: 3,
            },
          ],
          openPortsCount: 1,
          filteredPortsCount: 0,
          closedPortsCount: 0,
        },
      ],
      stats: {
        totalHosts: 1,
        upHosts: 1,
        openPortsCount: 1,
        filteredPortsCount: 0,
        servicesCount: 1,
        uniqueServicesCount: 1,
        identifiedOsCount: 0,
        osDistribution: {},
        topPortsDistribution: [],
      },
    };

    const result = analyzeAttackPaths(partialSession);
    expect(result.paths.length).toBe(1);

    const sshPath = result.paths[0];
    expect(sshPath.confidence).toBe('Medium');
    expect(sshPath.status).toBe('Requires Verification');
    expect(sshPath.missingEvidence.some((m) => m.includes('No OS fingerprint'))).toBe(true);
    expect(sshPath.missingEvidence.some((m) => m.includes('Exact software versions'))).toBe(true);
  });

  it('should classify unknown host with unprobed unknown service as Insufficient Evidence', () => {
    const weakSession: ScanSession = {
      meta: {
        id: 'scan-weak',
        scanner: 'nmap',
        nmapVersion: '7.94',
        args: 'nmap 192.0.2.60',
        importedAt: '2026-01-01T00:00:00Z',
        totalHosts: 1,
        upHosts: 0,
        downHosts: 0,
      },
      hosts: [
        {
          id: '192.0.2.60',
          ip: '192.0.2.60',
          hostnames: [],
          status: 'unknown',
          osMatches: [],
          services: [
            {
              id: '192.0.2.60:tcp:9999',
              hostIp: '192.0.2.60',
              port: 9999,
              protocol: 'tcp',
              state: 'open',
              serviceName: 'unknown',
              method: 'table',
              confidence: 1,
            },
          ],
          openPortsCount: 1,
          filteredPortsCount: 0,
          closedPortsCount: 0,
        },
      ],
      stats: {
        totalHosts: 1,
        upHosts: 0,
        openPortsCount: 1,
        filteredPortsCount: 0,
        servicesCount: 1,
        uniqueServicesCount: 1,
        identifiedOsCount: 0,
        osDistribution: {},
        topPortsDistribution: [],
      },
    };

    const result = analyzeAttackPaths(weakSession);
    expect(result.paths.length).toBe(1);
    expect(result.paths[0].confidence).toBe('Insufficient Evidence');
    expect(result.paths[0].status).toBe('Insufficient Evidence');
  });

  it('should return zero paths for empty scan sessions', () => {
    const parseResult = parseNmapXml(EMPTY_HOSTS_XML);
    const session = normalizeNmapScan(parseResult.data!);

    const result = analyzeAttackPaths(session);
    expect(result.paths.length).toBe(0);
    expect(result.unmatchedHosts.length).toBe(0);
  });

  it('should report down or filtered-only hosts in unmatchedHosts without fabricating paths', () => {
    const nonOpenSession: ScanSession = {
      meta: {
        id: 'scan-nonopen',
        scanner: 'nmap',
        nmapVersion: '7.94',
        args: 'nmap 192.0.2.0/30',
        importedAt: '2026-01-01T00:00:00Z',
        totalHosts: 2,
        upHosts: 1,
        downHosts: 1,
      },
      hosts: [
        {
          id: '192.0.2.1',
          ip: '192.0.2.1',
          hostnames: [],
          status: 'down',
          osMatches: [],
          services: [],
          openPortsCount: 0,
          filteredPortsCount: 0,
          closedPortsCount: 0,
        },
        {
          id: '192.0.2.2',
          ip: '192.0.2.2',
          hostnames: [],
          status: 'up',
          osMatches: [],
          services: [
            {
              id: '192.0.2.2:tcp:3306',
              hostIp: '192.0.2.2',
              port: 3306,
              protocol: 'tcp',
              state: 'filtered',
              serviceName: 'mysql',
            },
          ],
          openPortsCount: 0,
          filteredPortsCount: 1,
          closedPortsCount: 0,
        },
      ],
      stats: {
        totalHosts: 2,
        upHosts: 1,
        openPortsCount: 0,
        filteredPortsCount: 1,
        servicesCount: 1,
        uniqueServicesCount: 1,
        identifiedOsCount: 0,
        osDistribution: {},
        topPortsDistribution: [],
      },
    };

    const result = analyzeAttackPaths(nonOpenSession);
    expect(result.paths.length).toBe(0);
    expect(result.unmatchedHosts.length).toBe(2);
    expect(result.unmatchedHosts[0].hostIp).toBe('192.0.2.1');
    expect(result.unmatchedHosts[1].hostIp).toBe('192.0.2.2');
  });

  it('should never fabricate CVEs or unsupported host-to-host lateral movement paths', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!);
    const result = analyzeAttackPaths(session);

    for (const path of result.paths) {
      // No cross-host paths invented from Nmap port scan alone
      expect(path.relatedHostIps.length).toBe(1);
      expect(path.relatedHostIps[0]).toBe(path.startingHostIp);

      // No fabricated CVE identifiers or exploit claims
      const serialized = JSON.stringify(path);
      expect(serialized).not.toMatch(/CVE-\d{4}-\d+/i);
      expect(path.limitations.some((l) => l.includes('does not prove vulnerability'))).toBe(true);
    }
  });
});
