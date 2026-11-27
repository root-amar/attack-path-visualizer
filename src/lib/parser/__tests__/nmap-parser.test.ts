import { describe, it, expect } from 'vitest';
import { parseNmapXml } from '../nmap-parser';
import { normalizeNmapScan } from '../normalizer';
import {
  SYNTHETIC_LAB_SCAN_XML,
  EMPTY_HOSTS_XML,
  INVALID_XML_CONTENT,
} from '@/lib/fixtures/sample-scans';

describe('Nmap XML Parser & Normalizer', () => {
  it('should successfully parse valid Nmap XML with multiple hosts and ports', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    expect(parseResult.success).toBe(true);
    expect(parseResult.data).toBeDefined();

    const session = normalizeNmapScan(parseResult.data!, 'synthetic-lab.xml');
    expect(session.hosts.length).toBe(3);
    expect(session.meta.nmapVersion).toBe('7.94');
    expect(session.meta.args).toContain('10.10.110.0/24');
    expect(session.stats.openPortsCount).toBe(11); // 6 on DC + 3 on Web + 2 on Gateway = 11 open ports
  });

  it('should correctly extract host IP, MAC vendor, hostnames, and OS guesses', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!);

    const dcHost = session.hosts.find((h) => h.ip === '10.10.110.5');
    expect(dcHost).toBeDefined();
    expect(dcHost?.mac).toBe('00:50:56:B3:01:A1');
    expect(dcHost?.vendor).toBe('VMware');
    expect(dcHost?.primaryHostname).toBe('dc01.corp.local');
    expect(dcHost?.osGuess?.name).toContain('Windows Server 2019');
    expect(dcHost?.osGuess?.accuracy).toBe(98);
  });

  it('should correctly categorize open, filtered, and closed port states', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!);

    const webHost = session.hosts.find((h) => h.ip === '10.10.110.25');
    expect(webHost).toBeDefined();
    expect(webHost?.openPortsCount).toBe(3); // 22, 80, 443
    expect(webHost?.filteredPortsCount).toBe(1); // 3306

    const mysqlSvc = webHost?.services.find((s) => s.port === 3306);
    expect(mysqlSvc?.state).toBe('filtered');

    const gwHost = session.hosts.find((h) => h.ip === '10.10.110.1');
    expect(gwHost).toBeDefined();
    expect(gwHost?.closedPortsCount).toBe(1); // 80 closed
  });

  it('should handle missing hostnames and service versions gracefully without crashing', () => {
    const minimalXml = `<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" version="7.94">
      <host>
        <status state="up"/>
        <address addr="192.168.1.50" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="8080">
            <state state="open"/>
            <service name="http-proxy"/>
          </port>
        </ports>
      </host>
    </nmaprun>`;

    const parseResult = parseNmapXml(minimalXml);
    expect(parseResult.success).toBe(true);

    const session = normalizeNmapScan(parseResult.data!);
    expect(session.hosts.length).toBe(1);

    const host = session.hosts[0];
    expect(host.ip).toBe('192.168.1.50');
    expect(host.primaryHostname).toBeUndefined();
    expect(host.osGuess).toBeUndefined();

    const svc = host.services[0];
    expect(svc.port).toBe(8080);
    expect(svc.serviceName).toBe('http-proxy');
    expect(svc.version).toBeUndefined();
    expect(svc.product).toBeUndefined();
  });

  it('should handle XML with zero discovered hosts', () => {
    const parseResult = parseNmapXml(EMPTY_HOSTS_XML);
    expect(parseResult.success).toBe(true);
    expect(parseResult.warnings).toBeDefined();

    const session = normalizeNmapScan(parseResult.data!);
    expect(session.hosts.length).toBe(0);
    expect(session.meta.totalHosts).toBe(256);
    expect(session.stats.openPortsCount).toBe(0);
  });

  it('should reject invalid XML syntax with informative error message', () => {
    const malformedXml = `<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"></nmaprun>`;
    const parseResult = parseNmapXml(malformedXml);
    expect(parseResult.success).toBe(false);
    expect(parseResult.error).toContain('Failed to parse XML');
  });

  it('should reject empty or whitespace-only files', () => {
    const parseResult = parseNmapXml('   \n  ');
    expect(parseResult.success).toBe(false);
    expect(parseResult.error).toContain('empty');
  });

  it('should reject non-Nmap XML files', () => {
    const notNmap = `<?xml version="1.0"?><customroot><data>test</data></customroot>`;
    const parseResult = parseNmapXml(notNmap);
    expect(parseResult.success).toBe(false);
    expect(parseResult.error).toContain('Missing root <nmaprun>');
  });
});
