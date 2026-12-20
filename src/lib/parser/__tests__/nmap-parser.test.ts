import { describe, it, expect } from 'vitest';
import { parseNmapXml } from '../nmap-parser';
import { normalizeNmapScan } from '../normalizer';
import { analyzeAttackPaths } from '../../analysis/attack-path-analyzer';
import {
  SYNTHETIC_LAB_SCAN_XML,
  EMPTY_HOSTS_XML,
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

  it('should reject non-object <nmaprun> root and warn on empty <host/> elements', () => {
    const textRoot = `<?xml version="1.0"?><nmaprun>just plain text</nmaprun>`;
    const textResult = parseNmapXml(textRoot);
    expect(textResult.success).toBe(false);
    expect(textResult.error).toContain('Missing root <nmaprun>');

    const emptyHostTag = `<?xml version="1.0"?><nmaprun scanner="nmap"><host/></nmaprun>`;
    const emptyHostResult = parseNmapXml(emptyHostTag);
    expect(emptyHostResult.success).toBe(true);
    expect(emptyHostResult.warnings?.length).toBeGreaterThan(0);

    const session = normalizeNmapScan(emptyHostResult.data!);
    expect(session.hosts).toEqual([]);
    expect(session.meta.totalHosts).toBe(0);
  });

  it('should handle invalid, partial, and out-of-range timestamps and runstats gracefully', () => {
    const badMetaXml = `<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" version="7.94" start="not-a-timestamp">
      <host>
        <status state="up"/>
        <address addr="10.0.0.5" addrtype="ipv4"/>
      </host>
      <runstats>
        <finished time="9999999999999999" elapsed="12.5s"/>
        <hosts up="-2" down="Infinity" total="abc"/>
      </runstats>
    </nmaprun>`;

    const parsed = parseNmapXml(badMetaXml);
    expect(parsed.success).toBe(true);

    const session = normalizeNmapScan(parsed.data!);
    expect(session.meta.startTime).toBeUndefined();
    expect(session.meta.finishTime).toBeUndefined();
    expect(session.meta.elapsedSeconds).toBeUndefined();
    expect(session.meta.totalHosts).toBe(1);
    expect(session.meta.upHosts).toBe(1);
    expect(session.meta.downHosts).toBe(0);

    // Valid numeric epoch timestamp still converts cleanly to ISO
    const validEpochXml = `<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" version="7.94" start="1700000000">
      <runstats><finished time="1700000060" elapsed="60.5"/></runstats>
    </nmaprun>`;
    const validEpochSession = normalizeNmapScan(parseNmapXml(validEpochXml).data!);
    expect(validEpochSession.meta.startTime).toBe(new Date(1700000000 * 1000).toISOString());
    expect(validEpochSession.meta.finishTime).toBe(new Date(1700000060 * 1000).toISOString());
    expect(validEpochSession.meta.elapsedSeconds).toBe(60.5);

    // Trailing-garbage timestamps do not silently turn into 1970 dates
    const partialEpochXml = `<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" version="7.94" start="123abc"/>`;
    const partialEpochSession = normalizeNmapScan(parseNmapXml(partialEpochXml).data!);
    expect(partialEpochSession.meta.startTime).toBeUndefined();
  });

  it('should skip invalid port values and unrecognized protocols while keeping valid ports', () => {
    const portsXml = `<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" version="7.94">
      <host>
        <status state="up"/>
        <address addr="10.0.0.8" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="NaN"><state state="open"/></port>
          <port protocol="tcp" portid="Infinity"><state state="open"/></port>
          <port protocol="tcp" portid="-1"><state state="open"/></port>
          <port protocol="tcp" portid="0"><state state="open"/></port>
          <port protocol="tcp" portid="65536"><state state="open"/></port>
          <port protocol="tcp" portid="80.5"><state state="open"/></port>
          <port protocol="tcp" portid="443abc"><state state="open"/></port>
          <port protocol="tcp"><state state="open"/></port>
          <port protocol="bogus" portid="80"><state state="open"/></port>
          <port protocol="ip" portid="256"><state state="open"/></port>
          <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
          <port protocol="UDP" portid="53"><state state="open"/><service name="domain"/></port>
          <port protocol="ip" portid="0"><state state="open"/><service name="ip"/></port>
        </ports>
      </host>
    </nmaprun>`;

    const parsed = parseNmapXml(portsXml);
    expect(parsed.success).toBe(true);

    const session = normalizeNmapScan(parsed.data!);
    const host = session.hosts[0];
    expect(host.services.map((s) => s.id)).toEqual([
      '10.0.0.8:tcp:443',
      '10.0.0.8:udp:53',
      '10.0.0.8:ip:0',
    ]);
    expect(host.openPortsCount).toBe(3);
    expect(session.stats.openPortsCount).toBe(3);
    expect(session.stats.servicesCount).toBe(3);
  });

  it('should handle malformed host fields, missing osmatch names, and out-of-range metrics safely', () => {
    const malformedHostXml = `<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" version="7.94">
      <host>
        <status state="up"/>
        <address addr="   " addrtype="ipv4"/>
      </host>
      <host>
        <status state="up"/>
        <address addr="2001:db8::10" addrtype="ipv6"/>
        <address addr="10.0.0.9" addrtype="ipv4"/>
        <address addr="10.0.0.99" addrtype="ipv4"/>
        <hostnames>
          <hostname name="  app01.local  " type="PTR"/>
          <hostname name="app01.local" type="user"/>
          <hostname name="   " type="user"/>
        </hostnames>
        <ports>
          <port protocol="tcp" portid="8080">
            <state state="open"/>
            <service name="http" method="table" conf="99"/>
          </port>
        </ports>
        <os>
          <osmatch accuracy="99"/>
          <osmatch name="Linux 6.x" accuracy="150"/>
        </os>
        <uptime seconds="-50" lastboot="invalid"/>
        <distance value="abc"/>
      </host>
    </nmaprun>`;

    const parsed = parseNmapXml(malformedHostXml);
    expect(parsed.success).toBe(true);

    const session = normalizeNmapScan(parsed.data!);
    expect(session.hosts.length).toBe(1);

    const host = session.hosts[0];
    expect(host.ip).toBe('10.0.0.9');
    expect(host.ipv6).toBe('2001:db8::10');
    expect(host.hostnames).toEqual(['app01.local']);
    expect(host.primaryHostname).toBe('app01.local');
    expect(host.osMatches.length).toBe(1);
    expect(host.osGuess?.name).toBe('Linux 6.x');
    expect(host.osGuess?.accuracy).toBe(0);
    expect(host.uptime).toBeUndefined();
    expect(host.distance).toBeUndefined();

    const svc = host.services[0];
    expect(svc.confidence).toBeUndefined();

    // Out-of-range conf="99" must not inflate attack-path-analyzer confidence to High
    const analysis = analyzeAttackPaths(session);
    expect(analysis.paths.length).toBe(1);
    expect(analysis.paths[0].confidence).toBe('Medium');
  });

  it('should deduplicate duplicate port entries on the same host keeping the richer record', () => {
    const dupPortXml = `<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" version="7.94">
      <host>
        <status state="up"/>
        <address addr="10.0.0.10" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="22">
            <state state="open"/>
            <service name="ssh" method="table" conf="3"/>
          </port>
          <port protocol="tcp" portid="22">
            <state state="open"/>
            <service name="ssh" product="OpenSSH" version="9.0" method="probed" conf="10">
              <cpe>cpe:/a:openbsd:openssh:9.0</cpe>
              <cpe>cpe:/a:openbsd:openssh:9.0</cpe>
            </service>
          </port>
        </ports>
      </host>
    </nmaprun>`;

    const session = normalizeNmapScan(parseNmapXml(dupPortXml).data!);
    const host = session.hosts[0];
    expect(host.services.length).toBe(1);
    expect(host.openPortsCount).toBe(1);
    expect(session.stats.openPortsCount).toBe(1);
    expect(session.stats.servicesCount).toBe(1);
    expect(host.services[0].product).toBe('OpenSSH');
    expect(host.services[0].version).toBe('9.0');
    expect(host.services[0].method).toBe('probed');
    expect(host.services[0].cpe).toEqual(['cpe:/a:openbsd:openssh:9.0']);
  });

  it('should deduplicate duplicate hosts by preferring more open ports then more total services', () => {
    const dupHostXml = `<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" version="7.94">
      <host>
        <status state="up"/>
        <address addr="10.0.0.20" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
          <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
        </ports>
      </host>
      <host>
        <status state="up"/>
        <address addr="10.0.0.20" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
          <port protocol="tcp" portid="23"><state state="closed"/></port>
          <port protocol="tcp" portid="25"><state state="closed"/></port>
          <port protocol="tcp" portid="110"><state state="closed"/></port>
          <port protocol="tcp" portid="143"><state state="closed"/></port>
        </ports>
      </host>
      <host>
        <status state="up"/>
        <address addr="10.0.0.21" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
        </ports>
      </host>
      <host>
        <status state="up"/>
        <address addr="10.0.0.21" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
          <port protocol="tcp" portid="8443"><state state="filtered"/></port>
        </ports>
      </host>
    </nmaprun>`;

    const session = normalizeNmapScan(parseNmapXml(dupHostXml).data!);
    expect(session.hosts.length).toBe(2);

    const host20 = session.hosts.find((h) => h.ip === '10.0.0.20');
    expect(host20?.openPortsCount).toBe(2);
    expect(host20?.closedPortsCount).toBe(0);

    const host21 = session.hosts.find((h) => h.ip === '10.0.0.21');
    expect(host21?.openPortsCount).toBe(1);
    expect(host21?.filteredPortsCount).toBe(1);
  });
});
