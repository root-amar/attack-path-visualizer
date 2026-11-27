import {
  RawNmapXml,
  RawHost,
  RawPort,
  RawAddress,
  RawHostname,
  RawOsMatch,
} from '@/types/nmap';
import {
  ScanSession,
  DiscoveredHost,
  DiscoveredService,
  OsMatch,
  HostStatus,
  PortState,
  ScanMeta,
} from '@/types/network';

/**
 * Converts an item or array of items into a guaranteed array
 */
function ensureArray<T>(item?: T | T[]): T[] {
  if (!item) return [];
  return Array.isArray(item) ? item : [item];
}

/**
 * Normalizes RawNmapXml structure into clean, verified ScanSession
 */
export function normalizeNmapScan(raw: RawNmapXml, fileName?: string): ScanSession {
  const nmaprun = raw.nmaprun || {};
  const runstats = nmaprun.runstats || {};
  const finished = runstats.finished || {};
  const hostsStats = runstats.hosts || {};

  const scanId = `scan-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`;
  const importedAt = new Date().toISOString();

  // 1. Scan Metadata
  const meta: ScanMeta = {
    id: scanId,
    scanner: nmaprun['@_scanner'] || 'nmap',
    nmapVersion: nmaprun['@_version'] || 'unknown',
    args: nmaprun['@_args'] || '',
    startTime: nmaprun['@_startstr'] || (nmaprun['@_start'] ? new Date(parseInt(nmaprun['@_start'], 10) * 1000).toISOString() : undefined),
    finishTime: finished['@_timestr'] || (finished['@_time'] ? new Date(parseInt(finished['@_time'], 10) * 1000).toISOString() : undefined),
    elapsedSeconds: finished['@_elapsed'] ? parseFloat(finished['@_elapsed']) : undefined,
    summary: finished['@_summary'] || undefined,
    fileName: fileName || 'scan.xml',
    importedAt,
    totalHosts: hostsStats['@_total'] ? parseInt(hostsStats['@_total'], 10) : 0,
    upHosts: hostsStats['@_up'] ? parseInt(hostsStats['@_up'], 10) : 0,
    downHosts: hostsStats['@_down'] ? parseInt(hostsStats['@_down'], 10) : 0,
  };

  // 2. Normalize Hosts
  const rawHosts = ensureArray(nmaprun.host);
  const hostMap = new Map<string, DiscoveredHost>();

  rawHosts.forEach((rawHost: RawHost) => {
    // Address extraction
    const addresses = ensureArray<RawAddress>(rawHost.address);
    let ip = '';
    let ipv6: string | undefined;
    let mac: string | undefined;
    let vendor: string | undefined;

    addresses.forEach((addr) => {
      const type = addr['@_addrtype'];
      const val = addr['@_addr'];
      if (type === 'ipv4') {
        ip = val;
      } else if (type === 'ipv6') {
        ipv6 = val;
        if (!ip) ip = val;
      } else if (type === 'mac') {
        mac = val;
        if (addr['@_vendor']) vendor = addr['@_vendor'];
      }
    });

    // If no IP address was discovered, skip corrupt entry
    if (!ip) return;

    // Status
    const rawStatus = rawHost.status || { '@_state': 'unknown' };
    const statusState = rawStatus['@_state'];
    const status: HostStatus = statusState === 'up' ? 'up' : statusState === 'down' ? 'down' : 'unknown';
    const statusReason = rawStatus['@_reason'];

    // Hostnames
    const rawHostnames = ensureArray<RawHostname>(rawHost.hostnames?.hostname);
    const hostnames = rawHostnames.map((h) => h['@_name']).filter(Boolean);
    const primaryHostname = hostnames[0] || undefined;

    // OS Matches
    const rawOsMatches = ensureArray<RawOsMatch>(rawHost.os?.osmatch);
    const osMatches: OsMatch[] = rawOsMatches.map((m) => {
      const cpeList: string[] = [];
      const osclasses = ensureArray(m.osclass);
      osclasses.forEach((oc) => {
        const cpes = ensureArray(oc.cpe);
        cpes.forEach((c) => {
          if (typeof c === 'string') cpeList.push(c);
        });
      });

      return {
        name: m['@_name'],
        accuracy: parseInt(m['@_accuracy'], 10) || 0,
        family: osclasses[0]?.['@_osfamily'],
        generation: osclasses[0]?.['@_osgen'],
        cpe: cpeList.length > 0 ? Array.from(new Set(cpeList)) : undefined,
      };
    }).sort((a, b) => b.accuracy - a.accuracy);

    const osGuess = osMatches[0] || undefined;

    // Ports and Services
    const rawPorts = ensureArray<RawPort>(rawHost.ports?.port);
    const services: DiscoveredService[] = [];
    let openCount = 0;
    let filteredCount = 0;
    let closedCount = 0;

    rawPorts.forEach((rawPort) => {
      const portNum = parseInt(rawPort['@_portid'], 10);
      const protocol = (rawPort['@_protocol'] || 'tcp') as 'tcp' | 'udp' | 'sctp' | 'ip';
      const stateVal = rawPort.state?.['@_state'] || 'unknown';
      const stateReason = rawPort.state?.['@_reason'];

      let state: PortState = 'filtered';
      if (stateVal === 'open') {
        state = 'open';
        openCount++;
      } else if (stateVal === 'closed') {
        state = 'closed';
        closedCount++;
      } else if (stateVal === 'unfiltered') {
        state = 'unfiltered';
      } else {
        filteredCount++;
      }

      const svc = rawPort.service;
      const cpeList = svc ? ensureArray(svc.cpe).filter((c): c is string => typeof c === 'string') : [];

      services.push({
        id: `${ip}:${protocol}:${portNum}`,
        hostIp: ip,
        port: portNum,
        protocol,
        state,
        stateReason,
        serviceName: svc?.['@_name'] || 'unknown',
        product: svc?.['@_product'],
        version: svc?.['@_version'],
        extraInfo: svc?.['@_extrainfo'],
        tunnel: svc?.['@_tunnel'],
        method: svc?.['@_method'],
        confidence: svc?.['@_conf'] ? parseInt(svc['@_conf'], 10) : undefined,
        cpe: cpeList.length > 0 ? cpeList : undefined,
      });
    });

    // Uptime & distance
    const uptime = rawHost.uptime?.['@_seconds']
      ? {
          seconds: parseInt(rawHost.uptime['@_seconds'], 10),
          lastBoot: rawHost.uptime['@_lastboot'],
        }
      : undefined;

    const distance = rawHost.distance?.['@_value']
      ? parseInt(rawHost.distance['@_value'], 10)
      : undefined;

    const hostRecord: DiscoveredHost = {
      id: ip,
      ip,
      ipv6,
      mac,
      vendor,
      hostnames,
      primaryHostname,
      status,
      statusReason,
      osGuess,
      osMatches,
      services,
      openPortsCount: openCount,
      filteredPortsCount: filteredCount,
      closedPortsCount: closedCount,
      uptime,
      distance,
    };

    // Deduplicate hosts by IP (updating if later entry has more open ports)
    if (!hostMap.has(ip) || hostMap.get(ip)!.services.length < services.length) {
      hostMap.set(ip, hostRecord);
    }
  });

  const hosts = Array.from(hostMap.values());

  // 3. Compute Summary Statistics
  let totalOpenPorts = 0;
  let totalFilteredPorts = 0;
  let totalServices = 0;
  const uniqueServiceNames = new Set<string>();
  const osDistribution: Record<string, number> = {};
  const portFreq: Record<number, { count: number; service: string }> = {};

  hosts.forEach((h) => {
    totalOpenPorts += h.openPortsCount;
    totalFilteredPorts += h.filteredPortsCount;

    if (h.osGuess) {
      const family = h.osGuess.family || h.osGuess.name.split(' ')[0] || 'Unknown';
      osDistribution[family] = (osDistribution[family] || 0) + 1;
    }

    h.services.forEach((s) => {
      totalServices++;
      if (s.serviceName && s.serviceName !== 'unknown') {
        uniqueServiceNames.add(s.serviceName);
      }

      if (s.state === 'open') {
        if (!portFreq[s.port]) {
          portFreq[s.port] = { count: 0, service: s.serviceName };
        }
        portFreq[s.port].count++;
      }
    });
  });

  const topPortsDistribution = Object.entries(portFreq)
    .map(([port, info]) => ({
      port: parseInt(port, 10),
      count: info.count,
      service: info.service,
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);

  // If runstats didn't have total hosts, derive from normalized hosts
  if (meta.totalHosts === 0) {
    meta.totalHosts = hosts.length;
    meta.upHosts = hosts.filter((h) => h.status === 'up').length;
    meta.downHosts = hosts.filter((h) => h.status === 'down').length;
  }

  const identifiedOsCount = hosts.filter((h) => h.osGuess !== undefined).length;

  return {
    meta,
    hosts,
    stats: {
      totalHosts: hosts.length,
      upHosts: hosts.filter((h) => h.status === 'up').length,
      openPortsCount: totalOpenPorts,
      filteredPortsCount: totalFilteredPorts,
      servicesCount: totalServices,
      uniqueServicesCount: uniqueServiceNames.size,
      identifiedOsCount,
      osDistribution,
      topPortsDistribution,
    },
  };
}
