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

const MAX_DATE_MS = 8_640_000_000_000_000;
const VALID_PROTOCOLS = new Set<DiscoveredService['protocol']>(['tcp', 'udp', 'sctp', 'ip']);

/**
 * Converts an item or array of items into a guaranteed array
 */
function ensureArray<T>(item?: T | T[]): T[] {
  if (!item) return [];
  return Array.isArray(item) ? item : [item];
}

function asObject<T extends object>(val: unknown): T | undefined {
  return val && typeof val === 'object' && !Array.isArray(val) ? (val as T) : undefined;
}

function asNonEmptyString(val: unknown): string | undefined {
  if (typeof val !== 'string') return undefined;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function parseStrictNonNegativeInt(val: unknown): number | undefined {
  const str = asNonEmptyString(val);
  if (!str || !/^\d+$/.test(str)) return undefined;
  const num = Number(str);
  return Number.isSafeInteger(num) ? num : undefined;
}

function parseStrictNonNegativeFloat(val: unknown): number | undefined {
  const str = asNonEmptyString(val);
  if (!str || !/^\d+(?:\.\d+)?$/.test(str)) return undefined;
  const num = Number(str);
  return Number.isFinite(num) ? num : undefined;
}

function parseIntInRange(val: unknown, min: number, max: number): number | undefined {
  const num = parseStrictNonNegativeInt(val);
  if (num === undefined || num < min || num > max) return undefined;
  return num;
}

function parseUnixTimestampToIso(val: unknown): string | undefined {
  const seconds = parseStrictNonNegativeInt(val);
  if (seconds === undefined) return undefined;
  const ms = seconds * 1000;
  if (!Number.isFinite(ms) || Math.abs(ms) > MAX_DATE_MS) return undefined;
  const date = new Date(ms);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

function parseProtocol(val: unknown): DiscoveredService['protocol'] | undefined {
  const normalized = asNonEmptyString(val)?.toLowerCase();
  if (!normalized || !VALID_PROTOCOLS.has(normalized as DiscoveredService['protocol'])) {
    return undefined;
  }
  return normalized as DiscoveredService['protocol'];
}

function parsePortNumber(val: unknown, protocol: DiscoveredService['protocol']): number | undefined {
  return protocol === 'ip' ? parseIntInRange(val, 0, 255) : parseIntInRange(val, 1, 65535);
}

function getServiceRichnessScore(svc: DiscoveredService): number {
  let score = 0;
  if (svc.state === 'open') score += 100;
  else if (svc.state === 'unfiltered') score += 50;
  else score += 10;

  if (svc.method === 'probed') score += 20;
  if (svc.product) score += 10;
  if (svc.version) score += 10;
  if (svc.serviceName !== 'unknown') score += 5;
  if (svc.extraInfo) score += 5;
  if (svc.confidence !== undefined) score += 3;
  if (svc.cpe && svc.cpe.length > 0) score += 2;
  return score;
}

/**
 * Normalizes RawNmapXml structure into clean, verified ScanSession
 */
export function normalizeNmapScan(raw: RawNmapXml, fileName?: string): ScanSession {
  const nmaprun = asObject<NonNullable<RawNmapXml['nmaprun']>>(raw?.nmaprun) ?? {};
  const runstats = asObject<NonNullable<typeof nmaprun.runstats>>(nmaprun.runstats) ?? {};
  const finished = asObject<NonNullable<typeof runstats.finished>>(runstats.finished) ?? {};
  const hostsStats = asObject<NonNullable<typeof runstats.hosts>>(runstats.hosts) ?? {};

  const scanId = `scan-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`;
  const importedAt = new Date().toISOString();

  const parsedTotalHosts = parseStrictNonNegativeInt(hostsStats['@_total']);
  const parsedUpHosts = parseStrictNonNegativeInt(hostsStats['@_up']);
  const parsedDownHosts = parseStrictNonNegativeInt(hostsStats['@_down']);

  // 1. Scan Metadata
  const meta: ScanMeta = {
    id: scanId,
    scanner: asNonEmptyString(nmaprun['@_scanner']) || 'nmap',
    nmapVersion: asNonEmptyString(nmaprun['@_version']) || 'unknown',
    args: typeof nmaprun['@_args'] === 'string' ? nmaprun['@_args'].trim() : '',
    startTime:
      asNonEmptyString(nmaprun['@_startstr']) ||
      parseUnixTimestampToIso(nmaprun['@_start']),
    finishTime:
      asNonEmptyString(finished['@_timestr']) ||
      parseUnixTimestampToIso(finished['@_time']),
    elapsedSeconds: parseStrictNonNegativeFloat(finished['@_elapsed']),
    summary: asNonEmptyString(finished['@_summary']),
    fileName: asNonEmptyString(fileName) || 'scan.xml',
    importedAt,
    totalHosts: parsedTotalHosts ?? 0,
    upHosts: parsedUpHosts ?? 0,
    downHosts: parsedDownHosts ?? 0,
  };

  // 2. Normalize Hosts
  const rawHosts = ensureArray(nmaprun.host);
  const hostMap = new Map<string, DiscoveredHost>();

  rawHosts.forEach((entry: RawHost) => {
    const rawHost = asObject<RawHost>(entry);
    if (!rawHost) return;

    // Address extraction
    const addresses = ensureArray<RawAddress>(rawHost.address);
    let ip = '';
    let ipv6: string | undefined;
    let mac: string | undefined;
    let vendor: string | undefined;

    addresses.forEach((addrEntry) => {
      const addr = asObject<RawAddress>(addrEntry);
      if (!addr) return;
      const type = asNonEmptyString(addr['@_addrtype'])?.toLowerCase();
      const val = asNonEmptyString(addr['@_addr']);
      if (!type || !val) return;
      if (type === 'ipv4') {
        if (!ip || ip === ipv6) ip = val;
      } else if (type === 'ipv6') {
        if (!ipv6) ipv6 = val;
        if (!ip) ip = val;
      } else if (type === 'mac') {
        if (!mac) mac = val;
        const macVendor = asNonEmptyString(addr['@_vendor']);
        if (!vendor && macVendor) vendor = macVendor;
      }
    });

    // If no IP address was discovered, skip corrupt entry
    if (!ip) return;

    // Status
    const rawStatus = asObject<NonNullable<RawHost['status']>>(rawHost.status);
    const statusState = asNonEmptyString(rawStatus?.['@_state'])?.toLowerCase();
    const status: HostStatus = statusState === 'up' ? 'up' : statusState === 'down' ? 'down' : 'unknown';
    const statusReason = asNonEmptyString(rawStatus?.['@_reason']);

    // Hostnames (trimmed and deduplicated)
    const rawHostnamesObj = asObject<NonNullable<RawHost['hostnames']>>(rawHost.hostnames);
    const rawHostnames = ensureArray<RawHostname>(rawHostnamesObj?.hostname);
    const hostnames = Array.from(
      new Set(
        rawHostnames
          .map((h) => asNonEmptyString(asObject<RawHostname>(h)?.['@_name']))
          .filter((name): name is string => Boolean(name))
      )
    );
    const primaryHostname = hostnames[0] || undefined;

    // OS Matches (skip entries lacking a valid name; validate accuracy in 0..100)
    const rawOsObj = asObject<NonNullable<RawHost['os']>>(rawHost.os);
    const rawOsMatches = ensureArray<RawOsMatch>(rawOsObj?.osmatch);
    const osMatches: OsMatch[] = rawOsMatches
      .map((matchEntry): OsMatch | null => {
        const m = asObject<RawOsMatch>(matchEntry);
        const name = asNonEmptyString(m?.['@_name']);
        if (!m || !name) return null;

        const cpeList: string[] = [];
        const osclasses = ensureArray(m.osclass)
          .map((oc) => asObject<NonNullable<typeof oc>>(oc))
          .filter((oc): oc is NonNullable<typeof oc> => Boolean(oc));
        osclasses.forEach((oc) => {
          ensureArray(oc.cpe).forEach((c) => {
            const cpeStr = asNonEmptyString(c);
            if (cpeStr) cpeList.push(cpeStr);
          });
        });

        return {
          name,
          accuracy: parseIntInRange(m['@_accuracy'], 0, 100) ?? 0,
          family: asNonEmptyString(osclasses[0]?.['@_osfamily']),
          generation: asNonEmptyString(osclasses[0]?.['@_osgen']),
          cpe: cpeList.length > 0 ? Array.from(new Set(cpeList)) : undefined,
        };
      })
      .filter((m): m is OsMatch => m !== null)
      .sort((a, b) => b.accuracy - a.accuracy);

    const osGuess = osMatches[0] || undefined;

    // Ports and Services (validate protocol/port range and deduplicate by service ID)
    const rawPortsObj = asObject<NonNullable<RawHost['ports']>>(rawHost.ports);
    const rawPorts = ensureArray<RawPort>(rawPortsObj?.port);
    const serviceMap = new Map<string, DiscoveredService>();

    rawPorts.forEach((portEntry) => {
      const rawPort = asObject<RawPort>(portEntry);
      if (!rawPort) return;

      const protocol = parseProtocol(rawPort['@_protocol']);
      if (!protocol) return;

      const portNum = parsePortNumber(rawPort['@_portid'], protocol);
      if (portNum === undefined) return;

      const stateObj = asObject<NonNullable<RawPort['state']>>(rawPort.state);
      const stateVal = asNonEmptyString(stateObj?.['@_state'])?.toLowerCase() || 'unknown';
      const stateReason = asNonEmptyString(stateObj?.['@_reason']);

      let state: PortState = 'filtered';
      if (stateVal === 'open') {
        state = 'open';
      } else if (stateVal === 'closed') {
        state = 'closed';
      } else if (stateVal === 'unfiltered') {
        state = 'unfiltered';
      }

      const svc = asObject<NonNullable<RawPort['service']>>(rawPort.service);
      const cpeList = svc
        ? Array.from(
            new Set(
              ensureArray(svc.cpe)
                .map((c) => asNonEmptyString(c))
                .filter((c): c is string => Boolean(c))
            )
          )
        : [];

      const serviceRecord: DiscoveredService = {
        id: `${ip}:${protocol}:${portNum}`,
        hostIp: ip,
        port: portNum,
        protocol,
        state,
        stateReason,
        serviceName: asNonEmptyString(svc?.['@_name']) || 'unknown',
        product: asNonEmptyString(svc?.['@_product']),
        version: asNonEmptyString(svc?.['@_version']),
        extraInfo: asNonEmptyString(svc?.['@_extrainfo']),
        tunnel: asNonEmptyString(svc?.['@_tunnel']),
        method: asNonEmptyString(svc?.['@_method']),
        confidence: parseIntInRange(svc?.['@_conf'], 0, 10),
        cpe: cpeList.length > 0 ? cpeList : undefined,
      };

      const existingSvc = serviceMap.get(serviceRecord.id);
      if (
        !existingSvc ||
        getServiceRichnessScore(serviceRecord) > getServiceRichnessScore(existingSvc)
      ) {
        serviceMap.set(serviceRecord.id, serviceRecord);
      }
    });

    const services = Array.from(serviceMap.values());
    let openCount = 0;
    let filteredCount = 0;
    let closedCount = 0;
    services.forEach((svc) => {
      if (svc.state === 'open') openCount++;
      else if (svc.state === 'closed') closedCount++;
      else if (svc.state === 'filtered') filteredCount++;
    });

    // Uptime & distance
    const rawUptime = asObject<NonNullable<RawHost['uptime']>>(rawHost.uptime);
    const uptimeSeconds = parseStrictNonNegativeInt(rawUptime?.['@_seconds']);
    const uptime =
      uptimeSeconds !== undefined
        ? {
            seconds: uptimeSeconds,
            lastBoot: asNonEmptyString(rawUptime?.['@_lastboot']),
          }
        : undefined;

    const rawDistance = asObject<NonNullable<RawHost['distance']>>(rawHost.distance);
    const distance = parseStrictNonNegativeInt(rawDistance?.['@_value']);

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

    // Deduplicate hosts by IP (preferring more open ports, then more total services)
    const existingHost = hostMap.get(ip);
    if (
      !existingHost ||
      openCount > existingHost.openPortsCount ||
      (openCount === existingHost.openPortsCount && services.length > existingHost.services.length)
    ) {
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

  const derivedUpHosts = hosts.filter((h) => h.status === 'up').length;
  const derivedDownHosts = hosts.filter((h) => h.status === 'down').length;

  // If runstats didn't provide valid host totals, derive from normalized hosts
  if (parsedTotalHosts === undefined || parsedTotalHosts === 0) {
    meta.totalHosts = hosts.length;
    meta.upHosts = derivedUpHosts;
    meta.downHosts = derivedDownHosts;
  } else {
    if (parsedUpHosts === undefined) meta.upHosts = derivedUpHosts;
    if (parsedDownHosts === undefined) meta.downHosts = derivedDownHosts;
  }

  const identifiedOsCount = hosts.filter((h) => h.osGuess !== undefined).length;

  return {
    meta,
    hosts,
    stats: {
      totalHosts: hosts.length,
      upHosts: derivedUpHosts,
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
