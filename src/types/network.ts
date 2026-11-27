/**
 * Normalized network analysis data models
 */

export type PortState = 'open' | 'filtered' | 'closed' | 'unfiltered';
export type HostStatus = 'up' | 'down' | 'unknown';

export interface DiscoveredService {
  id: string; // e.g. "192.168.1.1:tcp:80"
  hostIp: string;
  port: number;
  protocol: 'tcp' | 'udp' | 'sctp' | 'ip';
  state: PortState;
  stateReason?: string;
  serviceName: string; // e.g. "http", "ssh", "domain"
  product?: string; // e.g. "Apache httpd", "OpenSSH"
  version?: string; // e.g. "2.4.41", "8.2p1"
  extraInfo?: string; // e.g. "(Ubuntu)"
  cpe?: string[];
  tunnel?: string; // e.g. "ssl"
  method?: string;
  confidence?: number;
}

export interface OsMatch {
  name: string;
  accuracy: number;
  family?: string;
  generation?: string;
  cpe?: string[];
}

export interface DiscoveredHost {
  id: string;
  ip: string;
  ipv6?: string;
  mac?: string;
  vendor?: string;
  hostnames: string[];
  primaryHostname?: string;
  status: HostStatus;
  statusReason?: string;
  osGuess?: OsMatch;
  osMatches: OsMatch[];
  services: DiscoveredService[];
  openPortsCount: number;
  filteredPortsCount: number;
  closedPortsCount: number;
  uptime?: {
    seconds: number;
    lastBoot?: string;
  };
  distance?: number;
}

export interface ScanMeta {
  id: string;
  scanner: string;
  nmapVersion: string;
  args: string;
  startTime?: string;
  finishTime?: string;
  elapsedSeconds?: number;
  summary?: string;
  fileName?: string;
  importedAt: string;
  totalHosts: number;
  upHosts: number;
  downHosts: number;
}

export interface ScanSession {
  meta: ScanMeta;
  hosts: DiscoveredHost[];
  stats: {
    totalHosts: number;
    upHosts: number;
    openPortsCount: number;
    filteredPortsCount: number;
    servicesCount: number;
    uniqueServicesCount: number;
    identifiedOsCount: number;
    osDistribution: Record<string, number>;
    topPortsDistribution: { port: number; count: number; service: string }[];
  };
}
