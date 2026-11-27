/**
 * Raw Nmap XML schema mapping for fast-xml-parser
 */

export interface RawAddress {
  '@_addr': string;
  '@_addrtype': 'ipv4' | 'ipv6' | 'mac';
  '@_vendor'?: string;
}

export interface RawHostname {
  '@_name': string;
  '@_type'?: string;
}

export interface RawHostnames {
  hostname?: RawHostname | RawHostname[];
}

export interface RawStatus {
  '@_state': string;
  '@_reason'?: string;
  '@_reason_ttl'?: string;
}

export interface RawPortState {
  '@_state': string;
  '@_reason'?: string;
  '@_reason_ttl'?: string;
}

export interface RawService {
  '@_name'?: string;
  '@_product'?: string;
  '@_version'?: string;
  '@_extrainfo'?: string;
  '@_method'?: string;
  '@_conf'?: string;
  '@_tunnel'?: string;
  cpe?: string | string[];
}

export interface RawPort {
  '@_protocol': string;
  '@_portid': string;
  state?: RawPortState;
  service?: RawService;
}

export interface RawPorts {
  port?: RawPort | RawPort[];
  extraports?: {
    '@_state'?: string;
    '@_count'?: string;
  } | {
    '@_state'?: string;
    '@_count'?: string;
  }[];
}

export interface RawOsClass {
  '@_type'?: string;
  '@_vendor'?: string;
  '@_osfamily'?: string;
  '@_osgen'?: string;
  '@_accuracy'?: string;
  cpe?: string | string[];
}

export interface RawOsMatch {
  '@_name': string;
  '@_accuracy': string;
  '@_line'?: string;
  osclass?: RawOsClass | RawOsClass[];
}

export interface RawOs {
  osmatch?: RawOsMatch | RawOsMatch[];
}

export interface RawUptime {
  '@_seconds'?: string;
  '@_lastboot'?: string;
}

export interface RawDistance {
  '@_value'?: string;
}

export interface RawHost {
  status?: RawStatus;
  address?: RawAddress | RawAddress[];
  hostnames?: RawHostnames;
  ports?: RawPorts;
  os?: RawOs;
  uptime?: RawUptime;
  distance?: RawDistance;
}

export interface RawScanInfo {
  '@_type'?: string;
  '@_protocol'?: string;
  '@_numservices'?: string;
  '@_services'?: string;
}

export interface RawRunStats {
  finished?: {
    '@_time'?: string;
    '@_timestr'?: string;
    '@_summary'?: string;
    '@_elapsed'?: string;
    '@_exit'?: string;
  };
  hosts?: {
    '@_up'?: string;
    '@_down'?: string;
    '@_total'?: string;
  };
}

export interface RawNmapXml {
  nmaprun?: {
    '@_scanner'?: string;
    '@_args'?: string;
    '@_start'?: string;
    '@_startstr'?: string;
    '@_version'?: string;
    '@_xmloutputversion'?: string;
    scaninfo?: RawScanInfo | RawScanInfo[];
    host?: RawHost | RawHost[];
    runstats?: RawRunStats;
  };
}
