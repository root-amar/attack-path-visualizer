import { DiscoveredHost, DiscoveredService, HostStatus, PortState } from './network';

export interface HostNodeData {
  hostId: string;
  ip: string;
  hostname?: string;
  status: HostStatus;
  osName?: string;
  openPortsCount: number;
  servicesSummary: string[];
  isSelected?: boolean;
  [key: string]: unknown;
}

export interface ServiceNodeData {
  serviceId: string;
  hostIp: string;
  port: number;
  protocol: string;
  state: PortState;
  serviceName: string;
  product?: string;
  version?: string;
  isSelected?: boolean;
  [key: string]: unknown;
}

export interface NetworkHubNodeData {
  label: string;
  totalHosts: number;
  upHosts: number;
  scanArgs: string;
  [key: string]: unknown;
}

export interface SelectedEntity {
  type: 'host' | 'service';
  host?: DiscoveredHost;
  service?: DiscoveredService;
}
