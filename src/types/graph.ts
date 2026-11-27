import { DiscoveredHost, DiscoveredService, HostStatus, PortState } from './network';

export interface HostNodeData {
  hostId: string;
  ip: string;
  hostname?: string;
  status: HostStatus;
  osName?: string;
  openPortsCount: number;
  filteredPortsCount: number;
  closedPortsCount: number;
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
  visibleHosts: number;
  scanArgs: string;
  [key: string]: unknown;
}

export interface EdgeInspectionData {
  id: string;
  source: string;
  target: string;
  relationshipType: 'scan-scope' | 'host-service';
  hostIp: string;
  hostStatus?: HostStatus;
  statusReason?: string;
  service?: DiscoveredService;
  [key: string]: unknown;
}

export interface SelectedEntity {
  type: 'host' | 'service' | 'edge';
  host?: DiscoveredHost;
  service?: DiscoveredService;
  edge?: EdgeInspectionData;
}
