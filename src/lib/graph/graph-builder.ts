import { Node, Edge, MarkerType } from '@xyflow/react';
import { ScanSession, DiscoveredHost, DiscoveredService, HostStatus } from '@/types/network';
import {
  HostNodeData,
  ServiceNodeData,
  NetworkHubNodeData,
  EdgeInspectionData,
} from '@/types/graph';

export interface GraphBuilderOptions {
  includeServices?: boolean;
  onlyOpenPorts?: boolean;
  filterHostIp?: string;
  statusFilter?: 'all' | HostStatus;
  serviceFilter?: string;
  portFilter?: string;
  searchQuery?: string;
  selectedEntityId?: string;
}

export interface NetworkGraphData {
  nodes: Node[];
  edges: Edge[];
}

/**
 * Filters host services according to port state, service name, and port number filters.
 */
export function getMatchingServicesForHost(
  host: DiscoveredHost,
  options: Pick<GraphBuilderOptions, 'onlyOpenPorts' | 'serviceFilter' | 'portFilter'>
): DiscoveredService[] {
  const { onlyOpenPorts = true, serviceFilter, portFilter } = options;
  const svcQuery = serviceFilter?.trim().toLowerCase() || '';
  const portQuery = portFilter?.trim() || '';

  return host.services.filter((svc) => {
    if (onlyOpenPorts && svc.state !== 'open') return false;

    if (svcQuery) {
      const nameMatch = svc.serviceName.toLowerCase().includes(svcQuery);
      const productMatch = svc.product?.toLowerCase().includes(svcQuery) ?? false;
      if (!nameMatch && !productMatch) return false;
    }

    if (portQuery) {
      if (svc.port.toString() !== portQuery && !`${svc.port}/${svc.protocol}`.includes(portQuery)) {
        return false;
      }
    }

    return true;
  });
}

/**
 * Builds an authentic React Flow graph strictly from imported Nmap scan data.
 * Does not invent network connections, hosts, services, or attack paths.
 */
export function buildNetworkGraph(
  session: ScanSession,
  options: GraphBuilderOptions = {}
): NetworkGraphData {
  const {
    includeServices = true,
    onlyOpenPorts = true,
    filterHostIp,
    statusFilter = 'all',
    serviceFilter,
    portFilter,
    searchQuery,
    selectedEntityId,
  } = options;

  const nodes: Node[] = [];
  const edges: Edge[] = [];

  const normalizedSearch = searchQuery?.trim().toLowerCase() || '';
  const hasServiceLevelFilter = Boolean(serviceFilter?.trim() || portFilter?.trim());

  const hostsToRender = session.hosts.filter((h) => {
    if (filterHostIp && h.ip !== filterHostIp) return false;
    if (statusFilter !== 'all' && h.status !== statusFilter) return false;

    if (normalizedSearch) {
      const ipMatch = h.ip.toLowerCase().includes(normalizedSearch);
      const ipv6Match = h.ipv6?.toLowerCase().includes(normalizedSearch) ?? false;
      const hostnameMatch = h.hostnames.some((name) =>
        name.toLowerCase().includes(normalizedSearch)
      );
      if (!ipMatch && !ipv6Match && !hostnameMatch) return false;
    }

    if (hasServiceLevelFilter) {
      const matchingServices = getMatchingServicesForHost(h, {
        onlyOpenPorts,
        serviceFilter,
        portFilter,
      });
      if (matchingServices.length === 0) return false;
    }

    return true;
  });

  if (hostsToRender.length === 0) {
    return { nodes, edges };
  }

  // 1. Central Network Hub Node (Represents the Scanned Network Target Scope)
  const hubId = 'node-hub';
  const hubNode: Node<NetworkHubNodeData> = {
    id: hubId,
    type: 'networkHub',
    position: { x: 0, y: 0 },
    data: {
      label: session.meta.args ? `Scan: ${session.meta.args.slice(0, 32)}...` : 'Target Network',
      totalHosts: session.stats.totalHosts,
      upHosts: session.stats.upHosts,
      visibleHosts: hostsToRender.length,
      scanArgs: session.meta.args,
    },
  };
  nodes.push(hubNode);

  // Pre-compute visible services per host so layout spacing prevents node overlap
  const hostServicesMap = new Map<string, DiscoveredService[]>();
  let maxServicesOnHost = 0;

  for (const host of hostsToRender) {
    const servicesToRender = includeServices
      ? getMatchingServicesForHost(host, {
          onlyOpenPorts,
          serviceFilter,
          portFilter,
        })
      : [];
    hostServicesMap.set(host.ip, servicesToRender);
    if (servicesToRender.length > maxServicesOnHost) {
      maxServicesOnHost = servicesToRender.length;
    }
  }

  // Layout parameters: ensure adequate spacing between host clusters and service leaves
  const maxServiceDistance =
    maxServicesOnHost > 0 ? Math.max(210, 175 + maxServicesOnHost * 22) : 0;
  const hostCount = hostsToRender.length;
  const hostRadius =
    hostCount === 1
      ? 260
      : Math.max(340, hostCount * 115, Math.round(maxServiceDistance * 1.45));
  const angleStep = (2 * Math.PI) / hostCount;

  hostsToRender.forEach((host: DiscoveredHost, idx: number) => {
    // Calculate host position in a circle around the hub (starting from top / -90deg for single/clean symmetry)
    const angle = -Math.PI / 2 + idx * angleStep;
    const hostX = Math.round(hostRadius * Math.cos(angle));
    const hostY = Math.round(hostRadius * Math.sin(angle));

    const hostNodeId = `host-${host.ip}`;
    const isHostSelected = selectedEntityId === host.ip || selectedEntityId === hostNodeId;

    const hostNode: Node<HostNodeData> = {
      id: hostNodeId,
      type: 'hostNode',
      position: { x: hostX, y: hostY },
      data: {
        hostId: host.ip,
        ip: host.ip,
        hostname: host.primaryHostname,
        status: host.status,
        osName: host.osGuess?.name,
        openPortsCount: host.openPortsCount,
        filteredPortsCount: host.filteredPortsCount,
        closedPortsCount: host.closedPortsCount,
        servicesSummary: host.services
          .filter((s) => s.state === 'open')
          .slice(0, 3)
          .map((s) => `${s.port}/${s.serviceName}`),
        isSelected: isHostSelected,
      },
    };
    nodes.push(hostNode);

    const scopeEdgeId = `edge-hub-${host.ip}`;
    const isScopeEdgeSelected = selectedEntityId === scopeEdgeId;
    const scopeEdgeData: EdgeInspectionData = {
      id: scopeEdgeId,
      source: hubId,
      target: hostNodeId,
      relationshipType: 'scan-scope',
      hostIp: host.ip,
      hostStatus: host.status,
      statusReason: host.statusReason,
    };

    // Edge from Network Hub (scan scope) to Host
    edges.push({
      id: scopeEdgeId,
      source: hubId,
      target: hostNodeId,
      type: 'smoothstep',
      animated: false,
      data: scopeEdgeData,
      style: {
        stroke: isScopeEdgeSelected || isHostSelected ? '#34D399' : '#3f3f46',
        strokeWidth: isScopeEdgeSelected || isHostSelected ? 2 : 1.5,
        opacity: host.status === 'up' ? 0.85 : 0.4,
      },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        width: 12,
        height: 12,
        color: isScopeEdgeSelected || isHostSelected ? '#34D399' : '#52525b',
      },
    });

    // 2. Service Child Nodes
    if (includeServices) {
      const servicesToRender = hostServicesMap.get(host.ip) ?? [];
      const svcCount = servicesToRender.length;

      if (svcCount > 0) {
        // Compute arc radius and angular spread to prevent adjacent ServiceNode overlap (~180px node width)
        const minChordSpacing = 195;
        const spreadAngle =
          svcCount === 1
            ? 0
            : Math.min(Math.PI * 1.15, Math.max(Math.PI / 2, (svcCount - 1) * 0.42));
        const arcLengthRequired = (svcCount - 1) * minChordSpacing;
        const serviceDistance =
          svcCount === 1
            ? 200
            : Math.max(210, Math.round(arcLengthRequired / Math.max(spreadAngle, 0.5)));

        const startAngle = angle - spreadAngle / 2;
        const svcAngleStep = svcCount > 1 ? spreadAngle / (svcCount - 1) : 0;

        servicesToRender.forEach((svc: DiscoveredService, sIdx: number) => {
          const svcAngle = svcCount === 1 ? angle : startAngle + sIdx * svcAngleStep;
          const svcX = Math.round(hostX + serviceDistance * Math.cos(svcAngle));
          const svcY = Math.round(hostY + serviceDistance * Math.sin(svcAngle));

          const svcNodeId = `svc-${svc.id}`;
          const isSvcSelected = selectedEntityId === svc.id || selectedEntityId === svcNodeId;

          const serviceNode: Node<ServiceNodeData> = {
            id: svcNodeId,
            type: 'serviceNode',
            position: { x: svcX, y: svcY },
            data: {
              serviceId: svc.id,
              hostIp: host.ip,
              port: svc.port,
              protocol: svc.protocol,
              state: svc.state,
              serviceName: svc.serviceName,
              product: svc.product,
              version: svc.version,
              isSelected: isSvcSelected,
            },
          };
          nodes.push(serviceNode);

          const svcEdgeId = `edge-${host.ip}-${svc.id}`;
          const isSvcEdgeSelected = selectedEntityId === svcEdgeId;
          const svcEdgeData: EdgeInspectionData = {
            id: svcEdgeId,
            source: hostNodeId,
            target: svcNodeId,
            relationshipType: 'host-service',
            hostIp: host.ip,
            service: svc,
          };

          // Edge from Host to Service
          edges.push({
            id: svcEdgeId,
            source: hostNodeId,
            target: svcNodeId,
            type: 'straight',
            data: svcEdgeData,
            style: {
              stroke: isSvcEdgeSelected || isSvcSelected ? '#38bdf8' : '#27272a',
              strokeWidth: isSvcEdgeSelected || isSvcSelected ? 2 : 1,
              strokeDasharray: svc.state === 'filtered' ? '4 4' : undefined,
            },
          });
        });
      }
    }
  });

  return { nodes, edges };
}
