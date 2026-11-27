import { Node, Edge, MarkerType } from '@xyflow/react';
import { ScanSession, DiscoveredHost, DiscoveredService } from '@/types/network';
import { HostNodeData, ServiceNodeData, NetworkHubNodeData } from '@/types/graph';

export interface GraphBuilderOptions {
  includeServices?: boolean;
  onlyOpenPorts?: boolean;
  filterHostIp?: string;
  selectedEntityId?: string;
}

export interface NetworkGraphData {
  nodes: Node[];
  edges: Edge[];
}

/**
 * Builds an authentic React Flow graph strictly from imported Nmap scan data.
 * Does not invent network connections or attack paths.
 */
export function buildNetworkGraph(
  session: ScanSession,
  options: GraphBuilderOptions = {}
): NetworkGraphData {
  const {
    includeServices = true,
    onlyOpenPorts = true,
    filterHostIp,
    selectedEntityId,
  } = options;

  const nodes: Node[] = [];
  const edges: Edge[] = [];

  const hostsToRender = session.hosts.filter((h) => {
    if (filterHostIp && h.ip !== filterHostIp) return false;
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
      scanArgs: session.meta.args,
    },
  };
  nodes.push(hubNode);

  // Layout parameters
  const hostRadius = Math.max(300, hostsToRender.length * 90);
  const angleStep = (2 * Math.PI) / hostsToRender.length;

  hostsToRender.forEach((host: DiscoveredHost, idx: number) => {
    // Calculate host position in a circle around the hub
    const angle = idx * angleStep;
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
        servicesSummary: host.services
          .filter((s) => s.state === 'open')
          .slice(0, 3)
          .map((s) => `${s.port}/${s.serviceName}`),
        isSelected: isHostSelected,
      },
    };
    nodes.push(hostNode);

    // Edge from Network Hub to Host
    edges.push({
      id: `edge-hub-${host.ip}`,
      source: hubId,
      target: hostNodeId,
      type: 'smoothstep',
      animated: host.status === 'up',
      style: {
        stroke: isHostSelected ? '#34D399' : '#3f3f46',
        strokeWidth: isHostSelected ? 2 : 1.5,
        opacity: host.status === 'up' ? 0.8 : 0.3,
      },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        width: 12,
        height: 12,
        color: isHostSelected ? '#34D399' : '#52525b',
      },
    });

    // 2. Service Child Nodes
    if (includeServices) {
      const servicesToRender = host.services.filter((s) => {
        if (onlyOpenPorts) return s.state === 'open';
        return true;
      });

      const svcCount = servicesToRender.length;
      if (svcCount > 0) {
        const serviceDistance = 180;
        const serviceSpreadAngle = Math.PI / 1.5;
        const startAngle = angle - serviceSpreadAngle / 2;
        const svcAngleStep = svcCount > 1 ? serviceSpreadAngle / (svcCount - 1) : 0;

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

          // Edge from Host to Service
          edges.push({
            id: `edge-${host.ip}-${svc.id}`,
            source: hostNodeId,
            target: svcNodeId,
            type: 'straight',
            style: {
              stroke: isSvcSelected ? '#38bdf8' : '#27272a',
              strokeWidth: isSvcSelected ? 2 : 1,
              strokeDasharray: svc.state === 'filtered' ? '4 4' : undefined,
            },
          });
        });
      }
    }
  });

  return { nodes, edges };
}
