import { describe, it, expect } from 'vitest';
import { parseNmapXml } from '../../parser/nmap-parser';
import { normalizeNmapScan } from '../../parser/normalizer';
import { buildNetworkGraph } from '../graph-builder';
import { SYNTHETIC_LAB_SCAN_XML, EMPTY_HOSTS_XML } from '@/lib/fixtures/sample-scans';
import { ScanSession } from '@/types/network';

describe('React Flow Network Graph Generator', () => {
  it('should build graph nodes and edges matching genuine scan topology', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!);

    const graph = buildNetworkGraph(session, {
      includeServices: true,
      onlyOpenPorts: true,
    });

    // 1 Hub Node + 3 Host Nodes + 11 Open Service Nodes = 15 total nodes
    expect(graph.nodes.length).toBe(15);

    // Verify hub node exists
    const hubNode = graph.nodes.find((n) => n.id === 'node-hub');
    expect(hubNode).toBeDefined();
    expect(hubNode?.type).toBe('networkHub');

    // Verify 3 host nodes exist
    const hostNodes = graph.nodes.filter((n) => n.type === 'hostNode');
    expect(hostNodes.length).toBe(3);

    // Verify service nodes exist
    const serviceNodes = graph.nodes.filter((n) => n.type === 'serviceNode');
    expect(serviceNodes.length).toBe(11);

    // Verify edges connect hub to hosts and hosts to services
    const hubEdges = graph.edges.filter((e) => e.source === 'node-hub');
    expect(hubEdges.length).toBe(3);

    const dcHostEdges = graph.edges.filter((e) => e.source === 'host-10.10.110.5');
    expect(dcHostEdges.length).toBe(6); // 6 open services on DC
  });

  it('should support filtering to a single host without inventing connections', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!);

    const graph = buildNetworkGraph(session, {
      includeServices: true,
      onlyOpenPorts: true,
      filterHostIp: '10.10.110.25',
    });

    // 1 Hub + 1 Host (10.10.110.25) + 3 Open Services (22, 80, 443) = 5 nodes
    expect(graph.nodes.length).toBe(5);

    const hostNodes = graph.nodes.filter((n) => n.type === 'hostNode');
    expect(hostNodes.length).toBe(1);
    expect(hostNodes[0].data.ip).toBe('10.10.110.25');
  });

  it('should support hiding service nodes for compact host-only topology', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!);

    const graph = buildNetworkGraph(session, {
      includeServices: false,
    });

    // 1 Hub + 3 Hosts = 4 nodes
    expect(graph.nodes.length).toBe(4);
    expect(graph.edges.length).toBe(3);
  });

  it('should highlight selected host node and its scope edge', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!);

    const graph = buildNetworkGraph(session, {
      selectedEntityId: '10.10.110.25',
    });

    const selectedHost = graph.nodes.find((n) => n.id === 'host-10.10.110.25');
    const unselectedHost = graph.nodes.find((n) => n.id === 'host-10.10.110.5');
    const selectedEdge = graph.edges.find((e) => e.id === 'edge-hub-10.10.110.25');

    expect(selectedHost?.data.isSelected).toBe(true);
    expect(unselectedHost?.data.isSelected).toBe(false);
    expect(selectedEdge?.style?.stroke).toBe('#34D399');
  });

  it('should filter by host status, service name, and port number', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!);

    // Status filter: down (synthetic scan has 3 up hosts, so down yields 0)
    const downGraph = buildNetworkGraph(session, { statusFilter: 'down' });
    expect(downGraph.nodes.length).toBe(0);
    expect(downGraph.edges.length).toBe(0);

    // Service filter: ssh
    const sshGraph = buildNetworkGraph(session, {
      serviceFilter: 'ssh',
      onlyOpenPorts: true,
    });
    const sshServices = sshGraph.nodes.filter((n) => n.type === 'serviceNode');
    expect(sshServices.length).toBeGreaterThan(0);
    expect(sshServices.every((s) => String(s.data.serviceName).toLowerCase().includes('ssh'))).toBe(
      true
    );

    // Port filter: 443
    const port443Graph = buildNetworkGraph(session, {
      portFilter: '443',
      onlyOpenPorts: true,
    });
    const port443Services = port443Graph.nodes.filter((n) => n.type === 'serviceNode');
    expect(port443Services.length).toBeGreaterThan(0);
    expect(port443Services.every((s) => s.data.port === 443)).toBe(true);
  });

  it('should search hosts by IP address and hostname', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!);

    const byIp = buildNetworkGraph(session, {
      searchQuery: '10.10.110.5',
      includeServices: false,
    });
    const ipHosts = byIp.nodes.filter((n) => n.type === 'hostNode');
    expect(ipHosts.length).toBe(1);
    expect(ipHosts[0].data.ip).toBe('10.10.110.5');

    const byHostname = buildNetworkGraph(session, {
      searchQuery: 'dc01',
      includeServices: false,
    });
    const hostnameHosts = byHostname.nodes.filter((n) => n.type === 'hostNode');
    expect(hostnameHosts.length).toBe(1);
    expect(hostnameHosts[0].data.ip).toBe('10.10.110.5');
  });

  it('should return an empty graph for empty scan data', () => {
    const parseResult = parseNmapXml(EMPTY_HOSTS_XML);
    const session = normalizeNmapScan(parseResult.data!);

    const graph = buildNetworkGraph(session);
    expect(graph.nodes.length).toBe(0);
    expect(graph.edges.length).toBe(0);
  });

  it('should preserve undefined hostname and OS without fabricating values when missing', () => {
    const minimalSession: ScanSession = {
      meta: {
        id: 'test-minimal',
        scanner: 'nmap',
        nmapVersion: '7.94',
        args: 'nmap 192.0.2.10',
        importedAt: '2026-01-01T00:00:00Z',
        totalHosts: 1,
        upHosts: 1,
        downHosts: 0,
      },
      hosts: [
        {
          id: '192.0.2.10',
          ip: '192.0.2.10',
          hostnames: [],
          status: 'up',
          osMatches: [],
          services: [],
          openPortsCount: 0,
          filteredPortsCount: 0,
          closedPortsCount: 0,
        },
      ],
      stats: {
        totalHosts: 1,
        upHosts: 1,
        openPortsCount: 0,
        filteredPortsCount: 0,
        servicesCount: 0,
        uniqueServicesCount: 0,
        identifiedOsCount: 0,
        osDistribution: {},
        topPortsDistribution: [],
      },
    };

    const graph = buildNetworkGraph(minimalSession);
    const hostNode = graph.nodes.find((n) => n.id === 'host-192.0.2.10');
    expect(hostNode).toBeDefined();
    expect(hostNode?.data.hostname).toBeUndefined();
    expect(hostNode?.data.osName).toBeUndefined();
  });

  it('should space multiple services on a single host without overlapping positions', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!);

    const graph = buildNetworkGraph(session, {
      filterHostIp: '10.10.110.5',
      includeServices: true,
      onlyOpenPorts: true,
    });

    const serviceNodes = graph.nodes.filter((n) => n.type === 'serviceNode');
    expect(serviceNodes.length).toBe(6);

    // Every pair of service nodes on the same host should have meaningful spatial separation
    for (let i = 0; i < serviceNodes.length; i++) {
      for (let j = i + 1; j < serviceNodes.length; j++) {
        const dx = serviceNodes[i].position.x - serviceNodes[j].position.x;
        const dy = serviceNodes[i].position.y - serviceNodes[j].position.y;
        const distance = Math.hypot(dx, dy);
        expect(distance).toBeGreaterThanOrEqual(120);
      }
    }
  });

  it('should never invent direct host-to-host peer edges and should attach valid edge metadata', () => {
    const parseResult = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parseResult.data!);

    const graph = buildNetworkGraph(session, {
      includeServices: true,
      onlyOpenPorts: false,
    });

    const hostNodeIds = new Set(
      graph.nodes.filter((n) => n.type === 'hostNode').map((n) => n.id)
    );

    // No edge may connect one hostNode directly to another hostNode
    const hostToHostEdges = graph.edges.filter(
      (e) => hostNodeIds.has(e.source) && hostNodeIds.has(e.target)
    );
    expect(hostToHostEdges.length).toBe(0);

    // Every edge must carry authentic relationship metadata
    for (const edge of graph.edges) {
      expect(edge.data).toBeDefined();
      expect(['scan-scope', 'host-service']).toContain(edge.data?.relationshipType);
    }
  });
});
