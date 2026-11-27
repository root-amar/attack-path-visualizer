import { describe, it, expect } from 'vitest';
import { parseNmapXml } from '../../parser/nmap-parser';
import { normalizeNmapScan } from '../../parser/normalizer';
import { buildNetworkGraph } from '../graph-builder';
import { SYNTHETIC_LAB_SCAN_XML } from '@/lib/fixtures/sample-scans';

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
});
