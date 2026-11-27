import React, { useState, useMemo, useCallback, useEffect } from 'react';
import {
  ReactFlow,
  ReactFlowProvider,
  Controls,
  MiniMap,
  Background,
  BackgroundVariant,
  Node,
  Edge,
  NodeTypes,
  useNodesState,
  useEdgesState,
  useReactFlow,
} from '@xyflow/react';
import { ScanSession, HostStatus } from '@/types/network';
import { SelectedEntity, EdgeInspectionData } from '@/types/graph';
import { buildNetworkGraph } from '@/lib/graph/graph-builder';
import { HostNode } from '../graph/HostNode';
import { ServiceNode } from '../graph/ServiceNode';
import { NetworkHubNode } from '../graph/NetworkHubNode';
import { DetailsPanel } from '../graph/DetailsPanel';
import { Search, RotateCcw, Maximize2, X } from 'lucide-react';

interface NetworkMapViewProps {
  session: ScanSession;
  initialHostIp?: string | null;
  onClearInitialHost?: () => void;
}

const nodeTypes: NodeTypes = {
  hostNode: HostNode,
  serviceNode: ServiceNode,
  networkHub: NetworkHubNode,
} as unknown as NodeTypes;

function NetworkMapCanvas({
  session,
  initialHostIp,
  onClearInitialHost,
}: NetworkMapViewProps) {
  const { fitView } = useReactFlow();

  const [includeServices, setIncludeServices] = useState<boolean>(true);
  const [onlyOpenPorts, setOnlyOpenPorts] = useState<boolean>(true);
  const [filterHostIp, setFilterHostIp] = useState<string>(initialHostIp || '');
  const [statusFilter, setStatusFilter] = useState<'all' | HostStatus>('all');
  const [serviceFilter, setServiceFilter] = useState<string>('');
  const [portFilter, setPortFilter] = useState<string>('');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedEntity, setSelectedEntity] = useState<SelectedEntity | null>(null);

  // Sync when navigated from HostsView / ServicesView with a target host
  useEffect(() => {
    if (initialHostIp) {
      const targetHost = session.hosts.find((h) => h.ip === initialHostIp);
      queueMicrotask(() => {
        setFilterHostIp(initialHostIp);
        if (targetHost) {
          setSelectedEntity({ type: 'host', host: targetHost });
        }
        onClearInitialHost?.();
      });
    }
  }, [initialHostIp, session.hosts, onClearInitialHost]);

  const hasActiveFilters = Boolean(
    filterHostIp ||
      statusFilter !== 'all' ||
      serviceFilter.trim() ||
      portFilter.trim() ||
      searchQuery.trim() ||
      !includeServices ||
      !onlyOpenPorts
  );

  const handleClearFilters = useCallback(() => {
    setFilterHostIp('');
    setStatusFilter('all');
    setServiceFilter('');
    setPortFilter('');
    setSearchQuery('');
    setIncludeServices(true);
    setOnlyOpenPorts(true);
  }, []);

  const selectedEntityId =
    selectedEntity?.type === 'host'
      ? selectedEntity.host?.ip
      : selectedEntity?.type === 'service'
        ? selectedEntity.service?.id
        : selectedEntity?.type === 'edge'
          ? selectedEntity.edge?.id
          : undefined;

  // Memoize graph generation from authentic scan telemetry
  const initialGraph = useMemo(() => {
    return buildNetworkGraph(session, {
      includeServices,
      onlyOpenPorts,
      filterHostIp: filterHostIp || undefined,
      statusFilter,
      serviceFilter,
      portFilter,
      searchQuery,
      selectedEntityId,
    });
  }, [
    session,
    includeServices,
    onlyOpenPorts,
    filterHostIp,
    statusFilter,
    serviceFilter,
    portFilter,
    searchQuery,
    selectedEntityId,
  ]);

  const [nodes, setNodes, onNodesChange] = useNodesState(initialGraph.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialGraph.edges);

  useEffect(() => {
    setNodes(initialGraph.nodes);
    setEdges(initialGraph.edges);
  }, [initialGraph, setNodes, setEdges]);

  // Close DetailsPanel on Escape key
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setSelectedEntity(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const handleNodeClick = useCallback(
    (_event: React.MouseEvent, node: Node) => {
      if (node.type === 'hostNode') {
        const hostIp = node.data.ip as string;
        const host = session.hosts.find((h) => h.ip === hostIp);
        if (host) {
          setSelectedEntity({ type: 'host', host });
        }
      } else if (node.type === 'serviceNode') {
        const svcId = node.data.serviceId as string;
        for (const h of session.hosts) {
          const svc = h.services.find((s) => s.id === svcId);
          if (svc) {
            setSelectedEntity({ type: 'service', service: svc });
            break;
          }
        }
      }
    },
    [session]
  );

  const handleEdgeClick = useCallback((_event: React.MouseEvent, edge: Edge) => {
    if (edge.data) {
      setSelectedEntity({
        type: 'edge',
        edge: edge.data as EdgeInspectionData,
      });
    }
  }, []);

  const handlePaneClick = useCallback(() => {
    setSelectedEntity(null);
  }, []);

  const handleSelectHostFromPanel = useCallback(
    (ip: string) => {
      const host = session.hosts.find((h) => h.ip === ip);
      if (host) {
        setSelectedEntity({ type: 'host', host });
      }
    },
    [session]
  );

  const handleResetView = useCallback(() => {
    setSelectedEntity(null);
    setNodes(initialGraph.nodes);
    setEdges(initialGraph.edges);
    requestAnimationFrame(() => {
      fitView({ padding: 0.2, duration: 200 });
    });
  }, [initialGraph, setNodes, setEdges, fitView]);

  const handleFitView = useCallback(() => {
    fitView({ padding: 0.2, duration: 200 });
  }, [fitView]);

  const isSynthetic = session.meta.fileName?.toLowerCase().includes('synthetic');

  return (
    <div className="relative w-full h-[calc(100vh-140px)] min-h-[540px] rounded-lg border border-[#27272a] bg-[#09090b] overflow-hidden flex flex-col">
      {/* Top Exploration & Filter Toolbar */}
      <div className="p-3 border-b border-[#27272a] bg-[#121215] space-y-2.5 z-10 font-mono text-xs">
        <div className="flex flex-wrap items-center gap-2.5">
          {/* Search by IP / Hostname */}
          <div className="relative flex-1 min-w-[180px] max-w-xs">
            <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-[#71717a]" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search IP or hostname..."
              aria-label="Search IP or hostname"
              className="w-full rounded bg-[#09090b] border border-[#27272a] pl-8 pr-7 py-1 text-xs text-[#f4f4f5] placeholder-[#52525b] focus:border-[#34D399] focus:outline-none"
            />
            {searchQuery && (
              <button
                onClick={() => setSearchQuery('')}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[#71717a] hover:text-[#f4f4f5]"
                aria-label="Clear search"
              >
                <X className="h-3 w-3" />
              </button>
            )}
          </div>

          {/* Host Status Filter */}
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'all' | HostStatus)}
            aria-label="Filter by host status"
            className="rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none"
          >
            <option value="all">All Statuses</option>
            <option value="up">Up Only</option>
            <option value="down">Down Only</option>
            <option value="unknown">Unknown</option>
          </select>

          {/* Service Filter */}
          <input
            type="text"
            value={serviceFilter}
            onChange={(e) => setServiceFilter(e.target.value)}
            placeholder="Service (e.g. ssh)"
            aria-label="Filter by service"
            className="w-32 rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1 text-xs text-[#f4f4f5] placeholder-[#52525b] focus:border-[#38bdf8] focus:outline-none"
          />

          {/* Port Filter */}
          <input
            type="text"
            value={portFilter}
            onChange={(e) => setPortFilter(e.target.value)}
            placeholder="Port (e.g. 443)"
            aria-label="Filter by port"
            className="w-28 rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1 text-xs text-[#f4f4f5] placeholder-[#52525b] focus:border-[#38bdf8] focus:outline-none"
          />

          {/* Specific Host Dropdown */}
          <select
            value={filterHostIp}
            onChange={(e) => setFilterHostIp(e.target.value)}
            aria-label="Filter to host"
            className="rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none max-w-[210px]"
          >
            <option value="">All Hosts ({session.hosts.length})</option>
            {session.hosts.map((h) => (
              <option key={h.ip} value={h.ip}>
                {h.ip} {h.primaryHostname ? `(${h.primaryHostname})` : ''}
              </option>
            ))}
          </select>
        </div>

        {/* Second Row: Toggles, Graph Telemetry & Viewport Actions */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-1 border-t border-[#1f1f23]">
          <div className="flex flex-wrap items-center gap-4">
            <label className="flex items-center gap-1.5 cursor-pointer text-[#a1a1aa] hover:text-[#f4f4f5] select-none">
              <input
                type="checkbox"
                checked={includeServices}
                onChange={(e) => setIncludeServices(e.target.checked)}
                className="rounded bg-[#09090b] border-[#27272a] text-[#34D399] focus:ring-0"
              />
              <span>Show Services</span>
            </label>

            {includeServices && (
              <label className="flex items-center gap-1.5 cursor-pointer text-[#a1a1aa] hover:text-[#f4f4f5] select-none">
                <input
                  type="checkbox"
                  checked={onlyOpenPorts}
                  onChange={(e) => setOnlyOpenPorts(e.target.checked)}
                  className="rounded bg-[#09090b] border-[#27272a] text-[#34D399] focus:ring-0"
                />
                <span>Open Ports Only</span>
              </label>
            )}

            {isSynthetic && (
              <span className="rounded border border-amber-500/30 bg-amber-950/20 px-1.5 py-0.5 text-[10px] text-amber-400">
                SYNTHETIC LAB SAMPLE
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2.5 text-[11px] text-[#71717a]">
            <span>
              <strong className="text-[#34D399]">{nodes.length}</strong> nodes ·{' '}
              <strong className="text-[#f4f4f5]">{edges.length}</strong> links
            </span>

            {hasActiveFilters && (
              <button
                onClick={handleClearFilters}
                className="rounded border border-[#27272a] bg-[#18181b] px-2 py-0.5 text-[#38bdf8] hover:border-[#38bdf8]/50 transition-colors"
              >
                Clear Filters
              </button>
            )}

            <button
              onClick={handleFitView}
              className="inline-flex items-center gap-1 rounded border border-[#27272a] bg-[#18181b] px-2 py-0.5 text-[#a1a1aa] hover:text-[#f4f4f5] hover:border-[#3f3f46] transition-colors"
              title="Fit graph to screen"
            >
              <Maximize2 className="h-3 w-3" />
              <span>Fit</span>
            </button>

            <button
              onClick={handleResetView}
              className="inline-flex items-center gap-1 rounded border border-[#27272a] bg-[#18181b] px-2 py-0.5 text-[#a1a1aa] hover:text-[#f4f4f5] hover:border-[#3f3f46] transition-colors"
              title="Reset layout and clear selection"
            >
              <RotateCcw className="h-3 w-3" />
              <span>Reset View</span>
            </button>
          </div>
        </div>
      </div>

      {/* Main React Flow Canvas */}
      <div className="relative flex-1 w-full h-full">
        {nodes.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full text-center p-6 space-y-3 font-mono">
            <div className="text-sm text-[#f4f4f5] font-semibold">
              No hosts match the active filters
            </div>
            <p className="text-xs text-[#71717a] max-w-md font-sans">
              Adjust your search query, port, service, or status filter, or reset to view all discovered hosts in this scan.
            </p>
            {hasActiveFilters && (
              <button
                onClick={handleClearFilters}
                className="rounded border border-[#27272a] bg-[#121215] px-3 py-1.5 text-xs text-[#34D399] hover:border-[#34D399]/50 transition-colors"
              >
                Show All Discovered Hosts
              </button>
            )}
          </div>
        ) : (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            nodeTypes={nodeTypes}
            onNodeClick={handleNodeClick}
            onEdgeClick={handleEdgeClick}
            onPaneClick={handlePaneClick}
            fitView
            fitViewOptions={{ padding: 0.2 }}
            minZoom={0.1}
            maxZoom={2.5}
            proOptions={{ hideAttribution: true }}
          >
            <Background color="#27272a" gap={24} size={1} variant={BackgroundVariant.Dots} />
            <Controls showInteractive={false} position="bottom-left" />
            <MiniMap
              nodeColor={(n) => {
                if (n.type === 'hostNode') return '#34D399';
                if (n.type === 'serviceNode') return '#38bdf8';
                return '#a1a1aa';
              }}
              maskColor="rgba(9, 9, 11, 0.75)"
              position="bottom-right"
              style={{ width: 140, height: 90 }}
            />
          </ReactFlow>
        )}

        {/* Slide-over Inspection Panel */}
        <DetailsPanel
          entity={selectedEntity}
          scanId={session.meta.id}
          onClose={() => setSelectedEntity(null)}
          onSelectHost={handleSelectHostFromPanel}
        />
      </div>
    </div>
  );
}

export function NetworkMapView(props: NetworkMapViewProps) {
  return (
    <ReactFlowProvider>
      <NetworkMapCanvas {...props} />
    </ReactFlowProvider>
  );
}
