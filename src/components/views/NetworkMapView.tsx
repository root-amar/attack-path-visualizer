import React, { useState, useMemo, useCallback } from 'react';
import {
  ReactFlow,
  Controls,
  MiniMap,
  Background,
  BackgroundVariant,
  Node,
  NodeTypes,
  useNodesState,
  useEdgesState,
} from '@xyflow/react';
import { ScanSession } from '@/types/network';
import { SelectedEntity } from '@/types/graph';
import { buildNetworkGraph } from '@/lib/graph/graph-builder';
import { HostNode } from '../graph/HostNode';
import { ServiceNode } from '../graph/ServiceNode';
import { NetworkHubNode } from '../graph/NetworkHubNode';
import { DetailsPanel } from '../graph/DetailsPanel';

interface NetworkMapViewProps {
  session: ScanSession;
}

const nodeTypes = {
  hostNode: HostNode,
  serviceNode: ServiceNode,
  networkHub: NetworkHubNode,
};

export function NetworkMapView({ session }: NetworkMapViewProps) {
  const [includeServices, setIncludeServices] = useState<boolean>(true);
  const [onlyOpenPorts, setOnlyOpenPorts] = useState<boolean>(true);
  const [filterHostIp, setFilterHostIp] = useState<string>('');
  const [selectedEntity, setSelectedEntity] = useState<SelectedEntity | null>(null);

  // Build graph data based on controls
  const initialGraph = useMemo(() => {
    return buildNetworkGraph(session, {
      includeServices,
      onlyOpenPorts,
      filterHostIp: filterHostIp || undefined,
      selectedEntityId: selectedEntity?.host?.ip || selectedEntity?.service?.id,
    });
  }, [session, includeServices, onlyOpenPorts, filterHostIp, selectedEntity]);

  const [nodes, setNodes, onNodesChange] = useNodesState(initialGraph.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialGraph.edges);

  // Sync graph state whenever initialGraph changes
  React.useEffect(() => {
    setNodes(initialGraph.nodes);
    setEdges(initialGraph.edges);
  }, [initialGraph, setNodes, setEdges]);

  // Handle node selection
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

  const handleSelectHostFromPanel = useCallback(
    (ip: string) => {
      const host = session.hosts.find((h) => h.ip === ip);
      if (host) {
        setSelectedEntity({ type: 'host', host });
      }
    },
    [session]
  );

  return (
    <div className="relative w-full h-[calc(100vh-140px)] rounded-xl border border-[#27272a] bg-[#09090b] overflow-hidden flex flex-col">
      {/* Top Controls Toolbar */}
      <div className="p-3 border-b border-[#27272a] bg-[#121215] flex flex-wrap items-center justify-between gap-3 z-10 font-mono text-xs">
        <div className="flex flex-wrap items-center gap-3">
          {/* Target Host Filter */}
          <div className="flex items-center gap-1.5">
            <span className="text-[#71717a]">Host:</span>
            <select
              value={filterHostIp}
              onChange={(e) => setFilterHostIp(e.target.value)}
              className="rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none transition-colors"
            >
              <option value="">All Hosts ({session.hosts.length})</option>
              {session.hosts.map((h) => (
                <option key={h.ip} value={h.ip}>
                  {h.ip} {h.primaryHostname ? `(${h.primaryHostname})` : ''}
                </option>
              ))}
            </select>
          </div>

          <span className="text-[#27272a]">|</span>

          {/* Toggle Service Nodes */}
          <label className="flex items-center gap-1.5 cursor-pointer text-[#a1a1aa] hover:text-[#f4f4f5] select-none">
            <input
              type="checkbox"
              checked={includeServices}
              onChange={(e) => setIncludeServices(e.target.checked)}
              className="rounded bg-[#09090b] border-[#27272a] text-[#34D399] focus:ring-0"
            />
            <span>Show Services</span>
          </label>

          {/* Toggle Open Only */}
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
        </div>

        {/* Status indicator & Graph Info */}
        <div className="flex items-center gap-3 text-[11px] text-[#71717a]">
          <span>
            Rendering <strong className="text-[#34D399]">{nodes.length}</strong> nodes,{' '}
            <strong className="text-[#f4f4f5]">{edges.length}</strong> links
          </span>
          {filterHostIp && (
            <button
              onClick={() => setFilterHostIp('')}
              className="text-[#38bdf8] hover:underline"
            >
              Reset Filter
            </button>
          )}
        </div>
      </div>

      {/* Main React Flow Canvas */}
      <div className="relative flex-1 w-full h-full">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          nodeTypes={nodeTypes as NodeTypes}
          onNodeClick={handleNodeClick}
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

        {/* Slide-over Inspection Panel */}
        <DetailsPanel
          entity={selectedEntity}
          onClose={() => setSelectedEntity(null)}
          onSelectHost={handleSelectHostFromPanel}
        />
      </div>
    </div>
  );
}
