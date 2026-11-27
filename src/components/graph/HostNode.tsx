import React, { memo } from 'react';
import { Handle, Position } from '@xyflow/react';
import { HostNodeData } from '@/types/graph';
import { Server } from 'lucide-react';

export const HostNode = memo(({ data }: { data: HostNodeData }) => {
  const hostData = data as HostNodeData;
  const statusDotClass =
    hostData.status === 'up'
      ? 'bg-emerald-400'
      : hostData.status === 'down'
        ? 'bg-rose-400/80'
        : 'bg-amber-400/80';

  return (
    <div
      className={`rounded-md border p-3 transition-colors min-w-[220px] max-w-[270px] ${
        hostData.isSelected
          ? 'border-[#34D399] bg-[#161a1d]'
          : 'border-[#27272a] bg-[#121215] hover:border-[#3f3f46]'
      }`}
    >
      {/* Target input handle (from Scan Scope Hub) */}
      <Handle
        type="target"
        position={Position.Top}
        className="!bg-[#3f3f46] !w-2 !h-2 !border !border-[#121215]"
      />

      {/* Header: Status + IP + Open ports */}
      <div className="flex items-center justify-between gap-2 border-b border-[#1f1f23] pb-2 mb-2 font-mono text-xs">
        <div className="flex items-center gap-1.5 min-w-0">
          <span
            className={`inline-block h-2 w-2 rounded-full shrink-0 ${statusDotClass}`}
            title={`Status: ${hostData.status}`}
          />
          <span className="font-bold text-[#f4f4f5] truncate">{hostData.ip}</span>
        </div>

        <span className="rounded bg-[#1a1a1e] border border-[#27272a] px-1.5 py-0.5 text-[10px] text-[#34D399] shrink-0 font-semibold">
          {hostData.openPortsCount} open
        </span>
      </div>

      {/* Host details */}
      <div className="space-y-1 text-xs">
        {hostData.hostname && (
          <div className="text-[11px] font-mono text-[#a1a1aa] truncate" title={hostData.hostname}>
            {hostData.hostname}
          </div>
        )}

        {hostData.osName && (
          <div className="flex items-center gap-1 text-[10px] font-sans text-[#71717a] truncate" title={hostData.osName}>
            <Server className="h-2.5 w-2.5 shrink-0 text-[#a1a1aa]" />
            <span className="truncate">{hostData.osName}</span>
          </div>
        )}

        {/* Top 3 open services summary */}
        {hostData.servicesSummary && hostData.servicesSummary.length > 0 && (
          <div className="flex flex-wrap gap-1 pt-1">
            {hostData.servicesSummary.map((svc) => (
              <span
                key={svc}
                className="rounded bg-[#0c0c0e] border border-[#27272a] px-1 py-0.5 text-[9px] font-mono text-[#a1a1aa]"
              >
                {svc}
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Source output handle (to child services) */}
      <Handle
        type="source"
        position={Position.Bottom}
        className="!bg-[#3f3f46] !w-2 !h-2 !border !border-[#121215]"
      />
    </div>
  );
});

HostNode.displayName = 'HostNode';
