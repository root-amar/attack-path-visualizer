import React, { memo } from 'react';
import { Handle, Position } from '@xyflow/react';
import { ServiceNodeData } from '@/types/graph';

export const ServiceNode = memo(({ data }: { data: ServiceNodeData }) => {
  const svcData = data as ServiceNodeData;
  const isOpen = svcData.state === 'open';
  const isFiltered = svcData.state === 'filtered';

  return (
    <div
      className={`rounded border bg-[#0d0e12] p-2 shadow-md transition-all min-w-[150px] max-w-[200px] font-mono text-xs ${
        svcData.isSelected
          ? 'border-[#38bdf8] ring-2 ring-[#38bdf8]/30'
          : 'border-[#27272a] hover:border-[#38bdf8]/60'
      }`}
    >
      {/* Target input handle (from Host) */}
      <Handle
        type="target"
        position={Position.Top}
        className="!bg-[#27272a] !w-2 !h-2 !border !border-[#0d0e12]"
      />

      <div className="flex items-center justify-between gap-1 border-b border-[#18181b] pb-1 mb-1">
        <span className="font-bold text-[#f4f4f5] text-[11px]">
          {svcData.port}/{svcData.protocol}
        </span>
        <span
          className={`rounded px-1 text-[9px] uppercase border ${
            isOpen
              ? 'border-emerald-500/30 bg-emerald-950/20 text-emerald-400'
              : isFiltered
              ? 'border-amber-500/30 bg-amber-950/20 text-amber-400'
              : 'border-rose-500/30 bg-rose-950/20 text-rose-400'
          }`}
        >
          {svcData.state}
        </span>
      </div>

      <div className="space-y-0.5">
        <div className="text-[11px] font-semibold text-[#38bdf8] truncate">
          {svcData.serviceName}
        </div>

        {svcData.product && (
          <div className="text-[9px] font-sans text-[#71717a] truncate" title={`${svcData.product} ${svcData.version || ''}`}>
            {svcData.product} {svcData.version || ''}
          </div>
        )}
      </div>
    </div>
  );
});

ServiceNode.displayName = 'ServiceNode';
