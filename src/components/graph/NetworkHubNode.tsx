import React, { memo } from 'react';
import { Handle, Position } from '@xyflow/react';
import { NetworkHubNodeData } from '@/types/graph';
import { Network } from 'lucide-react';

export const NetworkHubNode = memo(({ data }: { data: NetworkHubNodeData }) => {
  const hubData = data as NetworkHubNodeData;

  return (
    <div className="rounded-xl border border-[#34D399]/40 bg-[#121215] p-3 shadow-xl min-w-[200px] text-center font-mono">
      <div className="flex items-center justify-center gap-1.5 text-xs text-[#34D399] font-bold uppercase tracking-wider mb-1">
        <Network className="h-3.5 w-3.5" />
        <span>Target Subnet</span>
      </div>

      <div className="text-xs text-[#f4f4f5] font-semibold truncate max-w-[220px] mx-auto">
        {hubData.label}
      </div>

      <div className="flex items-center justify-center gap-3 pt-2 mt-2 border-t border-[#1f1f23] text-[10px] text-[#a1a1aa]">
        <span>
          <strong className="text-[#34D399]">{hubData.upHosts}</strong> Up
        </span>
        <span>·</span>
        <span>
          <strong className="text-[#f4f4f5]">{hubData.totalHosts}</strong> Total
        </span>
      </div>

      {/* Output Handle to Hosts */}
      <Handle
        type="source"
        position={Position.Bottom}
        className="!bg-[#34D399] !w-3 !h-3 !border-2 !border-[#121215]"
      />
    </div>
  );
});

NetworkHubNode.displayName = 'NetworkHubNode';
