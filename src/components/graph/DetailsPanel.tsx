import React from 'react';
import { SelectedEntity } from '@/types/graph';
import { X, Server, Shield, Globe, Cpu, Radio, Hash, Clock, Layers } from 'lucide-react';

interface DetailsPanelProps {
  entity: SelectedEntity | null;
  onClose: () => void;
  onSelectHost?: (ip: string) => void;
}

export function DetailsPanel({ entity, onClose, onSelectHost }: DetailsPanelProps) {
  if (!entity) return null;

  const isHost = entity.type === 'host' && entity.host;
  const isService = entity.type === 'service' && entity.service;

  return (
    <aside
      aria-label="Entity Inspection Panel"
      className="absolute right-0 top-0 bottom-0 w-full sm:w-[420px] bg-[#0c0c0e]/95 backdrop-blur-md border-l border-[#27272a] shadow-2xl z-20 flex flex-col justify-between overflow-hidden"
    >
      {/* Header */}
      <div className="flex items-center justify-between p-4 border-b border-[#27272a] bg-[#121215]">
        <div className="flex items-center gap-2">
          {isHost ? (
            <Server className="h-4 w-4 text-[#34D399]" />
          ) : (
            <Radio className="h-4 w-4 text-[#38bdf8]" />
          )}
          <span className="font-mono text-xs uppercase tracking-wider font-semibold text-[#f4f4f5]">
            {isHost ? 'Host Inspection' : 'Service Inspection'}
          </span>
        </div>

        <button
          onClick={onClose}
          className="rounded p-1 text-[#a1a1aa] hover:text-[#f4f4f5] hover:bg-[#1f1f23] transition-colors"
          title="Close details"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Body content */}
      <div className="flex-1 overflow-y-auto p-5 space-y-6 text-xs">
        {/* HOST INSPECTION */}
        {isHost && entity.host && (
          <>
            {/* IP & Status Summary */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="font-mono text-lg font-bold text-[#f4f4f5]">
                  {entity.host.ip}
                </h3>
                <span
                  className={`rounded px-2 py-0.5 text-[10px] font-mono uppercase font-semibold border ${
                    entity.host.status === 'up'
                      ? 'border-emerald-500/30 bg-emerald-950/20 text-emerald-400'
                      : 'border-rose-500/30 bg-rose-950/20 text-rose-400'
                  }`}
                >
                  {entity.host.status}
                </span>
              </div>

              {entity.host.primaryHostname && (
                <div className="text-xs font-mono text-[#34D399]">
                  {entity.host.primaryHostname}
                </div>
              )}

              {entity.host.statusReason && (
                <div className="text-[11px] font-mono text-[#71717a]">
                  Reason: {entity.host.statusReason}
                </div>
              )}
            </div>

            {/* Network Interfaces & Hardware */}
            <div className="rounded-lg border border-[#27272a] bg-[#121215] p-3 space-y-2 font-mono">
              <div className="text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
                Network &amp; Hardware
              </div>

              {entity.host.mac && (
                <div className="flex justify-between text-[11px]">
                  <span className="text-[#a1a1aa]">MAC Address:</span>
                  <span className="text-[#f4f4f5]">{entity.host.mac}</span>
                </div>
              )}

              {entity.host.vendor && (
                <div className="flex justify-between text-[11px]">
                  <span className="text-[#a1a1aa]">NIC Vendor:</span>
                  <span className="text-[#f4f4f5]">{entity.host.vendor}</span>
                </div>
              )}

              {entity.host.ipv6 && (
                <div className="flex justify-between text-[11px]">
                  <span className="text-[#a1a1aa]">IPv6:</span>
                  <span className="text-[#f4f4f5]">{entity.host.ipv6}</span>
                </div>
              )}

              {entity.host.distance !== undefined && (
                <div className="flex justify-between text-[11px]">
                  <span className="text-[#a1a1aa]">Network Hops:</span>
                  <span className="text-[#f4f4f5]">{entity.host.distance}</span>
                </div>
              )}
            </div>

            {/* OS Identification */}
            {entity.host.osGuess && (
              <div className="rounded-lg border border-[#27272a] bg-[#121215] p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono uppercase tracking-wider text-[#71717a] font-semibold">
                    Operating System Fingerprint
                  </span>
                  <span className="text-[10px] font-mono text-[#34D399]">
                    {entity.host.osGuess.accuracy}% Accuracy
                  </span>
                </div>

                <div className="text-xs font-semibold text-[#f4f4f5]">
                  {entity.host.osGuess.name}
                </div>

                {entity.host.osGuess.cpe && entity.host.osGuess.cpe.length > 0 && (
                  <div className="space-y-1 pt-1">
                    <span className="text-[10px] font-mono text-[#71717a] block">CPE Identifiers:</span>
                    <div className="flex flex-wrap gap-1">
                      {entity.host.osGuess.cpe.map((cpe) => (
                        <span
                          key={cpe}
                          className="rounded bg-[#09090b] border border-[#27272a] px-1.5 py-0.5 text-[9px] font-mono text-[#a1a1aa]"
                        >
                          {cpe}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Discovered Ports & Services Table */}
            <div className="space-y-2">
              <div className="flex items-center justify-between font-mono text-xs">
                <span className="text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
                  Discovered Ports ({entity.host.services.length})
                </span>
                <span className="text-[#34D399]">{entity.host.openPortsCount} Open</span>
              </div>

              {entity.host.services.length === 0 ? (
                <div className="rounded border border-[#27272a] bg-[#121215] p-4 text-center text-[#71717a] font-mono text-xs">
                  No open or filtered ports reported for this host.
                </div>
              ) : (
                <div className="divide-y divide-[#1f1f23] rounded-lg border border-[#27272a] bg-[#121215] overflow-hidden">
                  {entity.host.services.map((svc) => (
                    <div key={svc.id} className="p-2.5 font-mono text-xs space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-[#f4f4f5]">
                          {svc.port}/{svc.protocol}
                        </span>
                        <span
                          className={`rounded px-1 text-[9px] uppercase border ${
                            svc.state === 'open'
                              ? 'border-emerald-500/30 text-emerald-400 bg-emerald-950/20'
                              : 'border-amber-500/30 text-amber-400 bg-amber-950/20'
                          }`}
                        >
                          {svc.state}
                        </span>
                      </div>

                      <div className="flex items-center justify-between text-[11px]">
                        <span className="text-[#38bdf8] font-semibold">{svc.serviceName}</span>
                        {svc.product && (
                          <span className="text-[#71717a] truncate max-w-[200px]" title={svc.product}>
                            {svc.product} {svc.version || ''}
                          </span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        )}

        {/* SERVICE INSPECTION */}
        {isService && entity.service && (
          <>
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="font-mono text-lg font-bold text-[#f4f4f5]">
                  {entity.service.port}/{entity.service.protocol}
                </h3>
                <span
                  className={`rounded px-2 py-0.5 text-[10px] font-mono uppercase font-semibold border ${
                    entity.service.state === 'open'
                      ? 'border-emerald-500/30 bg-emerald-950/20 text-emerald-400'
                      : 'border-amber-500/30 bg-amber-950/20 text-amber-400'
                  }`}
                >
                  {entity.service.state}
                </span>
              </div>

              <div className="text-sm font-mono font-bold text-[#38bdf8]">
                {entity.service.serviceName}
              </div>

              {entity.service.hostIp && (
                <div className="text-xs font-mono text-[#a1a1aa] flex items-center gap-1.5 pt-1">
                  <span>Host:</span>
                  <button
                    onClick={() => onSelectHost?.(entity.service!.hostIp)}
                    className="text-[#34D399] hover:underline font-semibold"
                  >
                    {entity.service.hostIp}
                  </button>
                </div>
              )}
            </div>

            {/* Service & Product Details */}
            <div className="rounded-lg border border-[#27272a] bg-[#121215] p-3 space-y-2.5 font-mono">
              <div className="text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
                Service Fingerprint
              </div>

              {entity.service.product && (
                <div className="space-y-0.5">
                  <span className="text-[10px] text-[#71717a] block">Software Product:</span>
                  <span className="text-xs text-[#f4f4f5] font-semibold">{entity.service.product}</span>
                </div>
              )}

              {entity.service.version && (
                <div className="space-y-0.5">
                  <span className="text-[10px] text-[#71717a] block">Version:</span>
                  <span className="text-xs text-[#f4f4f5]">{entity.service.version}</span>
                </div>
              )}

              {entity.service.extraInfo && (
                <div className="space-y-0.5">
                  <span className="text-[10px] text-[#71717a] block">Extra Information:</span>
                  <span className="text-xs text-[#a1a1aa]">{entity.service.extraInfo}</span>
                </div>
              )}

              {entity.service.tunnel && (
                <div className="space-y-0.5">
                  <span className="text-[10px] text-[#71717a] block">Transport Tunnel:</span>
                  <span className="text-xs text-sky-400 uppercase font-semibold">{entity.service.tunnel}</span>
                </div>
              )}

              {entity.service.confidence !== undefined && (
                <div className="flex justify-between text-[11px] pt-1 border-t border-[#1f1f23]">
                  <span className="text-[#71717a]">Confidence:</span>
                  <span className="text-[#34D399]">{entity.service.confidence}/10</span>
                </div>
              )}

              {entity.service.stateReason && (
                <div className="flex justify-between text-[11px]">
                  <span className="text-[#71717a]">State Reason:</span>
                  <span className="text-[#a1a1aa]">{entity.service.stateReason}</span>
                </div>
              )}
            </div>

            {/* CPE Identifiers */}
            {entity.service.cpe && entity.service.cpe.length > 0 && (
              <div className="rounded-lg border border-[#27272a] bg-[#121215] p-3 space-y-2">
                <span className="text-[10px] font-mono uppercase tracking-wider text-[#71717a] font-semibold block">
                  Common Platform Enumeration (CPE)
                </span>
                <div className="space-y-1">
                  {entity.service.cpe.map((c) => (
                    <div
                      key={c}
                      className="rounded bg-[#09090b] border border-[#27272a] p-1.5 text-[10px] font-mono text-[#a1a1aa] break-all"
                    >
                      {c}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        )}
      </div>

      {/* Footer disclaimer */}
      <div className="p-3 border-t border-[#27272a] bg-[#121215] text-[10px] font-mono text-[#71717a] text-center">
        Analysis based strictly on observed Nmap scan output.
      </div>
    </aside>
  );
}
