import React from 'react';
import { SelectedEntity } from '@/types/graph';
import { X, Server, Radio, Network } from 'lucide-react';
import { AnalystNotesSection } from '../analysis/AnalystNotesSection';

interface DetailsPanelProps {
  entity: SelectedEntity | null;
  scanId?: string;
  onClose: () => void;
  onSelectHost?: (ip: string) => void;
}

export function DetailsPanel({ entity, scanId, onClose, onSelectHost }: DetailsPanelProps) {
  if (!entity) return null;

  const isHost = entity.type === 'host' && entity.host;
  const isService = entity.type === 'service' && entity.service;
  const isEdge = entity.type === 'edge' && entity.edge;

  return (
    <aside
      aria-label="Entity Inspection Panel"
      className="absolute right-0 top-0 bottom-0 w-full sm:w-[390px] bg-[#0c0c0e]/95 border-l border-[#27272a] z-20 flex flex-col justify-between overflow-hidden"
    >
      {/* Header */}
      <div className="flex items-center justify-between p-4 border-b border-[#27272a] bg-[#121215]">
        <div className="flex items-center gap-2">
          {isHost ? (
            <Server className="h-4 w-4 text-[#34D399]" />
          ) : isService ? (
            <Radio className="h-4 w-4 text-[#38bdf8]" />
          ) : (
            <Network className="h-4 w-4 text-[#a1a1aa]" />
          )}
          <span className="font-mono text-xs uppercase tracking-wider font-semibold text-[#f4f4f5]">
            {isHost
              ? 'Host Inspection'
              : isService
                ? 'Service Inspection'
                : 'Relationship Inspection'}
          </span>
        </div>

        <button
          onClick={onClose}
          className="rounded p-1 text-[#a1a1aa] hover:text-[#f4f4f5] hover:bg-[#1f1f23] transition-colors"
          title="Close details"
          aria-label="Close inspection panel"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Body content */}
      <div className="flex-1 overflow-y-auto p-5 space-y-5 text-xs">
        {/* HOST INSPECTION */}
        {isHost && entity.host && (
          <>
            {/* IP & Status Summary */}
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h3 className="font-mono text-lg font-bold text-[#f4f4f5]">
                  {entity.host.ip}
                </h3>
                <span
                  className={`rounded px-2 py-0.5 text-[10px] font-mono uppercase font-semibold border ${
                    entity.host.status === 'up'
                      ? 'border-emerald-500/30 bg-emerald-950/20 text-emerald-400'
                      : entity.host.status === 'down'
                        ? 'border-rose-500/30 bg-rose-950/20 text-rose-400'
                        : 'border-amber-500/30 bg-amber-950/20 text-amber-400'
                  }`}
                >
                  {entity.host.status}
                </span>
              </div>

              <div className="text-xs font-mono">
                {entity.host.hostnames.length > 0 ? (
                  <div className="text-[#34D399] break-all">
                    {entity.host.hostnames.join(', ')}
                  </div>
                ) : (
                  <div className="text-[#52525b]">Hostname: Not resolved in scan</div>
                )}
              </div>

              {entity.host.statusReason && (
                <div className="text-[11px] font-mono text-[#71717a]">
                  Reason: {entity.host.statusReason}
                </div>
              )}
            </div>

            {/* Network Interfaces & Hardware */}
            <div className="rounded-md border border-[#27272a] bg-[#121215] p-3 space-y-2 font-mono">
              <div className="text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
                Network &amp; Hardware
              </div>

              <div className="flex justify-between gap-2 text-[11px]">
                <span className="text-[#a1a1aa]">IPv4:</span>
                <span className="text-[#f4f4f5]">{entity.host.ip}</span>
              </div>

              <div className="flex justify-between gap-2 text-[11px]">
                <span className="text-[#a1a1aa]">IPv6:</span>
                <span className={entity.host.ipv6 ? 'text-[#f4f4f5] break-all text-right' : 'text-[#52525b]'}>
                  {entity.host.ipv6 || 'Not reported'}
                </span>
              </div>

              <div className="flex justify-between gap-2 text-[11px]">
                <span className="text-[#a1a1aa]">MAC Address:</span>
                <span className={entity.host.mac ? 'text-[#f4f4f5]' : 'text-[#52525b]'}>
                  {entity.host.mac || 'Not available (L3 / remote)'}
                </span>
              </div>

              <div className="flex justify-between gap-2 text-[11px]">
                <span className="text-[#a1a1aa]">NIC Vendor:</span>
                <span className={entity.host.vendor ? 'text-[#f4f4f5] text-right' : 'text-[#52525b]'}>
                  {entity.host.vendor || 'Not reported'}
                </span>
              </div>

              {entity.host.distance !== undefined && (
                <div className="flex justify-between gap-2 text-[11px]">
                  <span className="text-[#a1a1aa]">Network Hops:</span>
                  <span className="text-[#f4f4f5]">{entity.host.distance}</span>
                </div>
              )}
            </div>

            {/* OS Identification */}
            <div className="rounded-md border border-[#27272a] bg-[#121215] p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono uppercase tracking-wider text-[#71717a] font-semibold">
                  OS Fingerprint (Inferred)
                </span>
                {entity.host.osGuess && (
                  <span className="text-[10px] font-mono text-[#34D399]">
                    {entity.host.osGuess.accuracy}% Confidence
                  </span>
                )}
              </div>

              {entity.host.osGuess ? (
                <>
                  <div className="text-xs font-semibold text-[#f4f4f5]">
                    {entity.host.osGuess.name}
                  </div>

                  {entity.host.osGuess.cpe && entity.host.osGuess.cpe.length > 0 && (
                    <div className="space-y-1 pt-1">
                      <span className="text-[10px] font-mono text-[#71717a] block">
                        CPE Identifiers:
                      </span>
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
                </>
              ) : (
                <div className="text-[11px] font-mono text-[#52525b]">
                  No OS fingerprint detected in scan output.
                </div>
              )}
            </div>

            {/* Discovered Ports & Services Table */}
            <div className="space-y-2">
              <div className="flex items-center justify-between font-mono text-xs">
                <span className="text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
                  Ports &amp; Services ({entity.host.services.length})
                </span>
                <div className="flex items-center gap-2 text-[11px]">
                  <span className="text-[#34D399]">{entity.host.openPortsCount} open</span>
                  {entity.host.filteredPortsCount > 0 && (
                    <span className="text-amber-400">
                      {entity.host.filteredPortsCount} filtered
                    </span>
                  )}
                  {entity.host.closedPortsCount > 0 && (
                    <span className="text-rose-400">
                      {entity.host.closedPortsCount} closed
                    </span>
                  )}
                </div>
              </div>

              {entity.host.services.length === 0 ? (
                <div className="rounded border border-[#27272a] bg-[#121215] p-4 text-center text-[#71717a] font-mono text-xs">
                  No open, filtered, or closed ports reported for this host.
                </div>
              ) : (
                <div className="divide-y divide-[#1f1f23] rounded-md border border-[#27272a] bg-[#121215] overflow-hidden">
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
                              : svc.state === 'filtered'
                                ? 'border-amber-500/30 text-amber-400 bg-amber-950/20'
                                : 'border-rose-500/30 text-rose-400 bg-rose-950/20'
                          }`}
                        >
                          {svc.state}
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <span className="text-[#38bdf8] font-semibold">{svc.serviceName}</span>
                        <span
                          className={`truncate max-w-[200px] ${
                            svc.product || svc.version ? 'text-[#a1a1aa]' : 'text-[#52525b]'
                          }`}
                          title={[svc.product, svc.version].filter(Boolean).join(' ')}
                        >
                          {[svc.product, svc.version].filter(Boolean).join(' ') || 'Version not detected'}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {scanId && (
              <AnalystNotesSection
                scanId={scanId}
                targetType="host"
                targetId={entity.host.ip}
              />
            )}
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
                      : entity.service.state === 'filtered'
                        ? 'border-amber-500/30 bg-amber-950/20 text-amber-400'
                        : 'border-rose-500/30 bg-rose-950/20 text-rose-400'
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
            <div className="rounded-md border border-[#27272a] bg-[#121215] p-3 space-y-2.5 font-mono">
              <div className="text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
                Service Fingerprint
              </div>

              <div className="space-y-0.5">
                <span className="text-[10px] text-[#71717a] block">Software Product:</span>
                <span
                  className={
                    entity.service.product
                      ? 'text-xs text-[#f4f4f5] font-semibold'
                      : 'text-xs text-[#52525b]'
                  }
                >
                  {entity.service.product || 'Not reported'}
                </span>
              </div>

              <div className="space-y-0.5">
                <span className="text-[10px] text-[#71717a] block">Version:</span>
                <span className={entity.service.version ? 'text-xs text-[#f4f4f5]' : 'text-xs text-[#52525b]'}>
                  {entity.service.version || 'Not reported'}
                </span>
              </div>

              {entity.service.extraInfo && (
                <div className="space-y-0.5">
                  <span className="text-[10px] text-[#71717a] block">Extra Information:</span>
                  <span className="text-xs text-[#a1a1aa]">{entity.service.extraInfo}</span>
                </div>
              )}

              {entity.service.tunnel && (
                <div className="space-y-0.5">
                  <span className="text-[10px] text-[#71717a] block">Transport Tunnel:</span>
                  <span className="text-xs text-sky-400 uppercase font-semibold">
                    {entity.service.tunnel}
                  </span>
                </div>
              )}

              {entity.service.confidence !== undefined && (
                <div className="flex justify-between text-[11px] pt-1 border-t border-[#1f1f23]">
                  <span className="text-[#71717a]">Probe Confidence:</span>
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
              <div className="rounded-md border border-[#27272a] bg-[#121215] p-3 space-y-2">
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

            {scanId && (
              <AnalystNotesSection
                scanId={scanId}
                targetType="service"
                targetId={entity.service.id}
              />
            )}
          </>
        )}

        {/* EDGE / RELATIONSHIP INSPECTION */}
        {isEdge && entity.edge && (
          <>
            <div className="space-y-2">
              <div className="text-sm font-mono font-bold text-[#f4f4f5]">
                {entity.edge.relationshipType === 'scan-scope'
                  ? 'Scan Scope Membership'
                  : 'Host Port Exposure'}
              </div>
              <p className="text-xs text-[#a1a1aa] font-sans leading-relaxed">
                {entity.edge.relationshipType === 'scan-scope'
                  ? 'Represents that this host was enumerated within the imported Nmap scan target scope. Peer-to-peer routing between hosts is not inferred.'
                  : 'Represents an observed transport port and service belonging to this host in the Nmap XML report.'}
              </p>
            </div>

            <div className="rounded-md border border-[#27272a] bg-[#121215] p-3 space-y-2 font-mono text-[11px]">
              <div className="text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
                Observed Link Metadata
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[#a1a1aa]">Host IP:</span>
                <button
                  onClick={() => onSelectHost?.(entity.edge!.hostIp)}
                  className="text-[#34D399] hover:underline font-semibold"
                >
                  {entity.edge.hostIp}
                </button>
              </div>
              {entity.edge.hostStatus && (
                <div className="flex justify-between gap-2">
                  <span className="text-[#a1a1aa]">Host Status:</span>
                  <span className="text-[#f4f4f5] uppercase">{entity.edge.hostStatus}</span>
                </div>
              )}
              {entity.edge.statusReason && (
                <div className="flex justify-between gap-2">
                  <span className="text-[#a1a1aa]">Discovery Reason:</span>
                  <span className="text-[#f4f4f5]">{entity.edge.statusReason}</span>
                </div>
              )}
              {entity.edge.service && (
                <>
                  <div className="flex justify-between gap-2">
                    <span className="text-[#a1a1aa]">Endpoint:</span>
                    <span className="text-[#38bdf8]">
                      {entity.edge.service.port}/{entity.edge.service.protocol} (
                      {entity.edge.service.serviceName})
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-[#a1a1aa]">Port State:</span>
                    <span className="text-[#f4f4f5] uppercase">{entity.edge.service.state}</span>
                  </div>
                  {entity.edge.service.stateReason && (
                    <div className="flex justify-between gap-2">
                      <span className="text-[#a1a1aa]">State Reason:</span>
                      <span className="text-[#f4f4f5]">{entity.edge.service.stateReason}</span>
                    </div>
                  )}
                </>
              )}
            </div>
          </>
        )}
      </div>

      {/* Footer disclaimer */}
      <div className="p-3 border-t border-[#27272a] bg-[#121215] text-[10px] font-mono text-[#71717a] text-center">
        Observed Nmap XML telemetry only — no inferred connections.
      </div>
    </aside>
  );
}
