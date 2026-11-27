import React, { useState, useMemo } from 'react';
import { ScanSession, DiscoveredService } from '@/types/network';
import { DetailsPanel } from '../graph/DetailsPanel';
import { Search, X } from 'lucide-react';

interface ServicesViewProps {
  session: ScanSession;
  onNavigateToMapWithHost?: (ip: string) => void;
}

export function ServicesView({ session, onNavigateToMapWithHost }: ServicesViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [stateFilter, setStateFilter] = useState<'all' | 'open' | 'filtered' | 'closed'>('open');
  const [protocolFilter, setProtocolFilter] = useState<'all' | 'tcp' | 'udp'>('all');
  const [selectedService, setSelectedService] = useState<DiscoveredService | null>(null);

  // Flatten all services across all hosts
  const allServices = useMemo(() => {
    return session.hosts.flatMap((h) => h.services);
  }, [session.hosts]);

  // Filter services
  const filteredServices = useMemo(() => {
    return allServices.filter((svc) => {
      if (stateFilter !== 'all' && svc.state !== stateFilter) {
        return false;
      }

      if (protocolFilter !== 'all' && svc.protocol !== protocolFilter) {
        return false;
      }

      if (searchQuery.trim() !== '') {
        const q = searchQuery.toLowerCase().trim();
        const matchName = svc.serviceName.toLowerCase().includes(q);
        const matchProduct = svc.product?.toLowerCase().includes(q);
        const matchVersion = svc.version?.toLowerCase().includes(q);
        const matchHost = svc.hostIp.toLowerCase().includes(q);
        const matchPort = svc.port.toString().includes(q);
        const matchExtra = svc.extraInfo?.toLowerCase().includes(q);
        if (!matchName && !matchProduct && !matchVersion && !matchHost && !matchPort && !matchExtra) {
          return false;
        }
      }

      return true;
    });
  }, [allServices, stateFilter, protocolFilter, searchQuery]);

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#27272a] pb-5">
        <div className="space-y-1">
          <h2 className="text-2xl font-bold tracking-tight text-[#f4f4f5] font-sans">
            Services &amp; Port Exposure Matrix
          </h2>
          <p className="text-xs text-[#a1a1aa] font-sans">
            Cross-host catalog of all exposed transport ports, detected service banners, application versions, and transport tunnels.
          </p>
        </div>

        <span className="font-mono text-xs text-[#38bdf8]">
          {filteredServices.length} of {allServices.length} Services
        </span>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row gap-3 rounded-lg border border-[#27272a] bg-[#121215] p-3 font-mono text-xs">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-[#71717a]" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by service name, product, version, host IP, or port..."
            className="w-full rounded bg-[#09090b] border border-[#27272a] pl-9 pr-8 py-1.5 text-xs text-[#f4f4f5] placeholder-[#52525b] focus:border-[#38bdf8] focus:outline-none transition-colors"
          />
          {searchQuery && (
            <button
              onClick={() => setSearchQuery('')}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#71717a] hover:text-[#f4f4f5]"
            >
              <X className="h-3 w-3" />
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          <span className="text-[#71717a]">State:</span>
          <select
            value={stateFilter}
            onChange={(e) => setStateFilter(e.target.value as 'all' | 'open' | 'filtered' | 'closed')}
            className="rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5] focus:border-[#38bdf8] focus:outline-none"
          >
            <option value="all">All States</option>
            <option value="open">Open Only</option>
            <option value="filtered">Filtered Only</option>
            <option value="closed">Closed Only</option>
          </select>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-[#71717a]">Protocol:</span>
          <select
            value={protocolFilter}
            onChange={(e) => setProtocolFilter(e.target.value as 'all' | 'tcp' | 'udp')}
            className="rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5] focus:border-[#38bdf8] focus:outline-none"
          >
            <option value="all">All Protocols</option>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
        </div>
      </div>

      {/* Services Table */}
      <div className="rounded-xl border border-[#27272a] bg-[#121215] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead className="border-b border-[#27272a] bg-[#0d0e12] text-[#71717a] text-[10px] uppercase tracking-wider">
              <tr>
                <th className="py-3 px-4">Host IP</th>
                <th className="py-3 px-4">Port / Protocol</th>
                <th className="py-3 px-4">State</th>
                <th className="py-3 px-4">Service</th>
                <th className="py-3 px-4">Product &amp; Version</th>
                <th className="py-3 px-4">Extra Information</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1f1f23] text-xs">
              {filteredServices.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-[#71717a] font-mono">
                    No matching services found. Adjust your search filter.
                  </td>
                </tr>
              ) : (
                filteredServices.map((svc) => (
                  <tr
                    key={svc.id}
                    className="hover:bg-[#18181c] transition-colors group"
                  >
                    {/* Host IP */}
                    <td className="py-3 px-4 font-bold text-[#f4f4f5]">
                      {svc.hostIp}
                    </td>

                    {/* Port / Protocol */}
                    <td className="py-3 px-4">
                      <span className="text-[#38bdf8] font-bold">
                        {svc.port}
                      </span>
                      <span className="text-[#71717a]">/{svc.protocol}</span>
                    </td>

                    {/* State */}
                    <td className="py-3 px-4">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] uppercase font-semibold border ${
                          svc.state === 'open'
                            ? 'border-emerald-500/30 text-emerald-400 bg-emerald-950/20'
                            : svc.state === 'filtered'
                            ? 'border-amber-500/30 text-amber-400 bg-amber-950/20'
                            : 'border-rose-500/30 text-rose-400 bg-rose-950/20'
                        }`}
                      >
                        {svc.state}
                      </span>
                    </td>

                    {/* Service Name */}
                    <td className="py-3 px-4 font-semibold text-[#f4f4f5]">
                      {svc.serviceName}
                    </td>

                    {/* Product & Version */}
                    <td className="py-3 px-4 text-[#a1a1aa]">
                      {svc.product ? (
                        <span>
                          {svc.product} {svc.version ? <span className="text-[#f4f4f5]">{svc.version}</span> : ''}
                        </span>
                      ) : (
                        <span className="text-[#52525b]">—</span>
                      )}
                    </td>

                    {/* Extra Info */}
                    <td className="py-3 px-4 text-[11px] text-[#71717a] max-w-[200px] truncate" title={svc.extraInfo}>
                      {svc.extraInfo || (svc.tunnel ? `Tunnel: ${svc.tunnel}` : '—')}
                    </td>

                    {/* Action */}
                    <td className="py-3 px-4 text-right">
                      <div className="flex items-center justify-end gap-2">
                        <button
                          onClick={() => setSelectedService(svc)}
                          className="rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1 text-[11px] text-[#a1a1aa] hover:border-[#38bdf8] hover:text-[#38bdf8] transition-colors"
                        >
                          Details
                        </button>
                        {onNavigateToMapWithHost && (
                          <button
                            onClick={() => onNavigateToMapWithHost(svc.hostIp)}
                            className="rounded border border-[#27272a] bg-[#09090b] px-2 py-1 text-[11px] text-[#71717a] hover:text-[#34D399] hover:border-[#34D399] transition-colors"
                            title="Focus host in Network Map"
                          >
                            Map
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Details Slide-over Panel */}
      <DetailsPanel
        entity={selectedService ? { type: 'service', service: selectedService } : null}
        scanId={session.meta.id}
        onClose={() => setSelectedService(null)}
      />
    </div>
  );
}
