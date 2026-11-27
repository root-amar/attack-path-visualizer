import React, { useState, useMemo } from 'react';
import { ScanSession, DiscoveredHost } from '@/types/network';
import { DetailsPanel } from '../graph/DetailsPanel';
import { Search, Network, X } from 'lucide-react';

interface HostsViewProps {
  session: ScanSession;
  onNavigateToMapWithHost?: (ip: string) => void;
}

export function HostsView({ session, onNavigateToMapWithHost }: HostsViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'up' | 'down'>('all');
  const [selectedHost, setSelectedHost] = useState<DiscoveredHost | null>(null);
  const [sortBy, setSortBy] = useState<'ip' | 'ports' | 'hostname'>('ports');
  const [sortDirection] = useState<'asc' | 'desc'>('desc');

  // Filter and sort hosts
  const filteredHosts = useMemo(() => {
    const result = session.hosts.filter((host) => {
      if (statusFilter !== 'all' && host.status !== statusFilter) {
        return false;
      }

      if (searchQuery.trim() !== '') {
        const q = searchQuery.toLowerCase().trim();
        const matchIp = host.ip.toLowerCase().includes(q);
        const matchName = host.hostnames.some((h) => h.toLowerCase().includes(q));
        const matchOs = host.osGuess?.name.toLowerCase().includes(q);
        const matchMac = host.mac?.toLowerCase().includes(q);
        const matchVendor = host.vendor?.toLowerCase().includes(q);
        if (!matchIp && !matchName && !matchOs && !matchMac && !matchVendor) {
          return false;
        }
      }

      return true;
    });

    result.sort((a, b) => {
      let cmp = 0;
      if (sortBy === 'ports') {
        cmp = b.openPortsCount - a.openPortsCount;
      } else if (sortBy === 'ip') {
        // Simple numeric comparison of first octet or string
        cmp = a.ip.localeCompare(b.ip, undefined, { numeric: true });
      } else if (sortBy === 'hostname') {
        cmp = (a.primaryHostname || '').localeCompare(b.primaryHostname || '');
      }
      return sortDirection === 'desc' ? cmp : -cmp;
    });

    return result;
  }, [session.hosts, statusFilter, searchQuery, sortBy, sortDirection]);

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#27272a] pb-5">
        <div className="space-y-1">
          <h2 className="text-2xl font-bold tracking-tight text-[#f4f4f5] font-sans">
            Discovered Hosts Inventory
          </h2>
          <p className="text-xs text-[#a1a1aa] font-sans">
            Complete inventory of all responding and scanned IP addresses, hostnames, hardware vendors, and operating systems.
          </p>
        </div>

        <span className="font-mono text-xs text-[#34D399]">
          {filteredHosts.length} of {session.hosts.length} Hosts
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
            placeholder="Search by IP, hostname, OS fingerprint, or MAC..."
            className="w-full rounded bg-[#09090b] border border-[#27272a] pl-9 pr-8 py-1.5 text-xs text-[#f4f4f5] placeholder-[#52525b] focus:border-[#34D399] focus:outline-none transition-colors"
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
          <span className="text-[#71717a]">Status:</span>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'all' | 'up' | 'down')}
            className="rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none"
          >
            <option value="all">All States</option>
            <option value="up">Online Only</option>
            <option value="down">Offline Only</option>
          </select>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-[#71717a]">Sort:</span>
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'ip' | 'ports' | 'hostname')}
            className="rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none"
          >
            <option value="ports">Most Open Ports</option>
            <option value="ip">IP Address</option>
            <option value="hostname">Hostname</option>
          </select>
        </div>
      </div>

      {/* Table */}
      <div className="rounded-xl border border-[#27272a] bg-[#121215] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead className="border-b border-[#27272a] bg-[#0d0e12] text-[#71717a] text-[10px] uppercase tracking-wider">
              <tr>
                <th className="py-3 px-4">Status &amp; IP Address</th>
                <th className="py-3 px-4">Hostname</th>
                <th className="py-3 px-4">Hardware / MAC</th>
                <th className="py-3 px-4">Operating System</th>
                <th className="py-3 px-4 text-center">Open Ports</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1f1f23] text-xs">
              {filteredHosts.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-[#71717a] font-mono">
                    No matching hosts found. Try adjusting your search query or status filter.
                  </td>
                </tr>
              ) : (
                filteredHosts.map((host) => (
                  <tr
                    key={host.ip}
                    className="hover:bg-[#18181c] transition-colors group"
                  >
                    {/* IP & Status */}
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <span
                          className={`h-2 w-2 rounded-full shrink-0 ${
                            host.status === 'up' ? 'bg-emerald-400' : 'bg-rose-400'
                          }`}
                        />
                        <span className="font-bold text-[#f4f4f5]">{host.ip}</span>
                      </div>
                    </td>

                    {/* Hostname */}
                    <td className="py-3 px-4 text-[#a1a1aa]">
                      {host.primaryHostname || <span className="text-[#52525b]">—</span>}
                    </td>

                    {/* MAC & Vendor */}
                    <td className="py-3 px-4 text-[11px] text-[#71717a]">
                      {host.mac ? (
                        <div>
                          <span className="text-[#a1a1aa]">{host.mac}</span>
                          {host.vendor && (
                            <span className="block text-[10px] text-[#52525b]">
                              {host.vendor}
                            </span>
                          )}
                        </div>
                      ) : (
                        <span className="text-[#52525b]">—</span>
                      )}
                    </td>

                    {/* OS Guess */}
                    <td className="py-3 px-4">
                      {host.osGuess ? (
                        <div className="max-w-[220px]">
                          <span className="text-xs text-[#f4f4f5] font-semibold block truncate" title={host.osGuess.name}>
                            {host.osGuess.name}
                          </span>
                          <span className="text-[10px] text-[#34D399]">
                            {host.osGuess.accuracy}% confidence
                          </span>
                        </div>
                      ) : (
                        <span className="text-[#52525b]">Undetected</span>
                      )}
                    </td>

                    {/* Open Ports */}
                    <td className="py-3 px-4 text-center">
                      <span className="rounded bg-[#09090b] border border-[#27272a] px-2 py-0.5 text-xs text-[#34D399] font-bold">
                        {host.openPortsCount}
                      </span>
                    </td>

                    {/* Actions */}
                    <td className="py-3 px-4 text-right">
                      <div className="flex items-center justify-end gap-2">
                        <button
                          onClick={() => setSelectedHost(host)}
                          className="rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1 text-[11px] text-[#f4f4f5] hover:border-[#34D399] hover:text-[#34D399] transition-colors"
                        >
                          Inspect
                        </button>
                        {onNavigateToMapWithHost && (
                          <button
                            onClick={() => onNavigateToMapWithHost(host.ip)}
                            className="rounded border border-[#27272a] bg-[#09090b] p-1 text-[#71717a] hover:text-[#38bdf8] hover:border-[#38bdf8] transition-colors"
                            title="Focus in Network Map"
                          >
                            <Network className="h-3.5 w-3.5" />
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
        entity={selectedHost ? { type: 'host', host: selectedHost } : null}
        scanId={session.meta.id}
        onClose={() => setSelectedHost(null)}
      />
    </div>
  );
}
