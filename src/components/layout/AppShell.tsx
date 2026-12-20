'use client';

import React, { useState, useEffect, useMemo, useRef } from 'react';
import {
  LayoutDashboard,
  Network,
  GitBranch,
  ShieldAlert,
  FileText,
  Server,
  Radio,
  UploadCloud,
  Sparkles,
  Search,
  Menu,
  X,
} from 'lucide-react';
import { ScanSession } from '@/types/network';
import {
  getStoredScans,
  getActiveScanId,
  setActiveScanId,
  resolvePostDeleteSession,
} from '@/lib/storage/scan-storage';
import { importNmapXmlToSession } from '@/lib/parser/xml-upload';
import { SYNTHETIC_LAB_SCAN_XML } from '@/lib/fixtures/sample-scans';
import { analyzeAttackPaths } from '@/lib/analysis/attack-path-analyzer';
import { getFindingsForScan } from '@/lib/storage/finding-storage';
import { searchWorkspace, WorkspaceSearchResult } from '@/lib/search/workspace-search';

import { OverviewView } from '../views/OverviewView';
import { NetworkMapView } from '../views/NetworkMapView';
import { AttackPathsView } from '../views/AttackPathsView';
import { FindingsView } from '../views/FindingsView';
import { ReportsView } from '../views/ReportsView';
import { HostsView } from '../views/HostsView';
import { ServicesView } from '../views/ServicesView';
import { ImportView } from '../views/ImportView';
import { EmptyStateView } from '../views/EmptyStateView';

export type ActiveTab =
  | 'overview'
  | 'map'
  | 'paths'
  | 'findings'
  | 'reports'
  | 'hosts'
  | 'services'
  | 'import';

export function AppShell() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('overview');
  const [activeSession, setActiveSession] = useState<ScanSession | null>(null);
  const [storedScans, setStoredScans] = useState<ScanSession[]>([]);
  const [focusedHostIp, setFocusedHostIp] = useState<string | null>(null);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [isInitialized, setIsInitialized] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);

  // Unified cross-view search state
  const [searchQuery, setSearchQuery] = useState('');
  const [searchOpen, setSearchOpen] = useState(false);
  const [activeSearchIndex, setActiveSearchIndex] = useState(0);
  const searchInputRef = useRef<HTMLInputElement>(null);

  const activeAnalysis = useMemo(
    () => (activeSession ? analyzeAttackPaths(activeSession) : null),
    [activeSession]
  );

  const searchResults = useMemo(() => {
    if (!activeSession || !searchQuery.trim()) return [];
    const findings = getFindingsForScan(activeSession.meta.id);
    return searchWorkspace(activeSession, activeAnalysis, findings, searchQuery, 15);
  }, [activeSession, activeAnalysis, searchQuery]);

  const handleSelectSearchResult = (result: WorkspaceSearchResult) => {
    setSearchOpen(false);
    setSearchQuery('');
    if (result.category === 'host' || result.category === 'service') {
      if (result.hostIp) setFocusedHostIp(result.hostIp);
      setActiveTab('map');
    } else if (result.category === 'attack-path') {
      setActiveTab('paths');
    } else if (result.category === 'finding') {
      setActiveTab('findings');
    }
  };

  const handleSearchKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Escape') {
      setSearchOpen(false);
      return;
    }
    if (!searchOpen || searchResults.length === 0) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveSearchIndex((prev) => (prev + 1) % searchResults.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveSearchIndex((prev) => (prev - 1 + searchResults.length) % searchResults.length);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const target = searchResults[activeSearchIndex] ?? searchResults[0];
      if (target) handleSelectSearchResult(target);
    }
  };

  // Initialize scans from local storage
  useEffect(() => {
    queueMicrotask(() => {
      const scans = getStoredScans();
      setStoredScans(scans);

      const activeId = getActiveScanId();
      if (activeId) {
        const found = scans.find((s) => s.meta.id === activeId);
        if (found) {
          setActiveSession(found);
        } else if (scans.length > 0) {
          setActiveSession(scans[0]);
          setActiveScanId(scans[0].meta.id);
        }
      } else if (scans.length > 0) {
        setActiveSession(scans[0]);
        setActiveScanId(scans[0].meta.id);
      }

      setIsInitialized(true);
    });
  }, []);

  const navigateToTab = (tab: ActiveTab) => {
    setImportError(null);
    setActiveTab(tab);
  };

  const handleSelectSession = (sessionId: string) => {
    const found = storedScans.find((s) => s.meta.id === sessionId);
    if (found) {
      setActiveSession(found);
      setActiveScanId(sessionId);
    }
  };

  const handleScanLoaded = (newSession: ScanSession) => {
    setImportError(null);
    setActiveSession(newSession);
    const updated = getStoredScans();
    setStoredScans(updated);
    setActiveTab('overview');
  };

  const handleScanDeleted = (deletedId: string, remainingScans: ScanSession[]) => {
    setStoredScans(remainingScans);
    const nextSession = resolvePostDeleteSession(
      activeSession?.meta.id ?? null,
      deletedId,
      remainingScans,
      getActiveScanId()
    );
    setActiveSession(nextSession);
    if (!nextSession || activeSession?.meta.id === deletedId) {
      setFocusedHostIp(null);
      setSearchQuery('');
      setSearchOpen(false);
    }
  };

  const handleLoadSyntheticSample = () => {
    const result = importNmapXmlToSession(
      SYNTHETIC_LAB_SCAN_XML,
      'synthetic-authorized-lab-scan.xml'
    );
    if (!result.success) {
      setImportError(result.error);
      setActiveTab('import');
      setSidebarOpen(false);
      return;
    }

    setImportError(null);
    setStoredScans(getStoredScans());
    setActiveSession(result.session);
    setActiveTab('overview');
    setSidebarOpen(false);
  };

  const navItems = [
    {
      id: 'overview' as const,
      label: 'Overview',
      icon: LayoutDashboard,
      badge: activeSession ? `${activeSession.stats.upHosts} Hosts` : undefined,
    },
    {
      id: 'map' as const,
      label: 'Network Map',
      icon: Network,
      badge: activeSession ? `${activeSession.hosts.length} Nodes` : undefined,
    },
    {
      id: 'paths' as const,
      label: 'Attack Paths',
      icon: GitBranch,
      badge: activeSession ? `${activeSession.stats.upHosts} Scope` : undefined,
    },
    {
      id: 'findings' as const,
      label: 'Findings',
      icon: ShieldAlert,
    },
    {
      id: 'reports' as const,
      label: 'Reports',
      icon: FileText,
    },
    {
      id: 'hosts' as const,
      label: 'Discovered Hosts',
      icon: Server,
      badge: activeSession ? String(activeSession.stats.totalHosts) : undefined,
    },
    {
      id: 'services' as const,
      label: 'Exposed Services',
      icon: Radio,
      badge: activeSession ? String(activeSession.stats.servicesCount) : undefined,
    },
    {
      id: 'import' as const,
      label: 'Import Scans',
      icon: UploadCloud,
      badge: storedScans.length > 0 ? String(storedScans.length) : undefined,
    },
  ];

  return (
    <div className="flex h-screen w-full bg-[#09090b] text-[#f4f4f5] overflow-hidden">
      {/* Mobile Sidebar Backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Left Sidebar Navigation */}
      <aside
        className={`no-print fixed inset-y-0 left-0 z-50 w-72 bg-[#121215] border-r border-[#27272a] flex flex-col transition-transform duration-200 ease-in-out lg:static lg:translate-x-0 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        {/* App Header / Brand */}
        <div className="p-5 border-b border-[#27272a] flex items-center justify-between">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className="flex h-2 w-2 rounded-full bg-[#34D399] animate-pulse" />
              <span className="text-xs font-mono font-bold tracking-widest text-[#34D399] uppercase">
                SECURITY TOOL
              </span>
              <span className="text-[10px] font-mono text-[#71717a] border border-[#27272a] px-1 rounded">
                v0.1.0
              </span>
            </div>
            <h1 className="text-base font-bold tracking-tight text-[#f4f4f5] font-sans">
              Attack Path Visualizer
            </h1>
            <p className="text-[11px] text-[#71717a] font-mono">
              Network Discovery &amp; Attack Surface
            </p>
          </div>

          <button
            onClick={() => setSidebarOpen(false)}
            className="lg:hidden text-[#71717a] hover:text-[#f4f4f5] p-1"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          <div className="px-3 py-2 text-[10px] font-mono uppercase tracking-wider text-[#52525b]">
            Analysis Navigation
          </div>

          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                aria-current={isActive ? 'page' : undefined}
                onClick={() => {
                  navigateToTab(item.id);
                  setSidebarOpen(false);
                }}
                className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-medium transition-all focus-visible:outline-2 focus-visible:outline-[#34D399] ${
                  isActive
                    ? 'bg-[#1e1e24] text-[#34D399] border border-[#34D399]/30 font-semibold shadow-sm'
                    : 'text-[#a1a1aa] hover:text-[#f4f4f5] hover:bg-[#18181b]'
                }`}
              >
                <div className="flex items-center gap-2.5">
                  <Icon
                    className={`h-4 w-4 ${
                      isActive ? 'text-[#34D399]' : 'text-[#71717a]'
                    }`}
                  />
                  <span>{item.label}</span>
                </div>
                {item.badge && (
                  <span
                    className={`font-mono text-[10px] px-1.5 py-0.5 rounded ${
                      isActive
                        ? 'bg-[#34D399]/15 text-[#34D399] border border-[#34D399]/30'
                        : 'bg-[#1e1e24] text-[#71717a]'
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}

          {/* Quick Synthetic Sample Loader (if no scan active) */}
          {!activeSession && isInitialized && (
            <div className="pt-4 px-2">
              <div className="rounded-lg border border-dashed border-[#27272a] bg-[#09090b] p-3 text-center space-y-2">
                <span className="text-[11px] font-mono text-[#a1a1aa] block">
                  Quick Demo Ready
                </span>
                <button
                  onClick={handleLoadSyntheticSample}
                  className="w-full inline-flex items-center justify-center gap-1.5 rounded-md bg-[#18181b] border border-amber-500/30 text-amber-400 px-2.5 py-1.5 text-[11px] font-mono font-medium hover:bg-amber-500/10 transition-colors"
                >
                  <Sparkles className="h-3 w-3" />
                  <span>Load Lab Sample</span>
                </button>
              </div>
            </div>
          )}
        </nav>

        {/* Footer Technical Disclaimer */}
        <div className="p-4 border-t border-[#27272a] bg-[#0e0e11] space-y-2 text-[10px] font-mono text-[#71717a]">
          <div className="flex items-center justify-between">
            <span className="text-[#a1a1aa]">Scope Policy</span>
            <span className="text-[#34D399]">Read-Only</span>
          </div>
          <p className="leading-tight text-[#52525b]">
            Passive parsing engine. No active probes or remote data transfer.
          </p>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Top Header Bar */}
        <header className="no-print h-14 border-b border-[#27272a] bg-[#121215] px-4 flex items-center justify-between shrink-0 font-mono text-xs">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden text-[#71717a] hover:text-[#f4f4f5] p-1.5 rounded-md hover:bg-[#1e1e24]"
            >
              <Menu className="h-5 w-5" />
            </button>

            {/* Breadcrumb / Active Scan State */}
            <div className="flex items-center gap-2">
              <span className="text-[#71717a] uppercase tracking-wider text-[11px]">
                {activeTab}
              </span>
              <span className="text-[#52525b]">/</span>
              {activeSession ? (
                <div className="flex items-center gap-1.5 bg-[#09090b] border border-[#27272a] px-2.5 py-1 rounded text-xs text-[#f4f4f5]">
                  <span className="h-1.5 w-1.5 rounded-full bg-[#34D399]" />
                  <span className="truncate max-w-[140px] sm:max-w-xs font-semibold">
                    {activeSession.meta.fileName}
                  </span>
                  <span className="text-[10px] text-[#71717a]">
                    ({activeSession.hosts.length} hosts)
                  </span>
                </div>
              ) : (
                <span className="text-amber-400 text-xs flex items-center gap-1">
                  <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
                  No Active Session
                </span>
              )}
            </div>
          </div>

          {/* Right Header Controls */}
          <div className="flex items-center gap-2.5">
            {/* Unified Cross-View Search */}
            {activeSession && (
              <div className="relative hidden md:block w-64">
                <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-[#71717a]" />
                <input
                  ref={searchInputRef}
                  type="text"
                  role="combobox"
                  aria-expanded={searchOpen && searchQuery.trim().length > 0}
                  aria-controls="workspace-search-results"
                  aria-label="Search hosts, ports, services, paths, or findings"
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setSearchOpen(true);
                    setActiveSearchIndex(0);
                  }}
                  onFocus={() => setSearchOpen(true)}
                  onKeyDown={handleSearchKeyDown}
                  placeholder="Search IP, port, service, finding..."
                  className="w-full rounded-lg bg-[#09090b] border border-[#27272a] pl-8 pr-7 py-1.5 text-xs text-[#f4f4f5] placeholder-[#52525b] focus:border-[#34D399] focus:outline-none"
                />
                {searchQuery && (
                  <button
                    type="button"
                    aria-label="Clear workspace search"
                    onClick={() => {
                      setSearchQuery('');
                      setSearchOpen(false);
                    }}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-[#71717a] hover:text-[#f4f4f5]"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}

                {searchOpen && searchQuery.trim().length > 0 && (
                  <div
                    id="workspace-search-results"
                    role="listbox"
                    className="absolute right-0 mt-1.5 w-96 max-h-80 overflow-y-auto rounded-lg border border-[#27272a] bg-[#121215] shadow-2xl z-50 divide-y divide-[#1f1f23]"
                  >
                    {searchResults.length === 0 ? (
                      <div className="p-3 text-[11px] text-[#71717a]">
                        No matching hosts, services, paths, or findings in active assessment.
                      </div>
                    ) : (
                      searchResults.map((res, idx) => (
                        <button
                          key={res.id}
                          type="button"
                          role="option"
                          aria-selected={idx === activeSearchIndex}
                          onClick={() => handleSelectSearchResult(res)}
                          className={`w-full text-left p-2.5 space-y-0.5 transition-colors ${
                            idx === activeSearchIndex
                              ? 'bg-[#1e1e24]'
                              : 'hover:bg-[#18181b]'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[11px] font-semibold text-[#f4f4f5] truncate">
                              {res.title}
                            </span>
                            <span className="rounded border border-[#27272a] bg-[#09090b] px-1.5 py-0.5 text-[9px] uppercase text-[#34D399] shrink-0">
                              {res.category}
                            </span>
                          </div>
                          <div className="text-[10px] text-[#71717a] truncate">
                            {res.subtitle}
                          </div>
                        </button>
                      ))
                    )}
                  </div>
                )}
              </div>
            )}

            {/* Scan Switcher Dropdown (if multiple scans exist) */}
            {storedScans.length > 1 && (
              <div className="relative hidden sm:block">
                <select
                  value={activeSession?.meta.id || ''}
                  onChange={(e) => handleSelectSession(e.target.value)}
                  className="rounded-lg bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none cursor-pointer"
                >
                  {storedScans.map((s) => (
                    <option key={s.meta.id} value={s.meta.id}>
                      {s.meta.fileName} ({new Date(s.meta.importedAt).toLocaleTimeString()})
                    </option>
                  ))}
                </select>
              </div>
            )}

            {/* Quick Import Trigger Button */}
            <button
              onClick={() => navigateToTab('import')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#27272a] bg-[#18181b] px-3 py-1.5 text-xs font-medium text-[#f4f4f5] hover:border-[#34D399] hover:text-[#34D399] transition-colors"
            >
              <UploadCloud className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Import Scan</span>
            </button>
          </div>
        </header>

        {/* Main Viewport Content */}
        <main className="print-main flex-1 overflow-y-auto p-4 sm:p-6 lg:p-8">
          {!isInitialized ? (
            <div className="flex items-center justify-center h-64 text-xs font-mono text-[#71717a]">
              Initializing local environment...
            </div>
          ) : !activeSession && activeTab !== 'import' ? (
            <EmptyStateView
              onNavigateToImport={() => navigateToTab('import')}
              onLoadSyntheticSample={handleLoadSyntheticSample}
            />
          ) : (
            <>
              {activeTab === 'overview' && activeSession && (
                <OverviewView
                  session={activeSession}
                  onNavigateTab={(tab) => setActiveTab(tab)}
                />
              )}

              {activeTab === 'map' && activeSession && (
                <NetworkMapView
                  session={activeSession}
                  initialHostIp={focusedHostIp}
                  onClearInitialHost={() => setFocusedHostIp(null)}
                />
              )}

              {activeTab === 'paths' && activeSession && (
                <AttackPathsView
                  session={activeSession}
                  onNavigateToMapWithHost={(ip) => {
                    setFocusedHostIp(ip);
                    setActiveTab('map');
                  }}
                />
              )}

              {activeTab === 'findings' && activeSession && (
                <FindingsView
                  session={activeSession}
                  onNavigateToMapWithHost={(ip) => {
                    setFocusedHostIp(ip);
                    setActiveTab('map');
                  }}
                />
              )}

              {activeTab === 'reports' && activeSession && (
                <ReportsView session={activeSession} />
              )}

              {activeTab === 'hosts' && activeSession && (
                <HostsView
                  session={activeSession}
                  onNavigateToMapWithHost={(ip) => {
                    setFocusedHostIp(ip);
                    setActiveTab('map');
                  }}
                />
              )}

              {activeTab === 'services' && activeSession && (
                <ServicesView
                  session={activeSession}
                  onNavigateToMapWithHost={(ip) => {
                    setFocusedHostIp(ip);
                    setActiveTab('map');
                  }}
                />
              )}

              {activeTab === 'import' && (
                <ImportView
                  currentSession={activeSession}
                  onScanLoaded={handleScanLoaded}
                  onScanDeleted={handleScanDeleted}
                  externalError={importError}
                  onClearExternalError={() => setImportError(null)}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
