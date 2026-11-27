'use client';

import React, { useState, useEffect } from 'react';
import {
  LayoutDashboard,
  Network,
  Server,
  Radio,
  UploadCloud,
  Sparkles,
  Menu,
  X,
} from 'lucide-react';
import { ScanSession } from '@/types/network';
import {
  getStoredScans,
  getActiveScanId,
  setActiveScanId,
  saveScanSession,
} from '@/lib/storage/scan-storage';
import { parseNmapXml } from '@/lib/parser/nmap-parser';
import { normalizeNmapScan } from '@/lib/parser/normalizer';
import { SYNTHETIC_LAB_SCAN_XML } from '@/lib/fixtures/sample-scans';

import { OverviewView } from '../views/OverviewView';
import { NetworkMapView } from '../views/NetworkMapView';
import { HostsView } from '../views/HostsView';
import { ServicesView } from '../views/ServicesView';
import { ImportView } from '../views/ImportView';
import { EmptyStateView } from '../views/EmptyStateView';

export type ActiveTab = 'overview' | 'map' | 'hosts' | 'services' | 'import';

export function AppShell() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('overview');
  const [activeSession, setActiveSession] = useState<ScanSession | null>(null);
  const [storedScans, setStoredScans] = useState<ScanSession[]>([]);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [isInitialized, setIsInitialized] = useState(false);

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

  const handleSelectSession = (sessionId: string) => {
    const found = storedScans.find((s) => s.meta.id === sessionId);
    if (found) {
      setActiveSession(found);
      setActiveScanId(sessionId);
    }
  };

  const handleScanLoaded = (newSession: ScanSession) => {
    setActiveSession(newSession);
    const updated = getStoredScans();
    setStoredScans(updated);
    setActiveTab('overview');
  };

  const handleLoadSyntheticSample = () => {
    try {
      const parsed = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
      if (parsed.success && parsed.data) {
        const session = normalizeNmapScan(parsed.data, 'synthetic-authorized-lab-scan.xml');
        saveScanSession(session);
        setStoredScans(getStoredScans());
        setActiveSession(session);
        setActiveTab('overview');
      }
    } catch (err) {
      console.error('Failed to load synthetic sample:', err);
    }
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
        className={`fixed inset-y-0 left-0 z-50 w-72 bg-[#121215] border-r border-[#27272a] flex flex-col transition-transform duration-200 ease-in-out lg:static lg:translate-x-0 ${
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
                onClick={() => {
                  setActiveTab(item.id);
                  setSidebarOpen(false);
                }}
                className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-medium transition-all ${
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
        <header className="h-14 border-b border-[#27272a] bg-[#121215] px-4 flex items-center justify-between shrink-0 font-mono text-xs">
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
              onClick={() => setActiveTab('import')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#27272a] bg-[#18181b] px-3 py-1.5 text-xs font-medium text-[#f4f4f5] hover:border-[#34D399] hover:text-[#34D399] transition-colors"
            >
              <UploadCloud className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Import Scan</span>
            </button>
          </div>
        </header>

        {/* Main Viewport Content */}
        <main className="flex-1 overflow-y-auto p-4 sm:p-6 lg:p-8">
          {!isInitialized ? (
            <div className="flex items-center justify-center h-64 text-xs font-mono text-[#71717a]">
              Initializing local environment...
            </div>
          ) : !activeSession && activeTab !== 'import' ? (
            <EmptyStateView
              onNavigateToImport={() => setActiveTab('import')}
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
                <NetworkMapView session={activeSession} />
              )}

              {activeTab === 'hosts' && activeSession && (
                <HostsView
                  session={activeSession}
                  onNavigateToMapWithHost={(_ip) => {
                    setActiveTab('map');
                  }}
                />
              )}

              {activeTab === 'services' && activeSession && (
                <ServicesView
                  session={activeSession}
                  onNavigateToMapWithHost={(_ip) => {
                    setActiveTab('map');
                  }}
                />
              )}

              {activeTab === 'import' && (
                <ImportView
                  currentSession={activeSession}
                  onScanLoaded={handleScanLoaded}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
