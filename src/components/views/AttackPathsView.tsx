'use client';

import React, { useState, useMemo } from 'react';
import { ScanSession } from '@/types/network';
import { AttackPath, ConfidenceLevel } from '@/types/attack-path';
import { SelectedEntity } from '@/types/graph';
import { analyzeAttackPaths } from '@/lib/analysis/attack-path-analyzer';
import { AnalystNotesSection } from '../analysis/AnalystNotesSection';
import { DetailsPanel } from '../graph/DetailsPanel';
import { Search, Network, Server, Radio, AlertTriangle, X } from 'lucide-react';

interface AttackPathsViewProps {
  session: ScanSession;
  onNavigateToMapWithHost?: (ip: string) => void;
}

function getConfidenceBadgeClass(confidence: ConfidenceLevel): string {
  switch (confidence) {
    case 'High':
      return 'border-emerald-500/30 bg-emerald-950/20 text-emerald-400';
    case 'Medium':
      return 'border-sky-500/30 bg-sky-950/20 text-sky-400';
    case 'Low':
      return 'border-amber-500/30 bg-amber-950/20 text-amber-400';
    case 'Insufficient Evidence':
      return 'border-rose-500/30 bg-rose-950/20 text-rose-400';
  }
}

export function AttackPathsView({ session, onNavigateToMapWithHost }: AttackPathsViewProps) {
  const analysis = useMemo(() => analyzeAttackPaths(session), [session]);

  const [searchQuery, setSearchQuery] = useState('');
  const [confidenceFilter, setConfidenceFilter] = useState<'all' | ConfidenceLevel>('all');
  const [selectedPathId, setSelectedPathId] = useState<string | null>(
    () => analysis.paths[0]?.id ?? null
  );
  const [inspectedEntity, setInspectedEntity] = useState<SelectedEntity | null>(null);

  const filteredPaths = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return analysis.paths.filter((path) => {
      if (confidenceFilter !== 'all' && path.confidence !== confidenceFilter) {
        return false;
      }
      if (q) {
        const matchTitle = path.title.toLowerCase().includes(q);
        const matchIp = path.startingHostIp.toLowerCase().includes(q);
        const matchHost = path.startingHostname?.toLowerCase().includes(q) ?? false;
        const matchEvidence = path.evidence.some((e) => e.summary.toLowerCase().includes(q));
        if (!matchTitle && !matchIp && !matchHost && !matchEvidence) {
          return false;
        }
      }
      return true;
    });
  }, [analysis.paths, confidenceFilter, searchQuery]);

  const activePath: AttackPath | null = useMemo(() => {
    if (filteredPaths.length === 0) return null;
    return filteredPaths.find((p) => p.id === selectedPathId) ?? filteredPaths[0];
  }, [filteredPaths, selectedPathId]);

  const handleInspectHost = (ip: string) => {
    const host = session.hosts.find((h) => h.ip === ip);
    if (host) {
      setInspectedEntity({ type: 'host', host });
    }
  };

  const handleInspectService = (serviceId: string) => {
    for (const host of session.hosts) {
      const svc = host.services.find((s) => s.id === serviceId);
      if (svc) {
        setInspectedEntity({ type: 'service', service: svc });
        break;
      }
    }
  };

  const isSynthetic = session.meta.fileName?.toLowerCase().includes('synthetic');

  return (
    <div className="space-y-6 max-w-7xl mx-auto relative">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-[#27272a] pb-5">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <h2 className="text-2xl font-bold tracking-tight text-[#f4f4f5] font-sans">
              Evidence-Based Attack Path Analysis
            </h2>
            {isSynthetic && (
              <span className="rounded border border-amber-500/30 bg-amber-950/20 px-1.5 py-0.5 text-[10px] font-mono text-amber-400">
                SYNTHETIC LAB SAMPLE
              </span>
            )}
          </div>
          <p className="text-xs text-[#a1a1aa] font-sans max-w-3xl">
            {analysis.methodologyNote}
          </p>
        </div>

        <div className="font-mono text-xs text-[#71717a] shrink-0">
          <strong className="text-[#34D399]">{analysis.paths.length}</strong> candidate surface(s)
          {analysis.unmatchedHosts.length > 0 && (
            <span> · {analysis.unmatchedHosts.length} insufficient</span>
          )}
        </div>
      </div>

      {/* Empty State when no evidence-supported path exists */}
      {analysis.paths.length === 0 ? (
        <div className="rounded-lg border border-[#27272a] bg-[#121215] p-8 text-center space-y-4">
          <AlertTriangle className="h-6 w-6 text-amber-400 mx-auto" />
          <div className="space-y-1">
            <h3 className="text-base font-semibold text-[#f4f4f5] font-sans">
              Insufficient Scan Evidence to Establish Attack Paths
            </h3>
            <p className="text-xs text-[#a1a1aa] max-w-xl mx-auto font-sans">
              No hosts with confirmed open services were found in this Nmap XML report. Attack Path Visualizer does not fabricate vulnerabilities or paths when supporting evidence is absent.
            </p>
          </div>

          {analysis.unmatchedHosts.length > 0 && (
            <div className="max-w-xl mx-auto text-left rounded border border-[#27272a] bg-[#09090b] p-3 space-y-1.5 font-mono text-[11px]">
              <div className="text-[#71717a] uppercase text-[10px]">Evaluated Hosts</div>
              {analysis.unmatchedHosts.map((uh) => (
                <div key={uh.hostIp} className="text-[#a1a1aa]">
                  <span className="text-[#f4f4f5]">{uh.hostIp}</span>: {uh.reason}
                </div>
              ))}
            </div>
          )}
        </div>
      ) : (
        <>
          {/* Filter Bar */}
          <div className="flex flex-col sm:flex-row gap-3 rounded-lg border border-[#27272a] bg-[#121215] p-3 font-mono text-xs">
            <div className="relative flex-1">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-[#71717a]" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter paths by IP, hostname, port, or service evidence..."
                className="w-full rounded bg-[#09090b] border border-[#27272a] pl-9 pr-8 py-1.5 text-xs text-[#f4f4f5] placeholder-[#52525b] focus:border-[#34D399] focus:outline-none"
              />
              {searchQuery && (
                <button
                  onClick={() => setSearchQuery('')}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#71717a] hover:text-[#f4f4f5]"
                  aria-label="Clear path search"
                >
                  <X className="h-3 w-3" />
                </button>
              )}
            </div>

            <div className="flex items-center gap-2">
              <span className="text-[#71717a]">Evidence Confidence:</span>
              <select
                value={confidenceFilter}
                onChange={(e) => setConfidenceFilter(e.target.value as 'all' | ConfidenceLevel)}
                className="rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none"
              >
                <option value="all">All Levels</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Insufficient Evidence">Insufficient Evidence</option>
              </select>
            </div>
          </div>

          {/* Master-Detail Workspace */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            {/* Left Column: Path List */}
            <div className="lg:col-span-5 space-y-3">
              {filteredPaths.length === 0 ? (
                <div className="rounded-lg border border-[#27272a] bg-[#121215] p-6 text-center text-xs font-mono text-[#71717a]">
                  No candidate paths match the current filter.
                </div>
              ) : (
                <div className="space-y-2">
                  {filteredPaths.map((path) => {
                    const isSelected = activePath?.id === path.id;
                    return (
                      <button
                        key={path.id}
                        onClick={() => setSelectedPathId(path.id)}
                        className={`w-full text-left rounded-lg border p-3.5 transition-colors space-y-2 ${
                          isSelected
                            ? 'border-[#34D399] bg-[#161a1d]'
                            : 'border-[#27272a] bg-[#121215] hover:border-[#3f3f46]'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <span className="text-xs font-semibold text-[#f4f4f5] font-sans leading-snug">
                            {path.title}
                          </span>
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-mono border shrink-0 ${getConfidenceBadgeClass(
                              path.confidence
                            )}`}
                          >
                            {path.confidence}
                          </span>
                        </div>

                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-[#71717a]">
                          <span>
                            Host: <strong className="text-[#a1a1aa]">{path.startingHostIp}</strong>
                          </span>
                          <span>
                            {path.relatedServiceIds.length} service(s) · {path.steps.length} steps
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}

              {/* Unmatched / Insufficient Evidence Hosts */}
              {analysis.unmatchedHosts.length > 0 && (
                <div className="rounded-lg border border-[#27272a] bg-[#121215] p-3.5 space-y-2">
                  <div className="text-[10px] font-mono uppercase tracking-wider text-[#71717a] font-semibold">
                    Hosts Without Established Paths ({analysis.unmatchedHosts.length})
                  </div>
                  <div className="space-y-1.5 font-mono text-[11px]">
                    {analysis.unmatchedHosts.map((uh) => (
                      <div key={uh.hostIp} className="text-[#a1a1aa] border-t border-[#1f1f23] pt-1.5">
                        <span className="text-[#f4f4f5]">{uh.hostIp}</span>
                        {uh.hostname ? ` (${uh.hostname})` : ''}:{' '}
                        <span className="text-[#71717a]">{uh.reason}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* Right Column: Path Inspection */}
            <div className="lg:col-span-7">
              {activePath && (
                <div className="rounded-lg border border-[#27272a] bg-[#121215] p-5 space-y-5">
                  {/* Path Header */}
                  <div className="space-y-2 border-b border-[#27272a] pb-4">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
                      <span
                        className={`rounded px-2 py-0.5 border uppercase font-semibold ${getConfidenceBadgeClass(
                          activePath.confidence
                        )}`}
                      >
                        Evidence Confidence: {activePath.confidence}
                      </span>
                      <span className="rounded border border-[#27272a] bg-[#09090b] px-2 py-0.5 text-[#a1a1aa] uppercase">
                        {activePath.status}
                      </span>
                    </div>

                    <h3 className="text-lg font-bold text-[#f4f4f5] font-sans">
                      {activePath.title}
                    </h3>

                    <p className="text-xs text-[#a1a1aa] font-sans leading-relaxed">
                      {activePath.relevance}
                    </p>

                    <div className="flex flex-wrap items-center gap-2 pt-2 font-mono text-xs">
                      <button
                        onClick={() => handleInspectHost(activePath.startingHostIp)}
                        className="inline-flex items-center gap-1.5 rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1 text-[#f4f4f5] hover:border-[#34D399] hover:text-[#34D399] transition-colors"
                      >
                        <Server className="h-3.5 w-3.5" />
                        <span>Inspect Host ({activePath.startingHostIp})</span>
                      </button>

                      {onNavigateToMapWithHost && (
                        <button
                          onClick={() => onNavigateToMapWithHost(activePath.startingHostIp)}
                          className="inline-flex items-center gap-1.5 rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1 text-[#38bdf8] hover:border-[#38bdf8] transition-colors"
                        >
                          <Network className="h-3.5 w-3.5" />
                          <span>Focus in Network Map</span>
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Confidence Justification */}
                  <div className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-1">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-[#71717a] font-semibold">
                      Confidence Justification
                    </div>
                    <p className="text-xs text-[#f4f4f5] font-sans">
                      {activePath.confidenceJustification}
                    </p>
                  </div>

                  {/* Ordered Analysis Steps */}
                  <div className="space-y-2.5">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-[#71717a] font-semibold">
                      Ordered Analysis Steps ({activePath.steps.length})
                    </div>
                    <div className="space-y-2.5">
                      {activePath.steps.map((step) => (
                        <div
                          key={step.stepNumber}
                          className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-1.5"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-semibold text-[#34D399]">
                              {step.stepNumber}. {step.title}
                            </span>
                            {step.serviceId && (
                              <button
                                onClick={() => handleInspectService(step.serviceId!)}
                                className="inline-flex items-center gap-1 rounded border border-[#27272a] bg-[#121215] px-2 py-0.5 text-[10px] font-mono text-[#38bdf8] hover:border-[#38bdf8]"
                              >
                                <Radio className="h-3 w-3" />
                                <span>Inspect Service</span>
                              </button>
                            )}
                          </div>
                          <div className="text-xs text-[#f4f4f5] font-sans">
                            <span className="font-mono text-[10px] uppercase text-[#71717a] mr-1.5">
                              [Observed]
                            </span>
                            {step.observation}
                          </div>
                          <div className="text-xs text-[#a1a1aa] font-sans">
                            <span className="font-mono text-[10px] uppercase text-[#71717a] mr-1.5">
                              [Relevance]
                            </span>
                            {step.analyticalRelevance}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Supporting Scan Evidence */}
                  <div className="space-y-2">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-[#71717a] font-semibold">
                      Supporting Scan Evidence (Nmap XML)
                    </div>
                    <ul className="space-y-1 rounded border border-[#27272a] bg-[#09090b] p-3 font-mono text-[11px] text-[#a1a1aa]">
                      {activePath.evidence.map((ev) => (
                        <li key={ev.id} className="flex items-start gap-2">
                          <span className="text-[#34D399]">•</span>
                          <span>{ev.summary}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  {/* Limitations & Missing Evidence */}
                  <div className="space-y-2">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-amber-400/90 font-semibold">
                      Analytical Limitations &amp; Missing Evidence
                    </div>
                    <ul className="space-y-1 rounded border border-[#27272a] bg-[#09090b] p-3 text-xs text-[#a1a1aa] font-sans">
                      {activePath.limitations.map((lim, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <span className="text-amber-400 font-mono">!</span>
                          <span>{lim}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  {/* Analyst Annotations for this Path */}
                  <AnalystNotesSection
                    scanId={session.meta.id}
                    targetType="path"
                    targetId={activePath.id}
                  />
                </div>
              )}
            </div>
          </div>
        </>
      )}

      {/* Slide-over Host/Service Inspection Panel */}
      <DetailsPanel
        entity={inspectedEntity}
        scanId={session.meta.id}
        onClose={() => setInspectedEntity(null)}
        onSelectHost={handleInspectHost}
      />
    </div>
  );
}
