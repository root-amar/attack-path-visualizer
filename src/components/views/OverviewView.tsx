import React, { useMemo, useState, useEffect } from 'react';
import { ScanSession } from '@/types/network';
import { SecurityFinding } from '@/types/finding';
import { analyzeAttackPaths } from '@/lib/analysis/attack-path-analyzer';
import { getAllAnnotations } from '@/lib/storage/annotation-storage';
import { getFindingsForScan } from '@/lib/storage/finding-storage';
import { resolveEvidenceReferences } from '@/lib/findings/evidence-resolver';
import {
  createAssessmentBackup,
  serializeBackupToJson,
} from '@/lib/storage/backup-manager';
import { downloadJsonFile } from '@/lib/utils/download-json';
import { createEmptySeverityDistribution, isSyntheticScanSession } from '@/lib/reports/report-generator';
import { Server, Shield, Radio, Cpu, Terminal, Network, Download } from 'lucide-react';

interface OverviewViewProps {
  session: ScanSession;
  onNavigateTab: (tab: 'map' | 'paths' | 'findings' | 'reports' | 'hosts' | 'services' | 'import') => void;
}

export function OverviewView({ session, onNavigateTab }: OverviewViewProps) {
  const { meta, stats } = session;
  const analysis = useMemo(() => analyzeAttackPaths(session), [session]);
  const annotations = useMemo(
    () => getAllAnnotations().filter((a) => a.scanId === session.meta.id),
    [session.meta.id]
  );

  const [findings, setFindings] = useState<SecurityFinding[]>([]);

  useEffect(() => {
    queueMicrotask(() => {
      setFindings(getFindingsForScan(session.meta.id));
    });
  }, [session.meta.id]);

  const assessmentSummary = useMemo(() => {
    const severityCounts = createEmptySeverityDistribution();
    let unresolvedCount = 0;
    let missingEvidenceCount = 0;

    for (const f of findings) {
      severityCounts[f.severity] += 1;
      if (f.status === 'Open' || f.status === 'In Progress') {
        unresolvedCount += 1;
      }
      const resolved = resolveEvidenceReferences(session, analysis, annotations, f.evidenceRefs);
      missingEvidenceCount += resolved.filter((r) => r.isMissing).length;
    }

    return {
      severityCounts,
      unresolvedCount,
      missingEvidenceCount,
    };
  }, [findings, session, analysis, annotations]);

  const handleExportBackup = () => {
    const backup = createAssessmentBackup(session);
    downloadJsonFile(`apv-backup-${session.meta.id}.json`, serializeBackupToJson(backup));
  };

  const isSynthetic = isSyntheticScanSession(session);

  return (
    <div className="space-y-8 max-w-7xl mx-auto">
      {/* 1. Header & Active Scan Summary */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#27272a] pb-6">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-[#34D399]" />
            <span className="text-xs font-mono uppercase tracking-wider text-[#34D399] font-semibold">
              Active Assessment
            </span>
            <span className="text-xs font-mono text-[#52525b]">·</span>
            <span className="text-xs font-mono text-[#a1a1aa]">{meta.fileName || 'scan.xml'}</span>
            {isSynthetic && (
              <span className="rounded border border-amber-500/30 bg-amber-950/20 px-1.5 py-0.5 text-[10px] font-mono text-amber-400">
                SYNTHETIC LAB SAMPLE
              </span>
            )}
          </div>

          <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-[#f4f4f5] font-sans">
            Scan Overview &amp; Attack Surface Metrics
          </h2>

          <p className="text-xs text-[#a1a1aa] font-sans">
            Quantitative telemetry and network infrastructure derived directly from verified Nmap XML scan output.
          </p>
        </div>

        <div className="flex items-center gap-2.5 font-mono text-xs shrink-0">
          <button
            onClick={() => onNavigateTab('map')}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#34D399] text-[#09090b] px-3.5 py-2 font-semibold hover:bg-emerald-400 transition-colors"
          >
            <Network className="h-3.5 w-3.5" />
            <span>Launch Network Map</span>
          </button>
        </div>
      </div>

      {/* 2. Primary Metrics Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Total Hosts */}
        <div className="rounded-xl border border-[#27272a] bg-[#121215] p-5 space-y-2">
          <div className="flex items-center justify-between text-xs font-mono text-[#71717a]">
            <span>DISCOVERED HOSTS</span>
            <Server className="h-4 w-4 text-[#34D399]" />
          </div>
          <div className="text-3xl font-bold font-mono text-[#f4f4f5]">
            {stats.upHosts} <span className="text-sm font-normal text-[#71717a]">/ {stats.totalHosts}</span>
          </div>
          <div className="text-[11px] font-mono text-[#34D399]">
            {stats.upHosts} online hosts responding
          </div>
        </div>

        {/* Open Ports */}
        <div className="rounded-xl border border-[#27272a] bg-[#121215] p-5 space-y-2">
          <div className="flex items-center justify-between text-xs font-mono text-[#71717a]">
            <span>OPEN PORTS</span>
            <Shield className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="text-3xl font-bold font-mono text-[#34D399]">
            {stats.openPortsCount}
          </div>
          <div className="text-[11px] font-mono text-[#71717a]">
            +{stats.filteredPortsCount} filtered endpoints
          </div>
        </div>

        {/* Discovered Services */}
        <div className="rounded-xl border border-[#27272a] bg-[#121215] p-5 space-y-2">
          <div className="flex items-center justify-between text-xs font-mono text-[#71717a]">
            <span>IDENTIFIED SERVICES</span>
            <Radio className="h-4 w-4 text-[#38bdf8]" />
          </div>
          <div className="text-3xl font-bold font-mono text-[#38bdf8]">
            {stats.servicesCount}
          </div>
          <div className="text-[11px] font-mono text-[#71717a]">
            {stats.uniqueServicesCount} unique service protocols
          </div>
        </div>

        {/* Operating Systems */}
        <div className="rounded-xl border border-[#27272a] bg-[#121215] p-5 space-y-2">
          <div className="flex items-center justify-between text-xs font-mono text-[#71717a]">
            <span>IDENTIFIED OS GUESSES</span>
            <Cpu className="h-4 w-4 text-amber-400" />
          </div>
          <div className="text-3xl font-bold font-mono text-amber-400">
            {stats.identifiedOsCount}
          </div>
          <div className="text-[11px] font-mono text-[#71717a]">
            Across {Object.keys(stats.osDistribution).length} OS families
          </div>
        </div>
      </div>

      {/* 2.5 Assessment Documentation & Coverage */}
      <div className="rounded-xl border border-[#27272a] bg-[#121215] p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#1f1f23] pb-3">
          <div>
            <h3 className="font-mono text-xs uppercase tracking-wider font-semibold text-[#f4f4f5]">
              Assessment Progress &amp; Evidence Integrity
            </h3>
            <p className="text-xs text-[#a1a1aa] font-sans mt-0.5">
              Live status across Phase 3 attack-surface analysis, Phase 3 annotations, and Phase 4 findings for this scan.
            </p>
          </div>
          <button
            onClick={handleExportBackup}
            className="inline-flex items-center gap-1.5 rounded border border-[#27272a] bg-[#09090b] px-3 py-1.5 font-mono text-xs text-[#f4f4f5] hover:border-[#34D399] hover:text-[#34D399] transition-colors shrink-0"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Export Backup JSON</span>
          </button>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono text-xs">
          <div className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-1">
            <span className="text-[10px] text-[#71717a] uppercase block">Attack Surfaces</span>
            <span className="text-xl font-bold text-[#34D399] block">{analysis.paths.length}</span>
            <button
              onClick={() => onNavigateTab('paths')}
              className="text-[11px] text-[#38bdf8] hover:underline"
            >
              Inspect Paths →
            </button>
          </div>

          <div className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-1">
            <span className="text-[10px] text-[#71717a] uppercase block">Documented Findings</span>
            <span className="text-xl font-bold text-[#f4f4f5] block">{findings.length}</span>
            <button
              onClick={() => onNavigateTab('findings')}
              className="text-[11px] text-[#38bdf8] hover:underline"
            >
              Manage Findings →
            </button>
          </div>

          <div className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-1">
            <span className="text-[10px] text-[#71717a] uppercase block">Unresolved Findings</span>
            <span className="text-xl font-bold text-amber-400 block">
              {assessmentSummary.unresolvedCount}
            </span>
            <span className="text-[10px] text-[#71717a] block">Open or In Progress</span>
          </div>

          <div className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-1">
            <span className="text-[10px] text-[#71717a] uppercase block">Missing Evidence Refs</span>
            <span
              className={`text-xl font-bold block ${
                assessmentSummary.missingEvidenceCount > 0 ? 'text-rose-400' : 'text-[#34D399]'
              }`}
            >
              {assessmentSummary.missingEvidenceCount}
            </span>
            <span className="text-[10px] text-[#71717a] block">
              {annotations.length} analyst note(s)
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1 font-mono text-[11px] text-[#a1a1aa]">
          <div className="flex flex-wrap items-center gap-3">
            <span>Severity Counts:</span>
            <span>Critical: {assessmentSummary.severityCounts.Critical}</span>
            <span>High: {assessmentSummary.severityCounts.High}</span>
            <span>Medium: {assessmentSummary.severityCounts.Medium}</span>
            <span>Low: {assessmentSummary.severityCounts.Low}</span>
            <span>Info: {assessmentSummary.severityCounts.Informational}</span>
          </div>
          <button
            onClick={() => onNavigateTab('reports')}
            className="text-[#34D399] hover:underline font-semibold"
          >
            Open Report Builder →
          </button>
        </div>
      </div>

      {/* 3. Scan Profile Metadata */}
      <div className="rounded-xl border border-[#27272a] bg-[#121215] p-6 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1f1f23] pb-3">
          <div className="flex items-center gap-2 font-mono text-xs text-[#f4f4f5] font-semibold">
            <Terminal className="h-4 w-4 text-[#34D399]" />
            <span>Scan Execution Profile</span>
          </div>
          <span className="text-[11px] font-mono text-[#71717a]">
            Engine: Nmap v{meta.nmapVersion}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 font-mono text-xs">
          <div className="space-y-1">
            <span className="text-[10px] text-[#71717a] uppercase block">Scan Command Arguments:</span>
            <code className="text-[11px] text-[#34D399] bg-[#09090b] border border-[#27272a] p-1.5 rounded block truncate" title={meta.args}>
              {meta.args || 'No arguments recorded'}
            </code>
          </div>

          <div className="space-y-1">
            <span className="text-[10px] text-[#71717a] uppercase block">Start Time:</span>
            <span className="text-[#f4f4f5] block">{meta.startTime || 'Not specified'}</span>
          </div>

          <div className="space-y-1">
            <span className="text-[10px] text-[#71717a] uppercase block">Finish Time:</span>
            <span className="text-[#f4f4f5] block">{meta.finishTime || 'Not specified'}</span>
          </div>

          <div className="space-y-1">
            <span className="text-[10px] text-[#71717a] uppercase block">Elapsed Duration:</span>
            <span className="text-[#f4f4f5] block">
              {meta.elapsedSeconds !== undefined ? `${meta.elapsedSeconds}s` : 'Unknown'}
            </span>
          </div>
        </div>

        {meta.summary && (
          <div className="text-xs font-mono text-[#71717a] pt-2 border-t border-[#1f1f23]">
            {meta.summary}
          </div>
        )}
      </div>

      {/* 4. Telemetry Breakdowns: OS Distribution & Top Ports */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* OS Family Distribution */}
        <div className="rounded-xl border border-[#27272a] bg-[#121215] p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-[#1f1f23] pb-3">
            <h3 className="font-mono text-xs uppercase tracking-wider font-semibold text-[#f4f4f5]">
              Operating System Distribution
            </h3>
            <span className="text-[11px] font-mono text-[#71717a]">
              {stats.identifiedOsCount} Host Fingerprints
            </span>
          </div>

          {Object.keys(stats.osDistribution).length === 0 ? (
            <div className="p-8 text-center text-xs font-mono text-[#71717a]">
              No operating system fingerprints detected in this scan file.
            </div>
          ) : (
            <div className="space-y-3 font-mono text-xs">
              {Object.entries(stats.osDistribution).map(([osName, count]) => {
                const percentage = Math.round((count / stats.totalHosts) * 100);
                return (
                  <div key={osName} className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="text-[#f4f4f5]">{osName}</span>
                      <span className="text-[#71717a]">
                        {count} {count === 1 ? 'host' : 'hosts'} ({percentage}%)
                      </span>
                    </div>
                    <div className="h-1.5 w-full bg-[#1f1f23] rounded-full overflow-hidden">
                      <div
                        className="h-full bg-[#34D399] rounded-full"
                        style={{ width: `${percentage}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Top Open Ports Distribution */}
        <div className="rounded-xl border border-[#27272a] bg-[#121215] p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-[#1f1f23] pb-3">
            <h3 className="font-mono text-xs uppercase tracking-wider font-semibold text-[#f4f4f5]">
              Top Open Ports
            </h3>
            <span className="text-[11px] font-mono text-[#71717a]">
              {stats.topPortsDistribution.length} Active Ports
            </span>
          </div>

          {stats.topPortsDistribution.length === 0 ? (
            <div className="p-8 text-center text-xs font-mono text-[#71717a]">
              No open ports identified in the imported targets.
            </div>
          ) : (
            <div className="space-y-2.5 font-mono text-xs">
              {stats.topPortsDistribution.map((portInfo) => (
                <div
                  key={portInfo.port}
                  className="flex items-center justify-between p-2 rounded bg-[#09090b] border border-[#1f1f23]"
                >
                  <div className="flex items-center gap-2.5">
                    <span className="font-bold text-[#34D399] w-14">
                      {portInfo.port}/tcp
                    </span>
                    <span className="text-[#38bdf8]">{portInfo.service}</span>
                  </div>

                  <span className="rounded bg-[#1f1f23] px-2 py-0.5 text-[10px] text-[#f4f4f5] font-semibold">
                    {portInfo.count} {portInfo.count === 1 ? 'host' : 'hosts'}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
