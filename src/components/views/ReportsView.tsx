'use client';

import React, { useState, useMemo, useEffect } from 'react';
import { ScanSession } from '@/types/network';
import { SecurityFinding } from '@/types/finding';
import { analyzeAttackPaths } from '@/lib/analysis/attack-path-analyzer';
import { getAllAnnotations } from '@/lib/storage/annotation-storage';
import { getFindingsForScan } from '@/lib/storage/finding-storage';
import {
  buildAssessmentReport,
  serializeReportToJson,
} from '@/lib/reports/report-generator';
import { downloadJsonFile } from '@/lib/utils/download-json';
import { FINDING_SEVERITIES } from '@/lib/findings/finding-validation';
import { Printer, Download } from 'lucide-react';

interface ReportsViewProps {
  session: ScanSession;
}

export function ReportsView({ session }: ReportsViewProps) {
  const analysis = useMemo(() => analyzeAttackPaths(session), [session]);
  const annotations = useMemo(
    () => getAllAnnotations().filter((a) => a.scanId === session.meta.id),
    [session.meta.id]
  );

  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [reportTitle, setReportTitle] = useState(
    'Network Attack Surface & Security Assessment Report'
  );
  const [assessmentName, setAssessmentName] = useState(
    session.meta.fileName || 'Authorized Network Scan Assessment'
  );
  const [clientName, setClientName] = useState('');
  const [analystName, setAnalystName] = useState('');
  const [assessmentDate, setAssessmentDate] = useState(
    () => new Date().toISOString().slice(0, 10)
  );
  const [scopeSummary, setScopeSummary] = useState(session.meta.args || '');

  useEffect(() => {
    queueMicrotask(() => {
      setFindings(getFindingsForScan(session.meta.id));
      setAssessmentName(session.meta.fileName || 'Authorized Network Scan Assessment');
      setScopeSummary(session.meta.args || '');
    });
  }, [session.meta.id, session.meta.fileName, session.meta.args]);

  const report = useMemo(() => {
    return buildAssessmentReport(session, analysis, findings, annotations, {
      reportTitle,
      assessmentName,
      clientName,
      analystName,
      assessmentDate,
      scopeSummary,
    });
  }, [
    session,
    analysis,
    findings,
    annotations,
    reportTitle,
    assessmentName,
    clientName,
    analystName,
    assessmentDate,
    scopeSummary,
  ]);

  const handlePrintPdf = () => {
    window.print();
  };

  const handleExportJson = () => {
    const safeName = (assessmentName || 'assessment-report')
      .toLowerCase()
      .replace(/[^a-z0-9-_]+/g, '-')
      .replace(/^-|-$/g, '');
    downloadJsonFile(`${safeName || 'assessment-report'}.json`, serializeReportToJson(report));
  };

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      {/* Controls & Metadata Editor (hidden when printing) */}
      <div className="no-print space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-[#27272a] pb-5">
          <div className="space-y-1">
            <h2 className="text-2xl font-bold tracking-tight text-[#f4f4f5] font-sans">
              Assessment Report Builder
            </h2>
            <p className="text-xs text-[#a1a1aa] font-sans">
              Generate a print-ready PDF report or structured JSON export directly from verified scan data and documented findings.
            </p>
          </div>

          <div className="flex items-center gap-2.5 font-mono text-xs shrink-0">
            <button
              onClick={handleExportJson}
              className="inline-flex items-center gap-1.5 rounded border border-[#27272a] bg-[#121215] px-3 py-2 text-[#f4f4f5] hover:border-[#38bdf8] hover:text-[#38bdf8] transition-colors"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Export JSON</span>
            </button>
            <button
              onClick={handlePrintPdf}
              className="inline-flex items-center gap-1.5 rounded bg-[#34D399] text-[#09090b] px-3.5 py-2 font-semibold hover:bg-emerald-400 transition-colors"
            >
              <Printer className="h-3.5 w-3.5" />
              <span>Print / Save PDF</span>
            </button>
          </div>
        </div>

        {/* Report Metadata Inputs */}
        <div className="rounded-lg border border-[#27272a] bg-[#121215] p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 font-mono text-xs">
          <div className="space-y-1">
            <label className="block text-[10px] text-[#71717a] uppercase">Report Title</label>
            <input
              type="text"
              value={reportTitle}
              onChange={(e) => setReportTitle(e.target.value)}
              className="w-full rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5]"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-[10px] text-[#71717a] uppercase">Assessment Name</label>
            <input
              type="text"
              value={assessmentName}
              onChange={(e) => setAssessmentName(e.target.value)}
              className="w-full rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5]"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-[10px] text-[#71717a] uppercase">
              Client / Organization (Optional)
            </label>
            <input
              type="text"
              value={clientName}
              onChange={(e) => setClientName(e.target.value)}
              placeholder="e.g. Internal Lab Team"
              className="w-full rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5]"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-[10px] text-[#71717a] uppercase">
              Analyst Name (Optional)
            </label>
            <input
              type="text"
              value={analystName}
              onChange={(e) => setAnalystName(e.target.value)}
              placeholder="e.g. Amar P."
              className="w-full rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5]"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-[10px] text-[#71717a] uppercase">Assessment Date</label>
            <input
              type="text"
              value={assessmentDate}
              onChange={(e) => setAssessmentDate(e.target.value)}
              className="w-full rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5]"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-[10px] text-[#71717a] uppercase">Scope Summary</label>
            <input
              type="text"
              value={scopeSummary}
              onChange={(e) => setScopeSummary(e.target.value)}
              className="w-full rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5]"
            />
          </div>
        </div>
      </div>

      {/* Printable Report Document */}
      <article className="print-report rounded-lg border border-[#27272a] bg-[#121215] p-6 sm:p-8 space-y-8">
        {/* Cover & Assessment Information */}
        <header className="border-b border-[#27272a] pb-6 space-y-4 print-break-inside-avoid">
          {report.isSyntheticSample && (
            <div className="inline-block rounded border border-amber-500/40 bg-amber-950/20 px-2.5 py-1 font-mono text-[11px] font-semibold text-amber-400">
              SYNTHETIC LAB DATA — FOR DEMONSTRATION / TESTING ONLY
            </div>
          )}

          <div className="space-y-1">
            <div className="font-mono text-[11px] uppercase tracking-wider text-[#34D399]">
              Attack Path Visualizer · Assessment Report
            </div>
            <h1 className="text-2xl sm:text-3xl font-bold text-[#f4f4f5] font-sans">
              {report.metadata.reportTitle}
            </h1>
            <div className="text-sm text-[#a1a1aa] font-sans">
              {report.metadata.assessmentName}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 font-mono text-xs">
            {report.metadata.clientName && (
              <div>
                <span className="text-[#71717a]">Organization / Client: </span>
                <span className="text-[#f4f4f5]">{report.metadata.clientName}</span>
              </div>
            )}
            {report.metadata.analystName && (
              <div>
                <span className="text-[#71717a]">Analyst: </span>
                <span className="text-[#f4f4f5]">{report.metadata.analystName}</span>
              </div>
            )}
            <div>
              <span className="text-[#71717a]">Assessment Date: </span>
              <span className="text-[#f4f4f5]">{report.metadata.assessmentDate}</span>
            </div>
            <div>
              <span className="text-[#71717a]">Report Generated: </span>
              <span className="text-[#f4f4f5]">
                {new Date(report.generatedAt).toLocaleString()}
              </span>
            </div>
            <div className="sm:col-span-2">
              <span className="text-[#71717a]">Scope: </span>
              <span className="text-[#f4f4f5]">{report.technicalAssessment.scope}</span>
            </div>
          </div>
        </header>

        {/* Executive Summary */}
        <section className="space-y-4 print-break-inside-avoid">
          <h2 className="text-lg font-bold text-[#f4f4f5] border-b border-[#27272a] pb-2 font-sans">
            1. Executive Summary
          </h2>
          <p className="text-xs text-[#a1a1aa] font-sans leading-relaxed">
            {report.executiveSummary.overview}
          </p>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono">
            <div className="rounded border border-[#27272a] bg-[#09090b] p-3">
              <div className="text-[10px] text-[#71717a]">IMPORTED HOSTS</div>
              <div className="text-xl font-bold text-[#f4f4f5]">
                {report.executiveSummary.upHosts} / {report.executiveSummary.totalHosts}
              </div>
            </div>
            <div className="rounded border border-[#27272a] bg-[#09090b] p-3">
              <div className="text-[10px] text-[#71717a]">OPEN SERVICES</div>
              <div className="text-xl font-bold text-[#38bdf8]">
                {report.executiveSummary.openServicesCount}
              </div>
            </div>
            <div className="rounded border border-[#27272a] bg-[#09090b] p-3">
              <div className="text-[10px] text-[#71717a]">ATTACK SURFACES</div>
              <div className="text-xl font-bold text-[#34D399]">
                {report.technicalAssessment.attackPaths.length}
              </div>
            </div>
            <div className="rounded border border-[#27272a] bg-[#09090b] p-3">
              <div className="text-[10px] text-[#71717a]">DOCUMENTED FINDINGS</div>
              <div className="text-xl font-bold text-amber-400">
                {report.executiveSummary.findingsCount}
              </div>
            </div>
          </div>

          {/* Severity Distribution */}
          <div className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-2">
            <div className="font-mono text-[10px] uppercase text-[#71717a]">
              Finding Severity Distribution
            </div>
            <div className="grid grid-cols-5 gap-2 font-mono text-xs text-center">
              {FINDING_SEVERITIES.map((sev) => (
                <div key={sev} className="rounded border border-[#27272a] p-2">
                  <div className="text-[10px] text-[#71717a]">{sev}</div>
                  <div className="text-sm font-bold text-[#f4f4f5]">
                    {report.executiveSummary.severityDistribution[sev]}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="font-mono text-[10px] uppercase text-[#71717a]">Key Observations</div>
            <ul className="space-y-1 text-xs text-[#a1a1aa] font-sans list-disc pl-5">
              {report.executiveSummary.keyObservations.map((obs, idx) => (
                <li key={idx}>{obs}</li>
              ))}
            </ul>
          </div>
        </section>

        {/* Technical Assessment */}
        <section className="space-y-5 print-page-break">
          <h2 className="text-lg font-bold text-[#f4f4f5] border-b border-[#27272a] pb-2 font-sans">
            2. Technical Assessment
          </h2>

          <div className="text-xs text-[#a1a1aa] font-sans space-y-1">
            <div>
              <strong className="text-[#f4f4f5]">Methodology:</strong>{' '}
              {report.technicalAssessment.methodology}
            </div>
            <div>
              <strong className="text-[#f4f4f5]">Scan Source:</strong>{' '}
              <span className="font-mono">
                {report.scanMeta.fileName} (Nmap {report.scanMeta.nmapVersion})
              </span>
            </div>
          </div>

          {/* Host Inventory Table */}
          <div className="space-y-2 print-break-inside-avoid">
            <h3 className="font-mono text-xs uppercase tracking-wider text-[#71717a] font-semibold">
              Discovered Hosts ({report.technicalAssessment.hosts.length})
            </h3>
            {report.technicalAssessment.hosts.length === 0 ? (
              <div className="text-xs font-mono text-[#71717a]">
                No hosts present in imported scan.
              </div>
            ) : (
              <div className="overflow-x-auto rounded border border-[#27272a]">
                <table className="w-full text-left font-mono text-[11px]">
                  <thead className="border-b border-[#27272a] bg-[#09090b] text-[#71717a]">
                    <tr>
                      <th className="p-2">IP Address</th>
                      <th className="p-2">Hostname</th>
                      <th className="p-2">Status</th>
                      <th className="p-2">OS Guess</th>
                      <th className="p-2">Open Ports</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1f1f23]">
                    {report.technicalAssessment.hosts.map((h) => (
                      <tr key={h.ip}>
                        <td className="p-2 text-[#f4f4f5] font-semibold">{h.ip}</td>
                        <td className="p-2 text-[#a1a1aa]">{h.primaryHostname || '—'}</td>
                        <td className="p-2 text-[#34D399] uppercase">{h.status}</td>
                        <td className="p-2 text-[#a1a1aa]">
                          {h.osGuess ? `${h.osGuess.name} (${h.osGuess.accuracy}%)` : '—'}
                        </td>
                        <td className="p-2 text-[#f4f4f5]">{h.openPortsCount}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Phase 3 Attack-Surface Candidates */}
          {report.technicalAssessment.attackPaths.length > 0 && (
            <div className="space-y-2">
              <h3 className="font-mono text-xs uppercase tracking-wider text-[#71717a] font-semibold">
                Attack-Surface Candidates ({report.technicalAssessment.attackPaths.length})
              </h3>
              <div className="space-y-2">
                {report.technicalAssessment.attackPaths.map((p) => (
                  <div
                    key={p.id}
                    className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-1 print-break-inside-avoid"
                  >
                    <div className="flex items-center justify-between gap-2 font-mono text-xs">
                      <span className="font-semibold text-[#f4f4f5]">{p.title}</span>
                      <span className="text-[#34D399]">Confidence: {p.confidence}</span>
                    </div>
                    <p className="text-xs text-[#a1a1aa] font-sans">{p.relevance}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Documented Findings */}
          <div className="space-y-3">
            <h3 className="font-mono text-xs uppercase tracking-wider text-[#71717a] font-semibold">
              Documented Findings ({report.technicalAssessment.findings.length})
            </h3>

            {report.technicalAssessment.findings.length === 0 ? (
              <div className="rounded border border-[#27272a] bg-[#09090b] p-4 text-xs font-mono text-[#71717a]">
                No analyst security findings have been documented for this assessment.
              </div>
            ) : (
              report.technicalAssessment.findings.map((f, idx) => (
                <div
                  key={f.id}
                  className="rounded border border-[#27272a] bg-[#09090b] p-4 space-y-3 print-break-inside-avoid"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1f1f23] pb-2">
                    <div className="font-sans text-sm font-bold text-[#f4f4f5]">
                      {idx + 1}. {f.title}
                    </div>
                    <div className="font-mono text-[11px] flex items-center gap-2">
                      <span className="text-amber-400 font-semibold">{f.severity}</span>
                      <span className="text-[#71717a]">·</span>
                      <span className="text-[#a1a1aa]">{f.status}</span>
                    </div>
                  </div>

                  <p className="text-xs text-[#a1a1aa] font-sans whitespace-pre-wrap">
                    {f.description}
                  </p>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-sans">
                    <div>
                      <div className="font-mono text-[10px] uppercase text-[#71717a]">
                        Technical Impact
                      </div>
                      <p className="text-[#f4f4f5] whitespace-pre-wrap">{f.technicalImpact}</p>
                    </div>
                    <div>
                      <div className="font-mono text-[10px] uppercase text-[#71717a]">
                        Severity Justification
                      </div>
                      <p className="text-[#f4f4f5] whitespace-pre-wrap">
                        {f.severityJustification}
                      </p>
                    </div>
                  </div>

                  {f.evidenceRefs.length > 0 && (
                    <div className="space-y-1">
                      <div className="font-mono text-[10px] uppercase text-[#71717a]">
                        Supporting Evidence
                      </div>
                      <ul className="space-y-0.5 font-mono text-[11px] text-[#a1a1aa]">
                        {f.evidenceRefs.map((ev) => (
                          <li key={ev.id}>
                            [{ev.sourceLabel}] {ev.summary}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div className="space-y-1 pt-1 border-t border-[#1f1f23]">
                    <div className="font-mono text-[10px] uppercase text-[#34D399]">
                      Remediation Recommendation
                    </div>
                    <p className="text-xs text-[#f4f4f5] font-sans whitespace-pre-wrap">
                      {f.remediation.recommendedAction}
                    </p>
                    {f.remediation.verificationSteps && (
                      <p className="text-xs text-[#a1a1aa] font-sans whitespace-pre-wrap pt-1">
                        <strong className="font-mono text-[10px]">Verification: </strong>
                        {f.remediation.verificationSteps}
                      </p>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>

        {/* Conclusion */}
        <section className="space-y-3 border-t border-[#27272a] pt-6 print-break-inside-avoid">
          <h2 className="text-lg font-bold text-[#f4f4f5] font-sans">3. Conclusion</h2>
          <p className="text-xs text-[#f4f4f5] font-sans">{report.conclusion.summary}</p>

          <div className="space-y-1">
            <div className="font-mono text-[10px] uppercase text-[#71717a]">
              Recommended Next Steps
            </div>
            <ul className="space-y-1 text-xs text-[#a1a1aa] font-sans list-disc pl-5">
              {report.conclusion.recommendedNextSteps.map((step, idx) => (
                <li key={idx}>{step}</li>
              ))}
            </ul>
          </div>

          <div className="space-y-1">
            <div className="font-mono text-[10px] uppercase text-amber-400">
              Limitations &amp; Assumptions
            </div>
            <ul className="space-y-1 text-xs text-[#a1a1aa] font-sans list-disc pl-5">
              {report.conclusion.limitationsAndAssumptions.map((lim, idx) => (
                <li key={idx}>{lim}</li>
              ))}
            </ul>
          </div>
        </section>
      </article>
    </div>
  );
}
