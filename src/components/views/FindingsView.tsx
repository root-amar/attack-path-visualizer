'use client';

import React, { useState, useMemo, useEffect } from 'react';
import { ScanSession } from '@/types/network';
import { ConfidenceLevel } from '@/types/attack-path';
import {
  SecurityFinding,
  FindingInput,
  FindingSeverity,
  FindingStatus,
  FindingBasis,
} from '@/types/finding';
import { analyzeAttackPaths } from '@/lib/analysis/attack-path-analyzer';
import { getAllAnnotations } from '@/lib/storage/annotation-storage';
import {
  getFindingsForScan,
  createFinding,
  updateFinding,
  deleteFinding,
} from '@/lib/storage/finding-storage';
import {
  FINDING_SEVERITIES,
  FINDING_STATUSES,
  FINDING_BASES,
  CONFIDENCE_LEVELS,
} from '@/lib/findings/finding-validation';
import {
  buildEvidenceRefsFromSelection,
  resolveEvidenceReferences,
} from '@/lib/findings/evidence-resolver';
import { isSyntheticScanSession } from '@/lib/reports/report-generator';
import { Plus, Search, Pencil, Trash2, Network, X } from 'lucide-react';

interface FindingsViewProps {
  session: ScanSession;
  onNavigateToMapWithHost?: (ip: string) => void;
}

function getSeverityBadgeClass(severity: FindingSeverity): string {
  switch (severity) {
    case 'Critical':
      return 'border-rose-500/40 bg-rose-950/30 text-rose-400';
    case 'High':
      return 'border-rose-500/30 bg-rose-950/20 text-rose-300';
    case 'Medium':
      return 'border-amber-500/30 bg-amber-950/20 text-amber-400';
    case 'Low':
      return 'border-sky-500/30 bg-sky-950/20 text-sky-400';
    case 'Informational':
      return 'border-[#3f3f46] bg-[#18181b] text-[#a1a1aa]';
  }
}

function getStatusBadgeClass(status: FindingStatus): string {
  switch (status) {
    case 'Open':
      return 'border-amber-500/30 bg-amber-950/20 text-amber-400';
    case 'In Progress':
      return 'border-sky-500/30 bg-sky-950/20 text-sky-400';
    case 'Resolved':
      return 'border-emerald-500/30 bg-emerald-950/20 text-emerald-400';
    case 'Accepted Risk':
    case 'Not Applicable':
      return 'border-[#3f3f46] bg-[#18181b] text-[#71717a]';
  }
}

function getBasisLabel(basis: FindingBasis): string {
  switch (basis) {
    case 'scan-evidence':
      return 'Scan Evidence';
    case 'analyst-observation':
      return 'Analyst Observation';
    case 'combined':
      return 'Scan + Analyst';
  }
}

interface EditorFormState {
  title: string;
  description: string;
  severity: FindingSeverity;
  severityJustification: string;
  confidence: ConfidenceLevel;
  status: FindingStatus;
  basis: FindingBasis;
  selectedHostIps: string[];
  selectedServiceIds: string[];
  selectedAttackPathIds: string[];
  selectedAnnotationIds: string[];
  technicalImpact: string;
  businessImpact: string;
  analystObservations: string;
  recommendedAction: string;
  configurationChanges: string;
  hardeningGuidance: string;
  verificationSteps: string;
}

function createEmptyForm(): EditorFormState {
  return {
    title: '',
    description: '',
    severity: 'Informational',
    severityJustification: '',
    confidence: 'Medium',
    status: 'Open',
    basis: 'combined',
    selectedHostIps: [],
    selectedServiceIds: [],
    selectedAttackPathIds: [],
    selectedAnnotationIds: [],
    technicalImpact: '',
    businessImpact: '',
    analystObservations: '',
    recommendedAction: '',
    configurationChanges: '',
    hardeningGuidance: '',
    verificationSteps: '',
  };
}

export function FindingsView({ session, onNavigateToMapWithHost }: FindingsViewProps) {
  const analysis = useMemo(() => analyzeAttackPaths(session), [session]);
  const scanAnnotations = useMemo(
    () => getAllAnnotations().filter((a) => a.scanId === session.meta.id),
    [session.meta.id]
  );
  const allServices = useMemo(() => session.hosts.flatMap((h) => h.services), [session.hosts]);
  const isSynthetic = isSyntheticScanSession(session);

  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | FindingSeverity>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | FindingStatus>('all');

  const [editorMode, setEditorMode] = useState<'closed' | 'create' | 'edit'>('closed');
  const [form, setForm] = useState<EditorFormState>(createEmptyForm);
  const [formErrors, setFormErrors] = useState<string[]>([]);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  useEffect(() => {
    queueMicrotask(() => {
      const loaded = getFindingsForScan(session.meta.id);
      setFindings(loaded);
      setSelectedId(loaded[0]?.id ?? null);
      setEditorMode('closed');
      setFormErrors([]);
      setConfirmDeleteId(null);
    });
  }, [session.meta.id]);

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return findings.filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (q) {
        const matchId = f.id.toLowerCase().includes(q);
        const matchTitle = f.title.toLowerCase().includes(q);
        const matchHost = f.affectedHostIps.some((ip) => ip.toLowerCase().includes(q));
        const matchSvc = f.affectedServiceIds.some((id) => id.toLowerCase().includes(q));
        if (!matchId && !matchTitle && !matchHost && !matchSvc) return false;
      }
      return true;
    });
  }, [findings, severityFilter, statusFilter, searchQuery]);

  const activeFinding = useMemo(() => {
    if (filteredFindings.length === 0) return null;
    return filteredFindings.find((f) => f.id === selectedId) ?? filteredFindings[0];
  }, [filteredFindings, selectedId]);

  const resolvedEvidence = useMemo(() => {
    if (!activeFinding) return [];
    return resolveEvidenceReferences(
      session,
      analysis,
      scanAnnotations,
      activeFinding.evidenceRefs
    );
  }, [activeFinding, session, analysis, scanAnnotations]);

  const handleOpenCreate = () => {
    setForm(createEmptyForm());
    setFormErrors([]);
    setEditorMode('create');
    setConfirmDeleteId(null);
  };

  const handleOpenEdit = (finding: SecurityFinding) => {
    setForm({
      title: finding.title,
      description: finding.description,
      severity: finding.severity,
      severityJustification: finding.severityJustification,
      confidence: finding.confidence,
      status: finding.status,
      basis: finding.basis,
      selectedHostIps: finding.affectedHostIps,
      selectedServiceIds: finding.affectedServiceIds,
      selectedAttackPathIds: finding.relatedAttackPathIds,
      selectedAnnotationIds: finding.evidenceRefs
        .filter((r) => r.type === 'analyst-annotation' && r.annotationId)
        .map((r) => r.annotationId!),
      technicalImpact: finding.technicalImpact,
      businessImpact: finding.businessImpact || '',
      analystObservations: finding.analystObservations || '',
      recommendedAction: finding.remediation.recommendedAction,
      configurationChanges: finding.remediation.configurationChanges || '',
      hardeningGuidance: finding.remediation.hardeningGuidance || '',
      verificationSteps: finding.remediation.verificationSteps || '',
    });
    setFormErrors([]);
    setEditorMode('edit');
    setConfirmDeleteId(null);
  };

  const toggleItem = (list: string[], value: string): string[] =>
    list.includes(value) ? list.filter((item) => item !== value) : [...list, value];

  const handleSaveForm = (e: React.FormEvent) => {
    e.preventDefault();
    setFormErrors([]);

    const evidenceRefs = buildEvidenceRefsFromSelection(
      session,
      analysis,
      scanAnnotations,
      {
        hostIps: form.selectedHostIps,
        serviceIds: form.selectedServiceIds,
        attackPathIds: form.selectedAttackPathIds,
        annotationIds: form.selectedAnnotationIds,
      }
    );

    const payload: FindingInput = {
      title: form.title,
      description: form.description,
      severity: form.severity,
      severityJustification: form.severityJustification,
      confidence: form.confidence,
      status: form.status,
      basis: form.basis,
      affectedHostIps: form.selectedHostIps,
      affectedServiceIds: form.selectedServiceIds,
      relatedAttackPathIds: form.selectedAttackPathIds,
      evidenceRefs,
      technicalImpact: form.technicalImpact,
      businessImpact: form.businessImpact || undefined,
      analystObservations: form.analystObservations || undefined,
      remediation: {
        recommendedAction: form.recommendedAction,
        configurationChanges: form.configurationChanges || undefined,
        hardeningGuidance: form.hardeningGuidance || undefined,
        verificationSteps: form.verificationSteps || undefined,
      },
    };

    if (editorMode === 'create') {
      const res = createFinding(session.meta.id, payload);
      if (!res.success || !res.finding) {
        setFormErrors(res.errors || ['Failed to create finding.']);
        return;
      }
      const updated = getFindingsForScan(session.meta.id);
      setFindings(updated);
      setSelectedId(res.finding.id);
      setEditorMode('closed');
    } else if (editorMode === 'edit' && activeFinding) {
      const res = updateFinding(activeFinding.id, session.meta.id, payload);
      if (!res.success || !res.finding) {
        setFormErrors(res.errors || ['Failed to update finding.']);
        return;
      }
      const updated = getFindingsForScan(session.meta.id);
      setFindings(updated);
      setSelectedId(res.finding.id);
      setEditorMode('closed');
    }
  };

  const handleConfirmDelete = (findingId: string) => {
    deleteFinding(findingId, session.meta.id);
    const updated = getFindingsForScan(session.meta.id);
    setFindings(updated);
    setSelectedId(updated[0]?.id ?? null);
    setConfirmDeleteId(null);
    setEditorMode('closed');
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-[#27272a] pb-5">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <h2 className="text-2xl font-bold tracking-tight text-[#f4f4f5] font-sans">
              Security Findings &amp; Remediation
            </h2>
            {isSynthetic && (
              <span className="rounded border border-amber-500/30 bg-amber-950/20 px-1.5 py-0.5 text-[10px] font-mono text-amber-400">
                SYNTHETIC LAB SAMPLE
              </span>
            )}
          </div>
          <p className="text-xs text-[#a1a1aa] font-sans max-w-3xl">
            Document analyst-verified security findings linked to authentic scan observations, Phase 3 attack-surface candidates, and corrective actions. Isolated to {session.meta.fileName || session.meta.id}.
          </p>
        </div>

        <button
          onClick={handleOpenCreate}
          className="inline-flex items-center gap-1.5 rounded bg-[#34D399] text-[#09090b] px-3.5 py-2 font-mono text-xs font-semibold hover:bg-emerald-400 transition-colors shrink-0"
        >
          <Plus className="h-3.5 w-3.5" />
          <span>New Finding</span>
        </button>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-col sm:flex-row gap-3 rounded-lg border border-[#27272a] bg-[#121215] p-3 font-mono text-xs">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-[#71717a]" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search findings by ID, title, host IP, or service..."
            className="w-full rounded bg-[#09090b] border border-[#27272a] pl-9 pr-8 py-1.5 text-xs text-[#f4f4f5] placeholder-[#52525b] focus:border-[#34D399] focus:outline-none"
          />
          {searchQuery && (
            <button
              onClick={() => setSearchQuery('')}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#71717a] hover:text-[#f4f4f5]"
              aria-label="Clear search"
            >
              <X className="h-3 w-3" />
            </button>
          )}
        </div>

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value as 'all' | FindingSeverity)}
          aria-label="Filter by severity"
          className="rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none"
        >
          <option value="all">All Severities</option>
          {FINDING_SEVERITIES.map((sev) => (
            <option key={sev} value={sev}>
              {sev}
            </option>
          ))}
        </select>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as 'all' | FindingStatus)}
          aria-label="Filter by status"
          className="rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none"
        >
          <option value="all">All Statuses</option>
          {FINDING_STATUSES.map((st) => (
            <option key={st} value={st}>
              {st}
            </option>
          ))}
        </select>
      </div>

      {/* Master-Detail Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left Column: Findings List */}
        <div className="lg:col-span-5 space-y-2.5">
          {filteredFindings.length === 0 ? (
            <div className="rounded-lg border border-[#27272a] bg-[#121215] p-6 text-center space-y-3">
              <div className="text-xs font-mono text-[#a1a1aa]">
                {findings.length === 0
                  ? 'No security findings documented for this assessment yet.'
                  : 'No findings match the current filters.'}
              </div>
              {findings.length === 0 && (
                <button
                  onClick={handleOpenCreate}
                  className="rounded border border-[#27272a] bg-[#09090b] px-3 py-1.5 font-mono text-xs text-[#34D399] hover:border-[#34D399]/50"
                >
                  Document First Finding
                </button>
              )}
            </div>
          ) : (
            filteredFindings.map((f) => {
              const isSelected = editorMode === 'closed' && activeFinding?.id === f.id;
              return (
                <button
                  key={f.id}
                  onClick={() => {
                    setSelectedId(f.id);
                    setEditorMode('closed');
                    setConfirmDeleteId(null);
                  }}
                  className={`w-full text-left rounded-lg border p-3.5 transition-colors space-y-2 ${
                    isSelected
                      ? 'border-[#34D399] bg-[#161a1d]'
                      : 'border-[#27272a] bg-[#121215] hover:border-[#3f3f46]'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="text-xs font-semibold text-[#f4f4f5] font-sans leading-snug">
                      {f.title}
                    </span>
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-mono border shrink-0 ${getSeverityBadgeClass(
                        f.severity
                      )}`}
                    >
                      {f.severity}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono">
                    <div className="flex items-center gap-1.5">
                      <span className="text-[#71717a]">{f.id}</span>
                      <span
                        className={`rounded px-1.5 py-0.5 border ${getStatusBadgeClass(f.status)}`}
                      >
                        {f.status}
                      </span>
                    </div>
                    <span className="text-[#a1a1aa]">
                      {f.affectedHostIps.length} host(s) · {f.evidenceRefs.length} ref(s)
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Right Column: Editor or Detailed Inspection */}
        <div className="lg:col-span-7">
          {editorMode !== 'closed' ? (
            <form
              onSubmit={handleSaveForm}
              className="rounded-lg border border-[#27272a] bg-[#121215] p-5 space-y-4 text-xs"
            >
              <div className="flex items-center justify-between border-b border-[#27272a] pb-3">
                <h3 className="font-mono text-sm font-bold text-[#f4f4f5]">
                  {editorMode === 'create' ? 'Document New Security Finding' : 'Edit Security Finding'}
                </h3>
                <button
                  type="button"
                  onClick={() => setEditorMode('closed')}
                  className="text-[#71717a] hover:text-[#f4f4f5]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {formErrors.length > 0 && (
                <div className="rounded border border-rose-500/30 bg-rose-950/20 p-3 space-y-1 font-mono text-[11px] text-rose-400">
                  {formErrors.map((err, idx) => (
                    <div key={idx}>• {err}</div>
                  ))}
                </div>
              )}

              {/* Title & Description */}
              <div className="space-y-1.5">
                <label className="block font-mono text-[11px] text-[#a1a1aa]">
                  Title *
                </label>
                <input
                  type="text"
                  value={form.title}
                  onChange={(e) => setForm({ ...form, title: e.target.value })}
                  placeholder="e.g. Password Authentication Enabled on Exposed SSH Listener"
                  className="w-full rounded bg-[#09090b] border border-[#27272a] px-3 py-1.5 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block font-mono text-[11px] text-[#a1a1aa]">
                  Description *
                </label>
                <textarea
                  rows={3}
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                  placeholder="Describe what was observed and verified..."
                  className="w-full rounded bg-[#09090b] border border-[#27272a] p-2.5 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none"
                />
              </div>

              {/* Severity, Status, Confidence, Basis */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 font-mono">
                <div className="space-y-1">
                  <label className="block text-[11px] text-[#a1a1aa]">Severity *</label>
                  <select
                    value={form.severity}
                    onChange={(e) =>
                      setForm({ ...form, severity: e.target.value as FindingSeverity })
                    }
                    className="w-full rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5]"
                  >
                    {FINDING_SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="block text-[11px] text-[#a1a1aa]">Status *</label>
                  <select
                    value={form.status}
                    onChange={(e) =>
                      setForm({ ...form, status: e.target.value as FindingStatus })
                    }
                    className="w-full rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5]"
                  >
                    {FINDING_STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="block text-[11px] text-[#a1a1aa]">
                    Evidence Confidence *
                  </label>
                  <select
                    value={form.confidence}
                    onChange={(e) =>
                      setForm({ ...form, confidence: e.target.value as ConfidenceLevel })
                    }
                    className="w-full rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5]"
                  >
                    {CONFIDENCE_LEVELS.map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="block text-[11px] text-[#a1a1aa]">
                    Evidence Basis *
                  </label>
                  <select
                    value={form.basis}
                    onChange={(e) =>
                      setForm({ ...form, basis: e.target.value as FindingBasis })
                    }
                    className="w-full rounded bg-[#09090b] border border-[#27272a] px-2.5 py-1.5 text-xs text-[#f4f4f5]"
                  >
                    {FINDING_BASES.map((b) => (
                      <option key={b} value={b}>
                        {getBasisLabel(b)}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="space-y-1.5">
                <label className="block font-mono text-[11px] text-[#a1a1aa]">
                  Severity Justification * (evidence &amp; assumptions supporting assigned severity)
                </label>
                <textarea
                  rows={2}
                  value={form.severityJustification}
                  onChange={(e) =>
                    setForm({ ...form, severityJustification: e.target.value })
                  }
                  placeholder="Explain why this severity was assigned based on verified scope and conditions..."
                  className="w-full rounded bg-[#09090b] border border-[#27272a] p-2 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none"
                />
              </div>

              {/* Affected Assets & Traceable References */}
              <div className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-3">
                <div className="font-mono text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
                  Traceable Evidence Associations (Active Scan)
                </div>

                {session.hosts.length > 0 && (
                  <div className="space-y-1">
                    <span className="font-mono text-[11px] text-[#a1a1aa]">Affected Hosts:</span>
                    <div className="flex flex-wrap gap-1.5">
                      {session.hosts.map((h) => {
                        const checked = form.selectedHostIps.includes(h.ip);
                        return (
                          <button
                            key={h.ip}
                            type="button"
                            onClick={() =>
                              setForm({
                                ...form,
                                selectedHostIps: toggleItem(form.selectedHostIps, h.ip),
                              })
                            }
                            className={`rounded border px-2 py-0.5 font-mono text-[11px] ${
                              checked
                                ? 'border-[#34D399] bg-[#34D399]/10 text-[#34D399]'
                                : 'border-[#27272a] bg-[#121215] text-[#a1a1aa]'
                            }`}
                          >
                            {h.ip}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {allServices.length > 0 && (
                  <div className="space-y-1">
                    <span className="font-mono text-[11px] text-[#a1a1aa]">
                      Associated Services:
                    </span>
                    <div className="flex flex-wrap gap-1.5 max-h-24 overflow-y-auto">
                      {allServices.map((s) => {
                        const checked = form.selectedServiceIds.includes(s.id);
                        return (
                          <button
                            key={s.id}
                            type="button"
                            onClick={() =>
                              setForm({
                                ...form,
                                selectedServiceIds: toggleItem(form.selectedServiceIds, s.id),
                              })
                            }
                            className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                              checked
                                ? 'border-[#38bdf8] bg-[#38bdf8]/10 text-[#38bdf8]'
                                : 'border-[#27272a] bg-[#121215] text-[#a1a1aa]'
                            }`}
                          >
                            {s.hostIp}:{s.port}/{s.serviceName}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {analysis.paths.length > 0 && (
                  <div className="space-y-1">
                    <span className="font-mono text-[11px] text-[#a1a1aa]">
                      Phase 3 Attack-Surface Candidates:
                    </span>
                    <div className="flex flex-wrap gap-1.5">
                      {analysis.paths.map((p) => {
                        const checked = form.selectedAttackPathIds.includes(p.id);
                        return (
                          <button
                            key={p.id}
                            type="button"
                            onClick={() =>
                              setForm({
                                ...form,
                                selectedAttackPathIds: toggleItem(
                                  form.selectedAttackPathIds,
                                  p.id
                                ),
                              })
                            }
                            className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                              checked
                                ? 'border-[#34D399] bg-[#34D399]/10 text-[#34D399]'
                                : 'border-[#27272a] bg-[#121215] text-[#a1a1aa]'
                            }`}
                          >
                            {p.title}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {scanAnnotations.length > 0 && (
                  <div className="space-y-1">
                    <span className="font-mono text-[11px] text-[#a1a1aa]">
                      Analyst Notes to Reference:
                    </span>
                    <div className="flex flex-wrap gap-1.5">
                      {scanAnnotations.map((note) => {
                        const checked = form.selectedAnnotationIds.includes(note.id);
                        return (
                          <button
                            key={note.id}
                            type="button"
                            onClick={() =>
                              setForm({
                                ...form,
                                selectedAnnotationIds: toggleItem(
                                  form.selectedAnnotationIds,
                                  note.id
                                ),
                              })
                            }
                            className={`rounded border px-2 py-0.5 font-mono text-[10px] max-w-xs truncate ${
                              checked
                                ? 'border-amber-400 bg-amber-950/20 text-amber-400'
                                : 'border-[#27272a] bg-[#121215] text-[#a1a1aa]'
                            }`}
                          >
                            [{note.targetType}] {note.content}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>

              {/* Impact & Analyst Observations */}
              <div className="space-y-1.5">
                <label className="block font-mono text-[11px] text-[#a1a1aa]">
                  Technical Impact *
                </label>
                <textarea
                  rows={2}
                  value={form.technicalImpact}
                  onChange={(e) => setForm({ ...form, technicalImpact: e.target.value })}
                  placeholder="Explain the technical consequence if the condition is confirmed..."
                  className="w-full rounded bg-[#09090b] border border-[#27272a] p-2 text-xs text-[#f4f4f5] focus:border-[#34D399] focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="block font-mono text-[11px] text-[#a1a1aa]">
                    Business Impact (Optional)
                  </label>
                  <textarea
                    rows={2}
                    value={form.businessImpact}
                    onChange={(e) => setForm({ ...form, businessImpact: e.target.value })}
                    placeholder="Supplied by analyst if known..."
                    className="w-full rounded bg-[#09090b] border border-[#27272a] p-2 text-xs text-[#f4f4f5]"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-mono text-[11px] text-[#a1a1aa]">
                    Analyst Observations (Optional)
                  </label>
                  <textarea
                    rows={2}
                    value={form.analystObservations}
                    onChange={(e) =>
                      setForm({ ...form, analystObservations: e.target.value })
                    }
                    placeholder="Manual verification notes..."
                    className="w-full rounded bg-[#09090b] border border-[#27272a] p-2 text-xs text-[#f4f4f5]"
                  />
                </div>
              </div>

              {/* Remediation */}
              <div className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-2.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-[#34D399] font-semibold">
                  Remediation &amp; Verification
                </div>
                <div className="space-y-1">
                  <label className="block font-mono text-[11px] text-[#a1a1aa]">
                    Recommended Corrective Action *
                  </label>
                  <textarea
                    rows={2}
                    value={form.recommendedAction}
                    onChange={(e) =>
                      setForm({ ...form, recommendedAction: e.target.value })
                    }
                    placeholder="Specific corrective action aligned with verified observations..."
                    className="w-full rounded bg-[#121215] border border-[#27272a] p-2 text-xs text-[#f4f4f5]"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div className="space-y-1">
                    <label className="block font-mono text-[11px] text-[#a1a1aa]">
                      Configuration Changes (Optional)
                    </label>
                    <textarea
                      rows={2}
                      value={form.configurationChanges}
                      onChange={(e) =>
                        setForm({ ...form, configurationChanges: e.target.value })
                      }
                      className="w-full rounded bg-[#121215] border border-[#27272a] p-2 text-xs text-[#f4f4f5]"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block font-mono text-[11px] text-[#a1a1aa]">
                      Hardening &amp; Exposure Reduction (Optional)
                    </label>
                    <textarea
                      rows={2}
                      value={form.hardeningGuidance}
                      onChange={(e) =>
                        setForm({ ...form, hardeningGuidance: e.target.value })
                      }
                      className="w-full rounded bg-[#121215] border border-[#27272a] p-2 text-xs text-[#f4f4f5]"
                    />
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="block font-mono text-[11px] text-[#a1a1aa]">
                    Post-Remediation Verification Steps (Optional)
                  </label>
                  <textarea
                    rows={2}
                    value={form.verificationSteps}
                    onChange={(e) =>
                      setForm({ ...form, verificationSteps: e.target.value })
                    }
                    placeholder="Steps an authorized tester or administrator can run to confirm remediation..."
                    className="w-full rounded bg-[#121215] border border-[#27272a] p-2 text-xs text-[#f4f4f5]"
                  />
                </div>
              </div>

              <div className="flex items-center justify-end gap-2 pt-2 font-mono text-xs">
                <button
                  type="button"
                  onClick={() => setEditorMode('closed')}
                  className="rounded border border-[#27272a] bg-[#09090b] px-3 py-1.5 text-[#a1a1aa] hover:text-[#f4f4f5]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="rounded bg-[#34D399] text-[#09090b] px-4 py-1.5 font-semibold hover:bg-emerald-400"
                >
                  {editorMode === 'create' ? 'Save Finding' : 'Update Finding'}
                </button>
              </div>
            </form>
          ) : activeFinding ? (
            <div className="rounded-lg border border-[#27272a] bg-[#121215] p-5 space-y-5 text-xs">
              {/* Finding Header */}
              <div className="space-y-2 border-b border-[#27272a] pb-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
                    <span className="text-[#71717a]">{activeFinding.id}</span>
                    <span
                      className={`rounded px-2 py-0.5 border uppercase font-semibold ${getSeverityBadgeClass(
                        activeFinding.severity
                      )}`}
                    >
                      {activeFinding.severity}
                    </span>
                    <span
                      className={`rounded px-2 py-0.5 border uppercase ${getStatusBadgeClass(
                        activeFinding.status
                      )}`}
                    >
                      {activeFinding.status}
                    </span>
                    <span className="rounded border border-[#27272a] bg-[#09090b] px-2 py-0.5 text-[#a1a1aa]">
                      {getBasisLabel(activeFinding.basis)}
                    </span>
                  </div>

                  <div className="flex items-center gap-2 font-mono text-[11px]">
                    <button
                      onClick={() => handleOpenEdit(activeFinding)}
                      className="inline-flex items-center gap-1 rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1 text-[#f4f4f5] hover:border-[#34D399]"
                    >
                      <Pencil className="h-3 w-3" />
                      <span>Edit</span>
                    </button>

                    {confirmDeleteId === activeFinding.id ? (
                      <div className="flex items-center gap-1.5">
                        <button
                          onClick={() => handleConfirmDelete(activeFinding.id)}
                          className="rounded border border-rose-500/40 bg-rose-950/30 px-2 py-1 text-rose-400"
                        >
                          Confirm Delete
                        </button>
                        <button
                          onClick={() => setConfirmDeleteId(null)}
                          className="rounded border border-[#27272a] px-2 py-1 text-[#a1a1aa]"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        onClick={() => setConfirmDeleteId(activeFinding.id)}
                        className="inline-flex items-center gap-1 rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1 text-[#a1a1aa] hover:text-rose-400 hover:border-rose-500/40"
                      >
                        <Trash2 className="h-3 w-3" />
                        <span>Delete</span>
                      </button>
                    )}
                  </div>
                </div>

                <h3 className="text-lg font-bold text-[#f4f4f5] font-sans">
                  {activeFinding.title}
                </h3>

                <p className="text-xs text-[#a1a1aa] font-sans whitespace-pre-wrap">
                  {activeFinding.description}
                </p>

                <div className="text-[10px] font-mono text-[#71717a] pt-1">
                  Created: {new Date(activeFinding.createdAt).toLocaleString()} · Updated:{' '}
                  {new Date(activeFinding.updatedAt).toLocaleString()}
                </div>
              </div>

              {/* Severity Justification & Confidence */}
              <div className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-1">
                <div className="flex items-center justify-between font-mono text-[10px]">
                  <span className="uppercase tracking-wider text-[#71717a] font-semibold">
                    Severity Justification
                  </span>
                  <span className="text-[#34D399]">
                    Evidence Confidence: {activeFinding.confidence}
                  </span>
                </div>
                <p className="text-xs text-[#f4f4f5] font-sans whitespace-pre-wrap">
                  {activeFinding.severityJustification}
                </p>
              </div>

              {/* Affected Assets */}
              {activeFinding.affectedHostIps.length > 0 && (
                <div className="space-y-1.5">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
                    Affected Hosts
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {activeFinding.affectedHostIps.map((ip) => (
                      <div
                        key={ip}
                        className="inline-flex items-center gap-2 rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1 font-mono text-xs text-[#f4f4f5]"
                      >
                        <span>{ip}</span>
                        {onNavigateToMapWithHost && (
                          <button
                            onClick={() => onNavigateToMapWithHost(ip)}
                            className="text-[#38bdf8] hover:underline inline-flex items-center gap-1 text-[10px]"
                            title="Focus in Network Map"
                          >
                            <Network className="h-3 w-3" />
                            <span>Map</span>
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Traceable Evidence References */}
              <div className="space-y-2">
                <div className="font-mono text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
                  Traceable Evidence References ({resolvedEvidence.length})
                </div>
                {resolvedEvidence.length === 0 ? (
                  <div className="rounded border border-[#27272a] bg-[#09090b] p-3 font-mono text-[11px] text-[#71717a]">
                    No scan or annotation references attached (analyst-documented finding).
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {resolvedEvidence.map((ev) => (
                      <div
                        key={ev.id}
                        className="rounded border border-[#27272a] bg-[#09090b] p-2.5 font-mono text-[11px] space-y-0.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[10px] text-[#34D399] uppercase">
                            {ev.sourceLabel}
                          </span>
                          {ev.isMissing && (
                            <span className="text-[10px] text-amber-400">
                              Missing in active scan
                            </span>
                          )}
                        </div>
                        <div className="text-[#f4f4f5] font-sans text-xs">{ev.summary}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Impact & Analyst Observations */}
              <div className="space-y-3">
                <div className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-1">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
                    Technical Impact
                  </div>
                  <p className="text-xs text-[#f4f4f5] font-sans whitespace-pre-wrap">
                    {activeFinding.technicalImpact}
                  </p>
                </div>

                {activeFinding.businessImpact && (
                  <div className="rounded border border-[#27272a] bg-[#09090b] p-3 space-y-1">
                    <div className="font-mono text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
                      Business Impact (Analyst Supplied)
                    </div>
                    <p className="text-xs text-[#f4f4f5] font-sans whitespace-pre-wrap">
                      {activeFinding.businessImpact}
                    </p>
                  </div>
                )}

                {activeFinding.analystObservations && (
                  <div className="rounded border border-amber-500/20 bg-[#09090b] p-3 space-y-1">
                    <div className="font-mono text-[10px] uppercase tracking-wider text-amber-400 font-semibold">
                      Analyst Observations (Interpretation)
                    </div>
                    <p className="text-xs text-[#f4f4f5] font-sans whitespace-pre-wrap">
                      {activeFinding.analystObservations}
                    </p>
                  </div>
                )}
              </div>

              {/* Remediation Guidance */}
              <div className="rounded border border-[#27272a] bg-[#09090b] p-3.5 space-y-2.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-[#34D399] font-semibold">
                  Remediation &amp; Verification
                </div>
                <div className="space-y-1">
                  <div className="font-mono text-[10px] text-[#71717a]">Recommended Action</div>
                  <p className="text-xs text-[#f4f4f5] font-sans whitespace-pre-wrap">
                    {activeFinding.remediation.recommendedAction}
                  </p>
                </div>

                {activeFinding.remediation.configurationChanges && (
                  <div className="space-y-1 pt-1 border-t border-[#1f1f23]">
                    <div className="font-mono text-[10px] text-[#71717a]">
                      Configuration Changes
                    </div>
                    <p className="text-xs text-[#a1a1aa] font-sans whitespace-pre-wrap">
                      {activeFinding.remediation.configurationChanges}
                    </p>
                  </div>
                )}

                {activeFinding.remediation.hardeningGuidance && (
                  <div className="space-y-1 pt-1 border-t border-[#1f1f23]">
                    <div className="font-mono text-[10px] text-[#71717a]">
                      Hardening &amp; Exposure Reduction
                    </div>
                    <p className="text-xs text-[#a1a1aa] font-sans whitespace-pre-wrap">
                      {activeFinding.remediation.hardeningGuidance}
                    </p>
                  </div>
                )}

                {activeFinding.remediation.verificationSteps && (
                  <div className="space-y-1 pt-1 border-t border-[#1f1f23]">
                    <div className="font-mono text-[10px] text-[#71717a]">
                      Verification Steps
                    </div>
                    <p className="text-xs text-[#a1a1aa] font-sans whitespace-pre-wrap">
                      {activeFinding.remediation.verificationSteps}
                    </p>
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="rounded-lg border border-[#27272a] bg-[#121215] p-8 text-center text-xs font-mono text-[#71717a]">
              Select a finding to inspect details, or create a new finding.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
