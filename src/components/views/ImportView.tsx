import React, { useState, useRef } from 'react';
import { ScanSession } from '@/types/network';
import {
  MAX_NMAP_XML_BYTES,
  validateXmlUploadFile,
  importNmapXmlToSession,
} from '@/lib/parser/xml-upload';
import { getStoredScans, deleteScanSession, setActiveScanId } from '@/lib/storage/scan-storage';
import {
  createAssessmentBackup,
  serializeBackupToJson,
  parseAndValidateBackup,
  restoreAssessmentBackup,
  BackupValidationResult,
  RestoreStrategy,
} from '@/lib/storage/backup-manager';
import { downloadJsonFile } from '@/lib/utils/download-json';
import { SYNTHETIC_LAB_SCAN_XML } from '@/lib/fixtures/sample-scans';
import { UploadCloud, AlertTriangle, Trash2, ArrowRight, Sparkles, Download } from 'lucide-react';

interface ImportViewProps {
  currentSession: ScanSession | null;
  onScanLoaded: (session: ScanSession) => void;
  onScanDeleted?: (deletedId: string, remainingScans: ScanSession[]) => void;
  externalError?: string | null;
  onClearExternalError?: () => void;
}

export function ImportView({
  currentSession,
  onScanLoaded,
  onScanDeleted,
  externalError,
  onClearExternalError,
}: ImportViewProps) {
  const [isDragging, setIsDragging] = useState(false);
  const [parseError, setParseError] = useState<string | null>(null);
  const [parseWarning, setParseWarning] = useState<string | null>(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [storedScans, setStoredScans] = useState<ScanSession[]>(() => getStoredScans());
  const fileInputRef = useRef<HTMLInputElement>(null);
  const backupInputRef = useRef<HTMLInputElement>(null);
  const [pendingBackup, setPendingBackup] = useState<BackupValidationResult | null>(null);
  const [restoreStrategy, setRestoreStrategy] = useState<RestoreStrategy>('create-new-id');
  const [backupMessage, setBackupMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const handleProcessXml = (xmlString: string, fileName: string) => {
    setIsProcessing(true);
    setParseError(null);
    setParseWarning(null);
    onClearExternalError?.();

    try {
      const result = importNmapXmlToSession(xmlString, fileName);
      if (!result.success) {
        setParseError(result.error);
        return;
      }

      if (result.warnings && result.warnings.length > 0) {
        setParseWarning(result.warnings[0]);
      }

      setStoredScans(getStoredScans());
      onScanLoaded(result.session);
    } finally {
      setIsProcessing(false);
    }
  };

  const readAndImportXmlFile = (file: File) => {
    setParseError(null);
    setParseWarning(null);
    onClearExternalError?.();

    const fileValidation = validateXmlUploadFile(file);
    if (!fileValidation.valid) {
      setParseError(fileValidation.error);
      return;
    }

    setIsProcessing(true);
    const reader = new FileReader();
    reader.onload = (event) => {
      const content = typeof event.target?.result === 'string' ? event.target.result : '';
      handleProcessXml(content, file.name);
    };
    reader.onerror = () => {
      setParseError('Failed to read the selected XML file.');
      setIsProcessing(false);
    };
    reader.readAsText(file);
  };

  const handleFileDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);

    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      readAndImportXmlFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      readAndImportXmlFile(e.target.files[0]);
    }
    e.target.value = '';
  };

  const handleLoadSyntheticSample = () => {
    handleProcessXml(SYNTHETIC_LAB_SCAN_XML, 'synthetic-authorized-lab-scan.xml');
  };

  const handleDeleteScan = (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    setParseError(null);
    onClearExternalError?.();
    const deleted = deleteScanSession(id);
    if (!deleted) {
      setParseError('Failed to delete scan session from browser storage.');
      return;
    }
    const updated = getStoredScans();
    setStoredScans(updated);
    if (onScanDeleted) {
      onScanDeleted(id, updated);
    } else if (currentSession?.meta.id === id && updated.length > 0) {
      onScanLoaded(updated[0]);
    }
  };

  const handleSwitchScan = (scan: ScanSession) => {
    setActiveScanId(scan.meta.id);
    onScanLoaded(scan);
  };

  const handleExportActiveBackup = () => {
    if (!currentSession) return;
    const backup = createAssessmentBackup(currentSession);
    downloadJsonFile(
      `apv-backup-${currentSession.meta.id}.json`,
      serializeBackupToJson(backup)
    );
  };

  const handleBackupFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setBackupMessage(null);
    setPendingBackup(null);
    if (!e.target.files || e.target.files.length === 0) {
      e.target.value = '';
      return;
    }
    const file = e.target.files[0];
    if (file.size > MAX_NMAP_XML_BYTES) {
      setBackupMessage({
        type: 'error',
        text: 'The selected backup file exceeds the 50MB browser processing limit.',
      });
      e.target.value = '';
      return;
    }
    const reader = new FileReader();
    reader.onload = (ev) => {
      const content = (ev.target?.result as string) || '';
      const validation = parseAndValidateBackup(content);
      if (!validation.valid) {
        setBackupMessage({
          type: 'error',
          text: validation.errors.join(' '),
        });
        return;
      }
      setRestoreStrategy('create-new-id');
      setPendingBackup(validation);
    };
    reader.onerror = () => {
      setBackupMessage({
        type: 'error',
        text: 'Failed to read the selected backup file.',
      });
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleConfirmRestore = () => {
    if (!pendingBackup?.backup) return;
    const res = restoreAssessmentBackup(pendingBackup.backup, restoreStrategy);
    if (!res.success || !res.restoredSession) {
      setBackupMessage({
        type: 'error',
        text: res.error || 'Failed to restore assessment backup.',
      });
      return;
    }
    setStoredScans(getStoredScans());
    setPendingBackup(null);
    setBackupMessage({
      type: 'success',
      text: `Restored assessment "${res.restoredSession.meta.fileName}" with ${pendingBackup.backup.annotations.length} note(s) and ${pendingBackup.backup.findings.length} finding(s).`,
    });
    onScanLoaded(res.restoredSession);
  };

  return (
    <div className="space-y-10 max-w-5xl mx-auto">
      {/* Header */}
      <div className="space-y-1 border-b border-[#27272a] pb-5">
        <h2 className="text-2xl font-bold tracking-tight text-[#f4f4f5] font-sans">
          Import Nmap XML Scan Data
        </h2>
        <p className="text-xs text-[#a1a1aa] font-sans leading-relaxed">
          Upload authentic Nmap XML scan documents generated with <code className="text-[#34D399] font-mono">-oX</code>. All processing occurs 100% locally in your web browser. No scan telemetry or targets are transmitted to any remote server.
        </p>
      </div>

      {/* Upload Zone */}
      <div className="space-y-4">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleFileDrop}
          onClick={() => fileInputRef.current?.click()}
          className={`border-2 border-dashed rounded-xl p-8 sm:p-12 text-center cursor-pointer transition-all flex flex-col items-center justify-center space-y-3 ${
            isDragging
              ? 'border-[#34D399] bg-[#34D399]/5'
              : 'border-[#27272a] bg-[#121215]/60 hover:border-[#3f3f46] hover:bg-[#121215]'
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".xml"
            onChange={handleFileInputChange}
            className="hidden"
          />

          <div className="rounded-full bg-[#18181b] border border-[#27272a] p-3 text-[#34D399]">
            <UploadCloud className="h-6 w-6" />
          </div>

          <div className="space-y-1">
            <div className="font-mono text-sm font-semibold text-[#f4f4f5]">
              {isProcessing ? 'Parsing XML document...' : 'Drop Nmap XML file here, or click to browse'}
            </div>
            <p className="text-xs text-[#71717a] font-sans">
              Supports standard Nmap XML outputs with service versions (-sV) and OS detection (-O)
            </p>
          </div>

          <div className="pt-2">
            <span className="rounded bg-[#1a1a1e] border border-[#27272a] px-3 py-1 font-mono text-[11px] text-[#a1a1aa]">
              Example: nmap -sV -O -oX scan.xml &lt;target&gt;
            </span>
          </div>
        </div>

        {/* Error message alert */}
        {(parseError || externalError) && (
          <div className="rounded-lg border border-rose-500/30 bg-rose-950/20 p-4 text-xs font-mono text-rose-300 flex items-start gap-2.5">
            <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400 mt-0.5" />
            <div className="space-y-1">
              <span className="font-bold">Import Error:</span>
              <p className="font-sans leading-relaxed">{parseError || externalError}</p>
            </div>
          </div>
        )}

        {/* Warning alert */}
        {parseWarning && (
          <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-4 text-xs font-mono text-amber-300 flex items-start gap-2.5">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400 mt-0.5" />
            <div className="space-y-1">
              <span className="font-bold">Scan Notice:</span>
              <p className="font-sans leading-relaxed">{parseWarning}</p>
            </div>
          </div>
        )}
      </div>

      {/* Synthetic Lab Sample Demo Loader */}
      <div className="rounded-xl border border-[#27272a] bg-[#121215] p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-amber-400" />
            <span className="font-mono text-xs uppercase tracking-wider font-semibold text-[#f4f4f5]">
              Testing &amp; Demonstration Sandbox
            </span>
          </div>
          <span className="rounded bg-amber-500/10 border border-amber-500/30 px-2 py-0.5 text-[10px] font-mono text-amber-400">
            Synthetic Lab Data
          </span>
        </div>

        <p className="text-xs text-[#a1a1aa] font-sans leading-relaxed">
          Do not have an Nmap scan file ready? Load our synthetic lab fixture containing 3 sample hosts (Active Directory DC, Ubuntu Apache Web Server, and pfSense perimeter gateway).
        </p>

        <button
          onClick={handleLoadSyntheticSample}
          className="inline-flex items-center gap-1.5 rounded bg-[#18181b] border border-[#27272a] hover:border-amber-400/40 text-xs font-mono text-amber-400 px-3.5 py-2 font-medium transition-colors"
        >
          <span>Load Synthetic Lab Fixture (3 Hosts · 11 Open Ports)</span>
          <ArrowRight className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* Assessment Backup & Recovery */}
      <div className="rounded-xl border border-[#27272a] bg-[#121215] p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="font-mono text-xs uppercase tracking-wider font-semibold text-[#f4f4f5]">
              Assessment Backup &amp; Recovery (JSON)
            </h3>
            <p className="text-xs text-[#a1a1aa] font-sans mt-0.5">
              Export or restore a self-contained assessment backup including the scan session, analyst annotations, and documented findings.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 font-mono text-xs shrink-0">
            {currentSession && (
              <button
                type="button"
                onClick={handleExportActiveBackup}
                className="inline-flex items-center gap-1.5 rounded border border-[#27272a] bg-[#09090b] px-3 py-1.5 text-[#f4f4f5] hover:border-[#34D399] hover:text-[#34D399] transition-colors"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Export Active Backup</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => backupInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded border border-[#27272a] bg-[#18181b] px-3 py-1.5 text-[#38bdf8] hover:border-[#38bdf8] transition-colors"
            >
              <UploadCloud className="h-3.5 w-3.5" />
              <span>Restore Backup (.json)</span>
            </button>
            <input
              ref={backupInputRef}
              type="file"
              accept=".json,application/json"
              onChange={handleBackupFileChange}
              className="hidden"
            />
          </div>
        </div>

        {backupMessage && (
          <div
            role="status"
            className={`rounded border p-3 text-xs font-mono ${
              backupMessage.type === 'error'
                ? 'border-rose-500/30 bg-rose-950/20 text-rose-300'
                : 'border-emerald-500/30 bg-emerald-950/20 text-emerald-300'
            }`}
          >
            {backupMessage.text}
          </div>
        )}

        {pendingBackup?.backup && (
          <div
            role="dialog"
            aria-label="Confirm Assessment Backup Restore"
            className="rounded-lg border border-[#34D399]/40 bg-[#09090b] p-4 space-y-3 font-mono text-xs"
          >
            <div className="font-semibold text-[#f4f4f5]">
              Confirm Assessment Backup Restore (Schema v{pendingBackup.backup.schemaVersion})
            </div>
            <div className="text-[11px] text-[#a1a1aa] space-y-1">
              <div>Scan File: {pendingBackup.backup.scanSession.meta.fileName}</div>
              <div>
                Contents: {pendingBackup.backup.scanSession.hosts.length} host(s),{' '}
                {pendingBackup.backup.annotations.length} annotation(s),{' '}
                {pendingBackup.backup.findings.length} finding(s)
              </div>
              {pendingBackup.warnings.map((w, idx) => (
                <div key={idx} className="text-amber-400">
                  Warning: {w}
                </div>
              ))}
            </div>

            {pendingBackup.isDuplicateScanId && (
              <div className="rounded border border-amber-500/30 bg-amber-950/20 p-3 space-y-2 text-[11px] text-amber-300">
                <div>
                  Duplicate assessment ID detected (matches &ldquo;{pendingBackup.existingScanFileName}&rdquo;). Choose restore strategy:
                </div>
                <div className="flex flex-wrap gap-3">
                  <label className="flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="radio"
                      name="restoreStrategy"
                      checked={restoreStrategy === 'create-new-id'}
                      onChange={() => setRestoreStrategy('create-new-id')}
                    />
                    <span>Import as New Assessment Copy (Safe)</span>
                  </label>
                  <label className="flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="radio"
                      name="restoreStrategy"
                      checked={restoreStrategy === 'replace-existing'}
                      onChange={() => setRestoreStrategy('replace-existing')}
                    />
                    <span>Replace Existing Assessment</span>
                  </label>
                </div>
              </div>
            )}

            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setPendingBackup(null)}
                className="rounded border border-[#27272a] px-3 py-1 text-[#a1a1aa] hover:text-[#f4f4f5]"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmRestore}
                className="rounded bg-[#34D399] text-[#09090b] px-3 py-1 font-semibold hover:bg-emerald-400"
              >
                Confirm Restore
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Stored Sessions Manager */}
      {storedScans.length > 0 && (
        <div className="space-y-3">
          <div className="flex items-center justify-between border-b border-[#27272a] pb-2 font-mono text-xs">
            <span className="text-[10px] uppercase tracking-wider text-[#71717a] font-semibold">
              Loaded Scans History ({storedScans.length})
            </span>
          </div>

          <div className="divide-y divide-[#1f1f23] rounded-xl border border-[#27272a] bg-[#121215] overflow-hidden">
            {storedScans.map((scan) => {
              const isActive = currentSession?.meta.id === scan.meta.id;

              return (
                <div
                  key={scan.meta.id}
                  onClick={() => handleSwitchScan(scan)}
                  className={`p-4 flex items-center justify-between gap-4 cursor-pointer transition-colors ${
                    isActive ? 'bg-[#18181c]' : 'hover:bg-[#151518]'
                  }`}
                >
                  <div className="space-y-1 font-mono text-xs min-w-0">
                    <div className="flex items-center gap-2">
                      {isActive && (
                        <span className="rounded bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 px-1.5 py-0.2 text-[9px] uppercase font-bold">
                          Active
                        </span>
                      )}
                      <span className="font-bold text-[#f4f4f5] truncate">
                        {scan.meta.fileName}
                      </span>
                    </div>

                    <div className="text-[11px] text-[#71717a] flex flex-wrap gap-3">
                      <span>{scan.stats.totalHosts} Hosts ({scan.stats.upHosts} Up)</span>
                      <span>·</span>
                      <span>{scan.stats.openPortsCount} Open Ports</span>
                      <span>·</span>
                      <span>{scan.meta.importedAt.slice(0, 10)}</span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      onClick={(e) => handleDeleteScan(scan.meta.id, e)}
                      className="p-1.5 rounded text-[#71717a] hover:text-rose-400 hover:bg-[#27272a] transition-colors"
                      title="Delete scan from browser storage"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
