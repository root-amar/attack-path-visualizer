import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { parseNmapXml } from '@/lib/parser/nmap-parser';
import { normalizeNmapScan } from '@/lib/parser/normalizer';
import { analyzeAttackPaths } from '@/lib/analysis/attack-path-analyzer';
import {
  buildEvidenceRefsFromSelection,
  resolveEvidenceReferences,
} from '@/lib/findings/evidence-resolver';
import { saveScanSession, getStoredScans } from '@/lib/storage/scan-storage';
import {
  addAnnotation,
  getAllAnnotations,
  getAnnotationsForTarget,
} from '@/lib/storage/annotation-storage';
import { createFinding, getFindingsForScan } from '@/lib/storage/finding-storage';
import {
  createAssessmentBackup,
  serializeBackupToJson,
  parseAndValidateBackup,
  restoreAssessmentBackup,
} from '@/lib/storage/backup-manager';
import { SYNTHETIC_LAB_SCAN_XML } from '@/lib/fixtures/sample-scans';

function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, value);
    },
  };
}

describe('Phase 5: Assessment Backup, Validation & Corrupted Storage Recovery', () => {
  const originalWindow = globalThis.window;

  beforeEach(() => {
    const memStorage = createMemoryStorage();
    Object.defineProperty(globalThis, 'window', {
      value: { localStorage: memStorage },
      configurable: true,
      writable: true,
    });
  });

  afterEach(() => {
    if (originalWindow === undefined) {
      // @ts-expect-error restoring undefined window in node test environment
      delete globalThis.window;
    } else {
      Object.defineProperty(globalThis, 'window', {
        value: originalWindow,
        configurable: true,
        writable: true,
      });
    }
  });

  it('should reject malformed JSON, unsupported schema versions, and missing fields', () => {
    expect(parseAndValidateBackup('').valid).toBe(false);
    expect(parseAndValidateBackup('{not-json').valid).toBe(false);
    expect(
      parseAndValidateBackup(
        JSON.stringify({ schemaVersion: 99, sourceApp: 'attack-path-visualizer' })
      ).valid
    ).toBe(false);
    expect(
      parseAndValidateBackup(
        JSON.stringify({ schemaVersion: 1, sourceApp: 'other-app' })
      ).valid
    ).toBe(false);
  });

  it('should serialize, detect duplicate scanId, and safely restore with a new ID preserving relationships', () => {
    const parsed = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parsed.data!, 'corp-lab.xml');
    saveScanSession(session);

    addAnnotation(session.meta.id, 'host', '10.10.110.25', 'Note for web01.');
    createFinding(session.meta.id, {
      title: 'SSH Exposed',
      description: 'OpenSSH on port 22.',
      severity: 'Medium',
      severityJustification: 'Exposed to scanned subnet.',
      confidence: 'High',
      status: 'Open',
      basis: 'scan-evidence',
      affectedHostIps: ['10.10.110.25'],
      affectedServiceIds: ['10.10.110.25:tcp:22'],
      relatedAttackPathIds: [],
      evidenceRefs: [],
      technicalImpact: 'Remote login surface.',
      remediation: { recommendedAction: 'Restrict SSH.' },
    });

    const backup = createAssessmentBackup(session, { clientName: 'Lab Org' });
    const json = serializeBackupToJson(backup);

    const validation = parseAndValidateBackup(json);
    expect(validation.valid).toBe(true);
    expect(validation.isDuplicateScanId).toBe(true);
    expect(validation.backup?.annotations.length).toBe(1);
    expect(validation.backup?.findings.length).toBe(1);

    // Safe restore creates a new scanId without overwriting the original
    const restoreRes = restoreAssessmentBackup(validation.backup!, 'create-new-id');
    expect(restoreRes.success).toBe(true);
    expect(restoreRes.restoredSession?.meta.id).not.toBe(session.meta.id);

    const scans = getStoredScans();
    expect(scans.length).toBe(2);

    const restoredId = restoreRes.restoredSession!.meta.id;
    expect(getAnnotationsForTarget(restoredId, 'host', '10.10.110.25').length).toBe(1);
    expect(getFindingsForScan(restoredId).length).toBe(1);
    // Original remains intact
    expect(getFindingsForScan(session.meta.id).length).toBe(1);
  });

  it('should remap linked analyst-annotation evidence refs on create-new-id restore and preserve original data', () => {
    const parsed = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parsed.data!, 'corp-lab.xml');
    saveScanSession(session);

    const analysis = analyzeAttackPaths(session);
    const noteRes = addAnnotation(
      session.meta.id,
      'host',
      '10.10.110.25',
      'Verified SSH banner manually.'
    );
    expect(noteRes.success).toBe(true);
    const originalNote = noteRes.annotation!;
    const originalAnnotations = getAnnotationsForTarget(
      session.meta.id,
      'host',
      '10.10.110.25'
    );

    const refs = buildEvidenceRefsFromSelection(session, analysis, originalAnnotations, {
      hostIps: ['10.10.110.25'],
      serviceIds: ['10.10.110.25:tcp:22'],
      attackPathIds: [analysis.paths[0].id],
      annotationIds: [originalNote.id],
    });
    refs.push({
      id: 'ref-note-deleted-id',
      type: 'analyst-annotation',
      sourceLabel: 'Analyst Note (Local)',
      annotationId: 'note-already-deleted',
      summary: '',
    });

    const findingRes = createFinding(session.meta.id, {
      title: 'SSH Exposed With Note',
      description: 'OpenSSH on port 22 linked to analyst note.',
      severity: 'Medium',
      severityJustification: 'Exposed to scanned subnet.',
      confidence: 'High',
      status: 'Open',
      basis: 'combined',
      affectedHostIps: ['10.10.110.25'],
      affectedServiceIds: ['10.10.110.25:tcp:22'],
      relatedAttackPathIds: [analysis.paths[0].id],
      evidenceRefs: refs,
      technicalImpact: 'Remote login surface.',
      remediation: { recommendedAction: 'Restrict SSH.' },
    });
    expect(findingRes.success).toBe(true);
    const originalFinding = findingRes.finding!;

    const backup = createAssessmentBackup(session);
    const validation = parseAndValidateBackup(serializeBackupToJson(backup));
    expect(validation.valid).toBe(true);
    expect(validation.isDuplicateScanId).toBe(true);

    const restoreRes = restoreAssessmentBackup(validation.backup!, 'create-new-id');
    expect(restoreRes.success).toBe(true);

    const restoredSession = restoreRes.restoredSession!;
    expect(restoredSession.meta.id).not.toBe(session.meta.id);

    const restoredAnnotations = getAllAnnotations().filter(
      (a) => a.scanId === restoredSession.meta.id
    );
    expect(restoredAnnotations.length).toBe(1);
    const restoredNote = restoredAnnotations[0];
    expect(restoredNote.id).not.toBe(originalNote.id);

    const restoredFindings = getFindingsForScan(restoredSession.meta.id);
    expect(restoredFindings.length).toBe(1);
    const restoredFinding = restoredFindings[0];

    const restoredNoteRef = restoredFinding.evidenceRefs.find(
      (r) => r.type === 'analyst-annotation' && r.id !== 'ref-note-deleted-id'
    );
    expect(restoredNoteRef).toBeDefined();
    expect(restoredNoteRef?.annotationId).toBe(restoredNote.id);
    expect(restoredNoteRef?.id).toBe(`ref-note-${restoredNote.id}`);

    const restoredAnalysis = analyzeAttackPaths(restoredSession);
    const resolvedRestored = resolveEvidenceReferences(
      restoredSession,
      restoredAnalysis,
      restoredAnnotations,
      restoredFinding.evidenceRefs
    );
    const resolvedRestoredNote = resolvedRestored.find(
      (r) => r.annotationId === restoredNote.id
    );
    expect(resolvedRestoredNote?.isMissing).toBe(false);
    expect(resolvedRestoredNote?.summary).toBe('Verified SSH banner manually.');

    // Missing annotation reference remains flagged rather than fabricated
    const resolvedDeletedNote = resolvedRestored.find(
      (r) => r.annotationId === 'note-already-deleted'
    );
    expect(resolvedDeletedNote?.isMissing).toBe(true);

    // Original scan, annotation, and finding links remain completely unchanged
    const storedOriginal = getStoredScans().find((s) => s.meta.id === session.meta.id);
    expect(storedOriginal).toBeDefined();
    expect(storedOriginal?.meta.fileName).toBe('corp-lab.xml');

    const storedOriginalNotes = getAnnotationsForTarget(
      session.meta.id,
      'host',
      '10.10.110.25'
    );
    expect(storedOriginalNotes).toEqual([originalNote]);

    const storedOriginalFindings = getFindingsForScan(session.meta.id);
    expect(storedOriginalFindings).toEqual([originalFinding]);
    const originalNoteRef = storedOriginalFindings[0].evidenceRefs.find(
      (r) => r.annotationId === originalNote.id
    );
    expect(originalNoteRef?.id).toBe(`ref-note-${originalNote.id}`);
  });

  it('should leave previous localStorage data intact if saving scan session or findings fails', () => {
    const parsed = parseNmapXml(SYNTHETIC_LAB_SCAN_XML);
    const session = normalizeNmapScan(parsed.data!, 'original.xml');
    saveScanSession(session);
    addAnnotation(session.meta.id, 'host', '10.10.110.25', 'Original note.');
    createFinding(session.meta.id, {
      title: 'Original Finding',
      description: 'Existing finding record.',
      severity: 'Low',
      severityJustification: 'Baseline finding.',
      confidence: 'Medium',
      status: 'Open',
      basis: 'scan-evidence',
      affectedHostIps: ['10.10.110.25'],
      affectedServiceIds: ['10.10.110.25:tcp:22'],
      relatedAttackPathIds: [],
      evidenceRefs: [],
      technicalImpact: 'Minimal.',
      remediation: { recommendedAction: 'Monitor.' },
    });

    const backup = createAssessmentBackup(session);
    const validation = parseAndValidateBackup(serializeBackupToJson(backup));
    expect(validation.valid).toBe(true);

    const snapshot = {
      scans: window.localStorage.getItem('apv_imported_scans'),
      active: window.localStorage.getItem('apv_active_scan_id'),
      annotations: window.localStorage.getItem('apv_analyst_annotations'),
      findings: window.localStorage.getItem('apv_security_findings'),
    };

    const originalSetItem = window.localStorage.setItem.bind(window.localStorage);

    // Case 1: Saving scan session fails -> notes and findings are untouched
    window.localStorage.setItem = (key: string, value: string) => {
      if (key === 'apv_imported_scans') {
        throw new Error('QuotaExceededError');
      }
      originalSetItem(key, value);
    };

    const scanFailRes = restoreAssessmentBackup(validation.backup!, 'create-new-id');
    expect(scanFailRes.success).toBe(false);
    expect(window.localStorage.getItem('apv_imported_scans')).toBe(snapshot.scans);
    expect(window.localStorage.getItem('apv_active_scan_id')).toBe(snapshot.active);
    expect(window.localStorage.getItem('apv_analyst_annotations')).toBe(snapshot.annotations);
    expect(window.localStorage.getItem('apv_security_findings')).toBe(snapshot.findings);

    // Case 2: Writing findings fails after scan & annotations succeeded -> full rollback
    let threwFindingsError = false;
    window.localStorage.setItem = (key: string, value: string) => {
      if (key === 'apv_security_findings' && !threwFindingsError) {
        threwFindingsError = true;
        throw new Error('QuotaExceededError');
      }
      originalSetItem(key, value);
    };

    const findingsFailRes = restoreAssessmentBackup(validation.backup!, 'create-new-id');
    expect(findingsFailRes.success).toBe(false);
    expect(threwFindingsError).toBe(true);
    expect(window.localStorage.getItem('apv_imported_scans')).toBe(snapshot.scans);
    expect(window.localStorage.getItem('apv_active_scan_id')).toBe(snapshot.active);
    expect(window.localStorage.getItem('apv_analyst_annotations')).toBe(snapshot.annotations);
    expect(window.localStorage.getItem('apv_security_findings')).toBe(snapshot.findings);
  });

  it('should safely filter corrupted ScanSession records from localStorage', () => {
    window.localStorage.setItem(
      'apv_imported_scans',
      JSON.stringify([{ broken: true }, 'invalid', null])
    );
    expect(getStoredScans()).toEqual([]);
  });
});
