import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { parseNmapXml } from '@/lib/parser/nmap-parser';
import { normalizeNmapScan } from '@/lib/parser/normalizer';
import { saveScanSession, getStoredScans } from '@/lib/storage/scan-storage';
import { addAnnotation, getAnnotationsForTarget } from '@/lib/storage/annotation-storage';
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

  it('should safely filter corrupted ScanSession records from localStorage', () => {
    window.localStorage.setItem(
      'apv_imported_scans',
      JSON.stringify([{ broken: true }, 'invalid', null])
    );
    expect(getStoredScans()).toEqual([]);
  });
});
