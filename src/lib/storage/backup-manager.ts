import { ScanSession } from '@/types/network';
import { AnalystAnnotation } from '@/types/attack-path';
import { SecurityFinding, AssessmentReportMetadata } from '@/types/finding';
import {
  AssessmentBackupV1,
  ASSESSMENT_BACKUP_SCHEMA_VERSION,
} from '@/types/backup';
import { getStoredScans, saveScanSession } from '@/lib/storage/scan-storage';
import { getAllAnnotations, validateAndSanitizeAnnotation } from '@/lib/storage/annotation-storage';
import { getAllFindings, getFindingsForScan } from '@/lib/storage/finding-storage';
import { isValidStoredFinding } from '@/lib/findings/finding-validation';

const ANNOTATIONS_STORAGE_KEY = 'apv_analyst_annotations';
const FINDINGS_STORAGE_KEY = 'apv_security_findings';

export function isValidScanSession(record: unknown): record is ScanSession {
  if (!record || typeof record !== 'object') return false;
  const s = record as Record<string, unknown>;
  if (!s.meta || typeof s.meta !== 'object') return false;
  const meta = s.meta as Record<string, unknown>;
  return (
    typeof meta.id === 'string' &&
    meta.id.length > 0 &&
    typeof meta.scanner === 'string' &&
    typeof meta.importedAt === 'string' &&
    Array.isArray(s.hosts) &&
    typeof s.stats === 'object' &&
    s.stats !== null
  );
}

function isValidAnnotationRecord(record: unknown): record is AnalystAnnotation {
  if (!record || typeof record !== 'object') return false;
  const a = record as Record<string, unknown>;
  return (
    typeof a.id === 'string' &&
    a.id.length > 0 &&
    typeof a.scanId === 'string' &&
    (a.targetType === 'host' || a.targetType === 'service' || a.targetType === 'path') &&
    typeof a.targetId === 'string' &&
    typeof a.content === 'string' &&
    validateAndSanitizeAnnotation(a.content).valid &&
    typeof a.createdAt === 'string' &&
    typeof a.updatedAt === 'string'
  );
}

/**
 * Creates a self-contained, versioned backup payload for a single assessment.
 */
export function createAssessmentBackup(
  session: ScanSession,
  reportMetadata?: Partial<AssessmentReportMetadata>
): AssessmentBackupV1 {
  const scanId = session.meta.id;
  const annotations = getAllAnnotations().filter((a) => a.scanId === scanId);
  const findings = getFindingsForScan(scanId);

  return {
    schemaVersion: ASSESSMENT_BACKUP_SCHEMA_VERSION,
    sourceApp: 'attack-path-visualizer',
    exportedAt: new Date().toISOString(),
    scanSession: session,
    annotations,
    findings,
    reportMetadata,
  };
}

export function serializeBackupToJson(backup: AssessmentBackupV1): string {
  return JSON.stringify(backup, null, 2);
}

export interface BackupValidationResult {
  valid: boolean;
  backup?: AssessmentBackupV1;
  isDuplicateScanId: boolean;
  existingScanFileName?: string;
  warnings: string[];
  errors: string[];
}

/**
 * Validates and sanitizes an untrusted backup JSON string before touching state.
 */
export function parseAndValidateBackup(rawJson: string): BackupValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  if (!rawJson || typeof rawJson !== 'string' || rawJson.trim().length === 0) {
    return {
      valid: false,
      isDuplicateScanId: false,
      warnings,
      errors: ['Backup file is empty.'],
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return {
      valid: false,
      isDuplicateScanId: false,
      warnings,
      errors: ['Invalid JSON syntax in backup file.'],
    };
  }

  if (!parsed || typeof parsed !== 'object') {
    return {
      valid: false,
      isDuplicateScanId: false,
      warnings,
      errors: ['Backup root must be a JSON object.'],
    };
  }

  const obj = parsed as Record<string, unknown>;

  if (obj.schemaVersion !== ASSESSMENT_BACKUP_SCHEMA_VERSION) {
    errors.push(
      `Unsupported backup schema version: ${String(obj.schemaVersion ?? 'missing')}. Expected version ${ASSESSMENT_BACKUP_SCHEMA_VERSION}.`
    );
  }

  if (obj.sourceApp !== 'attack-path-visualizer') {
    errors.push('Unrecognized backup sourceApp identifier.');
  }

  if (!isValidScanSession(obj.scanSession)) {
    errors.push('Backup is missing a valid ScanSession object.');
  }

  if (!Array.isArray(obj.annotations)) {
    errors.push('Backup annotations field must be an array.');
  }

  if (!Array.isArray(obj.findings)) {
    errors.push('Backup findings field must be an array.');
  }

  if (errors.length > 0) {
    return {
      valid: false,
      isDuplicateScanId: false,
      warnings,
      errors,
    };
  }

  const scanSession = obj.scanSession as ScanSession;
  const rawAnnotations = obj.annotations as unknown[];
  const rawFindings = obj.findings as unknown[];

  const validAnnotations = rawAnnotations.filter(isValidAnnotationRecord);
  if (validAnnotations.length !== rawAnnotations.length) {
    warnings.push(
      `Skipped ${rawAnnotations.length - validAnnotations.length} malformed annotation record(s) during validation.`
    );
  }

  const validFindings = rawFindings.filter(isValidStoredFinding);
  if (validFindings.length !== rawFindings.length) {
    warnings.push(
      `Skipped ${rawFindings.length - validFindings.length} malformed finding record(s) during validation.`
    );
  }

  const existingScans = getStoredScans();
  const duplicate = existingScans.find((s) => s.meta.id === scanSession.meta.id);

  return {
    valid: true,
    backup: {
      schemaVersion: 1,
      sourceApp: 'attack-path-visualizer',
      exportedAt:
        typeof obj.exportedAt === 'string' ? obj.exportedAt : new Date().toISOString(),
      scanSession,
      annotations: validAnnotations,
      findings: validFindings,
      reportMetadata:
        obj.reportMetadata && typeof obj.reportMetadata === 'object'
          ? (obj.reportMetadata as Partial<AssessmentReportMetadata>)
          : undefined,
    },
    isDuplicateScanId: Boolean(duplicate),
    existingScanFileName: duplicate?.meta.fileName,
    warnings,
    errors: [],
  };
}

export type RestoreStrategy = 'create-new-id' | 'replace-existing';

/**
 * Restores a validated backup into localStorage without affecting unrelated assessments.
 * Supports creating a fresh assessment ID to avoid overwriting duplicate IDs.
 */
export function restoreAssessmentBackup(
  backup: AssessmentBackupV1,
  strategy: RestoreStrategy = 'create-new-id'
): { success: boolean; restoredSession?: ScanSession; error?: string } {
  if (typeof window === 'undefined') {
    return { success: false, error: 'Browser storage is unavailable.' };
  }

  try {
    const existingDuplicate = getStoredScans().some(
      (s) => s.meta.id === backup.scanSession.meta.id
    );

    const shouldGenerateNewId =
      strategy === 'create-new-id' && existingDuplicate;

    const targetScanId = shouldGenerateNewId
      ? `scan-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`
      : backup.scanSession.meta.id;

    const restoredSession: ScanSession = {
      ...backup.scanSession,
      meta: {
        ...backup.scanSession.meta,
        id: targetScanId,
        fileName: shouldGenerateNewId
          ? `${backup.scanSession.meta.fileName || 'restored-scan.xml'} (restored)`
          : backup.scanSession.meta.fileName,
      },
    };

    // Remap annotations to targetScanId and avoid colliding with other assessments
    const existingAnnotations = getAllAnnotations().filter(
      (a) => a.scanId !== targetScanId
    );
    const remappedAnnotations: AnalystAnnotation[] = backup.annotations.map((a) => ({
      ...a,
      id: shouldGenerateNewId
        ? `${a.id}-r-${Math.random().toString(36).substring(2, 5)}`
        : a.id,
      scanId: targetScanId,
    }));

    // Remap findings to targetScanId while preserving host/service/attack-path/evidence refs
    const existingFindings = getAllFindings().filter((f) => f.scanId !== targetScanId);
    const remappedFindings: SecurityFinding[] = backup.findings.map((f) => ({
      ...f,
      id: shouldGenerateNewId
        ? `${f.id}-R${Math.random().toString(36).substring(2, 4).toUpperCase()}`
        : f.id,
      scanId: targetScanId,
    }));

    window.localStorage.setItem(
      ANNOTATIONS_STORAGE_KEY,
      JSON.stringify([...remappedAnnotations, ...existingAnnotations])
    );
    window.localStorage.setItem(
      FINDINGS_STORAGE_KEY,
      JSON.stringify([...remappedFindings, ...existingFindings])
    );

    const saved = saveScanSession(restoredSession);
    if (!saved) {
      return { success: false, error: 'Failed to save restored scan session to localStorage.' };
    }

    return { success: true, restoredSession };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Unknown restore error';
    return { success: false, error: `Failed to restore backup: ${msg}` };
  }
}
