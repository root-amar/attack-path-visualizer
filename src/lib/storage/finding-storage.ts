import { FindingInput, SecurityFinding } from '@/types/finding';
import { validateFindingInput, isValidStoredFinding } from '@/lib/findings/finding-validation';
import { FINDINGS_STORAGE_KEY, isStorageAvailable } from '@/lib/storage/storage-utils';

/**
 * Reads all persisted findings, safely filtering out any malformed or invalid records.
 */
export function getAllFindings(): SecurityFinding[] {
  if (!isStorageAvailable()) return [];
  try {
    const raw = window.localStorage.getItem(FINDINGS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(isValidStoredFinding);
  } catch {
    return [];
  }
}

function saveAllFindings(findings: SecurityFinding[]): boolean {
  if (!isStorageAvailable()) return false;
  try {
    window.localStorage.setItem(FINDINGS_STORAGE_KEY, JSON.stringify(findings));
    return true;
  } catch {
    return false;
  }
}

/**
 * Returns findings strictly isolated to the specified scan/assessment ID.
 */
export function getFindingsForScan(scanId: string): SecurityFinding[] {
  if (!scanId) return [];
  return getAllFindings().filter((f) => f.scanId === scanId);
}

export function createFinding(
  scanId: string,
  input: FindingInput
): { success: boolean; finding?: SecurityFinding; errors?: string[] } {
  if (!scanId || typeof scanId !== 'string') {
    return { success: false, errors: ['Active scan identifier is required.'] };
  }

  const validation = validateFindingInput(input);
  if (!validation.valid || !validation.sanitized) {
    return { success: false, errors: validation.errors };
  }

  const now = new Date().toISOString();
  const finding: SecurityFinding = {
    id: `FND-${Date.now().toString(36).toUpperCase()}-${Math.random()
      .toString(36)
      .substring(2, 6)
      .toUpperCase()}`,
    scanId,
    ...validation.sanitized,
    createdAt: now,
    updatedAt: now,
  };

  const all = getAllFindings();
  all.unshift(finding);
  if (!saveAllFindings(all)) {
    return { success: false, errors: ['Unable to persist finding in local browser storage.'] };
  }

  return { success: true, finding };
}

export function updateFinding(
  findingId: string,
  scanId: string,
  input: FindingInput
): { success: boolean; finding?: SecurityFinding; errors?: string[] } {
  const validation = validateFindingInput(input);
  if (!validation.valid || !validation.sanitized) {
    return { success: false, errors: validation.errors };
  }

  const all = getAllFindings();
  const idx = all.findIndex((f) => f.id === findingId && f.scanId === scanId);
  if (idx === -1) {
    return {
      success: false,
      errors: ['Finding not found for the active assessment.'],
    };
  }

  const updated: SecurityFinding = {
    ...all[idx],
    ...validation.sanitized,
    updatedAt: new Date().toISOString(),
  };

  all[idx] = updated;
  if (!saveAllFindings(all)) {
    return { success: false, errors: ['Unable to update finding in local browser storage.'] };
  }

  return { success: true, finding: updated };
}

export function deleteFinding(findingId: string, scanId: string): boolean {
  const all = getAllFindings();
  const filtered = all.filter((f) => !(f.id === findingId && f.scanId === scanId));
  if (filtered.length === all.length) return false;
  return saveAllFindings(filtered);
}

/**
 * Deletes all stored findings belonging to a specific scan session.
 */
export function deleteFindingsForScan(scanId: string): boolean {
  if (!scanId) return false;
  const all = getAllFindings();
  const filtered = all.filter((f) => f.scanId !== scanId);
  if (filtered.length === all.length) return true;
  return saveAllFindings(filtered);
}
