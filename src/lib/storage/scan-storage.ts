import { ScanSession } from '@/types/network';
import {
  SCANS_STORAGE_KEY,
  ACTIVE_SCAN_KEY,
  ANNOTATIONS_STORAGE_KEY,
  FINDINGS_STORAGE_KEY,
  isStorageAvailable,
  restoreStorageKey,
} from '@/lib/storage/storage-utils';
import { deleteAnnotationsForScan } from '@/lib/storage/annotation-storage';
import { deleteFindingsForScan } from '@/lib/storage/finding-storage';

/**
 * Retrieves all stored scan sessions from localStorage, safely filtering corrupted entries.
 */
export function getStoredScans(): ScanSession[] {
  if (!isStorageAvailable()) return [];
  try {
    const raw = window.localStorage.getItem(SCANS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is ScanSession =>
        Boolean(item) &&
        typeof item === 'object' &&
        typeof item.meta?.id === 'string' &&
        Array.isArray(item.hosts) &&
        typeof item.stats === 'object' &&
        item.stats !== null
    );
  } catch (err) {
    console.error('Failed to load stored scans from localStorage:', err);
    return [];
  }
}

/**
 * Saves a new scan session or updates an existing one, rolling back on active-key failure.
 */
export function saveScanSession(session: ScanSession): boolean {
  if (!isStorageAvailable()) return false;
  let previousScansRaw: string | null = null;
  let captured = false;

  try {
    previousScansRaw = window.localStorage.getItem(SCANS_STORAGE_KEY);
    captured = true;

    const scans = getStoredScans();
    const existingIdx = scans.findIndex((s) => s.meta.id === session.meta.id);

    if (existingIdx >= 0) {
      scans[existingIdx] = session;
    } else {
      // Keep maximum 10 recent scans in localStorage to avoid storage quota overflow
      if (scans.length >= 10) {
        scans.pop();
      }
      scans.unshift(session);
    }

    window.localStorage.setItem(SCANS_STORAGE_KEY, JSON.stringify(scans));
    if (!setActiveScanId(session.meta.id)) {
      restoreStorageKey(SCANS_STORAGE_KEY, previousScansRaw);
      return false;
    }
    return true;
  } catch (err) {
    if (captured) {
      restoreStorageKey(SCANS_STORAGE_KEY, previousScansRaw);
    }
    console.error('Failed to persist scan session:', err);
    return false;
  }
}

/**
 * Deletes a stored scan session and cleans up its associated annotations and findings.
 * Rolls back all modified keys if any storage write fails.
 */
export function deleteScanSession(scanId: string): boolean {
  if (!scanId || !isStorageAvailable()) return false;

  let captured = false;
  let previousScansRaw: string | null = null;
  let previousActiveId: string | null = null;
  let previousAnnotationsRaw: string | null = null;
  let previousFindingsRaw: string | null = null;

  const rollback = () => {
    if (!captured) return;
    restoreStorageKey(FINDINGS_STORAGE_KEY, previousFindingsRaw);
    restoreStorageKey(ANNOTATIONS_STORAGE_KEY, previousAnnotationsRaw);
    restoreStorageKey(ACTIVE_SCAN_KEY, previousActiveId);
    restoreStorageKey(SCANS_STORAGE_KEY, previousScansRaw);
  };

  try {
    previousScansRaw = window.localStorage.getItem(SCANS_STORAGE_KEY);
    previousActiveId = window.localStorage.getItem(ACTIVE_SCAN_KEY);
    previousAnnotationsRaw = window.localStorage.getItem(ANNOTATIONS_STORAGE_KEY);
    previousFindingsRaw = window.localStorage.getItem(FINDINGS_STORAGE_KEY);
    captured = true;

    const existingScans = getStoredScans();
    const scans = existingScans.filter((s) => s.meta.id !== scanId);
    if (scans.length === existingScans.length) {
      return false;
    }

    window.localStorage.setItem(SCANS_STORAGE_KEY, JSON.stringify(scans));

    if (getActiveScanId() === scanId) {
      const newActive = scans[0]?.meta.id || null;
      if (newActive) {
        if (!setActiveScanId(newActive)) {
          rollback();
          return false;
        }
      } else {
        window.localStorage.removeItem(ACTIVE_SCAN_KEY);
      }
    }

    if (!deleteAnnotationsForScan(scanId) || !deleteFindingsForScan(scanId)) {
      rollback();
      return false;
    }

    return true;
  } catch (err) {
    rollback();
    console.error('Failed to delete scan session:', err);
    return false;
  }
}

/**
 * Resolves the active ScanSession after a deletion in UI state.
 */
export function resolvePostDeleteSession(
  currentActiveId: string | null,
  deletedId: string,
  remainingScans: ScanSession[],
  storedActiveId: string | null
): ScanSession | null {
  if (remainingScans.length === 0) {
    return null;
  }
  if (currentActiveId && currentActiveId !== deletedId) {
    const stillActive = remainingScans.find((s) => s.meta.id === currentActiveId);
    if (stillActive) return stillActive;
  }
  if (storedActiveId) {
    const fallback = remainingScans.find((s) => s.meta.id === storedActiveId);
    if (fallback) return fallback;
  }
  return remainingScans[0] ?? null;
}

/**
 * Gets the ID of the currently active scan
 */
export function getActiveScanId(): string | null {
  if (!isStorageAvailable()) return null;
  try {
    return window.localStorage.getItem(ACTIVE_SCAN_KEY);
  } catch {
    return null;
  }
}

/**
 * Sets the active scan ID
 */
export function setActiveScanId(scanId: string): boolean {
  if (!isStorageAvailable()) return false;
  try {
    window.localStorage.setItem(ACTIVE_SCAN_KEY, scanId);
    return true;
  } catch (err) {
    console.error('Failed to update active scan ID:', err);
    return false;
  }
}

/**
 * Clears all scan storage
 */
export function clearAllScans(): boolean {
  if (!isStorageAvailable()) return false;
  try {
    window.localStorage.removeItem(SCANS_STORAGE_KEY);
    window.localStorage.removeItem(ACTIVE_SCAN_KEY);
    return true;
  } catch (err) {
    console.error('Failed to clear stored scans:', err);
    return false;
  }
}
