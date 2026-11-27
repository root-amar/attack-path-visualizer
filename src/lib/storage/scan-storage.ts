import { ScanSession } from '@/types/network';

const STORAGE_KEY = 'apv_imported_scans';
const ACTIVE_SCAN_KEY = 'apv_active_scan_id';

/**
 * Check if localStorage is available
 */
function isStorageAvailable(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    const testKey = '__storage_test__';
    window.localStorage.setItem(testKey, testKey);
    window.localStorage.removeItem(testKey);
    return true;
  } catch {
    return false;
  }
}

/**
 * Retrieves all stored scan sessions from localStorage, safely filtering corrupted entries.
 */
export function getStoredScans(): ScanSession[] {
  if (!isStorageAvailable()) return [];
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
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
 * Saves a new scan session or updates an existing one
 */
export function saveScanSession(session: ScanSession): boolean {
  if (!isStorageAvailable()) return false;
  try {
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

    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(scans));
    setActiveScanId(session.meta.id);
    return true;
  } catch (err) {
    console.error('Failed to persist scan session:', err);
    return false;
  }
}

/**
 * Deletes a stored scan session by ID
 */
export function deleteScanSession(scanId: string): boolean {
  if (!isStorageAvailable()) return false;
  try {
    const scans = getStoredScans().filter((s) => s.meta.id !== scanId);
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(scans));

    if (getActiveScanId() === scanId) {
      const newActive = scans[0]?.meta.id || null;
      if (newActive) {
        setActiveScanId(newActive);
      } else {
        window.localStorage.removeItem(ACTIVE_SCAN_KEY);
      }
    }
    return true;
  } catch (err) {
    console.error('Failed to delete scan session:', err);
    return false;
  }
}

/**
 * Gets the ID of the currently active scan
 */
export function getActiveScanId(): string | null {
  if (!isStorageAvailable()) return null;
  return window.localStorage.getItem(ACTIVE_SCAN_KEY);
}

/**
 * Sets the active scan ID
 */
export function setActiveScanId(scanId: string): void {
  if (!isStorageAvailable()) return;
  window.localStorage.setItem(ACTIVE_SCAN_KEY, scanId);
}

/**
 * Clears all scan storage
 */
export function clearAllScans(): void {
  if (!isStorageAvailable()) return;
  window.localStorage.removeItem(STORAGE_KEY);
  window.localStorage.removeItem(ACTIVE_SCAN_KEY);
}
