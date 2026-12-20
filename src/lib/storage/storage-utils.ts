export const SCANS_STORAGE_KEY = 'apv_imported_scans';
export const ACTIVE_SCAN_KEY = 'apv_active_scan_id';
export const ANNOTATIONS_STORAGE_KEY = 'apv_analyst_annotations';
export const FINDINGS_STORAGE_KEY = 'apv_security_findings';

/**
 * Checks whether browser localStorage is available and writable.
 */
export function isStorageAvailable(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    const testKey = '__apv_storage_test__';
    window.localStorage.setItem(testKey, testKey);
    window.localStorage.removeItem(testKey);
    return true;
  } catch {
    return false;
  }
}

/**
 * Restores a single localStorage key to a captured snapshot value during rollback.
 */
export function restoreStorageKey(key: string, previousValue: string | null): void {
  try {
    if (window.localStorage.getItem(key) === previousValue) return;
    if (previousValue === null) {
      window.localStorage.removeItem(key);
    } else {
      window.localStorage.setItem(key, previousValue);
    }
  } catch (rollbackErr) {
    console.error(`Failed to roll back localStorage key "${key}":`, rollbackErr);
  }
}
