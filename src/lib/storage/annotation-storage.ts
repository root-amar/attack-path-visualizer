import { AnalystAnnotation, AnnotationTargetType } from '@/types/attack-path';
import { ANNOTATIONS_STORAGE_KEY, isStorageAvailable } from '@/lib/storage/storage-utils';

export const MAX_ANNOTATION_LENGTH = 2000;

/**
 * Validates and sanitizes analyst-entered annotation text.
 * Strips unsafe control characters while preserving normal line breaks and spacing.
 */
export function validateAndSanitizeAnnotation(raw: string): {
  valid: boolean;
  sanitized: string;
  error?: string;
} {
  if (typeof raw !== 'string') {
    return { valid: false, sanitized: '', error: 'Note content must be text.' };
  }

  // Strip null bytes and ASCII control characters except \n and \t
  const stripped = raw.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '').trim();

  if (stripped.length === 0) {
    return {
      valid: false,
      sanitized: '',
      error: 'Note cannot be empty.',
    };
  }

  if (stripped.length > MAX_ANNOTATION_LENGTH) {
    return {
      valid: false,
      sanitized: stripped.slice(0, MAX_ANNOTATION_LENGTH),
      error: `Note exceeds maximum length of ${MAX_ANNOTATION_LENGTH} characters.`,
    };
  }

  return { valid: true, sanitized: stripped };
}

export function isValidStoredAnnotation(record: unknown): record is AnalystAnnotation {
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

export function getAllAnnotations(): AnalystAnnotation[] {
  if (!isStorageAvailable()) return [];
  try {
    const raw = window.localStorage.getItem(ANNOTATIONS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter(isValidStoredAnnotation) : [];
  } catch {
    return [];
  }
}

function saveAllAnnotations(annotations: AnalystAnnotation[]): boolean {
  if (!isStorageAvailable()) return false;
  try {
    window.localStorage.setItem(ANNOTATIONS_STORAGE_KEY, JSON.stringify(annotations));
    return true;
  } catch {
    return false;
  }
}

export function getAnnotationsForTarget(
  scanId: string,
  targetType: AnnotationTargetType,
  targetId: string
): AnalystAnnotation[] {
  return getAllAnnotations().filter(
    (a) => a.scanId === scanId && a.targetType === targetType && a.targetId === targetId
  );
}

export function addAnnotation(
  scanId: string,
  targetType: AnnotationTargetType,
  targetId: string,
  rawContent: string
): { success: boolean; annotation?: AnalystAnnotation; error?: string } {
  const validation = validateAndSanitizeAnnotation(rawContent);
  if (!validation.valid) {
    return { success: false, error: validation.error };
  }

  const now = new Date().toISOString();
  const annotation: AnalystAnnotation = {
    id: `note-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`,
    scanId,
    targetType,
    targetId,
    content: validation.sanitized,
    createdAt: now,
    updatedAt: now,
  };

  const all = getAllAnnotations();
  all.unshift(annotation);
  const saved = saveAllAnnotations(all);

  if (!saved) {
    return { success: false, error: 'Unable to persist note in local browser storage.' };
  }

  return { success: true, annotation };
}

export function updateAnnotation(
  annotationId: string,
  rawContent: string
): { success: boolean; annotation?: AnalystAnnotation; error?: string } {
  const validation = validateAndSanitizeAnnotation(rawContent);
  if (!validation.valid) {
    return { success: false, error: validation.error };
  }

  const all = getAllAnnotations();
  const idx = all.findIndex((a) => a.id === annotationId);
  if (idx === -1) {
    return { success: false, error: 'Annotation not found.' };
  }

  const updated: AnalystAnnotation = {
    ...all[idx],
    content: validation.sanitized,
    updatedAt: new Date().toISOString(),
  };
  all[idx] = updated;

  const saved = saveAllAnnotations(all);
  if (!saved) {
    return { success: false, error: 'Unable to update note in local browser storage.' };
  }

  return { success: true, annotation: updated };
}

export function deleteAnnotation(annotationId: string): boolean {
  const all = getAllAnnotations();
  const filtered = all.filter((a) => a.id !== annotationId);
  if (filtered.length === all.length) return false;
  return saveAllAnnotations(filtered);
}

/**
 * Deletes all stored annotations belonging to a specific scan session.
 */
export function deleteAnnotationsForScan(scanId: string): boolean {
  if (!scanId) return false;
  const all = getAllAnnotations();
  const filtered = all.filter((a) => a.scanId !== scanId);
  if (filtered.length === all.length) return true;
  return saveAllAnnotations(filtered);
}
