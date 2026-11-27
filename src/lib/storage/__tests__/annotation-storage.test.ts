import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  validateAndSanitizeAnnotation,
  addAnnotation,
  getAnnotationsForTarget,
  updateAnnotation,
  deleteAnnotation,
  MAX_ANNOTATION_LENGTH,
} from '../annotation-storage';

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

describe('Analyst Annotation Storage & Validation', () => {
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

  it('should reject empty or whitespace-only annotations', () => {
    expect(validateAndSanitizeAnnotation('').valid).toBe(false);
    expect(validateAndSanitizeAnnotation('   \n\t  ').valid).toBe(false);
  });

  it('should strip unsafe control characters and enforce max length', () => {
    const dirty = 'Check SSH\x00 banner\x07 manually\nLine 2';
    const res = validateAndSanitizeAnnotation(dirty);
    expect(res.valid).toBe(true);
    expect(res.sanitized).toBe('Check SSH banner manually\nLine 2');

    const tooLong = 'a'.repeat(MAX_ANNOTATION_LENGTH + 1);
    const longRes = validateAndSanitizeAnnotation(tooLong);
    expect(longRes.valid).toBe(false);
  });

  it('should support adding, reading, updating, and deleting annotations per target', () => {
    const addRes = addAnnotation(
      'scan-1',
      'path',
      'path-10.10.110.25-web-application',
      'Verified TLS certificate manually.'
    );
    expect(addRes.success).toBe(true);
    expect(addRes.annotation).toBeDefined();

    const list1 = getAnnotationsForTarget(
      'scan-1',
      'path',
      'path-10.10.110.25-web-application'
    );
    expect(list1.length).toBe(1);
    expect(list1[0].content).toBe('Verified TLS certificate manually.');

    // Different target should not see the note
    expect(getAnnotationsForTarget('scan-1', 'host', '10.10.110.25').length).toBe(0);

    // Update note
    const updRes = updateAnnotation(
      addRes.annotation!.id,
      'Verified TLS certificate and HTTP headers manually.'
    );
    expect(updRes.success).toBe(true);
    expect(updRes.annotation?.content).toBe(
      'Verified TLS certificate and HTTP headers manually.'
    );

    // Delete note
    const delRes = deleteAnnotation(addRes.annotation!.id);
    expect(delRes).toBe(true);
    expect(
      getAnnotationsForTarget('scan-1', 'path', 'path-10.10.110.25-web-application').length
    ).toBe(0);
  });
});
