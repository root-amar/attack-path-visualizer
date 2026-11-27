/**
 * Triggers a browser-local JSON file download and immediately revokes the temporary Blob URL.
 */
export function downloadJsonFile(filename: string, jsonContent: string): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const safeFilename = filename.endsWith('.json') ? filename : `${filename}.json`;
  const blob = new Blob([jsonContent], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = safeFilename;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
  } finally {
    URL.revokeObjectURL(url);
  }
}
