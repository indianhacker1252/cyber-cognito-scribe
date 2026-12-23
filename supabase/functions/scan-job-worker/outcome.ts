// HTTP 200 is transport success, not evidence that a scanner executed successfully.
export function scannerFailure(body: unknown): string | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return 'execution_outcome_unknown: invalid scanner acknowledgement';
  const b = body as Record<string, unknown>;
  if (b.error || b.ok === false || b.success === false) return String(b.error || b.message || 'scanner reported failure');
  return null;
}
