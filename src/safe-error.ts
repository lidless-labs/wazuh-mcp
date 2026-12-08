// Process-wide masking only. Register transport secrets so all tool/resource
// error paths can redact them without changing the upstream client interface.
const registeredSecrets = new Set<string>();

export function registerSecret(secret: string): void {
  if (secret) registeredSecrets.add(secret);
}

const SECRET_PATTERNS = [
  /(authorization:\s*)(basic|bearer)\s+[a-z0-9._~+/=-]+/gi,
  /\b(basic|bearer)\s+[a-z0-9._~+/=-]+/gi,
  /(https?:\/\/)([^:\s/@]+):([^@\s/]+)@/gi,
  /([?&](?:password|token|secret|api[_-]?key|key)=)[^&\s]+/gi,
  /\beyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\b/g,
];

// Free-form strings (config values, command lines) that may embed credentials.
// Unlike sanitizeErrorMessage this never truncates and leaves ordinary words alone.
const EMBEDDED_SECRET_PATTERNS: Array<[RegExp, string]> = [
  // scheme://user:pass@host and scheme://token@host
  [/\b([a-z][a-z0-9+.-]*:\/\/)([^\s/@:]+):([^\s/@]+)@/gi, "$1[REDACTED]:[REDACTED]@"],
  [/\b([a-z][a-z0-9+.-]*:\/\/)([^\s/@:]+)@/gi, "$1[REDACTED]@"],
  [/([?&](?:password|passwd|token|access[_-]?token|secret|client[_-]?secret|api[_-]?key|apikey|key|sig|signature)=)[^&\s]+/gi, "$1[REDACTED]"],
  [/\beyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\b/g, "[REDACTED]"],
  [/\b(bearer\s+)[a-z0-9._~+/=-]{16,}/gi, "$1[REDACTED]"],
  // Flags only at a word start, so hyphenated words like "use-token" are left alone.
  [/(^|\s)(--?(?:password|passwd|pass|pwd|p|token|secret|api[-_]?key|apikey)(?:=|\s+))("[^"]*"|'[^']*'|\S+)/gi, "$1$2[REDACTED]"],
];

export function scrubEmbeddedSecrets(text: string): string {
  return EMBEDDED_SECRET_PATTERNS.reduce((out, [pattern, replacement]) => out.replace(pattern, replacement), text);
}

export function sanitizeErrorMessage(message: string, secrets: string[] = []): string {
  let sanitized = message;
  // Longest first: a short secret (e.g. the username) that is a substring of a
  // longer one would otherwise split it and leak the remainder.
  const ordered = [...registeredSecrets, ...secrets].filter(Boolean).sort((a, b) => b.length - a.length);
  for (const secret of ordered) {
    sanitized = sanitized.split(secret).join("[REDACTED]");
  }
  sanitized = sanitized
    .replace(SECRET_PATTERNS[0], "$1$2 [REDACTED]")
    .replace(SECRET_PATTERNS[1], "$1 [REDACTED]")
    .replace(SECRET_PATTERNS[2], "$1[REDACTED]:[REDACTED]@")
    .replace(SECRET_PATTERNS[3], "$1[REDACTED]")
    .replace(SECRET_PATTERNS[4], "[REDACTED]");
  return sanitized.length > 500 ? `${sanitized.slice(0, 500)}...` : sanitized;
}

function stringField(value: unknown, field: string): string | undefined {
  if (!value || typeof value !== "object") return undefined;
  const record = value as Record<string, unknown>;
  return typeof record[field] === "string" ? record[field] : undefined;
}

export function extractSafeErrorDetail(body: unknown, secrets: string[] = []): string | undefined {
  if (!body || typeof body !== "object") return undefined;
  const record = body as Record<string, unknown>;
  const message = stringField(record, "message");
  if (message) return sanitizeErrorMessage(message, secrets);

  const error = record.error;
  if (!error) return undefined;
  if (typeof error === "string") return sanitizeErrorMessage(error, secrets);
  if (typeof error !== "object") return undefined;

  const type = stringField(error, "type");
  const reason = stringField(error, "reason");
  const detail = [type, reason].filter(Boolean).join(": ");
  return detail ? sanitizeErrorMessage(detail, secrets) : undefined;
}

export function safeCaughtErrorMessage(error: unknown, fallback: string, secrets: string[] = []): string {
  if (error instanceof Error) return sanitizeErrorMessage(error.message, secrets);
  if (typeof error === "string") return sanitizeErrorMessage(error, secrets);
  return fallback;
}
