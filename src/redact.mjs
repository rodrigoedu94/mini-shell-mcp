const REPLACEMENT = '[REDACTED]';

const SECRET_KEY = '(?:pass(?:word|wd)?|secret|token|api[_-]?key|apikey|authorization|credential|private[_-]?key|signing[_-]?key|client[_-]?secret)';

const PATTERNS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g,
  /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  /\bAIza[A-Za-z0-9_-]{30,}/g,
  /(\b[a-z][a-z0-9+.-]*:\/\/)[^\s/:@]+:[^\s/@]+@/gi,
];

const KEY_VALUE = new RegExp(
  `(["']?[\\w.-]*${SECRET_KEY}[\\w.-]*["']?\\s*[:=]\\s*)("[^"]*"|'[^']*'|[^\\s,;&"']+)`,
  'gi',
);

const SPACED_FLAG = new RegExp(`(--?[\\w-]*${SECRET_KEY}[\\w-]*\\s+)("[^"]*"|'[^']*'|[^\\s"']+)`, 'gi');

const MIN_LITERAL_LENGTH = 6;

export function collectConfigSecrets(config) {
  return [config?.signingSecret, config?.ownerPassword, config?.staticBearerToken].filter(Boolean);
}

export function createRedactor(literalSecrets = []) {
  const literals = [...new Set(literalSecrets)]
    .filter((value) => typeof value === 'string' && value.length >= MIN_LITERAL_LENGTH)
    .sort((a, b) => b.length - a.length);

  return function redact(input) {
    let text = typeof input === 'string' ? input : String(input);
    for (const literal of literals) text = text.split(literal).join(REPLACEMENT);
    for (const pattern of PATTERNS) {
      text = text.replace(pattern, (match, prefix) => {
        if (/^(bearer|basic)$/i.test(prefix ?? '')) return `${prefix} ${REPLACEMENT}`;
        if (typeof prefix === 'string' && prefix.includes('://')) return `${prefix}${REPLACEMENT}@`;
        return REPLACEMENT;
      });
    }
    text = text.replace(KEY_VALUE, (_match, prefix) => `${prefix}${REPLACEMENT}`);
    text = text.replace(SPACED_FLAG, (_match, prefix) => `${prefix}${REPLACEMENT}`);
    return text;
  };
}

export function redactDeep(redact, value) {
  if (typeof value === 'string') return redact(value);
  if (Array.isArray(value)) return value.map((item) => redactDeep(redact, item));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, redactDeep(redact, item)]));
  }
  return value;
}
