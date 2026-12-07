/**
 * Redacts a potentially sensitive string so that neither terminal output,
 * JSON logs, nor SARIF reports ever re-expose a leaked credential.
 */
export function redactSecret(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return "[empty]";
  }
  if (trimmed.length <= 8) {
    return "••••••••";
  }
  const prefix = trimmed.slice(0, 4);
  const suffix = trimmed.slice(-4);
  return `${prefix}••••${suffix}`;
}

/**
 * Computes Shannon entropy (bits per character) for detecting high-randomness
 * tokens and keys that do not match a known provider prefix.
 */
export function shannonEntropy(input: string): number {
  if (input.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
