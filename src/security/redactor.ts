/**
 * Deterministic payload & string secret/PII redaction engine.
 * Ensures credentials and sensitive fields never enter LLM context windows—
 * across pure JSON, mixed header+JSON outputs, and TSV tabular outputs.
 */
export function redactTextSecrets(text: string): string {
  return text
    .replace(/(mongodb(?:\+srv)?|mysql|postgres(?:ql)?|redis):\/\/([^:\s]+):([^@\s]+)@/gi, "$1://$2:***@")
    .replace(/(Authorization:\s*Bearer\s+)[A-Za-z0-9._-]+/gi, "$1***")
    .replace(/(["']?(?:password|passwd|secret|api_?key|access_?token)["']?\s*[:=]\s*["'])([^"']+)(["'])/gi, "$1***$3");
}

export function maskScalar(val: unknown): string {
  if (val === null || val === undefined) return "***";
  const s = String(val);
  if (s === "***") return "***";
  if (s.length <= 4) return "***";
  return `${s.slice(0, 2)}***${s.slice(-2)}`;
}

function matchesRedactField(colName: string, fieldSet: Set<string>): boolean {
  const lower = colName.trim().toLowerCase();
  if (!lower) return false;
  if (fieldSet.has(lower)) return true;
  for (const f of fieldSet) {
    if (lower.endsWith(`_${f}`)) return true;
  }
  return false;
}

export function redactValue(data: unknown, redactFields: string[] = []): unknown {
  const fieldSet = new Set(redactFields.map((f) => f.trim().toLowerCase()).filter(Boolean));
  const walk = (node: unknown): unknown => {
    if (node === null || node === undefined) return node;
    if (typeof node === "string") return redactTextSecrets(node);
    if (Array.isArray(node)) return node.map(walk);
    if (typeof node === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
        out[k] = matchesRedactField(k, fieldSet) ? maskScalar(v) : walk(v);
      }
      return out;
    }
    return node;
  };
  return walk(data);
}

/**
 * Redact sensitive fields across:
 *  1. Pure JSON payloads
 *  2. Mixed text + JSON documents (e.g. `[ENV: PROD]\nMongo...\n[{ "phone": "415..." }]`)
 *  3. Tab-separated (TSV) query results (e.g. `uid\tphone\n4201\t4155550199`)
 */
export function redactStructuredText(rawText: string, redactFields: string[] = []): string {
  let text = redactTextSecrets(rawText);
  const fieldList = redactFields.map((f) => f.trim().toLowerCase()).filter(Boolean);
  if (fieldList.length === 0) return text;
  const fieldSet = new Set(fieldList);

  // 1. Fast path: pure JSON
  try {
    const parsed = JSON.parse(text);
    return JSON.stringify(redactValue(parsed, fieldList), null, 2);
  } catch {
    // Continue to mixed-text / TSV redaction
  }

  // 2. Redact JSON-style `"key": "value"` or `"key": 12345` inside mixed text headers
  const escapedAlternation = fieldList.map((f) => f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
  const jsonPairRe = new RegExp(
    `(["'](?:[a-zA-Z0-9_]*_)?(?:${escapedAlternation})["']\\s*:\\s*)(?:"([^"\\\\]*(?:\\\\.[^"\\\\]*)*)"|([0-9]{4,}))`,
    "gi",
  );
  text = text.replace(jsonPairRe, (_full, prefix: string, strVal?: string, numVal?: string) => {
    if (strVal !== undefined) return `${prefix}"${maskScalar(strVal)}"`;
    if (numVal !== undefined) return `${prefix}"${maskScalar(numVal)}"`;
    return _full;
  });

  // 3. Redact TSV tables where a tab-separated header row contains sensitive column names
  const lines = text.split("\n");
  let activeSensitiveCols: Set<number> | null = null;
  let activeColCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("## [") || trimmed.startsWith("[ENV:") || trimmed.startsWith("[meta:")) {
      activeSensitiveCols = null;
      activeColCount = 0;
      continue;
    }
    if (!line.includes("\t")) {
      continue;
    }
    const cells = line.split("\t");
    if (activeSensitiveCols === null) {
      const matchedIdxs = new Set<number>();
      for (let c = 0; c < cells.length; c++) {
        if (matchesRedactField(cells[c], fieldSet)) {
          matchedIdxs.add(c);
        }
      }
      if (matchedIdxs.size > 0) {
        activeSensitiveCols = matchedIdxs;
        activeColCount = cells.length;
      }
    } else if (cells.length === activeColCount) {
      for (const colIdx of activeSensitiveCols) {
        if (colIdx < cells.length && cells[colIdx] !== "" && cells[colIdx] !== "NULL") {
          cells[colIdx] = maskScalar(cells[colIdx]);
        }
      }
      lines[i] = cells.join("\t");
    } else {
      activeSensitiveCols = null;
      activeColCount = 0;
    }
  }

  return lines.join("\n");
}
