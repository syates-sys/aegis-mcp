/**
 * Strict, zero-dependency Policy-as-Code YAML subset parser.
 * Supports:
 *  - Nested mappings via 2/4-space indentation
 *  - Block sequences (`- item`) and inline flow arrays (`["a", "b"]`)
 *  - Quoted strings (single & double with escapes), numbers, booleans, null
 *  - `#` comments outside quotes
 *
 * Security: Explicitly rejects YAML tags (`!tag` / `!!js/...`), anchors (`&`/`*`),
 * and duplicate keys to eliminate deserialization and alias-bomb risks.
 */

function stripInlineComment(line: string): string {
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < line.length) {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line.trimEnd();
}

function parseScalar(raw: string, lineNo: number): unknown {
  const s = raw.trim();
  if (s === "" || s === "null" || s === "~") return null;
  if (s === "{}") return {};
  if (s === "true") return true;
  if (s === "false") return false;
  if (s.startsWith("!") || s.startsWith("&") || s.startsWith("*")) {
    throw new Error(`YAML security error at line ${lineNo}: tags/anchors/aliases are forbidden ("${s.slice(0, 24)}")`);
  }
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    const items: unknown[] = [];
    let cur = "";
    let quote: "'" | '"' | null = null;
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (quote) {
        cur += ch;
        if (ch === "\\" && quote === '"' && i + 1 < inner.length) {
          cur += inner[++i];
          continue;
        }
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
        cur += ch;
        continue;
      }
      if (ch === ",") {
        items.push(parseScalar(cur, lineNo));
        cur = "";
        continue;
      }
      cur += ch;
    }
    if (quote) throw new Error(`Unterminated string in inline array at line ${lineNo}`);
    if (cur.trim() !== "") items.push(parseScalar(cur, lineNo));
    return items;
  }
  if (s.startsWith('"')) {
    if (!s.endsWith('"') || s.length < 2) throw new Error(`Unterminated double-quoted string at line ${lineNo}`);
    return JSON.parse(s) as string;
  }
  if (s.startsWith("'")) {
    if (!s.endsWith("'") || s.length < 2) throw new Error(`Unterminated single-quoted string at line ${lineNo}`);
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (/^[+-]?\d+(?:_\d+)*$/.test(s)) {
    return Number(s.replace(/_/g, ""));
  }
  if (/^[+-]?\d+\.\d+$/.test(s)) {
    return Number(s);
  }
  return s;
}

interface YamlLine {
  lineNo: number;
  indent: number;
  text: string;
}

export function parsePolicyYaml(src: string): Record<string, unknown> {
  const rawLines = src.split(/\r?\n/);
  const lines: YamlLine[] = [];
  for (let idx = 0; idx < rawLines.length; idx++) {
    const raw = rawLines[idx];
    if (raw.includes("\t")) {
      throw new Error(`YAML syntax error at line ${idx + 1}: tabs are not allowed for indentation`);
    }
    const noComment = stripInlineComment(raw);
    if (!noComment.trim()) continue;
    const indent = noComment.length - noComment.trimStart().length;
    lines.push({ lineNo: idx + 1, indent, text: noComment.trim() });
  }

  let cursor = 0;

  const parseBlock = (minIndent: number): unknown => {
    if (cursor >= lines.length) return {};
    const first = lines[cursor];
    if (first.indent < minIndent) return {};

    // Sequence block (`- item`)
    if (first.text === "-" || first.text.startsWith("- ")) {
      const seqIndent = first.indent;
      const arr: unknown[] = [];
      while (cursor < lines.length && lines[cursor].indent === seqIndent && (lines[cursor].text === "-" || lines[cursor].text.startsWith("- "))) {
        const ln = lines[cursor++];
        const valStr = ln.text.slice(1).trim();
        if (valStr) {
          arr.push(parseScalar(valStr, ln.lineNo));
        } else if (cursor < lines.length && lines[cursor].indent > seqIndent) {
          arr.push(parseBlock(lines[cursor].indent));
        } else {
          arr.push(null);
        }
      }
      return arr;
    }

    // Mapping block (`key: value`)
    const mapIndent = first.indent;
    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    while (cursor < lines.length && lines[cursor].indent === mapIndent) {
      const ln = lines[cursor];
      if (ln.text === "-" || ln.text.startsWith("- ")) break;
      const colonIdx = ln.text.indexOf(":");
      if (colonIdx <= 0) {
        throw new Error(`YAML syntax error at line ${ln.lineNo}: expected "key: value", got "${ln.text.slice(0, 32)}"`);
      }
      const keyRaw = ln.text.slice(0, colonIdx).trim();
      const key =
        (keyRaw.startsWith('"') && keyRaw.endsWith('"')) || (keyRaw.startsWith("'") && keyRaw.endsWith("'"))
          ? keyRaw.slice(1, -1)
          : keyRaw;
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        throw new Error(`YAML security error at line ${ln.lineNo}: forbidden key "${key}"`);
      }
      if (key in obj) {
        throw new Error(`YAML syntax error at line ${ln.lineNo}: duplicate key "${key}"`);
      }
      const rest = ln.text.slice(colonIdx + 1).trim();
      cursor++;
      if (rest !== "") {
        obj[key] = parseScalar(rest, ln.lineNo);
      } else if (
        cursor < lines.length &&
        (lines[cursor].indent > mapIndent ||
          (lines[cursor].indent === mapIndent && (lines[cursor].text === "-" || lines[cursor].text.startsWith("- "))))
      ) {
        obj[key] = parseBlock(lines[cursor].indent);
      } else {
        obj[key] = {};
      }
    }
    return { ...obj };
  };

  const root = parseBlock(0);
  if (cursor < lines.length) {
    throw new Error(`YAML indentation error at line ${lines[cursor].lineNo}`);
  }
  if (!root || typeof root !== "object" || Array.isArray(root)) {
    throw new Error("YAML policy root must be a mapping object");
  }
  return root as Record<string, unknown>;
}
