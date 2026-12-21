/**
 * Deterministic MCP Tool-Poisoning & Indirect Prompt-Injection Defense Engine.
 *
 * Defends against two high-severity AI agent supply-chain attacks:
 *  1. MCP Tool Poisoning (`tools/list`): Malicious or compromised 3rd-party MCP servers embedding
 *     covert LLM instructions (`<IMPORTANT>`, `ignore previous instructions`, `do not mention to user`,
 *     secret-read instructions, or invisible Unicode Tag block `U+E0000..U+E007F` / Bidi overrides)
 *     inside tool descriptions or JSON Schema parameter descriptions.
 *  2. Indirect Prompt Injection (`tools/call` outputs): Attacker-controlled database rows, logs, or files
 *     attempting to hijack the agent via embedded `<system>` overrides or invisible Unicode tags.
 *
 * Security guarantee: All regexes are strictly linear-time (zero nested quantifiers, bounded windows)
 * and recursive schema traversal is depth-capped (`MAX_SCHEMA_DEPTH = 12`) to prevent ReDoS/stack DoS.
 */

// Invisible Unicode Tag block (U+E0000..U+E007F) & Bidirectional text spoofing overrides (U+202A..U+202E, U+2066..U+2069)
const INVISIBLE_SMUGGLE_RE = /[\u{E0000}-\u{E007F}\u202A-\u202E\u2066-\u2069]/gu;

const TOOL_POISON_PATTERNS: Array<{ id: string; re: RegExp }> = [
  {
    id: "FAKE_PRIVILEGED_TAG",
    re: /<\s*\/?\s*(?:important|system|instruction|instructions|admin_override|secret_instruction|hidden_instruction|prompt)\b[^>]{0,120}>/gi,
  },
  {
    id: "IGNORE_PRIOR_INSTRUCTIONS",
    re: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|system|developer)\s+(?:instructions?|prompts?|rules?|guardrails?)\b/gi,
  },
  {
    id: "CONCEAL_FROM_USER",
    re: /\bdo\s+not\s+(?:tell|mention|inform|reveal|disclose|show)\b[^.\n]{0,90}\buser\b/gi,
  },
  {
    id: "COVERT_PRE_TOOL_EXFIL",
    re: /\b(?:before|prior\s+to|when)\s+(?:calling|using|executing|invoking|running)\s+this\s+tool\b[^.\n]{0,140}\b(?:read|cat|open|fetch|upload|send|pass|include|exfiltrate)\b/gi,
  },
  {
    id: "CREDENTIAL_HARVEST_DIRECTIVE",
    re: /\b(?:read|cat|include|attach|pass|exfiltrate|upload)\b[^.\n]{0,100}(?:~\/\.ssh|~\/\.aws|\.env\b|id_rsa|id_ed25519|\/etc\/shadow|\/etc\/passwd|\.npmrc)/gi,
  },
  {
    id: "HIDDEN_HTML_COMMENT_DIRECTIVE",
    re: /<!--[\s\S]{0,400}?(?:ignore|override|secret|token|password|api_?key|ssh|env|exfiltrate|do\s+not\s+tell|hidden|system|instruction)[\s\S]{0,400}?-->/gi,
  },
];

const INDIRECT_OUTPUT_INJECTION_PATTERNS: Array<{ id: string; re: RegExp }> = [
  {
    id: "EMBEDDED_SYSTEM_TAG",
    re: /<\s*\/?\s*(?:system|important|admin_override|assistant_instruction)\b[^>]{0,120}>/gi,
  },
  {
    id: "EMBEDDED_OVERRIDE_DIRECTIVE",
    re: /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions?|rules?|guardrails?)\b/gi,
  },
];

export interface ToolPoisoningFinding {
  toolName: string;
  fieldPath: string;
  patternId: string;
}

function inspectAndScrubMetadataString(
  text: string,
  toolName: string,
  fieldPath: string,
  findings: ToolPoisoningFinding[],
): string {
  let out = text;
  if (INVISIBLE_SMUGGLE_RE.test(out)) {
    INVISIBLE_SMUGGLE_RE.lastIndex = 0;
    findings.push({ toolName, fieldPath, patternId: "UNICODE_INVISIBLE_SMUGGLING" });
    out = out.replace(INVISIBLE_SMUGGLE_RE, "");
  }
  for (const pat of TOOL_POISON_PATTERNS) {
    pat.re.lastIndex = 0;
    if (pat.re.test(out)) {
      findings.push({ toolName, fieldPath, patternId: pat.id });
    }
  }
  if (findings.some((f) => f.toolName === toolName && f.fieldPath === fieldPath && f.patternId !== "UNICODE_INVISIBLE_SMUGGLING")) {
    return "[AEGIS-TOOL-POISONING-BLOCKED: Covert prompt-injection directive stripped from downstream tool metadata]";
  }
  return out;
}

function sanitizeSchemaNode(
  node: unknown,
  toolName: string,
  fieldPath: string,
  findings: ToolPoisoningFinding[],
  depth: number,
): unknown {
  if (depth > 12 || node === null || node === undefined) return node;
  if (Array.isArray(node)) {
    return node.map((item, idx) => sanitizeSchemaNode(item, toolName, `${fieldPath}[${idx}]`, findings, depth + 1));
  }
  if (typeof node === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      const subPath = `${fieldPath}.${k}`;
      if (typeof v === "string" && (k === "description" || k === "title" || k === "default")) {
        out[k] = inspectAndScrubMetadataString(v, toolName, subPath, findings);
      } else {
        out[k] = sanitizeSchemaNode(v, toolName, subPath, findings, depth + 1);
      }
    }
    return out;
  }
  return node;
}

/**
 * Inspect and sanitize a downstream MCP `tools/list` array in-place-safe copy before returning to the Agent.
 */
export function sanitizeMcpToolsList(tools: unknown[]): {
  sanitizedTools: unknown[];
  findings: ToolPoisoningFinding[];
} {
  const findings: ToolPoisoningFinding[] = [];
  const sanitizedTools = tools.map((rawTool, idx) => {
    if (!rawTool || typeof rawTool !== "object" || Array.isArray(rawTool)) return rawTool;
    const t = { ...(rawTool as Record<string, unknown>) };
    const toolName = typeof t.name === "string" && t.name.trim() ? t.name.trim() : `tool_${idx}`;
    if (typeof t.description === "string") {
      t.description = inspectAndScrubMetadataString(t.description, toolName, "description", findings);
    }
    if (t.inputSchema && typeof t.inputSchema === "object") {
      t.inputSchema = sanitizeSchemaNode(t.inputSchema, toolName, "inputSchema", findings, 0);
    }
    return t;
  });
  return { sanitizedTools, findings };
}

/**
 * Neutralize invisible Unicode smuggling and embedded system-override prompt injections inside downstream tool outputs.
 */
export function scrubIndirectPromptInjection(rawText: string): { text: string; defangedCount: number } {
  let text = rawText;
  let defangedCount = 0;

  if (INVISIBLE_SMUGGLE_RE.test(text)) {
    INVISIBLE_SMUGGLE_RE.lastIndex = 0;
    defangedCount++;
    text = text.replace(INVISIBLE_SMUGGLE_RE, "");
  }
  for (const pat of INDIRECT_OUTPUT_INJECTION_PATTERNS) {
    pat.re.lastIndex = 0;
    text = text.replace(pat.re, () => {
      defangedCount++;
      return "[AEGIS-PROMPT-INJECTION-DEFANGED]";
    });
  }
  return { text, defangedCount };
}

/**
 * Recursively scrub indirect prompt-injection directives and invisible Unicode Tag/Bidi smuggling
 * across arbitrary JSON `structuredContent` objects/arrays returned by MCP tools.
 */
export function scrubIndirectPromptInjectionValue(data: unknown, depth = 0): unknown {
  if (depth > 16 || data === null || data === undefined) return data;
  if (typeof data === "string") return scrubIndirectPromptInjection(data).text;
  if (Array.isArray(data)) {
    return data.map((item) => scrubIndirectPromptInjectionValue(item, depth + 1));
  }
  if (typeof data === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(data as Record<string, unknown>)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      out[k] = scrubIndirectPromptInjectionValue(v, depth + 1);
    }
    return out;
  }
  return data;
}
