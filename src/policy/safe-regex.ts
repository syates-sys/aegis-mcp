const MAX_REGEX_LEN = 256;

/**
 * Compile a policy regex while rejecting overlong patterns and nested-quantifier ReDoS constructs
 * such as `(a+)+`, `([a-z]*)*`, `(foo|bar+)+`, or `(a{1,5})+`.
 */
export function compileSafePolicyRegex(pattern: string, flags = "i"): RegExp {
  if (pattern.length > MAX_REGEX_LEN) {
    throw new Error(`[DENY] Policy regex exceeds max length (${pattern.length} > ${MAX_REGEX_LEN})`);
  }

  // Track group stack; flag if a group containing an inner quantifier is itself quantified on close
  const groupHasQuantifier: boolean[] = [];
  let inCharClass = false;

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") {
      i++;
      continue;
    }
    if (inCharClass) {
      if (ch === "]") inCharClass = false;
      continue;
    }
    if (ch === "[") {
      inCharClass = true;
      continue;
    }
    if (ch === "(") {
      groupHasQuantifier.push(false);
      continue;
    }
    if (ch === ")") {
      const innerHadQuant = groupHasQuantifier.pop() ?? false;
      const next = pattern[i + 1] ?? "";
      const outerQuantified = next === "+" || next === "*" || next === "{";
      if (innerHadQuant && outerQuantified) {
        throw new Error(`[DENY] Nested quantifier ReDoS pattern rejected in policy regex: "${pattern.slice(0, 64)}"`);
      }
      if (innerHadQuant && groupHasQuantifier.length > 0) {
        groupHasQuantifier[groupHasQuantifier.length - 1] = true;
      }
      continue;
    }
    if (ch === "+" || ch === "*" || ch === "?" || ch === "{") {
      // `?` right after `(` (e.g. `(?:`, `(?=`, `(?!`) or after another quantifier (`+?`, `*?`, `}?`) is not a standalone quantifier
      const prev = i > 0 ? pattern[i - 1] : "";
      if (ch === "?" && (prev === "(" || prev === "+" || prev === "*" || prev === "?" || prev === "}")) {
        continue;
      }
      if (ch === "{" && !/^\{\d+(?:,\d*)?\}/.test(pattern.slice(i))) {
        continue;
      }
      if (groupHasQuantifier.length > 0) {
        groupHasQuantifier[groupHasQuantifier.length - 1] = true;
      }
    }
  }

  return new RegExp(pattern, flags);
}
