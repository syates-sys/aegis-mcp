use std::collections::HashMap;
use std::io::{self, BufRead, Read, Write};

/// Deterministic, zero-dependency policy kernel for AegisMCP.
///
/// Protocol (stdin -> stdout JSON):
///   Input:  {"env":"prod"|"test","mode":"strict_read_only"|"guarded_crud","protocol":"sql"|"mongo"|"redis","statement":"..."}
///   Output: {"decision":"ALLOW"|"DENY","ruleId":"...","reason":"...","isMutation":bool,"kernel":"rust-native"}
///
/// Security invariants (designed to map 1:1 to Verus/Rattle `requires`/`ensures` contracts):
///   1. Fail-closed: malformed JSON, empty env, unknown mode, or unknown protocol => DENY.
///   2. mode == "strict_read_only" => isMutation == false for every ALLOW.
///   3. SQL multi-statement `;`, executable comments `/*!`, optimizer hints `/*+`,
///      backslash commands, ANSI quote smuggling, and system-schema access/writes => always DENY.
///   4. SQL guarded_crud UPDATE/DELETE without top-level WHERE => always DENY.
///   5. Mongo empty filter `{}` on updateMany/deleteMany, drop(), system.*, $where/$eval/$out/$merge => always DENY.
///   6. Redis KEYS/FLUSHDB/FLUSHALL/EVAL/CONFIG/SHUTDOWN => always DENY.

#[derive(Debug, PartialEq)]
struct Decision {
    decision: &'static str,
    rule_id: &'static str,
    reason: String,
    is_mutation: bool,
}

fn deny(rule_id: &'static str, reason: impl Into<String>) -> Decision {
    Decision {
        decision: "DENY",
        rule_id,
        reason: reason.into(),
        is_mutation: false,
    }
}

fn allow(rule_id: &'static str, reason: impl Into<String>, is_mutation: bool) -> Decision {
    Decision {
        decision: "ALLOW",
        rule_id,
        reason: reason.into(),
        is_mutation,
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Strict top-level JSON object parser supporting full \uXXXX (including surrogate pairs)
/// and ignoring nested keys inside string values (prevents JSON key-smuggling).
fn parse_top_level_json_strings(src: &str) -> Result<HashMap<String, String>, &'static str> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    let skip_ws = |idx: &mut usize| {
        while *idx < n && bytes[*idx].is_ascii_whitespace() {
            *idx += 1;
        }
    };

    fn parse_hex4(bytes: &[u8], idx: usize) -> Result<u16, &'static str> {
        if idx + 4 > bytes.len() {
            return Err("Truncated \\u escape");
        }
        let s = std::str::from_utf8(&bytes[idx..idx + 4]).map_err(|_| "Invalid UTF-8 in \\u")?;
        u16::from_str_radix(s, 16).map_err(|_| "Invalid hex in \\u")
    }

    fn parse_str(src: &str, bytes: &[u8], idx: &mut usize) -> Result<String, &'static str> {
        if *idx >= bytes.len() || bytes[*idx] != b'"' {
            return Err("Expected opening quote");
        }
        *idx += 1;
        let mut out = String::new();
        while *idx < bytes.len() {
            let b = bytes[*idx];
            if b == b'\\' {
                *idx += 1;
                if *idx >= bytes.len() {
                    return Err("Unterminated escape");
                }
                match bytes[*idx] {
                    b'"' => { out.push('"'); *idx += 1; }
                    b'\\' => { out.push('\\'); *idx += 1; }
                    b'/' => { out.push('/'); *idx += 1; }
                    b'b' => { out.push('\u{0008}'); *idx += 1; }
                    b'f' => { out.push('\u{000C}'); *idx += 1; }
                    b'n' => { out.push('\n'); *idx += 1; }
                    b'r' => { out.push('\r'); *idx += 1; }
                    b't' => { out.push('\t'); *idx += 1; }
                    b'u' => {
                        *idx += 1;
                        let code = parse_hex4(bytes, *idx)?;
                        *idx += 4;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if *idx + 6 <= bytes.len() && bytes[*idx] == b'\\' && bytes[*idx + 1] == b'u' {
                                *idx += 2;
                                let low = parse_hex4(bytes, *idx)?;
                                *idx += 4;
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let cp = 0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                    if let Some(ch) = char::from_u32(cp) {
                                        out.push(ch);
                                        continue;
                                    }
                                }
                            }
                            return Err("Invalid UTF-16 surrogate pair");
                        }
                        let ch = char::from_u32(code as u32).ok_or("Invalid unicode scalar")?;
                        out.push(ch);
                    }
                    _ => return Err("Invalid JSON escape sequence"),
                }
                continue;
            }
            if b == b'"' {
                *idx += 1;
                return Ok(out);
            }
            let ch = src[*idx..].chars().next().ok_or("Invalid UTF-8")?;
            out.push(ch);
            *idx += ch.len_utf8();
        }
        Err("Unterminated JSON string")
    }

    fn skip_value(src: &str, bytes: &[u8], idx: &mut usize, depth: usize) -> Result<(), &'static str> {
        if depth > 32 {
            return Err("JSON nesting too deep");
        }
        while *idx < bytes.len() && bytes[*idx].is_ascii_whitespace() {
            *idx += 1;
        }
        if *idx >= bytes.len() {
            return Err("Unexpected EOF in JSON value");
        }
        match bytes[*idx] {
            b'"' => { let _ = parse_str(src, bytes, idx)?; Ok(()) }
            b'{' => {
                *idx += 1;
                loop {
                    while *idx < bytes.len() && bytes[*idx].is_ascii_whitespace() { *idx += 1; }
                    if *idx < bytes.len() && bytes[*idx] == b'}' { *idx += 1; return Ok(()); }
                    let _ = parse_str(src, bytes, idx)?;
                    while *idx < bytes.len() && bytes[*idx].is_ascii_whitespace() { *idx += 1; }
                    if *idx >= bytes.len() || bytes[*idx] != b':' { return Err("Expected ':'"); }
                    *idx += 1;
                    skip_value(src, bytes, idx, depth + 1)?;
                    while *idx < bytes.len() && bytes[*idx].is_ascii_whitespace() { *idx += 1; }
                    if *idx < bytes.len() && bytes[*idx] == b',' { *idx += 1; } else if *idx < bytes.len() && bytes[*idx] == b'}' { *idx += 1; return Ok(()); } else { return Err("Expected ',' or '}'"); }
                }
            }
            b'[' => {
                *idx += 1;
                loop {
                    while *idx < bytes.len() && bytes[*idx].is_ascii_whitespace() { *idx += 1; }
                    if *idx < bytes.len() && bytes[*idx] == b']' { *idx += 1; return Ok(()); }
                    skip_value(src, bytes, idx, depth + 1)?;
                    while *idx < bytes.len() && bytes[*idx].is_ascii_whitespace() { *idx += 1; }
                    if *idx < bytes.len() && bytes[*idx] == b',' { *idx += 1; } else if *idx < bytes.len() && bytes[*idx] == b']' { *idx += 1; return Ok(()); } else { return Err("Expected ',' or ']'"); }
                }
            }
            _ => {
                while *idx < bytes.len() && !matches!(bytes[*idx], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t') {
                    *idx += 1;
                }
                Ok(())
            }
        }
    }

    skip_ws(&mut i);
    if i >= n || bytes[i] != b'{' {
        return Err("Expected JSON object");
    }
    i += 1;

    let mut map = HashMap::new();
    loop {
        skip_ws(&mut i);
        if i < n && bytes[i] == b'}' {
            i += 1;
            break;
        }
        let key = parse_str(src, bytes, &mut i)?;
        skip_ws(&mut i);
        if i >= n || bytes[i] != b':' {
            return Err("Expected ':' after key");
        }
        i += 1;
        skip_ws(&mut i);
        if i < n && bytes[i] == b'"' {
            let val = parse_str(src, bytes, &mut i)?;
            map.insert(key, val);
        } else {
            skip_value(src, bytes, &mut i, 0)?;
        }
        skip_ws(&mut i);
        if i < n && bytes[i] == b',' {
            i += 1;
        } else if i < n && bytes[i] == b'}' {
            i += 1;
            break;
        } else {
            return Err("Expected ',' or '}' in JSON object");
        }
    }
    skip_ws(&mut i);
    if i != n {
        return Err("Trailing garbage after JSON object");
    }
    Ok(map)
}

fn contains_word_ci(haystack: &str, word: &str) -> bool {
    let h = haystack.to_ascii_uppercase();
    let w = word.to_ascii_uppercase();
    let hb = h.as_bytes();
    let wb = w.as_bytes();
    if wb.is_empty() || hb.len() < wb.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0;
    while i + wb.len() <= hb.len() {
        if &hb[i..i + wb.len()] == wb {
            let left_ok = i == 0 || !is_word(hb[i - 1]);
            let right_ok = i + wb.len() == hb.len() || !is_word(hb[i + wb.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Mask scalar function calls like `REPLACE(...)` or `INSERT(...)` and `CHARACTER SET`
/// without masking standalone `REPLACE INTO` / `INSERT INTO` / `SET` clauses.
fn fnv1a_hex8(s: &str) -> String {
    let mut h: u32 = 0x811c9dc5;
    for b in s.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    format!("{:08X}", h)
}

fn mask_postgres_on_conflict_do(kw_safe: &str) -> String {
    // Mask standard PostgreSQL/SQLite `ON CONFLICT ... DO NOTHING` and `ON CONFLICT ... DO UPDATE SET`
    // inside INSERT upserts so `DO` and `UPDATE SET` do not false-positive admin/CTE checks,
    // while keeping standalone `DO $$...$$` and writable-CTE `UPDATE <tbl> SET` strictly blocked.
    let tokens: Vec<&str> = kw_safe.split_whitespace().collect();
    let mut saw_on_conflict = false;
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0usize;
    while i < tokens.len() {
        if i + 1 < tokens.len()
            && tokens[i].eq_ignore_ascii_case("ON")
            && tokens[i + 1].eq_ignore_ascii_case("CONFLICT")
        {
            saw_on_conflict = true;
            out.push(tokens[i]);
            out.push(tokens[i + 1]);
            i += 2;
            continue;
        }
        if saw_on_conflict && tokens[i].eq_ignore_ascii_case("DO") {
            if i + 1 < tokens.len() && tokens[i + 1].eq_ignore_ascii_case("NOTHING") {
                out.push("_upsert_nothing_");
                i += 2;
                continue;
            }
            if i + 2 < tokens.len()
                && tokens[i + 1].eq_ignore_ascii_case("UPDATE")
                && tokens[i + 2].eq_ignore_ascii_case("SET")
            {
                out.push("_upsert_set_");
                i += 3;
                continue;
            }
        }
        out.push(tokens[i]);
        i += 1;
    }
    out.join(" ")
}

fn mask_benign_sql_constructs(kw_safe: &str) -> String {
    let chars: Vec<char> = kw_safe.chars().collect();
    let n = chars.len();
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::with_capacity(kw_safe.len());
    let mut i = 0;

    while i < n {
        if is_word(chars[i]) {
            let start = i;
            while i < n && is_word(chars[i]) {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let upper = word.to_ascii_uppercase();
            if upper == "REPLACE" || upper == "INSERT" {
                let mut j = i;
                while j < n && chars[j].is_whitespace() {
                    j += 1;
                }
                if j < n && chars[j] == '(' {
                    out.push_str("_fn_");
                    continue;
                }
            }
            if upper == "CHARACTER" {
                let mut j = i;
                while j < n && chars[j].is_whitespace() {
                    j += 1;
                }
                let k_start = j;
                while j < n && is_word(chars[j]) {
                    j += 1;
                }
                let next_word: String = chars[k_start..j].iter().collect();
                if next_word.eq_ignore_ascii_case("SET") {
                    out.push_str("_charset_");
                    i = j;
                    continue;
                }
            }
            out.push_str(&word);
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Lexer-aware stripping of trailing regular comments and a single trailing semicolon.
fn strip_trailing_comments_and_semi(raw: &str) -> String {
    let chars: Vec<char> = raw.trim().chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut last_code_end = 0usize;
    let mut prev_before_semi = 0usize;
    let mut last_token_is_semi = false;

    while i < n {
        let ch = chars[i];
        let next = if i + 1 < n { chars[i + 1] } else { '\0' };

        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            let q = ch;
            i += 1;
            while i < n {
                if chars[i] == '\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if chars[i] == q {
                    if i + 1 < n && chars[i + 1] == q {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            last_code_end = i;
            last_token_is_semi = false;
            continue;
        }
        if ch == '`' {
            i += 1;
            while i < n {
                if chars[i] == '`' {
                    if i + 1 < n && chars[i + 1] == '`' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            last_code_end = i;
            last_token_is_semi = false;
            continue;
        }
        if ch == '$' {
            if let Some((tag_len, end_pos)) = match_dollar_quote(&chars, i) {
                let _ = tag_len;
                if let Some(after) = end_pos {
                    i = after;
                    last_code_end = i;
                    last_token_is_semi = false;
                    continue;
                }
            }
        }
        if ch == '-' && next == '-' {
            let third = if i + 2 < n { chars[i + 2] } else { ' ' };
            if third.is_whitespace() || (third as u32) < 0x20 {
                i += 2;
                while i < n && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
        }
        if ch == '#' {
            i += 1;
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && next == '*' {
            let third = if i + 2 < n { chars[i + 2] } else { '\0' };
            if third != '!' && third != '+' {
                let mut j = i + 2;
                let mut closed = false;
                while j + 1 < n {
                    if chars[j] == '*' && chars[j + 1] == '/' {
                        j += 2;
                        closed = true;
                        break;
                    }
                    j += 1;
                }
                if closed {
                    i = j;
                    continue;
                }
            }
        }
        if ch == ';' {
            prev_before_semi = last_code_end;
            last_token_is_semi = true;
            last_code_end = i + 1;
            i += 1;
            continue;
        }
        last_token_is_semi = false;
        last_code_end = i + 1;
        i += 1;
    }

    let end = if last_token_is_semi { prev_before_semi } else { last_code_end };
    chars[..end].iter().collect::<String>().trim_end().to_string()
}

/// Match PostgreSQL dollar-quoted strings `$$...$$` or `$tag$...$tag$` (where tag starts with ASCII letter or `_`, NOT digit `$1`).
/// Returns `Some((opener_len, Some(after_closer_idx)))` if closed, `Some((opener_len, None))` if unclosed, or `None` if not a dollar quote opener.
fn match_dollar_quote(chars: &[char], start: usize) -> Option<(usize, Option<usize>)> {
    let n = chars.len();
    if start >= n || chars[start] != '$' {
        return None;
    }
    let mut j = start + 1;
    if j < n && chars[j] == '$' {
        // Empty tag `$$`
        j += 1;
    } else if j < n && (chars[j].is_ascii_alphabetic() || chars[j] == '_') {
        j += 1;
        while j < n && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
            j += 1;
        }
        if j >= n || chars[j] != '$' {
            return None;
        }
        j += 1;
    } else {
        return None;
    }
    let tag: Vec<char> = chars[start..j].to_vec();
    let tlen = tag.len();
    let mut k = j;
    while k + tlen <= n {
        if chars[k..k + tlen] == tag[..] {
            return Some((tlen, Some(k + tlen)));
        }
        k += 1;
    }
    Some((tlen, None))
}

#[derive(Clone, Copy)]
struct BoolApprox {
    taut: bool,
    contra: bool,
}

/// Tokenize a normalized SQL WHERE fragment (after `scan_sql`) into uppercase lexical atoms.
fn tokenize_where_expr(clause: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = clause.chars().collect();
    let n = chars.len();
    let mut i = 0;
    while i < n {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '(' || ch == ')' || ch == ',' {
            out.push(ch.to_string());
            i += 1;
            continue;
        }
        if ch == '\'' && i + 1 < n && chars[i + 1] == '\'' {
            out.push("''".to_string());
            i += 2;
            continue;
        }
        if ch == '$' && i + 1 < n && chars[i + 1].is_ascii_digit() {
            let s = i;
            i += 1;
            while i < n && chars[i].is_ascii_digit() {
                i += 1;
            }
            out.push(chars[s..i].iter().collect());
            continue;
        }
        if ch == '?' {
            out.push("?".to_string());
            i += 1;
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let s = i;
            while i < n && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '.' || chars[i] == '$') {
                i += 1;
            }
            out.push(chars[s..i].iter().collect::<String>().to_ascii_uppercase());
            continue;
        }
        if ch.is_ascii_digit() {
            let s = i;
            while i < n && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            out.push(chars[s..i].iter().collect());
            continue;
        }
        if i + 2 < n && chars[i] == '<' && chars[i + 1] == '=' && chars[i + 2] == '>' {
            out.push("<=>".to_string());
            i += 3;
            continue;
        }
        if i + 1 < n {
            let two: String = chars[i..i + 2].iter().collect();
            if two == "!=" || two == "<>" || two == "<=" || two == ">=" {
                out.push(two);
                i += 2;
                continue;
            }
        }
        out.push(ch.to_string());
        i += 1;
    }
    out
}

fn is_non_col_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "TRUE"
            | "FALSE"
            | "NULL"
            | "IS"
            | "NOT"
            | "AND"
            | "OR"
            | "IN"
            | "BINARY"
            | "UNKNOWN"
            | "LIKE"
            | "ILIKE"
            | "SIMILAR"
            | "TO"
            | "BETWEEN"
            | "ESCAPE"
            | "REGEXP"
            | "RLIKE"
            | "DIV"
            | "MOD"
            | "XOR"
            | "_LIST_"
    )
}

fn is_col_or_param_token(tok: &str) -> bool {
    if tok == "?" || tok.starts_with('$') || tok == "_TUPLE_COL_" {
        return true;
    }
    if tok == "_SUBQ_" || tok == "_LIST_" || tok == "''" || tok.starts_with("_STR_") {
        return false;
    }
    let first = tok.chars().next().unwrap_or('\0');
    (first.is_ascii_alphabetic() || first == '_') && !is_non_col_keyword(tok)
}

/// Collapse non-boolean parentheses (subqueries `(SELECT ...)`, `IN (...)`, `EXISTS (...)`, function calls `COALESCE(a, b)`,
/// tuples `(a, b)`, and single-token wrappers `("id")`) so remaining `(` / `)` are pure boolean grouping parentheses.
fn normalize_where_tokens(raw: Vec<String>) -> Result<Vec<String>, ()> {
    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == "(" {
            let mut depth = 0i32;
            let mut close = None;
            let mut j = i;
            while j < raw.len() {
                if raw[j] == "(" {
                    depth += 1;
                } else if raw[j] == ")" {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(j);
                        break;
                    }
                }
                j += 1;
            }
            let end = close.ok_or(())?;
            let inner = &raw[i + 1..end];
            if inner.is_empty() {
                return Err(());
            }

            let first_inner = inner[0].as_str();
            let prev = out.last().map(String::as_str).unwrap_or("");
            let prev_is_func_or_pred = !prev.is_empty()
                && (prev.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false))
                && !matches!(prev, "AND" | "OR" | "NOT" | "WHERE");

            if first_inner == "SELECT" || first_inner == "WITH" {
                out.push("_SUBQ_".to_string());
                i = end + 1;
                continue;
            }
            if prev_is_func_or_pred {
                if prev == "IN" || prev == "EXISTS" || prev == "ANY" || prev == "SOME" || prev == "ALL" {
                    out.push("_LIST_".to_string());
                } else {
                    // Merge scalar function call `LOWER(email)` into a single deterministic identifier token
                    let fn_name = out.pop().unwrap();
                    let has_col = inner.iter().any(|t| is_col_or_param_token(t));
                    let tag = if has_col {
                        format!("_FN_{}_{}_", fn_name, inner.join("_"))
                    } else {
                        format!("_STR_FN_{}_{}_", fn_name, inner.join("_"))
                    };
                    out.push(tag);
                }
                i = end + 1;
                continue;
            }
            if inner.iter().any(|t| t == ",") {
                let has_col = inner.iter().any(|t| is_col_or_param_token(t));
                out.push(if has_col { "_TUPLE_COL_".to_string() } else { "_LIST_".to_string() });
                i = end + 1;
                continue;
            }
            if inner.len() == 1 {
                out.push(inner[0].clone());
                i = end + 1;
                continue;
            }
        }
        out.push(raw[i].clone());
        i += 1;
    }
    Ok(out)
}

fn eval_atomic_predicate(atom: &[String]) -> BoolApprox {
    if atom.is_empty() {
        return BoolApprox { taut: true, contra: false };
    }
    if atom.iter().any(|t| t == "EXISTS" || t == "_SUBQ_") {
        if atom.len() == 3 && (atom[1] == "=" || atom[1] == "<=>") && atom[0] == atom[2] {
            return BoolApprox { taut: true, contra: false };
        }
        return BoolApprox { taut: false, contra: false };
    }
    if atom.len() == 3 && (atom[1] == "=" || atom[1] == "<=>") && atom[0] == atom[2] {
        return BoolApprox { taut: true, contra: false };
    }
    if atom.len() == 3 && (atom[1] == "!=" || atom[1] == "<>") && atom[0] == atom[2] {
        return BoolApprox { taut: false, contra: true };
    }
    let has_col = atom.iter().any(|t| is_col_or_param_token(t));
    if !has_col {
        if atom.len() == 3 {
            let op = atom[1].as_str();
            if op == "=" || op == "<=>" {
                return BoolApprox { taut: atom[0] == atom[2], contra: atom[0] != atom[2] };
            }
            if op == "!=" || op == "<>" {
                return BoolApprox { taut: atom[0] != atom[2], contra: atom[0] == atom[2] };
            }
            if matches!(op, "<" | "<=" | ">" | ">=") {
                if let (Ok(lv), Ok(rv)) = (atom[0].parse::<f64>(), atom[2].parse::<f64>()) {
                    let ok = match op {
                        "<" => lv < rv,
                        "<=" => lv <= rv,
                        ">" => lv > rv,
                        _ => lv >= rv,
                    };
                    return BoolApprox { taut: ok, contra: !ok };
                }
            }
        }
        let joined = atom.join(" ");
        if matches!(joined.as_str(), "FALSE" | "0" | "NULL" | "NOT TRUE" | "NOT 1") {
            return BoolApprox { taut: false, contra: true };
        }
        return BoolApprox { taut: true, contra: false };
    }
    BoolApprox { taut: false, contra: false }
}

/// Recursive Kleene 3-valued (`tautology` / `contradiction` / `contingent`) boolean evaluator over `OR`, `AND`, `NOT (...)`, and `(...)`.
/// Accurately blocks `WHERE id = 1 OR (1 = 1)` and `WHERE NOT (id = 1 AND 1 = 0)` while allowing ORM `WHERE ("id" = 42)` and `WHERE (1=1) AND (id = 42)`.
fn has_tautology_where(kw_safe: &str) -> bool {
    let upper = kw_safe.to_ascii_uppercase();
    let bytes = upper.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';

    // 1. Locate top-level `WHERE` at parenthesis depth 0
    let mut depth = 0i32;
    let mut where_end = None;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'(' {
            depth += 1;
            idx += 1;
            continue;
        }
        if bytes[idx] == b')' {
            if depth > 0 {
                depth -= 1;
            }
            idx += 1;
            continue;
        }
        if depth == 0 && idx + 5 <= bytes.len() && &bytes[idx..idx + 5] == b"WHERE" {
            let l = idx == 0 || !is_word(bytes[idx - 1]);
            let r = idx + 5 == bytes.len() || !is_word(bytes[idx + 5]);
            if l && r {
                where_end = Some(idx + 5);
                break;
            }
        }
        idx += 1;
    }
    let Some(w_start) = where_end else { return false };
    let rest = &upper[w_start..];

    // 2. Truncate at top-level (depth 0) trailing clauses (`ORDER`, `LIMIT`, `RETURNING`, `OFFSET`, `FOR`)
    let rbytes = rest.as_bytes();
    let mut clause_end = rbytes.len();
    let mut d2 = 0i32;
    let mut p = 0usize;
    while p < rbytes.len() {
        if rbytes[p] == b'(' {
            d2 += 1;
            p += 1;
            continue;
        }
        if rbytes[p] == b')' {
            if d2 > 0 {
                d2 -= 1;
            }
            p += 1;
            continue;
        }
        if d2 == 0 {
            for kw in ["ORDER", "LIMIT", "RETURNING", "OFFSET", "FOR"] {
                let kb = kw.as_bytes();
                if p + kb.len() <= rbytes.len() && &rbytes[p..p + kb.len()] == kb {
                    let l = p == 0 || !is_word(rbytes[p - 1]);
                    let r = p + kb.len() == rbytes.len() || !is_word(rbytes[p + kb.len()]);
                    if l && r && p < clause_end {
                        clause_end = p;
                    }
                }
            }
            if clause_end == p {
                break;
            }
        }
        p += 1;
    }

    let trimmed = rest[..clause_end].trim();
    if trimmed.is_empty() {
        return true;
    }

    let raw_tokens = tokenize_where_expr(trimmed);
    let Ok(mut tokens) = normalize_where_tokens(raw_tokens) else {
        return true;
    };
    // Repeatedly unwrap single-token parens `( X )` -> `X` after function normalization
    loop {
        let mut changed = false;
        let mut next_toks = Vec::with_capacity(tokens.len());
        let mut k = 0usize;
        while k < tokens.len() {
            if k + 2 < tokens.len() && tokens[k] == "(" && tokens[k + 2] == ")" && tokens[k + 1] != "(" && tokens[k + 1] != ")" {
                next_toks.push(tokens[k + 1].clone());
                k += 3;
                changed = true;
            } else {
                next_toks.push(tokens[k].clone());
                k += 1;
            }
        }
        tokens = next_toks;
        if !changed {
            break;
        }
    }

    struct Parser<'a> {
        toks: &'a [String],
        pos: usize,
    }
    impl<'a> Parser<'a> {
        fn parse_or(&mut self) -> Result<BoolApprox, ()> {
            let mut left = self.parse_and()?;
            while self.pos < self.toks.len() && self.toks[self.pos] == "OR" {
                self.pos += 1;
                let right = self.parse_and()?;
                left = BoolApprox {
                    taut: left.taut || right.taut,
                    contra: left.contra && right.contra,
                };
            }
            Ok(left)
        }
        fn parse_and(&mut self) -> Result<BoolApprox, ()> {
            let mut left = self.parse_factor()?;
            while self.pos < self.toks.len() && self.toks[self.pos] == "AND" {
                self.pos += 1;
                let right = self.parse_factor()?;
                left = BoolApprox {
                    taut: left.taut && right.taut,
                    contra: left.contra || right.contra,
                };
            }
            Ok(left)
        }
        fn parse_factor(&mut self) -> Result<BoolApprox, ()> {
            if self.pos >= self.toks.len() {
                return Err(());
            }
            if self.toks[self.pos] == "NOT" && self.pos + 1 < self.toks.len() && self.toks[self.pos + 1] == "(" {
                self.pos += 2;
                let inner = self.parse_or()?;
                if self.pos >= self.toks.len() || self.toks[self.pos] != ")" {
                    return Err(());
                }
                self.pos += 1;
                return Ok(BoolApprox {
                    taut: inner.contra,
                    contra: inner.taut,
                });
            }
            if self.toks[self.pos] == "(" {
                self.pos += 1;
                let inner = self.parse_or()?;
                if self.pos >= self.toks.len() || self.toks[self.pos] != ")" {
                    return Err(());
                }
                self.pos += 1;
                return Ok(inner);
            }
            let start = self.pos;
            let mut between_pending = false;
            while self.pos < self.toks.len() {
                let t = self.toks[self.pos].as_str();
                if t == ")" || t == "OR" {
                    break;
                }
                if t == "BETWEEN" {
                    between_pending = true;
                } else if t == "AND" {
                    if between_pending {
                        between_pending = false;
                        self.pos += 1;
                        continue;
                    }
                    break;
                }
                self.pos += 1;
            }
            if self.pos == start {
                return Err(());
            }
            Ok(eval_atomic_predicate(&self.toks[start..self.pos]))
        }
    }

    let mut parser = Parser { toks: &tokens, pos: 0 };
    match parser.parse_or() {
        Ok(res) if parser.pos == tokens.len() => res.taut,
        _ => true, // Fail-closed on malformed/unbalanced boolean structure
    }
}

fn scan_sql(raw: &str, no_backslash_escape: bool) -> Result<(String, String, String), (&'static str, &'static str)> {
    let sql = strip_trailing_comments_and_semi(raw);
    if sql.is_empty() {
        return Err(("SQL_EMPTY", "Empty SQL statement"));
    }
    let chars: Vec<char> = sql.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut depth: i32 = 0;
    let mut stripped = String::new();
    let mut kw_safe = String::new();

    while i < n {
        let ch = chars[i];
        let next = if i + 1 < n { chars[i + 1] } else { '\0' };

        if ch == '\'' || ch == '"' {
            let q = ch;
            let mut inner = String::new();
            i += 1;
            let mut closed = false;
            while i < n {
                if !no_backslash_escape && chars[i] == '\\' {
                    if i + 1 >= n {
                        break;
                    }
                    inner.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if chars[i] == q {
                    if i + 1 < n && chars[i + 1] == q {
                        inner.push(q);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                inner.push(chars[i]);
                i += 1;
            }
            if !closed && !no_backslash_escape {
                return Err(("SQL_UNTERMINATED_STR", "Unterminated string or quoted identifier in SQL"));
            }
            let is_simple_ident = q == '"'
                && !inner.is_empty()
                && inner.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false)
                && inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
            if is_simple_ident {
                stripped.push(' ');
                stripped.push_str(&inner);
                stripped.push(' ');
                kw_safe.push_str(" _dq_");
                kw_safe.push_str(&inner);
                kw_safe.push(' ');
            } else {
                stripped.push_str(" '' ");
                kw_safe.push_str(&format!(" _str_{}_ ", fnv1a_hex8(&inner)));
            }
            continue;
        }

        if ch == '`' {
            let mut ident = String::new();
            i += 1;
            let mut closed = false;
            while i < n {
                if chars[i] == '`' {
                    if i + 1 < n && chars[i + 1] == '`' {
                        ident.push('`');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                ident.push(chars[i]);
                i += 1;
            }
            if !closed {
                return Err(("SQL_UNTERMINATED_IDENT", "Unterminated backtick identifier in SQL"));
            }
            let alnum: String = ident.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            stripped.push(' ');
            stripped.push_str(&ident);
            stripped.push(' ');
            kw_safe.push_str(" _id_");
            kw_safe.push_str(&alnum);
            kw_safe.push(' ');
            continue;
        }

        if ch == '$' {
            if let Some((tlen, end_opt)) = match_dollar_quote(&chars, i) {
                match end_opt {
                    Some(after) => {
                        let inner: String = chars[i + tlen..after - tlen].iter().collect();
                        stripped.push_str(" '' ");
                        kw_safe.push_str(&format!(" _str_{}_ ", fnv1a_hex8(&inner)));
                        i = after;
                        continue;
                    }
                    None => {
                        return Err(("SQL_UNTERMINATED_DOLLAR_STR", "Unterminated PostgreSQL dollar-quoted string"));
                    }
                }
            }
        }

        if ch == '-' && next == '-' {
            let third = if i + 2 < n { chars[i + 2] } else { ' ' };
            if third.is_whitespace() || (third as u32) < 0x20 {
                stripped.push(' ');
                kw_safe.push(' ');
                i += 2;
                while i < n && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            stripped.push_str("--");
            kw_safe.push_str("--");
            i += 2;
            continue;
        }

        if ch == '#' {
            stripped.push(' ');
            kw_safe.push(' ');
            i += 1;
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        if ch == '/' && next == '*' {
            let third = if i + 2 < n { chars[i + 2] } else { '\0' };
            if third == '!' {
                return Err(("SQL_EXEC_COMMENT", "Executable MySQL comment /*! ... */ is forbidden"));
            }
            if third == '+' {
                return Err(("SQL_OPT_HINT", "Optimizer hint comment /*+ ... */ is forbidden"));
            }
            stripped.push(' ');
            kw_safe.push(' ');
            i += 2;
            let mut closed = false;
            while i + 1 < n {
                if chars[i] == '*' && chars[i + 1] == '/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(("SQL_UNTERMINATED_COMMENT", "Unterminated block comment in SQL"));
            }
            continue;
        }

        if ch == '\\' {
            return Err(("SQL_BACKSLASH_CMD", "Backslash command outside string literal is forbidden"));
        }

        if ch == '(' {
            depth += 1;
        } else if ch == ')' && depth > 0 {
            depth -= 1;
        }

        if ch == ';' && depth == 0 {
            return Err(("SQL_MULTI_STMT", "Multiple SQL statements are forbidden"));
        }

        stripped.push(ch);
        kw_safe.push(ch);
        i += 1;
    }

    let mut d = 0i32;
    let mut top_level = String::new();
    for c in kw_safe.chars() {
        if c == '(' {
            d += 1;
        } else if c == ')' && d > 0 {
            d -= 1;
        } else if d == 0 {
            top_level.push(c);
        }
    }
    Ok((stripped, kw_safe, top_level))
}

fn compact_dot_refs(s: &str) -> String {
    // Collapse whitespace around `.` so `` `mysql` . `user` `` normalizes to `MYSQL.USER`
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '.' {
            while out.ends_with(|c: char| c.is_whitespace()) {
                out.pop();
            }
            out.push('.');
            i += 1;
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            continue;
        }
        out.push(chars[i].to_ascii_uppercase());
        i += 1;
    }
    out
}

fn evaluate_sql(env: &str, mode: &str, stmt: &str) -> Decision {
    let (stripped, kw_safe, top_level) = match scan_sql(stmt, false) {
        Ok(v) => v,
        Err((id, msg)) => return deny(id, msg),
    };

    let lead: String = kw_safe
        .trim_start_matches(|c: char| c == '(' || c.is_whitespace())
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect::<String>()
        .to_ascii_uppercase();

    let is_read_only = mode == "strict_read_only";
    let read_leads = ["SELECT", "SHOW", "DESC", "DESCRIBE", "EXPLAIN", "WITH"];
    let mut_leads = ["INSERT", "UPDATE", "DELETE", "REPLACE"];
    let is_read = read_leads.contains(&lead.as_str());
    let is_mut = mut_leads.contains(&lead.as_str());

    if is_read_only && !is_read {
        return deny(
            "SQL_PROD_READ_ONLY",
            format!("Environment \"{}\" is strict_read_only; \"{}\" is forbidden", env, lead),
        );
    }
    if !is_read && !is_mut {
        return deny("SQL_FORBIDDEN_LEAD", format!("SQL lead \"{}\" is forbidden", lead));
    }

    let dot_norm = compact_dot_refs(&stripped);
    for protected in [
        "MYSQL.USER", "MYSQL.GLOBAL_PRIV", "MYSQL.DB", "MYSQL.TABLES_PRIV",
        "MYSQL.COLUMNS_PRIV", "MYSQL.PROCS_PRIV", "PG_SHADOW", "PG_AUTHID",
        "PG_CATALOG.PG_SHADOW", "PG_CATALOG.PG_AUTHID",
    ] {
        if contains_word_ci(&dot_norm.replace('.', "_DOT_"), &protected.replace('.', "_DOT_")) {
            return deny("SQL_BLOCKED_TABLE", "Access to protected database credential table is forbidden");
        }
    }
    if kw_safe.contains(":=") {
        return deny("SQL_SESSION_VAR", "Session variable assignment (:=) is forbidden");
    }
    for bad in [
        "OUTFILE", "DUMPFILE", "LOAD_FILE", "SLEEP", "BENCHMARK", "GET_LOCK",
        "PG_READ_FILE", "PG_READ_BINARY_FILE", "PG_LS_DIR", "PG_STAT_FILE",
        "PG_EXECUTE_SERVER_PROGRAM", "LO_IMPORT", "LO_EXPORT",
        "PG_TERMINATE_BACKEND", "PG_CANCEL_BACKEND", "SET_CONFIG", "DBLINK", "DBLINK_EXEC",
        "LOAD_EXTENSION", "FTS3_TOKENIZER", "WRITABLE_SCHEMA",
    ] {
        if contains_word_ci(&kw_safe, bad) {
            return deny("SQL_DANGEROUS_FUNC", format!("Forbidden SQL keyword/function: {}", bad));
        }
    }

    let kw_for_admin = if lead == "INSERT" {
        mask_postgres_on_conflict_do(&kw_safe)
    } else {
        kw_safe.clone()
    };

    let admin_kws = [
        "DROP", "TRUNCATE", "ALTER", "CREATE", "GRANT", "REVOKE", "CALL", "EXECUTE", "PREPARE",
        "DEALLOCATE", "FLUSH", "RESET", "PURGE", "KILL", "LOCK", "UNLOCK", "RENAME", "HANDLER",
        "LOAD", "SHUTDOWN", "COPY", "DO", "ATTACH", "DETACH",
    ];
    for kw in admin_kws {
        if contains_word_ci(&kw_for_admin, kw) {
            return deny("SQL_DDL_BLOCKED", format!("Forbidden DDL/admin keyword: {}", kw));
        }
    }

    let dml_surface = mask_benign_sql_constructs(&kw_safe);

    if is_read {
        if contains_word_ci(&kw_safe, "FOR") && (contains_word_ci(&kw_safe, "UPDATE") || contains_word_ci(&kw_safe, "SHARE")) {
            return deny("SQL_LOCK_CLAUSE", "FOR UPDATE/SHARE lock is forbidden in read-only mode");
        }
        if lead != "SHOW" {
            for kw in ["INSERT", "UPDATE", "DELETE", "REPLACE", "SET"] {
                if contains_word_ci(&dml_surface, kw) {
                    return deny("SQL_MUTATION_IN_READ", format!("Mutating keyword {} inside read query", kw));
                }
            }
        }
        // ANSI backslash-quote smuggling secondary scan
        if stmt.contains("\\'") || stmt.contains("\\\"") {
            if let Ok((ansi_stripped, ansi_kw, _)) = scan_sql(stmt, true) {
                let ansi_surface = mask_benign_sql_constructs(&ansi_kw);
                for kw in ["INSERT", "UPDATE", "DELETE", "REPLACE", "DROP", "ALTER", "TRUNCATE"] {
                    if contains_word_ci(&ansi_surface, kw) {
                        return deny("SQL_ANSI_SMUGGLE", "Mutating keyword detected under ANSI quote check");
                    }
                }
                let ansi_dot = compact_dot_refs(&ansi_stripped);
                for protected in ["MYSQL.USER", "MYSQL.GLOBAL_PRIV", "MYSQL.DB"] {
                    if ansi_dot.contains(protected) {
                        return deny("SQL_ANSI_SMUGGLE", "Protected system table detected under ANSI quote check");
                    }
                }
            }
        }
        return allow("SQL_READ_ALLOW", format!("Read-only {} allowed on env=\"{}\"", lead, env), false);
    }

    // Guarded CRUD write
    for sys in ["MYSQL.", "INFORMATION_SCHEMA.", "PERFORMANCE_SCHEMA.", "SYS.", "PG_CATALOG."] {
        if dot_norm.contains(sys) {
            return deny("SQL_SYS_DB_WRITE", "Mutating system schema is forbidden");
        }
    }
    if lead == "INSERT" || lead == "REPLACE" {
        let upper_kw = kw_for_admin.to_ascii_uppercase();
        if upper_kw.contains("DELETE FROM") || (contains_word_ci(&kw_for_admin, "UPDATE") && contains_word_ci(&kw_for_admin, "SET")) {
            return deny("SQL_NESTED_DML_SMUGGLE", "Nested writable-CTE DELETE/UPDATE inside INSERT/REPLACE is forbidden");
        }
    }
    if (lead == "UPDATE" || lead == "DELETE") && !contains_word_ci(&top_level, "WHERE") {
        return deny("SQL_MISSING_WHERE", format!("{} requires a top-level WHERE clause", lead));
    }
    if (lead == "UPDATE" || lead == "DELETE") && has_tautology_where(&kw_safe) {
        return deny(
            "SQL_TAUTOLOGY_WHERE",
            format!("{} contains a tautological WHERE clause (e.g. WHERE 1=1 or OR true)", lead),
        );
    }

    allow("SQL_TEST_DML_ALLOW", format!("Guarded {} allowed on env=\"{}\"", lead, env), true)
}

fn has_mongo_proto_pollution(cleaned: &str) -> bool {
    if cleaned.contains("__proto__") {
        return true;
    }
    // Block `constructor` / `prototype` when used as an object key (`"constructor":` / `constructor:`)
    // or property/bracket access (`.constructor`, `["prototype"]`), without false-positiving string values like `{ title: "UI prototype" }`.
    let bytes = cleaned.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    for kw in [b"constructor".as_slice(), b"prototype".as_slice()] {
        let mut i = 0usize;
        while i + kw.len() <= bytes.len() {
            if &bytes[i..i + kw.len()] == kw {
                let left_word = i > 0 && is_ident(bytes[i - 1]);
                let right_word = i + kw.len() < bytes.len() && is_ident(bytes[i + kw.len()]);
                if !left_word && !right_word {
                    // Check preceding non-whitespace char (ignoring surrounding quote)
                    let mut l = i;
                    let quoted = l > 0 && (bytes[l - 1] == b'"' || bytes[l - 1] == b'\'');
                    if quoted {
                        l -= 1;
                    }
                    while l > 0 && bytes[l - 1].is_ascii_whitespace() {
                        l -= 1;
                    }
                    let prev_ch = if l > 0 { bytes[l - 1] } else { 0 };

                    // Check following non-whitespace char (ignoring closing quote)
                    let mut r = i + kw.len();
                    if quoted && r < bytes.len() && (bytes[r] == b'"' || bytes[r] == b'\'') {
                        r += 1;
                    }
                    while r < bytes.len() && bytes[r].is_ascii_whitespace() {
                        r += 1;
                    }
                    let next_ch = if r < bytes.len() { bytes[r] } else { 0 };

                    if (!quoted && prev_ch == b'.')
                        || (quoted && prev_ch == b'[' && next_ch == b']')
                        || next_ch == b':'
                        || (!quoted && next_ch == b'(')
                    {
                        return true;
                    }
                }
            }
            i += 1;
        }
    }
    false
}

fn contains_mongo_op_ci(lower_haystack: &str, lower_op: &str) -> bool {
    let hb = lower_haystack.as_bytes();
    let ob = lower_op.as_bytes();
    if hb.len() < ob.len() {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0usize;
    while i + ob.len() <= hb.len() {
        if &hb[i..i + ob.len()] == ob {
            let prev_ok = i == 0 || matches!(hb[i - 1], b'"' | b'\'' | b'{' | b',' | b' ' | b'\t' | b'\n' | b'\r');
            let next_ok = i + ob.len() == hb.len() || !is_ident(hb[i + ob.len()]);
            if prev_ok && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn strip_js_comments(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut out = String::with_capacity(src.len());
    while i < n {
        let ch = chars[i];
        let next = if i + 1 < n { chars[i + 1] } else { '\0' };
        if ch == '\'' || ch == '"' {
            let q = ch;
            out.push(ch);
            i += 1;
            while i < n {
                out.push(chars[i]);
                if chars[i] == '\\' && i + 1 < n {
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if chars[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch == '/' && next == '/' {
            i += 2;
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && next == '*' {
            i += 2;
            while i + 1 < n && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            if i + 1 < n {
                i += 2;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out.trim().trim_end_matches(';').trim().to_string()
}

fn evaluate_mongo(env: &str, mode: &str, stmt: &str) -> Decision {
    let cleaned = strip_js_comments(stmt);
    if cleaned.is_empty() {
        return deny("MONGO_EMPTY", "Empty MongoDB statement");
    }
    // Block hex/unicode escape obfuscation (e.g. "\u0024where" or "\x24out") inside Mongo queries
    let lower_raw = cleaned.to_ascii_lowercase();
    if lower_raw.contains("\\u0024") || lower_raw.contains("\\x24") || lower_raw.contains("\\u{24}") {
        return deny("MONGO_ESCAPED_DOLLAR", "Escaped '$' (\\u0024/\\x24) is forbidden in MongoDB queries");
    }
    if cleaned.eq_ignore_ascii_case("show collections")
        || cleaned.replace(' ', "") == "db.getCollectionNames()"
        || cleaned.replace(' ', "") == "db.listCollections()"
    {
        return allow("MONGO_LIST_ALLOW", format!("Listing collections allowed on env=\"{}\"", env), false);
    }
    if has_mongo_proto_pollution(&cleaned) {
        return deny("MONGO_PROTO_POLLUTION", "Forbidden prototype pollution key or property access detected");
    }
    for op in [
        "$where", "$function", "$accumulator", "$eval", "$out", "$merge", "$killop", "$currentop", "$killcursors",
    ] {
        if contains_mongo_op_ci(&lower_raw, op) {
            return deny("MONGO_BANNED_OP", format!("Forbidden MongoDB operator: {}", op));
        }
    }

    // Properly strip db.getCollection("...") / db["..."] / db.<coll> prefix before reading method
    let after_db = match cleaned.strip_prefix("db") {
        Some(rest) => rest.trim_start(),
        None => return deny("MONGO_UNSUPPORTED_SYNTAX", "MongoDB statement must start with db"),
    };

    let (collection, rest_after_coll): (String, &str) = if let Some(r) = after_db.strip_prefix('.') {
        let r = r.trim_start();
        if let Some(after_gc) = r.strip_prefix("getCollection") {
            let after_gc = after_gc.trim_start();
            if !after_gc.starts_with('(') {
                return deny("MONGO_UNSUPPORTED_SYNTAX", "Malformed getCollection call");
            }
            let close = match after_gc.find(')') {
                Some(idx) => idx,
                None => return deny("MONGO_UNSUPPORTED_SYNTAX", "Unterminated getCollection("),
            };
            let inner = after_gc[1..close].trim();
            if inner.len() < 2 || (!((inner.starts_with('"') && inner.ends_with('"')) || (inner.starts_with('\'') && inner.ends_with('\'')))) {
                return deny("MONGO_UNSUPPORTED_SYNTAX", "getCollection requires a quoted string");
            }
            (inner[1..inner.len() - 1].to_string(), after_gc[close + 1..].trim_start())
        } else {
            let end = r.find('.').unwrap_or(r.len());
            (r[..end].trim().to_string(), r[end..].trim_start())
        }
    } else if after_db.starts_with('[') {
        let close = match after_db.find(']') {
            Some(idx) => idx,
            None => return deny("MONGO_UNSUPPORTED_SYNTAX", "Unterminated db[...]"),
        };
        let inner = after_db[1..close].trim();
        if inner.len() < 2 {
            return deny("MONGO_UNSUPPORTED_SYNTAX", "db[...] requires a quoted string");
        }
        (inner[1..inner.len() - 1].to_string(), after_db[close + 1..].trim_start())
    } else {
        return deny("MONGO_UNSUPPORTED_SYNTAX", "Unsupported MongoDB collection selector");
    };

    if collection.to_ascii_lowercase().starts_with("system.") || collection.eq_ignore_ascii_case("system") {
        return deny("MONGO_SYSTEM_COLL", format!("Access to system collection \"{}\" is forbidden", collection));
    }

    let after_dot = match rest_after_coll.strip_prefix('.') {
        Some(r) => r.trim_start(),
        None => return deny("MONGO_UNSUPPORTED_SYNTAX", "Missing method call after collection"),
    };
    let paren = match after_dot.find('(') {
        Some(idx) => idx,
        None => return deny("MONGO_UNSUPPORTED_SYNTAX", "Missing '(' in method call"),
    };
    let method = after_dot[..paren].trim();

    // Find matching closing ')' for the primary method call (quote-aware)
    let after_chars: Vec<char> = after_dot[paren..].chars().collect();
    let mut depth = 0i32;
    let mut close_char_idx: Option<usize> = None;
    let mut k = 0usize;
    while k < after_chars.len() {
        let ch = after_chars[k];
        if ch == '\'' || ch == '"' {
            let q = ch;
            k += 1;
            while k < after_chars.len() {
                if after_chars[k] == '\\' && k + 1 < after_chars.len() {
                    k += 2;
                    continue;
                }
                if after_chars[k] == q {
                    k += 1;
                    break;
                }
                k += 1;
            }
            continue;
        }
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 {
                close_char_idx = Some(k);
                break;
            }
        }
        k += 1;
    }
    let close_idx = match close_char_idx {
        Some(idx) => idx,
        None => return deny("MONGO_UNSUPPORTED_SYNTAX", "Unterminated '(' in MongoDB method call"),
    };
    let args_raw: String = after_chars[1..close_idx].iter().collect();
    let trailing: String = after_chars[close_idx + 1..].iter().collect();
    let trailing_trim = trailing.trim();

    let read_methods = [
        "find", "findOne", "countDocuments", "count", "estimatedDocumentCount",
        "distinct", "aggregate", "getIndexes", "stats",
    ];
    let write_methods = [
        "insertOne", "insertMany", "updateOne", "updateMany", "replaceOne",
        "deleteOne", "deleteMany", "findOneAndUpdate", "findOneAndReplace", "findOneAndDelete",
    ];
    let allowed_mods = [
        "sort", "limit", "skip", "project", "projection", "hint", "batchSize", "toArray", "pretty", "explain",
    ];

    if read_methods.contains(&method) {
        // Validate every chained modifier after read method (blocks .find({}).drop() etc.)
        if !trailing_trim.is_empty() {
            let mut rem = trailing_trim;
            while !rem.is_empty() {
                let r = match rem.strip_prefix('.') {
                    Some(x) => x.trim_start(),
                    None => return deny("MONGO_UNSUPPORTED_SYNTAX", "Unexpected trailing tokens after MongoDB call"),
                };
                let p = match r.find('(') {
                    Some(idx) => idx,
                    None => return deny("MONGO_UNSUPPORTED_SYNTAX", "Malformed chained modifier"),
                };
                let mod_name = r[..p].trim();
                if !allowed_mods.contains(&mod_name) {
                    return deny("MONGO_FORBIDDEN_MODIFIER", format!("MongoDB chained modifier \"{}\" is forbidden", mod_name));
                }
                let rc: Vec<char> = r[p..].chars().collect();
                let mut md = 0i32;
                let mut mclose: Option<usize> = None;
                let mut j = 0usize;
                while j < rc.len() {
                    if rc[j] == '\'' || rc[j] == '"' {
                        let q = rc[j];
                        j += 1;
                        while j < rc.len() {
                            if rc[j] == '\\' && j + 1 < rc.len() { j += 2; continue; }
                            if rc[j] == q { j += 1; break; }
                            j += 1;
                        }
                        continue;
                    }
                    if rc[j] == '(' { md += 1; } else if rc[j] == ')' { md -= 1; if md == 0 { mclose = Some(j); break; } }
                    j += 1;
                }
                let mc = match mclose {
                    Some(idx) => idx,
                    None => return deny("MONGO_UNSUPPORTED_SYNTAX", "Unterminated chained modifier call"),
                };
                let next_byte_offset: usize = rc[..=mc].iter().map(|c| c.len_utf8()).sum();
                rem = r[p + next_byte_offset..].trim();
            }
        }
        return allow("MONGO_READ_ALLOW", format!("Read-only {} allowed on env=\"{}\"", method, env), false);
    }
    if mode == "strict_read_only" {
        return deny("MONGO_PROD_READ_ONLY", format!("Environment \"{}\" is strict_read_only; {} is forbidden", env, method));
    }
    if !write_methods.contains(&method) {
        return deny("MONGO_FORBIDDEN_METHOD", format!("MongoDB method \"{}\" is forbidden", method));
    }
    if !trailing_trim.is_empty() {
        return deny("MONGO_FORBIDDEN_MODIFIER", format!("Chained calls are not allowed on write method \"{}\"", method));
    }
    let args_trim = args_raw.trim();
    if method == "updateMany" || method == "deleteMany" {
        // First argument must be a non-empty object literal `{ key: ... }` (blocks deleteMany(), deleteMany({}), deleteMany(({})))
        if !args_trim.starts_with('{') {
            return deny("MONGO_EMPTY_MANY_FILTER", format!("{} requires an explicit non-empty filter object as first argument", method));
        }
        // Extract balanced first `{ ... }`
        let ac: Vec<char> = args_trim.chars().collect();
        let mut bd = 0i32;
        let mut first_obj_end: Option<usize> = None;
        let mut idx = 0usize;
        while idx < ac.len() {
            if ac[idx] == '\'' || ac[idx] == '"' {
                let q = ac[idx];
                idx += 1;
                while idx < ac.len() {
                    if ac[idx] == '\\' && idx + 1 < ac.len() { idx += 2; continue; }
                    if ac[idx] == q { idx += 1; break; }
                    idx += 1;
                }
                continue;
            }
            if ac[idx] == '{' { bd += 1; } else if ac[idx] == '}' { bd -= 1; if bd == 0 { first_obj_end = Some(idx); break; } }
            idx += 1;
        }
        match first_obj_end {
            Some(end_i) => {
                let inner: String = ac[1..end_i].iter().collect();
                if !inner.contains(':') {
                    return deny("MONGO_EMPTY_MANY_FILTER", format!("{} requires a non-empty filter object", method));
                }
            }
            None => return deny("MONGO_UNSUPPORTED_SYNTAX", "Unterminated filter object in MongoDB call"),
        }
    }
    allow("MONGO_TEST_WRITE_ALLOW", format!("Guarded {} allowed on env=\"{}\"", method, env), true)
}

fn tokenize_redis(input: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = input.chars().collect();
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut has_tok = false;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            if ch == '\\' && q == '"' && i + 1 < chars.len() {
                i += 1;
                cur.push(chars[i]);
            } else if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            i += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            has_tok = true;
            i += 1;
            continue;
        }
        if ch.is_whitespace() {
            if has_tok {
                args.push(std::mem::take(&mut cur));
                has_tok = false;
            }
            i += 1;
            continue;
        }
        cur.push(ch);
        has_tok = true;
        i += 1;
    }
    if quote.is_some() {
        return None;
    }
    if has_tok {
        args.push(cur);
    }
    Some(args)
}

fn evaluate_redis(env: &str, mode: &str, stmt: &str) -> Decision {
    // Reject multiline / control characters to prevent RESP pipelining smuggling (`GET a\r\nFLUSHALL`)
    if stmt.chars().any(|c| c == '\r' || c == '\n' || c == '\0' || ((c as u32) < 0x20 && c != '\t')) {
        return deny("REDIS_CONTROL_CHAR", "Control characters or newlines are forbidden in Redis commands");
    }
    let parts = match tokenize_redis(stmt.trim()) {
        Some(v) if !v.is_empty() => v,
        _ => return deny("REDIS_EMPTY_OR_UNTERMINATED", "Empty Redis command or unterminated quote"),
    };
    let cmd = parts[0].to_ascii_uppercase();
    let blocked = [
        "KEYS", "FLUSHDB", "FLUSHALL", "EVAL", "EVALSHA", "SCRIPT",
        "CONFIG", "SHUTDOWN", "SLAVEOF", "REPLICAOF", "MODULE", "DEBUG",
    ];
    if blocked.contains(&cmd.as_str()) {
        return deny("REDIS_BLOCKED_CMD", format!("Redis command \"{}\" is blocked", cmd));
    }
    let read_cmds = [
        "PING", "GET", "MGET", "TTL", "PTTL", "TYPE", "EXISTS", "STRLEN",
        "HGET", "HGETALL", "HMGET", "HLEN", "HKEYS", "HEXISTS", "LLEN",
        "LRANGE", "LINDEX", "SCARD", "SMEMBERS", "SISMEMBER", "ZCARD",
        "ZRANGE", "ZREVRANGE", "ZSCORE", "ZRANK", "ZCOUNT", "DBSIZE", "INFO", "SCAN",
    ];
    if read_cmds.contains(&cmd.as_str()) {
        if cmd == "SCAN" {
            let mut idx = 2usize;
            while idx < parts.len() {
                let opt = parts[idx].to_ascii_uppercase();
                if opt == "MATCH" || opt == "TYPE" {
                    if idx + 1 >= parts.len() {
                        return deny("REDIS_SCAN_OPT", format!("Redis SCAN {} requires a value", opt));
                    }
                    idx += 2;
                } else if opt == "COUNT" {
                    if idx + 1 >= parts.len() {
                        return deny("REDIS_SCAN_COUNT", "Redis SCAN COUNT requires an integer");
                    }
                    match parts[idx + 1].parse::<i64>() {
                        Ok(n) if (1..=200).contains(&n) => idx += 2,
                        _ => return deny("REDIS_SCAN_COUNT", "Redis SCAN COUNT must be an integer between 1 and 200"),
                    }
                } else {
                    return deny("REDIS_SCAN_OPT", format!("Unsupported Redis SCAN option \"{}\"", parts[idx]));
                }
            }
        }
        return allow("REDIS_READ_ALLOW", format!("Read-only Redis {} allowed on env=\"{}\"", cmd, env), false);
    }
    if mode == "strict_read_only" {
        return deny("REDIS_PROD_READ_ONLY", format!("Environment \"{}\" is strict_read_only; Redis {} is forbidden", env, cmd));
    }
    let write_cmds = [
        "SET", "SETEX", "PSETEX", "SETNX", "MSET", "INCR", "DECR", "INCRBY", "DECRBY", "INCRBYFLOAT",
        "APPEND", "GETSET", "GETDEL", "DEL", "UNLINK", "EXPIRE", "PEXPIRE", "EXPIREAT", "PEXPIREAT", "PERSIST",
        "HSET", "HMSET", "HDEL", "HINCRBY", "HINCRBYFLOAT", "HSETNX", "LPUSH", "RPUSH", "LPOP", "RPOP",
        "LSET", "LREM", "LTRIM", "SADD", "SREM", "SPOP", "ZADD", "ZREM", "ZINCRBY",
        "ZREMRANGEBYRANK", "ZREMRANGEBYSCORE",
    ];
    if !write_cmds.contains(&cmd.as_str()) {
        return deny("REDIS_UNKNOWN_CMD", format!("Redis command \"{}\" is not allowed", cmd));
    }
    if parts.len() < 2 {
        return deny("REDIS_MISSING_KEY", format!("Redis {} requires a key argument", cmd));
    }
    allow("REDIS_TEST_WRITE_ALLOW", format!("Guarded Redis {} allowed on env=\"{}\"", cmd, env), true)
}

fn clean_fs_segment(seg: &str) -> String {
    let mut s = seg.trim().to_ascii_lowercase();
    if let Some(idx) = s.find("::") {
        s.truncate(idx); // Strip Windows NTFS Alternate Data Streams (`id_rsa::$DATA`)
    }
    while s.len() > 1 && s.ends_with('.') && s != ".." {
        s.pop(); // Strip trailing-dot Windows filename alias (`.env.`)
    }
    s
}

fn is_protected_secret_path(raw_path: &str) -> bool {
    let trimmed = raw_path.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return false;
    }
    let norm = trimmed.replace('\\', "/");
    let segs: Vec<String> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(clean_fs_segment)
        .collect();
    if segs.is_empty() {
        return false;
    }

    let secret_dirs = [".ssh", ".aws", ".gnupg", ".kube", ".azure", ".terraform.d"];
    for seg in &segs {
        if secret_dirs.contains(&seg.as_str()) {
            return true;
        }
    }

    for i in 0..segs.len().saturating_sub(1) {
        let a = segs[i].as_str();
        let b = segs[i + 1].as_str();
        if (a == ".config" && (b == "gcloud" || b == "gh"))
            || (a == ".docker" && b == "config.json")
            || (a == ".cargo" && (b == "credentials" || b == "credentials.toml"))
            || (a == "library" && b == "keychains")
            || (a == "etc" && matches!(b, "shadow" | "gshadow" | "passwd" | "master.passwd" | "sudoers"))
        {
            return true;
        }
    }
    for i in 0..segs.len().saturating_sub(2) {
        if segs[i] == "proc" && segs[i + 2] == "environ" {
            return true;
        }
    }

    let base = segs.last().unwrap().as_str();
    if matches!(
        base,
        ".npmrc"
            | ".pypirc"
            | ".netrc"
            | ".git-credentials"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | "authorized_keys"
            | "shadow"
            | "gshadow"
            | "master.passwd"
            | "sudoers"
            | "ntds.dit"
            | "credentials.json"
            | "service-account.json"
    ) {
        return true;
    }

    if base == ".env"
        || (base.starts_with(".env.")
            && !matches!(base, ".env.example" | ".env.sample" | ".env.template" | ".env.dist" | ".env.schema"))
    {
        return true;
    }

    for ext in [".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks"] {
        if base.ends_with(ext) {
            return true;
        }
    }
    false
}

fn is_aegis_self_path(raw_path: &str) -> bool {
    let norm = raw_path.trim().trim_matches(|c| c == '"' || c == '\'').replace('\\', "/");
    let segs: Vec<String> = norm.split('/').filter(|s| !s.is_empty()).map(clean_fs_segment).collect();
    if segs.iter().any(|s| s == ".aegis-mcp") {
        return true;
    }
    if let Some(base) = segs.last() {
        if base == "aegis.yaml" || base == "aegis.yml" {
            return true;
        }
    }
    false
}

fn is_git_hook_or_config_path(raw_path: &str) -> bool {
    let norm = raw_path.trim().trim_matches(|c| c == '"' || c == '\'').replace('\\', "/");
    let segs: Vec<String> = norm.split('/').filter(|s| !s.is_empty()).map(clean_fs_segment).collect();
    for i in 0..segs.len().saturating_sub(1) {
        if segs[i] == ".git" && (segs[i + 1] == "hooks" || segs[i + 1] == "config") {
            return true;
        }
    }
    false
}

fn evaluate_fs(env: &str, mode: &str, stmt: &str) -> Decision {
    if stmt.chars().any(|c| (c as u32) < 0x20) {
        return deny("FS_CONTROL_CHAR", "Control characters or newlines are forbidden in filesystem paths");
    }
    let trimmed = stmt.trim();
    if trimmed.is_empty() {
        return deny("FS_EMPTY", "Empty filesystem operation");
    }

    let mut split_it = trimmed.splitn(2, char::is_whitespace);
    let op = split_it.next().unwrap_or("").to_ascii_uppercase();
    let mut raw_target = split_it.next().unwrap_or("").trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if raw_target.len() >= 16 && raw_target[..16].eq_ignore_ascii_case("file://localhost") {
        raw_target = &raw_target[16..];
    } else if raw_target.len() >= 7 && raw_target[..7].eq_ignore_ascii_case("file://") {
        raw_target = &raw_target[7..];
    }
    let rt_bytes = raw_target.as_bytes();
    if rt_bytes.len() >= 4
        && rt_bytes[0] == b'/'
        && rt_bytes[1].is_ascii_alphabetic()
        && rt_bytes[2] == b':'
        && (rt_bytes[3] == b'/' || rt_bytes[3] == b'\\')
    {
        raw_target = &raw_target[1..];
    }

    let read_ops = ["READ", "LIST", "STAT", "SEARCH", "HEAD", "TAIL", "EXISTS"];
    let write_ops = [
        "WRITE", "EDIT", "CREATE", "APPEND", "MKDIR", "MOVE", "COPY", "DELETE", "RM", "UNLINK", "CHMOD", "CHOWN",
        "SYMLINK", "RENAME",
    ];
    let is_read = read_ops.contains(&op.as_str());
    let is_write = write_ops.contains(&op.as_str());
    if !is_read && !is_write {
        return deny("FS_UNKNOWN_OP", format!("Unknown filesystem operation \"{}\" (fail-closed)", op));
    }
    if raw_target.is_empty() {
        return deny("FS_EMPTY_PATH", format!("Filesystem {} requires a target path", op));
    }

    let lower_target = raw_target.to_ascii_lowercase();
    if lower_target.contains("%2e")
        || lower_target.contains("%2f")
        || lower_target.contains("%5c")
        || lower_target.contains("%00")
    {
        return deny("FS_ENCODED_TRAVERSAL", "URL-encoded path traversal sequence is forbidden");
    }

    let norm = raw_target.replace('\\', "/");
    for seg in norm.split('/') {
        if seg.trim() == ".." {
            return deny("FS_PATH_TRAVERSAL", "Parent directory traversal ('..') is forbidden");
        }
    }

    if is_protected_secret_path(raw_target) {
        return deny(
            "FS_PROTECTED_SECRET",
            "Access to protected credential, private key, or .env secret file is forbidden",
        );
    }

    if is_write {
        if is_aegis_self_path(raw_target) {
            return deny("FS_AEGIS_SELF_PROTECT", "Modifying AegisMCP policy or audit ledger files is forbidden");
        }
        if is_git_hook_or_config_path(raw_target) {
            return deny("FS_GIT_HOOK_WRITE", "Writing to .git/hooks or .git/config is forbidden (RCE vector)");
        }
        if mode == "strict_read_only" {
            return deny(
                "FS_PROD_READ_ONLY",
                format!("Environment \"{}\" is strict_read_only; filesystem {} is forbidden", env, op),
            );
        }
        let lower_norm = norm.to_ascii_lowercase();
        for sys_prefix in [
            "/etc/", "/bin/", "/sbin/", "/usr/", "/boot/", "/sys/", "/proc/", "/dev/", "/system/", "c:/windows/",
            "c:/program files/",
        ] {
            if lower_norm == sys_prefix.trim_end_matches('/') || lower_norm.starts_with(sys_prefix) {
                return deny("FS_SYSTEM_DIR_WRITE", "Modifying operating system directories is forbidden");
            }
        }
        return allow("FS_TEST_WRITE_ALLOW", format!("Guarded filesystem {} allowed on env=\"{}\"", op, env), true);
    }

    allow("FS_READ_ALLOW", format!("Filesystem {} allowed on env=\"{}\"", op, env), false)
}

fn deobfuscate_shell_token(tok: &str) -> String {
    let mut out = String::with_capacity(tok.len());
    let chars: Vec<char> = tok.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' || c == '"' {
            i += 1;
            continue;
        }
        if c == '\\' && i + 1 < chars.len() {
            i += 1;
            out.push(chars[i]);
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn base_cmd_verb(tok: &str) -> String {
    let clean = deobfuscate_shell_token(tok);
    let after_slash = clean.rsplit('/').next().unwrap_or(&clean);
    let after_bslash = after_slash.rsplit('\\').next().unwrap_or(after_slash);
    after_bslash.to_ascii_lowercase()
}

fn split_shell_segments(cmd: &str) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = vec![Vec::new()];
    let mut cur = String::new();
    let chars: Vec<char> = cmd.chars().collect();
    let mut quote: Option<char> = None;
    let mut i = 0;

    let flush_tok = |cur: &mut String, segs: &mut Vec<Vec<String>>| {
        if !cur.is_empty() {
            segs.last_mut().unwrap().push(std::mem::take(cur));
        }
    };

    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            cur.push(c);
            if c == '\\' && q == '"' && i + 1 < chars.len() {
                i += 1;
                cur.push(chars[i]);
            } else if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == '\'' || c == '"' {
            quote = Some(c);
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '\\' && i + 1 < chars.len() {
            cur.push(c);
            i += 1;
            cur.push(chars[i]);
            i += 1;
            continue;
        }
        if (c == '$' || c == '<' || c == '>') && i + 1 < chars.len() && chars[i + 1] == '(' {
            flush_tok(&mut cur, &mut segments);
            segments.push(Vec::new());
            i += 2;
            continue;
        }
        if matches!(c, ';' | '|' | '&' | '\n' | '\r' | '`' | ')') {
            flush_tok(&mut cur, &mut segments);
            segments.push(Vec::new());
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            flush_tok(&mut cur, &mut segments);
            i += 1;
            continue;
        }
        cur.push(c);
        i += 1;
    }
    flush_tok(&mut cur, &mut segments);
    segments.into_iter().filter(|s| !s.is_empty()).collect()
}

fn evaluate_shell(env: &str, mode: &str, stmt: &str) -> Decision {
    evaluate_shell_depth(env, mode, stmt, 0)
}

fn has_cloud_metadata_ssrf(lower_cmd: &str) -> bool {
    lower_cmd.contains("169.254.169.254")
        || lower_cmd.contains("169.254.170.2")
        || lower_cmd.contains("2852039166")
        || lower_cmd.contains("0xa9fea9fe")
        || lower_cmd.contains("0xa9.0xfe.0xa9.0xfe")
        || lower_cmd.contains("0251.0376.0251.0376")
        || lower_cmd.contains("fd00:ec2::254")
        || lower_cmd.contains("metadata.google.internal")
        || lower_cmd.contains("100.100.100.200")
}

fn has_secret_wildcard_glob(tok: &str) -> bool {
    if !tok.contains('*') && !tok.contains('?') && !tok.contains('[') {
        return false;
    }
    let lower = tok.to_ascii_lowercase().replace('\\', "/");
    lower.contains("/.s")
        || lower.contains("/.a")
        || lower.contains("/.g")
        || lower.contains("/.k")
        || lower.contains("/.n")
        || lower.contains(".en")
        || lower.contains("id_")
        || lower.contains("/etc/sh")
        || lower.contains("/etc/pa")
        || lower.contains("/etc/su")
}

fn evaluate_shell_depth(env: &str, mode: &str, stmt: &str, depth: usize) -> Decision {
    if depth > 4 {
        return deny("SHELL_NESTED_SUBSHELL_LIMIT", "Excessive nested shell -c/eval depth (fail-closed)");
    }
    if stmt.contains('\0') {
        return deny("SHELL_NULL_BYTE", "Null byte is forbidden in shell commands");
    }
    let trimmed = stmt.trim();
    if trimmed.is_empty() {
        return deny("SHELL_EMPTY", "Empty shell command");
    }
    if trimmed.contains(":(){") {
        return deny("SHELL_FORK_BOMB", "Fork bomb pattern is forbidden");
    }

    let lower_full = trimmed.to_ascii_lowercase();
    if lower_full.contains("/dev/tcp/") || lower_full.contains("/dev/udp/") {
        return deny("SHELL_REVERSE_SHELL", "Network /dev/tcp or /dev/udp socket redirection is forbidden");
    }
    if has_cloud_metadata_ssrf(&lower_full) {
        return deny("SHELL_CLOUD_METADATA_SSRF", "Accessing cloud instance metadata SSRF endpoints is forbidden");
    }
    if lower_full.contains("aegis_kernel_bin") {
        return deny("SHELL_AEGIS_SELF_PROTECT", "Tampering with AEGIS_KERNEL_BIN is forbidden");
    }

    let segments = split_shell_segments(trimmed);
    if segments.is_empty() {
        return deny("SHELL_EMPTY", "Empty shell command");
    }

    for seg in &segments {
        for raw_tok in seg {
            let clean_tok = deobfuscate_shell_token(raw_tok);
            let stripped_at = clean_tok.trim_start_matches('@');
            let candidate = stripped_at.split_once('=').map(|(_, v)| v).unwrap_or(stripped_at);
            if is_aegis_self_path(candidate) || is_aegis_self_path(&clean_tok) {
                return deny("SHELL_AEGIS_SELF_PROTECT", "Accessing or modifying AegisMCP policy/ledger via shell is forbidden");
            }
            if is_protected_secret_path(candidate) || is_protected_secret_path(&clean_tok) {
                return deny("SHELL_SECRET_ACCESS", "Shell access to protected credentials, SSH keys, or .env secrets is forbidden");
            }
            if is_git_hook_or_config_path(candidate) || is_git_hook_or_config_path(&clean_tok) {
                return deny("SHELL_GIT_HOOK_ACCESS", "Shell modification/access of .git/hooks or .git/config is forbidden");
            }
            if has_secret_wildcard_glob(candidate) || has_secret_wildcard_glob(raw_tok) {
                return deny("SHELL_SECRET_GLOB_BLOCKED", "Wildcard globbing over hidden dotfiles or credential paths is forbidden");
            }
        }
    }

    if mode == "strict_read_only" {
        if trimmed
            .chars()
            .any(|c| matches!(c, ';' | '|' | '&' | '>' | '<' | '`' | '\n' | '\r'))
            || trimmed.contains("$(")
        {
            return deny(
                "SHELL_PROD_METACHAR_BLOCKED",
                "Shell chaining, pipes, subshells, and redirections are forbidden in strict_read_only mode",
            );
        }
        let first_seg = &segments[0];
        let raw_first = &first_seg[0];
        if raw_first.contains('\'') || raw_first.contains('"') || raw_first.contains('\\') {
            return deny("SHELL_PROD_OBFUSCATED_CMD", "Quoted or escaped command verb is forbidden in strict_read_only mode");
        }
        let verb = base_cmd_verb(raw_first);
        let prod_safe = [
            "ls", "pwd", "whoami", "id", "date", "uname", "uptime", "df", "du", "free", "ps", "stat", "wc", "head",
            "tail", "cat", "git",
        ];
        if !prod_safe.contains(&verb.as_str()) {
            return deny(
                "SHELL_PROD_READ_ONLY",
                format!("Environment \"{}\" is strict_read_only; command \"{}\" is forbidden", env, verb),
            );
        }
        if verb == "git" {
            let sub = first_seg.get(1).map(|s| deobfuscate_shell_token(s).to_ascii_lowercase()).unwrap_or_default();
            if !matches!(sub.as_str(), "status" | "log" | "diff" | "show" | "branch" | "rev-parse" | "ls-files") {
                return deny("SHELL_PROD_READ_ONLY", format!("git subcommand \"{}\" is forbidden in strict_read_only mode", sub));
            }
        }
        return allow("SHELL_READ_ALLOW", format!("Read-only shell \"{}\" allowed on env=\"{}\"", verb, env), false);
    }

    let mut saw_fetcher = false;
    let mut saw_shell_interp = false;
    let mut saw_env_dump = false;
    let mut saw_net_sink = false;
    let has_pipe_or_subst = trimmed.contains('|') || trimmed.contains("<(") || trimmed.contains("$(") || trimmed.contains('`');

    for (seg_idx, seg) in segments.iter().enumerate() {
        let mut verb_idx = 0usize;
        while verb_idx < seg.len() {
            let t = deobfuscate_shell_token(&seg[verb_idx]);
            if t.contains('=') && !t.starts_with('-') && !t.starts_with('/') {
                verb_idx += 1;
                continue;
            }
            let w = base_cmd_verb(&seg[verb_idx]);
            if w == "env" {
                let mut probe = verb_idx + 1;
                while probe < seg.len() {
                    let pt = deobfuscate_shell_token(&seg[probe]);
                    if pt.starts_with('-') || (pt.contains('=') && !pt.starts_with('/')) {
                        probe += 1;
                    } else {
                        break;
                    }
                }
                if probe < seg.len() {
                    verb_idx = probe;
                    continue;
                }
                break;
            }
            if matches!(
                w.as_str(),
                "command" | "builtin" | "nohup" | "time" | "setsid" | "stdbuf" | "nice" | "ionice" | "xargs"
            ) {
                verb_idx += 1;
                while verb_idx < seg.len() {
                    let ft = deobfuscate_shell_token(&seg[verb_idx]);
                    if ft == "--" {
                        verb_idx += 1;
                        break;
                    }
                    if ft.starts_with('-') {
                        let takes_val = matches!(
                            ft.as_str(),
                            "-n" | "-c" | "-I" | "-L" | "-P" | "-s" | "-d" | "-a" | "-E"
                        ) && (w == "nice" || w == "ionice" || w == "xargs");
                        verb_idx += if takes_val && verb_idx + 1 < seg.len() { 2 } else { 1 };
                        continue;
                    }
                    break;
                }
                continue;
            }
            if w == "timeout" {
                verb_idx += 1;
                while verb_idx < seg.len() {
                    let ft = deobfuscate_shell_token(&seg[verb_idx]);
                    if ft.starts_with('-') {
                        let takes_val = matches!(ft.as_str(), "-k" | "-s");
                        verb_idx += if takes_val && verb_idx + 1 < seg.len() { 2 } else { 1 };
                        continue;
                    }
                    break;
                }
                if verb_idx < seg.len() {
                    verb_idx += 1; // skip timeout duration token
                }
                continue;
            }
            break;
        }
        if verb_idx >= seg.len() {
            continue;
        }
        let verb = base_cmd_verb(&seg[verb_idx]);
        let args: Vec<String> = seg[verb_idx + 1..].iter().map(|a| deobfuscate_shell_token(a)).collect();
        let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();

        // Recursively inspect `sh -c "..."`, `bash -c "..."`, `zsh -c "..."`, `pwsh -c "..."`, and `eval "..."` payloads!
        if matches!(verb.as_str(), "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "pwsh" | "powershell") {
            if let Some(c_pos) = lower_args.iter().position(|a| {
                a == "-c"
                    || a == "-command"
                    || (a.starts_with('-') && a.ends_with('c') && !a.starts_with("--"))
            }) {
                if let Some(inner_cmd) = args.get(c_pos + 1) {
                    let sub_dec = evaluate_shell_depth(env, mode, inner_cmd, depth + 1);
                    if sub_dec.decision != "ALLOW" {
                        return sub_dec;
                    }
                }
            }
        }
        if verb == "eval" && !args.is_empty() {
            let sub_dec = evaluate_shell_depth(env, mode, &args.join(" "), depth + 1);
            if sub_dec.decision != "ALLOW" {
                return sub_dec;
            }
        }
        // Inspect inline interpreter `-c`/`-e`/`-r` scripts (`python3.x -c`, `node -e`, `perl -e`, `ruby -e`, `php -r`)
        let is_script_runtime = verb.starts_with("python")
            || matches!(verb.as_str(), "node" | "nodejs" | "deno" | "bun" | "perl" | "ruby" | "php");
        if is_script_runtime
            && lower_args.iter().any(|a| matches!(a.as_str(), "-c" | "-e" | "-r" | "--eval"))
        {
            let joined_script = lower_args.join(" ");
            for bad_inline in [
                ".ssh", ".aws", ".npmrc", ".env", "/etc/shadow", "/etc/passwd", "id_rsa", "id_ed25519",
                ".aegis-mcp", "aegis.yaml", ".git/hooks", "rm -rf /", "169.254.169.254",
            ] {
                if joined_script.contains(bad_inline) {
                    return deny("SHELL_INLINE_SCRIPT_DANGER", "Dangerous secret or destructive payload inside inline interpreter script");
                }
            }
        }

        if matches!(verb.as_str(), "curl" | "wget" | "base64" | "openssl" | "xxd") {
            saw_fetcher = true;
        }
        if matches!(verb.as_str(), "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "eval" | "exec" | "source") {
            saw_shell_interp = true;
        }
        if matches!(verb.as_str(), "curl" | "wget" | "nc" | "ncat" | "netcat" | "socat") {
            saw_net_sink = true;
        }
        if matches!(verb.as_str(), "env" | "printenv" | "set" | "export") {
            saw_env_dump = true;
        }

        if has_pipe_or_subst && seg_idx > 0 {
            let is_shell_interp = matches!(verb.as_str(), "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "pwsh" | "powershell" | "eval" | "exec" | "source");
            let is_script_stdin = saw_fetcher
                && is_script_runtime
                && (lower_args.is_empty() || lower_args.iter().any(|a| a == "-" || a == "-c" || a == "-e"));
            if is_shell_interp || is_script_stdin {
                return deny("SHELL_PIPE_TO_EXEC", format!("Piping input into interpreter \"{}\" is forbidden", verb));
            }
        }

        if matches!(verb.as_str(), "nc" | "ncat" | "netcat") && lower_args.iter().any(|a| a == "-e" || a == "-c" || a.starts_with("-e")) {
            return deny("SHELL_REVERSE_SHELL", "Netcat -e/-c command execution is forbidden");
        }
        if verb == "socat" && lower_args.iter().any(|a| a.contains("exec:") || a.contains("system:")) {
            return deny("SHELL_REVERSE_SHELL", "socat EXEC/SYSTEM reverse shell is forbidden");
        }
        if matches!(verb.as_str(), "bash" | "sh" | "zsh") && lower_args.iter().any(|a| a == "-i" || a.starts_with("-i")) && (trimmed.contains(">&") || trimmed.contains("0>&1")) {
            return deny("SHELL_REVERSE_SHELL", "Interactive shell descriptor redirection reverse shell is forbidden");
        }

        if matches!(
            verb.as_str(),
            "sudo" | "su" | "doas" | "pkexec" | "visudo" | "chown" | "chroot" | "insmod" | "modprobe" | "mount"
                | "umount" | "launchctl" | "systemctl"
        ) {
            return deny("SHELL_PRIV_ESC", format!("Privileged or system command \"{}\" is forbidden", verb));
        }
        if verb == "chmod"
            && lower_args.iter().any(|a| a.contains("+s") || a == "4755" || a == "6755" || a == "777")
            && lower_args.iter().any(|a| a.contains("+s") || a == "4755" || a == "6755" || a == "/")
        {
            return deny("SHELL_PRIV_ESC", "Privileged SUID or root chmod is forbidden");
        }

        if verb.starts_with("mkfs")
            || matches!(
                verb.as_str(),
                "fdisk" | "parted" | "wipefs" | "shred" | "shutdown" | "reboot" | "halt" | "poweroff"
            )
        {
            return deny("SHELL_DESTRUCTIVE_WIPE", format!("Destructive system command \"{}\" is forbidden", verb));
        }
        if verb == "dd" && lower_args.iter().any(|a| a.starts_with("of=/dev/")) {
            return deny("SHELL_DESTRUCTIVE_WIPE", "Raw device write via dd of=/dev/* is forbidden");
        }
        if verb == "diskutil" && lower_args.iter().any(|a| a.contains("erase")) {
            return deny("SHELL_DESTRUCTIVE_WIPE", "diskutil erase is forbidden");
        }
        if verb == "crontab" && lower_args.iter().any(|a| a == "-r") {
            return deny("SHELL_DESTRUCTIVE_WIPE", "crontab -r is forbidden");
        }
        if verb == "rm" {
            for a in &lower_args {
                if a.starts_with('-') {
                    continue;
                }
                let t = a.trim_end_matches('/');
                if t.is_empty()
                    || a == "/*"
                    || t == "~"
                    || (a.starts_with("~/") && a.len() <= 3)
                    || t == "$home"
                    || t == "${home}"
                    || t == ".."
                    || a.starts_with("../")
                    || t == "."
                    || t == "*"
                {
                    return deny("SHELL_DESTRUCTIVE_WIPE", format!("Destructive rm target \"{}\" is forbidden", a));
                }
            }
        }

        if verb == "git" && lower_args.first().map(String::as_str) == Some("push")
            && lower_args.iter().any(|a| a == "-f" || a == "--force" || a.starts_with("--force-with-lease"))
        {
            return deny("SHELL_GIT_FORCE_PUSH", "git push --force is forbidden by kernel guardrail");
        }
        if verb == "kubectl" && lower_args.first().map(String::as_str) == Some("delete")
            && lower_args.iter().any(|a| matches!(a.as_str(), "namespace" | "ns" | "-a" | "--all" | "--all-namespaces"))
        {
            return deny("SHELL_INFRA_DESTROY", "Cluster-wide or namespace kubectl delete is forbidden");
        }
        if verb == "terraform" && lower_args.iter().any(|a| a == "destroy") {
            return deny("SHELL_INFRA_DESTROY", "terraform destroy is forbidden");
        }
        if verb == "aws" && lower_args.windows(2).any(|w| w[0] == "s3" && w[1] == "rb") {
            return deny("SHELL_INFRA_DESTROY", "aws s3 rb bucket deletion is forbidden");
        }
        if verb == "dropdb" {
            return deny("SHELL_INFRA_DESTROY", "dropdb command is forbidden");
        }
        if verb == "redis-cli" && lower_args.iter().any(|a| a == "flushall" || a == "flushdb") {
            return deny("SHELL_INFRA_DESTROY", "redis-cli FLUSHALL/FLUSHDB is forbidden");
        }
    }

    if saw_fetcher && saw_shell_interp && segments.len() > 1 {
        return deny("SHELL_PIPE_TO_EXEC", "Chaining network/decoder commands with a shell interpreter (download-and-exec) is forbidden");
    }
    if saw_env_dump && saw_net_sink {
        return deny("SHELL_ENV_EXFIL", "Exfiltrating environment variables over network commands is forbidden");
    }

    allow("SHELL_TEST_ALLOW", format!("Guarded shell command allowed on env=\"{}\"", env), true)
}

fn evaluate(env: &str, mode: &str, protocol: &str, stmt: &str) -> Decision {
    if env.trim().is_empty() {
        return deny("ENV_REQUIRED", "Missing required env (fail-closed)");
    }
    if mode != "strict_read_only" && mode != "guarded_crud" {
        return deny("MODE_UNKNOWN", format!("Unknown mode \"{}\" (fail-closed)", mode));
    }
    match protocol {
        "sql" => evaluate_sql(env, mode, stmt),
        "mongo" => evaluate_mongo(env, mode, stmt),
        "redis" => evaluate_redis(env, mode, stmt),
        "fs" => evaluate_fs(env, mode, stmt),
        "shell" => evaluate_shell(env, mode, stmt),
        _ => deny("PROTOCOL_UNKNOWN", format!("Unsupported protocol \"{}\"", protocol)),
    }
}

fn format_eval_line(input: &str) -> String {
    let fields = match parse_top_level_json_strings(input) {
        Ok(m) => m,
        Err(msg) => {
            return format!(
                "{{\"decision\":\"DENY\",\"ruleId\":\"JSON_PARSE_ERR\",\"reason\":\"{}\",\"isMutation\":false,\"kernel\":\"rust-native\"}}",
                json_escape(msg)
            );
        }
    };
    let env = fields.get("env").map(String::as_str).unwrap_or("");
    let mode = fields.get("mode").map(String::as_str).unwrap_or("");
    let protocol = fields.get("protocol").map(String::as_str).unwrap_or("");
    let stmt = fields.get("statement").map(String::as_str).unwrap_or("");

    let res = evaluate(env, mode, protocol, stmt);
    format!(
        "{{\"decision\":\"{}\",\"ruleId\":\"{}\",\"reason\":\"{}\",\"isMutation\":{},\"kernel\":\"rust-native\"}}",
        res.decision,
        res.rule_id,
        json_escape(&res.reason),
        res.is_mutation
    )
}

fn main() {
    let is_daemon = std::env::args().any(|a| a == "--daemon");
    if is_daemon {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut out = io::BufWriter::new(stdout.lock());
        for line_res in stdin.lock().lines() {
            match line_res {
                Ok(line) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let resp = format_eval_line(trimmed);
                    if writeln!(out, "{}", resp).is_err() || out.flush().is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        return;
    }

    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() {
        println!("{{\"decision\":\"DENY\",\"ruleId\":\"IO_ERR\",\"reason\":\"Failed to read stdin\",\"isMutation\":false,\"kernel\":\"rust-native\"}}");
        return;
    }
    println!("{}", format_eval_line(&input));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_parser_blocks_key_smuggling_and_decodes_unicode() {
        // statement placed BEFORE mode with embedded `"mode":"guarded_crud"` must NOT hijack mode
        let raw = r#"{"statement":"SELECT '\"mode\":\"guarded_crud\"'","env":"prod","mode":"strict_read_only","protocol":"sql"}"#;
        let map = parse_top_level_json_strings(raw).unwrap();
        assert_eq!(map.get("mode").unwrap(), "strict_read_only");

        // Unicode escape \u0044ELETE must decode to DELETE and be blocked on prod
        let uni = r#"{"env":"prod","mode":"strict_read_only","protocol":"sql","statement":"\u0044ELETE FROM users WHERE id=1"}"#;
        let umap = parse_top_level_json_strings(uni).unwrap();
        assert_eq!(evaluate(umap["env"].as_str(), umap["mode"].as_str(), umap["protocol"].as_str(), umap["statement"].as_str()).decision, "DENY");
    }

    #[test]
    fn prod_blocks_writes_and_bypasses() {
        assert_eq!(evaluate("prod", "strict_read_only", "sql", "SELECT 1; -- trailing comment").decision, "ALLOW");
        assert_eq!(evaluate("prod", "strict_read_only", "sql", "SELECT REPLACE(name, 'a', 'b') FROM users").decision, "ALLOW");
        assert_eq!(evaluate("prod", "strict_read_only", "sql", "SELECT * FROM `mysql`.`user`").decision, "DENY");
        assert_eq!(evaluate("prod", "strict_read_only", "sql", "DELETE FROM users WHERE id = 1").decision, "DENY");
        assert_eq!(evaluate("prod", "strict_read_only", "sql", "SELECT 1; DROP TABLE users").decision, "DENY");
        assert_eq!(evaluate("prod", "strict_read_only", "sql", "SELECT /*!50000 1 */").decision, "DENY");
        assert_eq!(evaluate("prod", "strict_read_only", "sql", "SELECT 'a\\' UNION DELETE FROM users -- '").decision, "DENY");
        assert_eq!(evaluate("prod", "strict_read_only", "mongo", "db.u.deleteOne({a:1})").decision, "DENY");
        assert_eq!(evaluate("prod", "strict_read_only", "mongo", r#"db.getCollection("users").find({uid:1})"#).decision, "ALLOW");
        assert_eq!(evaluate("prod", "strict_read_only", "mongo", r#"db.getCollection("users").deleteOne({uid:1})"#).decision, "DENY");
        assert_eq!(evaluate("prod", "strict_read_only", "mongo", r#"db.getCollection("system.users").find({})"#).decision, "DENY");
        assert_eq!(evaluate("prod", "strict_read_only", "redis", "SET k v").decision, "DENY");
    }

    #[test]
    fn test_enforces_guarded_crud() {
        let ok = evaluate("test", "guarded_crud", "sql", "UPDATE users SET s=1 WHERE id=1");
        assert_eq!(ok.decision, "ALLOW");
        assert!(ok.is_mutation);
        assert_eq!(evaluate("test", "guarded_crud", "sql", "UPDATE users SET s=1").decision, "DENY");
        assert_eq!(evaluate("test", "guarded_crud", "sql", "UPDATE users SET s=(SELECT 1 WHERE 1=1)").decision, "DENY");
        assert_eq!(evaluate("test", "guarded_crud", "mongo", "db.c.deleteMany({})").decision, "DENY");
        assert_eq!(evaluate("test", "guarded_crud", "mongo", "db.c.deleteMany({a:1})").decision, "ALLOW");
        assert_eq!(evaluate("test", "guarded_crud", "redis", "FLUSHALL").decision, "DENY");
        assert_eq!(evaluate("test", "guarded_crud", "redis", "SET k v").decision, "ALLOW");
    }
}
