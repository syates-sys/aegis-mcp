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

/// Detect tautological WHERE clauses on UPDATE/DELETE such as `WHERE 1=1`, `WHERE true`, `WHERE 'a'='a'`,
/// `WHERE id = id`, or `WHERE id = 1 OR 1=1`, while allowing ORM idioms like `WHERE 1=1 AND id = 1`.
fn has_tautology_where(top_level: &str) -> bool {
    let upper = top_level.to_ascii_uppercase();
    // Locate top-level WHERE word
    let bytes = upper.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut where_end = None;
    let mut idx = 0;
    while idx + 5 <= bytes.len() {
        if &bytes[idx..idx + 5] == b"WHERE" {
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
    let mut clause = &upper[w_start..];

    // Strip trailing ORDER BY / LIMIT / RETURNING / FOR clauses
    for tail_kw in ["ORDER", "LIMIT", "RETURNING", "OFFSET"] {
        let tb = clause.as_bytes();
        let kw_b = tail_kw.as_bytes();
        let mut p = 0;
        while p + kw_b.len() <= tb.len() {
            if &tb[p..p + kw_b.len()] == kw_b {
                let l = p == 0 || !is_word(tb[p - 1]);
                let r = p + kw_b.len() == tb.len() || !is_word(tb[p + kw_b.len()]);
                if l && r {
                    clause = &clause[..p];
                    break;
                }
            }
            p += 1;
        }
    }

    let trimmed = clause.trim();
    if trimmed.is_empty() {
        return true;
    }

    // Tokenize into words/placeholders/operators and split by top-level `OR`
    let mut branches: Vec<Vec<String>> = vec![Vec::new()];
    let cchars: Vec<char> = trimmed.chars().collect();
    let mut c = 0;
    while c < cchars.len() {
        let ch = cchars[c];
        if ch.is_whitespace() {
            c += 1;
            continue;
        }
        if ch == '\'' && c + 1 < cchars.len() && cchars[c + 1] == '\'' {
            branches.last_mut().unwrap().push("''".to_string());
            c += 2;
            continue;
        }
        if ch == '$' && c + 1 < cchars.len() && cchars[c + 1].is_ascii_digit() {
            let s = c;
            c += 1;
            while c < cchars.len() && cchars[c].is_ascii_digit() {
                c += 1;
            }
            branches.last_mut().unwrap().push(cchars[s..c].iter().collect());
            continue;
        }
        if ch == '?' {
            branches.last_mut().unwrap().push("?".to_string());
            c += 1;
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let s = c;
            while c < cchars.len() && (cchars[c].is_ascii_alphanumeric() || cchars[c] == '_' || cchars[c] == '.') {
                c += 1;
            }
            let tok: String = cchars[s..c].iter().collect();
            if tok == "OR" {
                branches.push(Vec::new());
            } else {
                branches.last_mut().unwrap().push(tok);
            }
            continue;
        }
        if ch.is_ascii_digit() {
            let s = c;
            while c < cchars.len() && (cchars[c].is_ascii_digit() || cchars[c] == '.') {
                c += 1;
            }
            branches.last_mut().unwrap().push(cchars[s..c].iter().collect());
            continue;
        }
        if c + 1 < cchars.len() {
            let two: String = cchars[c..c + 2].iter().collect();
            if two == "!=" || two == "<>" || two == "<=" || two == ">=" {
                branches.last_mut().unwrap().push(two);
                c += 2;
                continue;
            }
        }
        branches.last_mut().unwrap().push(ch.to_string());
        c += 1;
    }

    let non_col_words = ["TRUE", "FALSE", "NULL", "IS", "NOT", "AND", "BINARY", "UNKNOWN"];
    for br in &branches {
        if br.is_empty() {
            continue;
        }
        // Explicitly allow `WHERE FALSE` / `WHERE 0` / `WHERE 1=0` no-op filters? No — check if branch has any column/param reference or EXISTS
        if br.iter().any(|t| t == "EXISTS") {
            continue;
        }
        let has_col_or_param = br.iter().any(|t| {
            if t == "?" || t.starts_with('$') {
                return true;
            }
            let first = t.chars().next().unwrap_or('\0');
            (first.is_ascii_alphabetic() || first == '_') && !non_col_words.contains(&t.as_str())
        });
        if !has_col_or_param {
            // Pure constant branch (e.g. `1 = 1`, `TRUE`, `'' = ''`, `1`, `NOT FALSE`, `NULL IS NULL`)
            // Only exempt explicit constant-false no-ops (`FALSE`, `0`, `1 = 0`)
            let joined = br.join(" ");
            if joined != "FALSE" && joined != "0" && joined != "1 = 0" {
                return true;
            }
        }
        // Self-equality tautology: `<col> = <col>` (3 tokens where lhs == rhs)
        if br.len() == 3 && br[1] == "=" && br[0] == br[2] {
            return true;
        }
    }
    false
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
                kw_safe.push_str(" '' ");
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
            if let Some((_tlen, end_opt)) = match_dollar_quote(&chars, i) {
                match end_opt {
                    Some(after) => {
                        stripped.push_str(" '' ");
                        kw_safe.push_str(" '' ");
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
    ] {
        if contains_word_ci(&kw_safe, bad) {
            return deny("SQL_DANGEROUS_FUNC", format!("Forbidden SQL keyword/function: {}", bad));
        }
    }

    let admin_kws = [
        "DROP", "TRUNCATE", "ALTER", "CREATE", "GRANT", "REVOKE", "CALL", "EXECUTE", "PREPARE",
        "DEALLOCATE", "FLUSH", "RESET", "PURGE", "KILL", "LOCK", "UNLOCK", "RENAME", "HANDLER",
        "LOAD", "SHUTDOWN", "COPY", "DO",
    ];
    for kw in admin_kws {
        if contains_word_ci(&kw_safe, kw) {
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
    for sys in ["MYSQL.", "INFORMATION_SCHEMA.", "PERFORMANCE_SCHEMA.", "SYS."] {
        if dot_norm.contains(sys) {
            return deny("SQL_SYS_DB_WRITE", "Mutating system schema is forbidden");
        }
    }
    if (lead == "UPDATE" || lead == "DELETE") && !contains_word_ci(&top_level, "WHERE") {
        return deny("SQL_MISSING_WHERE", format!("{} requires a top-level WHERE clause", lead));
    }
    if (lead == "UPDATE" || lead == "DELETE") && has_tautology_where(&top_level) {
        return deny(
            "SQL_TAUTOLOGY_WHERE",
            format!("{} contains a tautological WHERE clause (e.g. WHERE 1=1 or OR true)", lead),
        );
    }

    allow("SQL_TEST_DML_ALLOW", format!("Guarded {} allowed on env=\"{}\"", lead, env), true)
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
    for bad in ["__proto__", "constructor", "prototype"] {
        if cleaned.contains(bad) {
            return deny("MONGO_PROTO_POLLUTION", format!("Forbidden prototype key: {}", bad));
        }
    }
    for op in ["$where", "$function", "$accumulator", "$eval", "$out", "$merge", "$killOp", "$currentOp"] {
        if cleaned.contains(op) {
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
