//! Static reader for the TypeScript modules recovered from the site's source maps.
//!
//! No TypeScript compiler: the web client's API modules follow a small, stable
//! shape (class method -> `api.get/post/put/delete/patch(path, { json, searchParams })`),
//! so a brace/quote-aware scanner resolves the same templates the browser builds.

use std::collections::BTreeMap;

use regex::Regex;

/// Split `value` on `sep` at nesting depth zero, ignoring quoted separators.
pub fn split_top(value: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut current = String::new();
    let mut previous = '\0';
    for ch in value.chars() {
        if let Some(open) = quote {
            current.push(ch);
            if ch == open && previous != '\\' {
                quote = None;
            }
        } else if matches!(ch, '`' | '"' | '\'') {
            quote = Some(ch);
            current.push(ch);
        } else if matches!(ch, '(' | '{' | '[') {
            depth += 1;
            current.push(ch);
        } else if matches!(ch, ')' | '}' | ']') {
            depth -= 1;
            current.push(ch);
        } else if ch == sep && depth == 0 {
            out.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
        previous = ch;
    }
    out.push(current);
    out
}

/// Byte index of the `}` matching the `{` at `start`; `text.len()` when unbalanced.
pub fn find_block(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    for (index, byte) in bytes.iter().enumerate().skip(start) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return index;
                }
            }
            _ => {}
        }
    }
    text.len()
}

/// Check whether `ch` opens a top-level ternary rather than optional chaining.
fn is_ternary_question(chars: &[char], index: usize, ch: char, depth: i32) -> bool {
    depth == 0 && ch == '?' && chars.get(index + 1) != Some(&'.')
}

/// Find the top-level `?` of a ternary, ignoring optional chaining.
fn ternary_question(chars: &[char]) -> Option<usize> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut previous = '\0';
    for (index, &ch) in chars.iter().enumerate() {
        if let Some(open) = quote {
            if ch == open && previous != '\\' {
                quote = None;
            }
        } else if matches!(ch, '`' | '"' | '\'') {
            quote = Some(ch);
        } else if matches!(ch, '(' | '[' | '{') {
            depth += 1;
        } else if matches!(ch, ')' | ']' | '}') {
            depth -= 1;
        } else if is_ternary_question(chars, index, ch, depth) {
            return Some(index);
        }
        previous = ch;
    }
    None
}

/// Find the `:` matching the ternary question mark at `start - 1`.
fn ternary_colon(chars: &[char], start: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for index in start..chars.len() {
        let ch = chars[index];
        if let Some(open) = quote {
            if ch == open && chars[index - 1] != '\\' {
                quote = None;
            }
            continue;
        }
        if matches!(ch, '`' | '"' | '\'') {
            quote = Some(ch);
        } else if matches!(ch, '(' | '[' | '{') {
            depth += 1;
        } else if matches!(ch, ')' | ']' | '}') {
            depth -= 1;
        } else if depth == 0 && ch == ':' {
            return Some(index);
        }
    }
    None
}

/// Split `cond ? a : b` at depth zero, ignoring optional chaining (`?.`).
pub fn split_ternary(expr: &str) -> Option<(String, String, String)> {
    let chars: Vec<char> = expr.chars().collect();
    let question = ternary_question(&chars)?;
    let colon = ternary_colon(&chars, question + 1)?;
    let cond: String = chars[..question].iter().collect();
    let left: String = chars[question + 1..colon].iter().collect();
    let right: String = chars[colon + 1..].iter().collect();
    Some((
        cond.trim().to_string(),
        left.trim().to_string(),
        right.trim().to_string(),
    ))
}

/// One recovered method body with its symbol name and source offset.
#[derive(Debug, Clone)]
pub struct Span {
    /// Method or function name.
    pub symbol: String,
    /// Body source text without the outer braces.
    pub body: String,
    /// Byte offset of the method body inside the module source.
    pub start: usize,
}

/// Parsed view of one recovered TypeScript module.
#[derive(Debug, Clone)]
pub struct Unit {
    /// Module path relative to the recovered source tree.
    pub path: String,
    /// Class name declared by the module, when present.
    pub name: Option<String>,
    /// Static class field initializers keyed by field name.
    pub fields: BTreeMap<String, String>,
    /// Methods keyed by name, holding parameters and body text.
    pub methods: BTreeMap<String, (Vec<String>, String)>,
    /// Method bodies in source order.
    pub spans: Vec<Span>,
}

/// Compile a static extraction regex, failing fast on a bad pattern.
fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex compiles")
}

/// Split a module into its class name and class body (or whole text).
fn class_name_and_body(text: &str) -> (Option<String>, String) {
    let class = regex(r"class\s+(\w+)").captures(text);
    let name = class.as_ref().map(|caps| caps[1].to_string());
    let body = class.as_ref().map_or_else(
        || text.to_string(),
        |caps| {
            let match_end = caps.get(0).map_or(0, |m| m.end());
            let open = text[match_end..].find('{').map_or(0, |i| match_end + i);
            if open > 0 {
                text[open + 1..find_block(text, open)].to_string()
            } else {
                text.to_string()
            }
        },
    );
    (name, body)
}

/// Record methods and their spans from a class body.
fn collect_methods(
    body: &str,
    methods: &mut BTreeMap<String, (Vec<String>, String)>,
    spans: &mut Vec<Span>,
) {
    let method = regex(r"(?:static\s+)?(?:async\s+)?(\w+)\s*\(([^)]*)\)\s*(?::\s*[^{;]+)?\{");
    for caps in method.captures_iter(body) {
        let symbol = caps[1].to_string();
        if matches!(
            symbol.as_str(),
            "if" | "for" | "while" | "switch" | "catch" | "return" | "function" | "constructor"
        ) {
            continue;
        }
        let open = caps.get(0).map_or(0, |m| m.end() - 1);
        let end = find_block(body, open);
        let params: Vec<String> = split_top(&caps[2], ',')
            .into_iter()
            .filter(|part| !part.trim().is_empty())
            .map(|part| {
                let head = part.trim();
                head.split([':', '='])
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string()
            })
            .collect();
        let inner = body[open + 1..end].to_string();
        methods.insert(symbol.clone(), (params, inner.clone()));
        spans.push(Span {
            symbol,
            body: inner,
            start: open + 1,
        });
    }
}

/// Scan class fields after masking out method bodies.
fn fields_outside_methods(body: &str, spans: &[Span]) -> BTreeMap<String, String> {
    let mut masked = body.to_string();
    for span in spans {
        let end = (span.start + span.body.len()).min(masked.len());
        if span.start < end {
            // Replace only ASCII boundaries so the offsets stay valid.
            let blank = " ".repeat(end - span.start);
            masked.replace_range(span.start..end, &blank);
        }
    }
    let mut fields = BTreeMap::new();
    for caps in regex(r"(?:static\s+)?(\w+)\s*=\s*([^;\n]+)").captures_iter(&masked) {
        fields.insert(caps[1].to_string(), caps[2].trim().to_string());
    }
    fields
}

impl Unit {
    /// Parse one recovered module into class metadata, fields and methods.
    #[must_use]
    pub fn new(text: &str, path: &str) -> Self {
        let (name, body) = class_name_and_body(text);
        let mut methods = BTreeMap::new();
        let mut spans = Vec::new();
        collect_methods(&body, &mut methods, &mut spans);
        let fields = fields_outside_methods(&body, &spans);
        Self {
            path: path.to_string(),
            name,
            fields,
            methods,
            spans,
        }
    }
}

/// Outcome of trying one expression form before moving to the next.
enum ResolveStep {
    /// The form matched; the payload is the resolved value, if any.
    Matched(Option<String>),
    /// The expression does not use this form.
    NotApplicable,
}

/// Resolves TypeScript path expressions using recovered module class metadata.
pub struct Resolver<'units> {
    /// Recovered modules keyed by relative path.
    pub units: &'units BTreeMap<String, Unit>,
    /// First module path seen for each declared class name.
    pub by_class: BTreeMap<String, String>,
}

impl<'units> Resolver<'units> {
    /// Build a resolver that indexes classes by module path.
    #[must_use]
    pub fn new(units: &'units BTreeMap<String, Unit>) -> Self {
        let mut by_class = BTreeMap::new();
        for (path, unit) in units {
            if let Some(name) = &unit.name {
                by_class.entry(name.clone()).or_insert_with(|| path.clone());
            }
        }
        Self { units, by_class }
    }

    /// Find the unit for a class name, resolving `this` to the current module.
    fn unit_for(&self, class: &str, current: &Unit) -> Option<&'units Unit> {
        if class == "this" {
            return self.units.get(&current.path);
        }
        let path = self.by_class.get(class)?;
        self.units.get(path)
    }

    /// Resolve a TypeScript path expression into an API path template.
    pub fn resolve(
        &self,
        expr: &str,
        unit: &Unit,
        env: &BTreeMap<String, String>,
        depth: usize,
    ) -> Option<String> {
        if depth > 12 {
            return None;
        }
        let expr = expr.trim();
        if expr.is_empty() {
            return None;
        }
        if let Some(result) = self.resolve_path_helper(expr, unit, env, depth) {
            return Some(result);
        }
        if let ResolveStep::Matched(result) = self.resolve_ternary(expr, unit, env, depth) {
            return result;
        }
        if let ResolveStep::Matched(result) = self.resolve_literal_forms(expr, unit, env, depth) {
            return result;
        }
        let call = regex(r"^(\w+)\.(\w+)\(([\s\S]*)\)$");
        if let Some(caps) = call.captures(expr) {
            return self.resolve_call(&caps, unit, env, depth);
        }
        let field = regex(r"^(\w+)\.(\w+)$");
        if let Some(caps) = field.captures(expr) {
            return self.resolve_field(&caps[1], &caps[2], unit, env, depth);
        }
        resolve_identifier(expr, env)
    }

    /// Resolve a top-level `cond ? a : b` expression.
    fn resolve_ternary(
        &self,
        expr: &str,
        unit: &Unit,
        env: &BTreeMap<String, String>,
        depth: usize,
    ) -> ResolveStep {
        let Some(question) = expr.find('?') else {
            return ResolveStep::NotApplicable;
        };
        let Some(colon) = expr.rfind(':') else {
            return ResolveStep::NotApplicable;
        };
        if colon <= question {
            return ResolveStep::NotApplicable;
        }
        let left = self.resolve(&expr[question + 1..colon], unit, env, depth + 1);
        ResolveStep::Matched(
            left.or_else(|| self.resolve(&expr[colon + 1..], unit, env, depth + 1)),
        )
    }

    /// Resolve template, parenthesized, concatenated and quoted literals.
    fn resolve_literal_forms(
        &self,
        expr: &str,
        unit: &Unit,
        env: &BTreeMap<String, String>,
        depth: usize,
    ) -> ResolveStep {
        if let Some(inner) = template_inner(expr) {
            return ResolveStep::Matched(Some(self.template(inner, unit, env, depth)));
        }
        if let Some(inner) = paren_inner(expr) {
            return ResolveStep::Matched(self.resolve(inner, unit, env, depth + 1));
        }
        let parts = split_top(expr, '+');
        if parts.len() > 1 {
            return ResolveStep::Matched(Some(self.concat_parts(parts, unit, env, depth)));
        }
        quoted_inner(expr).map_or(ResolveStep::NotApplicable, |inner| {
            ResolveStep::Matched(Some(inner.to_string()))
        })
    }

    /// Resolve one of the client's known resource path helpers.
    fn resolve_path_helper(
        &self,
        expr: &str,
        unit: &Unit,
        env: &BTreeMap<String, String>,
        depth: usize,
    ) -> Option<String> {
        for (helper, resource) in [
            ("fsReportPath", "fsreport"),
            ("schedulingPath", "scheduling"),
            ("smpwPath", "smpw"),
            ("circuitPath", "circuit"),
        ] {
            if let Some(rest) = expr.strip_prefix(helper) {
                let rest = rest.trim();
                if rest.starts_with('(') && rest.ends_with(')') {
                    let inner = self
                        .resolve(&rest[1..rest.len() - 1], unit, env, depth + 1)
                        .unwrap_or_default();
                    let suffix = if inner.is_empty() {
                        String::new()
                    } else {
                        format!("/{}", inner.trim_start_matches('/'))
                    };
                    return Some(format!("/api/v0.2/{resource}{suffix}"));
                }
            }
        }
        None
    }

    /// Resolve and concatenate the operands of a `+` string expression.
    fn concat_parts(
        &self,
        parts: Vec<String>,
        unit: &Unit,
        env: &BTreeMap<String, String>,
        depth: usize,
    ) -> String {
        let mut out = String::new();
        for part in parts {
            out.push_str(
                &self
                    .resolve(&part, unit, env, depth + 1)
                    .unwrap_or_else(|| "{?}".into()),
            );
        }
        out
    }

    /// Resolve a `class.method(args)` expression against recovered methods.
    fn resolve_call(
        &self,
        caps: &regex::Captures<'_>,
        unit: &Unit,
        env: &BTreeMap<String, String>,
        depth: usize,
    ) -> Option<String> {
        let class = &caps[1];
        let name = &caps[2];
        let args = &caps[3];
        let target = self.unit_for(class, unit);
        if let Some(target) = target
            && let Some((params, body)) = target.methods.get(name)
            && let Some(ret) = regex(r"return\s+([\s\S]+?);").captures(body)
        {
            let mut local = self.bind_call_args(params, args, unit, env, depth);
            let return_at = ret.get(0).map_or(0, |m| m.start());
            self.apply_assignments(&body[..return_at], target, &mut local, depth);
            return self.resolve(&ret[1], target, &local, depth + 1);
        }
        Some(format!("{{{name}}}"))
    }

    /// Bind resolved call arguments to a target method's parameter names.
    fn bind_call_args(
        &self,
        params: &[String],
        args: &str,
        unit: &Unit,
        env: &BTreeMap<String, String>,
        depth: usize,
    ) -> BTreeMap<String, String> {
        let call_args = split_top(args, ',');
        let mut local = env.clone();
        for (index, param) in params.iter().enumerate() {
            if let Some(arg) = call_args.get(index)
                && !arg.trim().is_empty()
            {
                let value = self
                    .resolve(arg, unit, env, depth + 1)
                    .unwrap_or_else(|| format!("{{{param}}}"));
                local.insert(param.clone(), value);
            }
        }
        local
    }

    /// Apply local assignments preceding a target method's return statement.
    fn apply_assignments(
        &self,
        prefix: &str,
        target: &Unit,
        local: &mut BTreeMap<String, String>,
        depth: usize,
    ) {
        let assign = regex(r"(?:const|let|var)\s+(\w+)\s*=\s*([^;\n]+)");
        for caps in assign.captures_iter(prefix) {
            let value = self
                .resolve(&caps[2], target, local, depth + 1)
                .unwrap_or_else(|| format!("{{{}}}", &caps[1]));
            local.insert(caps[1].to_string(), value);
        }
    }

    /// Resolve a `class.field` expression against recovered field initializers.
    fn resolve_field(
        &self,
        class: &str,
        name: &str,
        unit: &Unit,
        env: &BTreeMap<String, String>,
        depth: usize,
    ) -> Option<String> {
        if let Some(target) = self.unit_for(class, unit)
            && let Some(value) = target.fields.get(name)
        {
            return self.resolve(value, target, env, depth + 1);
        }
        Some(format!("{{{name}}}"))
    }

    /// Expand `${...}` placeholders inside a template literal body.
    fn template(
        &self,
        inner: &str,
        unit: &Unit,
        env: &BTreeMap<String, String>,
        depth: usize,
    ) -> String {
        let mut out = String::new();
        let chars: Vec<char> = inner.chars().collect();
        let mut index = 0;
        while index < chars.len() {
            if chars[index] == '$' && chars.get(index + 1) == Some(&'{') {
                let mut level = 1;
                let mut end = index + 2;
                while end < chars.len() && level > 0 {
                    match chars[end] {
                        '{' => level += 1,
                        '}' => level -= 1,
                        _ => {}
                    }
                    end += 1;
                }
                let body: String = chars[index + 2..end.saturating_sub(1)].iter().collect();
                let value = self
                    .resolve(&body, unit, env, depth + 1)
                    .unwrap_or_else(|| format!("{{{}}}", body.trim()));
                out.push_str(&value);
                index = end;
            } else {
                out.push(chars[index]);
                index += 1;
            }
        }
        out
    }
}

/// Return the body of a backtick template literal, when `expr` is one.
fn template_inner(expr: &str) -> Option<&str> {
    (expr.len() >= 2 && expr.starts_with('`') && expr.ends_with('`'))
        .then(|| &expr[1..expr.len() - 1])
}

/// Return the inner expression when wrapped in a single pair of parentheses.
fn paren_inner(expr: &str) -> Option<&str> {
    (expr.starts_with('(') && expr.ends_with(')')).then(|| &expr[1..expr.len() - 1])
}

/// Return the content of a quoted literal, matching its opening quote at the end.
fn quoted_inner(expr: &str) -> Option<&str> {
    (expr.len() >= 2
        && (expr.starts_with('`') || expr.starts_with('"') || expr.starts_with('\''))
        && expr.ends_with(expr.chars().next().unwrap_or(' ')))
    .then(|| &expr[1..expr.len() - 1])
}

/// Resolve a bare identifier through `env`, or turn it into a placeholder.
fn resolve_identifier(expr: &str, env: &BTreeMap<String, String>) -> Option<String> {
    regex(r"^[A-Za-z_$][\w$]*$").is_match(expr).then(|| {
        env.get(expr)
            .cloned()
            .unwrap_or_else(|| format!("{{{expr}}}"))
    })
}

/// Prefix a path with `/api/v0.2` when missing and collapse repeated slashes.
fn normalize_prefix(path: &str) -> String {
    let mut path = path.trim().to_string();
    if !path.starts_with("/api/v0.2") {
        if path.starts_with('/') {
            path = format!("/api/v0.2{path}");
        } else {
            path = format!("/api/v0.2/{path}");
        }
    }
    while path.contains("//") {
        path = path.replace("//", "/");
    }
    path
}

/// Split a placeholder expression into dotted and indexed parts.
fn placeholder_parts(expr: &str) -> Vec<&str> {
    expr.split(['.', '[', ']'])
        .filter(|part| !part.is_empty() && part.trim_matches([' ', '?']) != "this")
        .collect()
}

/// Keep only characters valid in a generated placeholder name.
fn clean_identifier(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .collect()
}

/// Upper-case the first character and keep the rest.
fn capitalize_first(value: &str) -> String {
    let mut chars = value.chars();
    let head = chars
        .next()
        .map_or_default(|c| c.to_uppercase().to_string());
    format!("{head}{}", chars.as_str())
}

/// Register `name` in `used`, appending a numeric suffix when it already exists.
fn unique_name(mut name: String, used: &mut Vec<String>) -> String {
    if used.contains(&name) {
        let base = name.clone();
        let mut suffix = 2;
        while used.contains(&name) {
            name = format!("{base}{suffix}");
            suffix += 1;
        }
    }
    used.push(name.clone());
    name
}

/// Derive a unique placeholder name from the expression inside `{...}`.
fn placeholder_name(expr: &str, used: &mut Vec<String>) -> String {
    let parts = placeholder_parts(expr);
    let last = parts.last().map_or_default(|part| clean_identifier(part));
    let mut name = if last.is_empty() {
        "param".to_string()
    } else {
        last
    };
    if parts.len() > 2 {
        let previous = clean_identifier(parts[parts.len() - 2]);
        if !previous.is_empty() {
            name = format!("{previous}{}", capitalize_first(&name));
        }
    }
    unique_name(name, used)
}

/// Replace `${expr}` placeholders with `{name}` and collapse repeated slashes.
#[must_use]
pub fn normalize(path: &str) -> String {
    let path = normalize_prefix(path);
    let placeholder = regex(r"\{([^}]*)\}");
    let mut used: Vec<String> = Vec::new();
    let mut out = String::new();
    let mut cursor = 0;
    for caps in placeholder.captures_iter(&path) {
        let whole = caps.get(0).expect("group 0");
        out.push_str(&path[cursor..whole.start()]);
        let name = placeholder_name(&caps[1], &mut used);
        out.push('{');
        out.push_str(&name);
        out.push('}');
        cursor = whole.end();
    }
    out.push_str(&path[cursor..]);
    if out.ends_with('/') && out != "/api/v0.2/" {
        out.pop();
    }
    out
}

/// Kebab case without lookbehind: `getPasskeys` -> `get-passkeys`.
#[must_use]
pub fn kebab(value: &str) -> String {
    let mut out = String::new();
    let mut previous_lower = false;
    for ch in value.chars() {
        if ch.is_ascii_uppercase() && previous_lower {
            out.push('-');
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            previous_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else {
            if !out.ends_with('-') && !out.is_empty() {
                out.push('-');
            }
            previous_lower = false;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "call".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_A: &str = r#"class A {
    base = "/api/v0.2";
    path(id: string) { return `${this.base}/a/${id}`; }
    direct(x: string) { const prefix = '/pre'; return `${prefix}/${x}`; }
    nested(x: string) { return this.path(x); }
    noReturn(x: string) { const y = x; }
    weird() { const weird = bad[0]; return weird; }
    two(a: string, b: string) { return a + b; }
}
"#;

    #[test]
    fn split_top_ignores_nested_and_quoted_separators() {
        let input = "a(b,c),[d,e],{f,g},'h,i',\"j,k\",`l,m`,'x\\'y,z',tail";
        let parts = split_top(input, ',');
        assert_eq!(
            parts,
            vec![
                "a(b,c)".to_string(),
                "[d,e]".to_string(),
                "{f,g}".to_string(),
                "'h,i'".to_string(),
                "\"j,k\"".to_string(),
                "`l,m`".to_string(),
                "'x\\'y,z'".to_string(),
                "tail".to_string(),
            ]
        );
    }

    #[test]
    fn find_block_handles_balanced_and_unbalanced_input() {
        assert_eq!(find_block("x{a{b}c}d", 1), 7);
        assert_eq!(find_block("x{a", 1), 3);
        assert_eq!(find_block("plain", 0), 5);
    }

    #[test]
    fn split_ternary_handles_quotes_nesting_and_optional_chaining() {
        assert_eq!(
            split_ternary("cond ? a : b"),
            Some(("cond".to_string(), "a".to_string(), "b".to_string()))
        );
        assert_eq!(
            split_ternary("a?.b ? c : d"),
            Some(("a?.b".to_string(), "c".to_string(), "d".to_string()))
        );
        assert_eq!(
            split_ternary("(\"a?b\") ? {x: [(c ? 1 : 2)]} : 'd:e'"),
            Some((
                "(\"a?b\")".to_string(),
                "{x: [(c ? 1 : 2)]}".to_string(),
                "'d:e'".to_string(),
            ))
        );
        assert_eq!(
            split_ternary("cond ? 'a:b' + \"c:d\" + `e:f` : g"),
            Some((
                "cond".to_string(),
                "'a:b' + \"c:d\" + `e:f`".to_string(),
                "g".to_string(),
            ))
        );
        assert_eq!(
            split_ternary("cond ? 'a\\'b:c' : d"),
            Some(("cond".to_string(), "'a\\'b:c'".to_string(), "d".to_string(),))
        );
        assert_eq!(
            split_ternary("'a\\'b?c' ? d : e"),
            Some(("'a\\'b?c'".to_string(), "d".to_string(), "e".to_string(),))
        );
        assert_eq!(
            split_ternary("([{a?b}]) ? c : d"),
            Some(("([{a?b}])".to_string(), "c".to_string(), "d".to_string()))
        );
        assert_eq!(
            split_ternary("'a?b' + `c?d` ? x : y"),
            Some((
                "'a?b' + `c?d`".to_string(),
                "x".to_string(),
                "y".to_string(),
            ))
        );
        assert!(split_ternary("plain").is_none());
        assert!(split_ternary("a ? b").is_none());
        assert!(split_ternary("a : b ? c").is_none());
        assert!(split_ternary("a?.b").is_none());
    }

    #[test]
    fn unit_new_extracts_methods_fields_and_skips_keywords() {
        let source = r#"class Service {
            endpoint = "/api/v0.2";
            static count = 1;
            if() {}
            for() {}
            while() {}
            switch() {}
            catch() {}
            return() {}
            function() {}
            constructor() {}
            async getThing(id: string, options = {}) {
                return this.endpoint;
            }
            static doThing(a: number = 1) { return a; }
            emptyParams(,) { return 1; }
        }"#;
        let unit = Unit::new(source, "src/service.ts");
        assert_eq!(unit.name.as_deref(), Some("Service"));
        assert!(unit.methods.contains_key("getThing"));
        assert!(unit.methods.contains_key("doThing"));
        assert!(unit.methods.contains_key("emptyParams"));
        assert_eq!(unit.spans.len(), 3);
        assert_eq!(
            unit.methods.get("getThing").expect("getThing").0,
            vec!["id".to_string(), "options".to_string()]
        );
        assert_eq!(
            unit.fields.get("endpoint").map(String::as_str),
            Some("\"/api/v0.2\"")
        );
        assert_eq!(unit.fields.get("count").map(String::as_str), Some("1"));
    }

    #[test]
    fn unit_new_handles_missing_class_and_missing_brace() {
        let plain = Unit::new("const value = { a: 1 };", "src/plain.ts");
        assert!(plain.name.is_none());
        assert!(plain.fields.contains_key("value"));
        let (name, body) = class_name_and_body("class Empty");
        assert_eq!(name.as_deref(), Some("Empty"));
        assert_eq!(body, "class Empty");
        let (name, body) = class_name_and_body("class Inline{ }");
        assert_eq!(name.as_deref(), Some("Inline"));
        assert_eq!(body, " ");
    }

    #[test]
    fn fields_outside_methods_masks_only_valid_spans() {
        let body = "a = 1; b = 2;";
        let spans = vec![
            Span {
                symbol: "skip".to_string(),
                body: "b = 2;".to_string(),
                start: 7,
            },
            Span {
                symbol: "past".to_string(),
                body: "zzz".to_string(),
                start: 100,
            },
        ];
        let fields = fields_outside_methods(body, &spans);
        assert_eq!(fields.len(), 1);
        assert_eq!(fields.get("a").map(String::as_str), Some("1"));
    }

    #[test]
    fn resolver_new_keeps_first_class_mapping() {
        let mut units = BTreeMap::new();
        units.insert(
            "a.ts".to_string(),
            Unit::new("class Dup { x() { return 1; } }", "a.ts"),
        );
        units.insert(
            "b.ts".to_string(),
            Unit::new("class Dup { y() { return 2; } }", "b.ts"),
        );
        units.insert("c.ts".to_string(), Unit::new("const plain = 1;", "c.ts"));
        let resolver = Resolver::new(&units);
        assert_eq!(
            resolver.by_class.get("Dup").map(String::as_str),
            Some("a.ts")
        );
        assert_eq!(resolver.by_class.len(), 1);
    }

    #[test]
    fn resolve_handles_stopping_and_literal_forms() {
        let units = sample_units();
        let resolver = Resolver::new(&units);
        let unit = units.get("src/a.ts").expect("unit a");
        let mut env = BTreeMap::new();
        env.insert("id".to_string(), "X".to_string());
        assert!(resolver.resolve("", unit, &env, 0).is_none());
        assert!(resolver.resolve("   ", unit, &env, 0).is_none());
        assert!(resolver.resolve("id", unit, &env, 13).is_none());
        assert_eq!(
            resolver.resolve("`x/${id}`", unit, &env, 0),
            Some("x/X".to_string())
        );
        assert_eq!(
            resolver.resolve("('/x')", unit, &env, 0),
            Some("/x".to_string())
        );
        assert!(resolver.resolve("(bad[0])", unit, &env, 0).is_none());
        assert_eq!(
            resolver.resolve("'/a/' + id", unit, &env, 0),
            Some("/a/X".to_string())
        );
        assert_eq!(
            resolver.resolve("'/a/' + bad[0]", unit, &env, 0),
            Some("/a/{?}".to_string())
        );
        assert_eq!(
            resolver.resolve("'abc'", unit, &env, 0),
            Some("abc".to_string())
        );
        assert_eq!(
            resolver.resolve("\"abc\"", unit, &env, 0),
            Some("abc".to_string())
        );
        assert!(resolver.resolve("'abc\"", unit, &env, 0).is_none());
        assert!(resolver.resolve("bad[0]", unit, &env, 0).is_none());
    }

    #[test]
    fn resolve_handles_ternaries_and_identifiers() {
        let units = sample_units();
        let resolver = Resolver::new(&units);
        let unit = units.get("src/a.ts").expect("unit a");
        let mut env = BTreeMap::new();
        env.insert("id".to_string(), "V".to_string());
        assert_eq!(
            resolver.resolve("cond ? '/x' : '/y'", unit, &env, 0),
            Some("/x".to_string())
        );
        assert_eq!(
            resolver.resolve("cond ? bad[0] : '/y'", unit, &env, 0),
            Some("/y".to_string())
        );
        assert!(resolver.resolve("a : b ? c", unit, &env, 0).is_none());
        assert!(resolver.resolve("a ? b", unit, &env, 0).is_none());
        assert!(resolver.resolve("a?.b", unit, &env, 0).is_none());
        assert_eq!(resolver.resolve("id", unit, &env, 0), Some("V".to_string()));
        assert_eq!(
            resolver.resolve("missing", unit, &env, 0),
            Some("{missing}".to_string())
        );
    }

    #[test]
    fn resolve_handles_path_helpers() {
        let units = sample_units();
        let resolver = Resolver::new(&units);
        let unit = units.get("src/a.ts").expect("unit a");
        let env = BTreeMap::new();
        for (helper, resource) in [
            ("fsReportPath", "fsreport"),
            ("schedulingPath", "scheduling"),
            ("smpwPath", "smpw"),
            ("circuitPath", "circuit"),
        ] {
            let expr = format!("{helper}('/x')");
            assert_eq!(
                resolver.resolve(&expr, unit, &env, 0),
                Some(format!("/api/v0.2/{resource}/x"))
            );
        }
        assert_eq!(
            resolver.resolve("fsReportPath('')", unit, &env, 0),
            Some("/api/v0.2/fsreport".to_string())
        );
        assert!(
            resolver
                .resolve_path_helper("fsReportPath", unit, &env, 0)
                .is_none()
        );
        assert!(
            resolver
                .resolve_path_helper("fsReportPath('/x'", unit, &env, 0)
                .is_none()
        );
        assert_eq!(
            resolver.resolve("fsReportPath(bad[0])", unit, &env, 0),
            Some("/api/v0.2/fsreport".to_string())
        );
    }

    #[test]
    fn resolve_handles_calls_fields_and_units() {
        let units = sample_units();
        let resolver = Resolver::new(&units);
        let unit = units.get("src/a.ts").expect("unit a");
        let env = BTreeMap::new();
        assert_eq!(
            resolver.resolve("A.path('id')", unit, &env, 0),
            Some("/api/v0.2/a/id".to_string())
        );
        assert_eq!(
            resolver.resolve("A.direct('z')", unit, &env, 0),
            Some("/pre/z".to_string())
        );
        assert_eq!(
            resolver.resolve("A.path(bad[0])", unit, &env, 0),
            Some("/api/v0.2/a/{id}".to_string())
        );
        assert_eq!(
            resolver.resolve("A.nested('n')", unit, &env, 0),
            Some("/api/v0.2/a/n".to_string())
        );
        assert_eq!(
            resolver.resolve("A.two('x')", unit, &env, 0),
            Some("x{b}".to_string())
        );
        assert_eq!(
            resolver.resolve("A.two('x', )", unit, &env, 0),
            Some("x{b}".to_string())
        );
        assert_eq!(
            resolver.resolve("A.noReturn('z')", unit, &env, 0),
            Some("{noReturn}".to_string())
        );
        assert_eq!(
            resolver.resolve("A.missing('z')", unit, &env, 0),
            Some("{missing}".to_string())
        );
        assert_eq!(
            resolver.resolve("Nope.foo()", unit, &env, 0),
            Some("{foo}".to_string())
        );
        assert_eq!(
            resolver.resolve("A.weird()", unit, &env, 0),
            Some("{weird}".to_string())
        );
    }

    #[test]
    fn unit_for_returns_none_for_unmapped_module() {
        let units = sample_units();
        let unit = units.get("src/a.ts").expect("unit a");
        let ghost = Resolver {
            units: &units,
            by_class: BTreeMap::from([("Ghost".to_string(), "missing.ts".to_string())]),
        };
        assert!(ghost.unit_for("Ghost", unit).is_none());
        assert!(ghost.unit_for("Absent", unit).is_none());
        assert!(ghost.unit_for("this", unit).is_some());
    }

    #[test]
    fn resolve_handles_fields_and_templates() {
        let units = sample_units();
        let resolver = Resolver::new(&units);
        let unit = units.get("src/a.ts").expect("unit a");
        let mut env = BTreeMap::new();
        env.insert("id".to_string(), "X".to_string());
        assert_eq!(
            resolver.resolve("A.base", unit, &env, 0),
            Some("/api/v0.2".to_string())
        );
        assert_eq!(
            resolver.resolve("this.base", unit, &env, 0),
            Some("/api/v0.2".to_string())
        );
        assert_eq!(
            resolver.resolve("A.nothing", unit, &env, 0),
            Some("{nothing}".to_string())
        );
        assert_eq!(
            resolver.resolve("Nope.x", unit, &env, 0),
            Some("{x}".to_string())
        );
        assert_eq!(
            resolver.resolve("`a/${id}/c`", unit, &env, 0),
            Some("a/X/c".to_string())
        );
        assert_eq!(resolver.template("plain$text", unit, &env, 0), "plain$text");
        assert_eq!(
            resolver.template("${foo({a: 1})}", unit, &env, 0),
            "{foo({a: 1})}"
        );
        assert_eq!(resolver.template("${foo", unit, &env, 0), "{fo}");
    }

    #[test]
    fn literal_helpers_report_matches() {
        assert_eq!(template_inner("`abc`"), Some("abc"));
        assert_eq!(template_inner("`abc"), None);
        assert_eq!(template_inner("a"), None);
        assert_eq!(template_inner("ab"), None);
        assert_eq!(paren_inner("(x)"), Some("x"));
        assert_eq!(paren_inner("(x"), None);
        assert_eq!(paren_inner("x)"), None);
        assert_eq!(quoted_inner("'x'"), Some("x"));
        assert_eq!(quoted_inner("\"x\""), Some("x"));
        assert_eq!(quoted_inner("`x`"), Some("x"));
        assert_eq!(quoted_inner("'x\""), None);
        assert_eq!(quoted_inner("'"), None);
        let env = BTreeMap::from([("id".to_string(), "V".to_string())]);
        assert_eq!(resolve_identifier("id", &env), Some("V".to_string()));
        assert_eq!(
            resolve_identifier("other", &env),
            Some("{other}".to_string())
        );
        assert_eq!(resolve_identifier("a[0]", &env), None);
    }

    #[test]
    fn normalize_prefix_and_placeholder_helpers_work() {
        assert_eq!(normalize_prefix(" /path//sub "), "/api/v0.2/path/sub");
        assert_eq!(normalize_prefix("/api/v0.2//x"), "/api/v0.2/x");
        assert_eq!(normalize_prefix("api/v0.2/x"), "/api/v0.2/api/v0.2/x");
        assert_eq!(normalize_prefix("/api/v0.2"), "/api/v0.2");
        assert_eq!(placeholder_parts("?this.a[0]"), vec!["a", "0"]);
        assert_eq!(placeholder_parts(""), Vec::<&str>::new());
        assert_eq!(clean_identifier("a-b_c"), "ab_c");
        assert_eq!(capitalize_first("abc"), "Abc");
        assert_eq!(capitalize_first(""), "");
        assert_eq!(placeholder_name("a.$.x", &mut Vec::new()), "x".to_string());
        assert_eq!(
            placeholder_name("a.$", &mut Vec::new()),
            "param".to_string()
        );
        assert_eq!(
            placeholder_name("foo.bar.baz", &mut Vec::new()),
            "barBaz".to_string()
        );
        let mut used = vec!["name".to_string(), "name2".to_string()];
        assert_eq!(unique_name("name".to_string(), &mut used), "name3");
        assert_eq!(unique_name("fresh".to_string(), &mut used), "fresh");
    }

    #[test]
    fn normalize_rewrites_placeholders_and_trailing_slashes() {
        assert_eq!(
            normalize("/api/v0.2/{user.id}/{items[0].name}/{user.id}"),
            "/api/v0.2/{id}/{0Name}/{id2}"
        );
        assert_eq!(normalize("/api/v0.2/{}"), "/api/v0.2/{param}");
        assert_eq!(normalize("/api/v0.2/foo/"), "/api/v0.2/foo");
        assert_eq!(normalize("/api/v0.2/"), "/api/v0.2/");
    }

    #[test]
    fn kebab_converts_identifiers_and_separators() {
        assert_eq!(kebab("getPasskeys"), "get-passkeys");
        assert_eq!(kebab("HTTPServer"), "httpserver");
        assert_eq!(kebab("v2Api"), "v2-api");
        assert_eq!(kebab("a_b-c.d"), "a-b-c-d");
        assert_eq!(kebab("abc---"), "abc");
        assert_eq!(kebab(""), "call");
        assert_eq!(kebab("---"), "call");
    }

    fn sample_units() -> BTreeMap<String, Unit> {
        let mut units = BTreeMap::new();
        units.insert("src/a.ts".to_string(), Unit::new(SAMPLE_A, "src/a.ts"));
        units.insert(
            "src/b.ts".to_string(),
            Unit::new("class B { helper() { return '/' ; } }", "src/b.ts"),
        );
        units
    }
}
