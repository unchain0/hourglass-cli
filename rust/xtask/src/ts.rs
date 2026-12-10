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

/// Split `cond ? a : b` at depth zero, ignoring optional chaining (`?.`).
pub fn split_ternary(expr: &str) -> Option<(String, String, String)> {
    let chars: Vec<char> = expr.chars().collect();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut question = None;
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if let Some(open) = quote {
            if ch == open && index > 0 && chars[index - 1] != '\\' {
                quote = None;
            }
        } else if matches!(ch, '`' | '"' | '\'') {
            quote = Some(ch);
        } else if matches!(ch, '(' | '[' | '{') {
            depth += 1;
        } else if matches!(ch, ')' | ']' | '}') {
            depth -= 1;
        } else if depth == 0 && ch == '?' && chars.get(index + 1) != Some(&'.') {
            question = Some(index);
            break;
        }
        index += 1;
    }
    let question = question?;
    depth = 0;
    quote = None;
    for index in question + 1..chars.len() {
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
            let cond: String = chars[..question].iter().collect();
            let left: String = chars[question + 1..index].iter().collect();
            let right: String = chars[index + 1..].iter().collect();
            return Some((
                cond.trim().to_string(),
                left.trim().to_string(),
                right.trim().to_string(),
            ));
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct Span {
    pub symbol: String,
    pub body: String,
    /// Byte offset of the method body inside the module source.
    pub start: usize,
}

#[derive(Debug, Clone)]
pub struct Unit {
    pub path: String,
    pub name: Option<String>,
    pub fields: BTreeMap<String, String>,
    pub methods: BTreeMap<String, (Vec<String>, String)>,
    pub spans: Vec<Span>,
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex compiles")
}

impl Unit {
    #[must_use]
    pub fn new(text: &str, path: &str) -> Self {
        let class = regex(r"class\s+(\w+)").captures(text);
        let name = class.as_ref().map(|caps| caps[1].to_string());
        let body = match &class {
            Some(caps) => {
                let match_end = caps.get(0).map_or(0, |m| m.end());
                let open = text[match_end..].find('{').map_or(0, |i| match_end + i);
                if open > 0 {
                    text[open + 1..find_block(text, open)].to_string()
                } else {
                    text.to_string()
                }
            }
            None => text.to_string(),
        };
        let mut unit = Self {
            path: path.to_string(),
            name,
            fields: BTreeMap::new(),
            methods: BTreeMap::new(),
            spans: Vec::new(),
        };
        let method = regex(r"(?:static\s+)?(?:async\s+)?(\w+)\s*\(([^)]*)\)\s*(?::\s*[^{;]+)?\{");
        for caps in method.captures_iter(&body) {
            let symbol = caps[1].to_string();
            if matches!(
                symbol.as_str(),
                "if" | "for" | "while" | "switch" | "catch" | "return" | "function" | "constructor"
            ) {
                continue;
            }
            let open = caps.get(0).map_or(0, |m| m.end() - 1);
            let end = find_block(&body, open);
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
            unit.methods.insert(symbol.clone(), (params, inner.clone()));
            unit.spans.push(Span {
                symbol,
                body: inner,
                start: open + 1,
            });
        }
        let mut masked = body.clone();
        for span in &unit.spans {
            let end = (span.start + span.body.len()).min(masked.len());
            if span.start < end {
                // Replace only ASCII boundaries so the offsets stay valid.
                let blank = " ".repeat(end - span.start);
                masked.replace_range(span.start..end, &blank);
            }
        }
        for caps in regex(r"(?:static\s+)?(\w+)\s*=\s*([^;\n]+)").captures_iter(&masked) {
            unit.fields
                .insert(caps[1].to_string(), caps[2].trim().to_string());
        }
        unit
    }
}

pub struct Resolver<'a> {
    pub units: &'a BTreeMap<String, Unit>,
    pub by_class: BTreeMap<String, String>,
}

impl<'a> Resolver<'a> {
    #[must_use]
    pub fn new(units: &'a BTreeMap<String, Unit>) -> Self {
        let mut by_class = BTreeMap::new();
        for (path, unit) in units {
            if let Some(name) = &unit.name {
                by_class.entry(name.clone()).or_insert_with(|| path.clone());
            }
        }
        Self { units, by_class }
    }

    fn unit_for(&self, class: &str, current: &Unit) -> Option<&'a Unit> {
        if class == "this" {
            return self.units.get(&current.path);
        }
        self.by_class
            .get(class)
            .and_then(|path| self.units.get(path))
    }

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
        if let Some(question) = expr.find('?') {
            if let Some(colon) = expr.rfind(':') {
                if colon > question {
                    let left = self.resolve(&expr[question + 1..colon], unit, env, depth + 1);
                    if left.is_some() {
                        return left;
                    }
                    return self.resolve(&expr[colon + 1..], unit, env, depth + 1);
                }
            }
        }
        if expr.len() >= 2 && expr.starts_with('`') && expr.ends_with('`') {
            return Some(self.template(&expr[1..expr.len() - 1], unit, env, depth));
        }
        if expr.starts_with('(') && expr.ends_with(')') {
            return self.resolve(&expr[1..expr.len() - 1], unit, env, depth + 1);
        }
        let parts = split_top(expr, '+');
        if parts.len() > 1 {
            let mut out = String::new();
            for part in parts {
                out.push_str(
                    &self
                        .resolve(&part, unit, env, depth + 1)
                        .unwrap_or_else(|| "{?}".into()),
                );
            }
            return Some(out);
        }
        if expr.len() >= 2
            && (expr.starts_with('`') || expr.starts_with('"') || expr.starts_with('\''))
            && expr.ends_with(expr.chars().next().unwrap_or(' '))
        {
            return Some(expr[1..expr.len() - 1].to_string());
        }
        let call = regex(r"^(\w+)\.(\w+)\(([\s\S]*)\)$");
        if let Some(caps) = call.captures(expr) {
            let class = &caps[1];
            let name = &caps[2];
            let args = &caps[3];
            let target = self.unit_for(class, unit);
            if let Some(target) = target {
                if let Some((params, body)) = target.methods.get(name) {
                    if let Some(ret) = regex(r"return\s+([\s\S]+?);").captures(body) {
                        let call_args = split_top(args, ',');
                        let mut local = env.clone();
                        for (index, param) in params.iter().enumerate() {
                            if let Some(arg) = call_args.get(index) {
                                if !arg.trim().is_empty() {
                                    let value = self
                                        .resolve(arg, unit, env, depth + 1)
                                        .unwrap_or_else(|| format!("{{{param}}}"));
                                    local.insert(param.clone(), value);
                                }
                            }
                        }
                        let return_at = ret.get(0).map_or(0, |m| m.start());
                        let assign = regex(r"(?:const|let|var)\s+(\w+)\s*=\s*([^;\n]+)");
                        for caps in assign.captures_iter(&body[..return_at]) {
                            let value = self
                                .resolve(&caps[2], target, &local, depth + 1)
                                .unwrap_or_else(|| format!("{{{}}}", &caps[1]));
                            local.insert(caps[1].to_string(), value);
                        }
                        return self.resolve(&ret[1], target, &local, depth + 1);
                    }
                }
            }
            return Some(format!("{{{name}}}"));
        }
        let field = regex(r"^(\w+)\.(\w+)$");
        if let Some(caps) = field.captures(expr) {
            let class = &caps[1];
            let name = &caps[2];
            if let Some(target) = self.unit_for(class, unit) {
                if let Some(value) = target.fields.get(name) {
                    return self.resolve(value, target, env, depth + 1);
                }
            }
            return Some(format!("{{{name}}}"));
        }
        if regex(r"^[A-Za-z_$][\w$]*$").is_match(expr) {
            return Some(
                env.get(expr)
                    .cloned()
                    .unwrap_or_else(|| format!("{{{expr}}}")),
            );
        }
        None
    }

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

/// Replace `${expr}` placeholders with `{name}` and collapse repeated slashes.
#[must_use]
pub fn normalize(path: &str) -> String {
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
    let placeholder = regex(r"\{([^}]*)\}");
    let mut used: Vec<String> = Vec::new();
    let mut out = String::new();
    let mut cursor = 0;
    for caps in placeholder.captures_iter(&path) {
        let whole = caps.get(0).expect("group 0");
        out.push_str(&path[cursor..whole.start()]);
        let parts: Vec<&str> = caps[1]
            .split(['.', '[', ']'])
            .filter(|part| !part.is_empty() && part.trim_matches([' ', '?']) != "this")
            .collect();
        let clean = |value: &str| -> String {
            value
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                .collect()
        };
        let last = parts.last().map(|part| clean(part)).unwrap_or_default();
        let mut name = if last.is_empty() {
            "param".to_string()
        } else {
            last
        };
        if parts.len() > 2 {
            let previous = clean(parts[parts.len() - 2]);
            if !previous.is_empty() {
                let mut chars = name.chars();
                let head = chars
                    .next()
                    .map(|c| c.to_uppercase().to_string())
                    .unwrap_or_default();
                name = format!("{previous}{head}{}", chars.as_str());
            }
        }
        if used.contains(&name) {
            let base = name.clone();
            let mut suffix = 2;
            while used.contains(&name) {
                name = format!("{base}{suffix}");
                suffix += 1;
            }
        }
        used.push(name.clone());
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
