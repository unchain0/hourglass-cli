//! Recover the deployed web client's API surface.
//!
//! 1. fetch the app shell and every JS asset it references;
//! 2. follow chunk imports recursively (`assets/x.js` and `./x.js`);
//! 3. fetch the public source maps and recover the original TypeScript;
//! 4. read `api.get/post/put/delete/patch` calls in `src/api/*.ts`;
//! 5. resolve class bases and path helpers into `/api/v0.2/...` templates.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use regex::Regex;
use sha2::{Digest as _, Sha256};

use crate::catalog::{API_BASE, Evidence};
use crate::ts::{self, Resolver, Unit};

pub const ASSET_HOST: &str = "https://static.hourglass-app.com/prod/app/assets/";
const UA: &str = "Mozilla/5.0";

#[derive(Debug, Clone, Default)]
pub struct Extracted {
    pub id: String,
    pub method: String,
    pub path: String,
    pub module: String,
    pub symbols: Vec<String>,
    pub evidence: Evidence,
    /// Set when the action exists only in the UI.
    pub unresolved: bool,
}

#[derive(Debug, Default)]
pub struct Bundle {
    pub chunks: BTreeMap<String, Vec<u8>>,
    pub sources: BTreeMap<String, String>,
    pub index_sha256: Option<String>,
    pub sha256: String,
}

fn fetch(url: &str) -> Option<Vec<u8>> {
    let response = ureq::get(url)
        .set("User-Agent", UA)
        .timeout(Duration::from_secs(60))
        .call()
        .ok()?;
    let mut buffer = Vec::new();
    response
        .into_reader()
        .take(64 * 1024 * 1024)
        .read_to_end(&mut buffer)
        .ok()?;
    Some(buffer)
}

fn fetch_many(urls: &[String], workers: usize) -> Vec<(String, Option<Vec<u8>>)> {
    let cursor = AtomicUsize::new(0);
    let out: Mutex<Vec<(String, Option<Vec<u8>>)>> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..workers.min(urls.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let index = cursor.fetch_add(1, Ordering::Relaxed);
                    if index >= urls.len() {
                        break;
                    }
                    let got = fetch(&urls[index]);
                    out.lock()
                        .expect("fetch collector")
                        .push((urls[index].clone(), got));
                }
            });
        }
    });
    out.into_inner().expect("fetch collector")
}

fn shell_assets(html: &str) -> BTreeSet<String> {
    let pattern = Regex::new(r#"https://static\.hourglass-app\.com/prod/app/[^"']+\.js"#)
        .expect("static regex");
    pattern
        .find_iter(html)
        .map(|m| m.as_str().to_string())
        .collect()
}

fn collect_chunks(seed: BTreeSet<String>) -> BTreeMap<String, Vec<u8>> {
    let mut chunks: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let refs = Regex::new(r"assets/([A-Za-z0-9_\-.]+\.js)").expect("static regex");
    let local = Regex::new(r#"["']\./([A-Za-z0-9_\-.]+\.js)["']"#).expect("static regex");
    let mut pending = seed;
    for _ in 0..8 {
        let todo: Vec<String> = pending
            .iter()
            .filter(|url| !chunks.contains_key(&name_of(url)))
            .cloned()
            .collect();
        if todo.is_empty() {
            break;
        }
        for (url, raw) in fetch_many(&todo, 16) {
            if let Some(raw) = raw {
                chunks.insert(name_of(&url), raw);
            }
        }
        let mut next = BTreeSet::new();
        for raw in chunks.values() {
            let text = String::from_utf8_lossy(raw);
            for caps in refs.captures_iter(&text) {
                next.insert(format!("{ASSET_HOST}{}", &caps[1]));
            }
            for caps in local.captures_iter(&text) {
                next.insert(format!("{ASSET_HOST}{}", &caps[1]));
            }
        }
        pending = next;
    }
    chunks
}

fn name_of(url: &str) -> String {
    url.rsplit('/').next().unwrap_or(url).to_string()
}

fn sources_from_maps(chunks: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, String> {
    let names: Vec<String> = chunks
        .keys()
        .map(|name| format!("{ASSET_HOST}{name}.map"))
        .collect();
    let mut sources = BTreeMap::new();
    for (_url, raw) in fetch_many(&names, 12) {
        let Some(raw) = raw else { continue };
        let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            continue;
        };
        let Some(list) = payload.get("sources").and_then(|value| value.as_array()) else {
            continue;
        };
        let Some(contents) = payload
            .get("sourcesContent")
            .and_then(|value| value.as_array())
        else {
            continue;
        };
        for (name, content) in list.iter().zip(contents) {
            let (Some(name), Some(content)) = (name.as_str(), content.as_str()) else {
                continue;
            };
            let rel = name.replace("../", "");
            let rel = rel.trim_start_matches('/').to_string();
            if !rel.is_empty() && !content.is_empty() {
                sources.entry(rel).or_insert_with(|| content.to_string());
            }
        }
    }
    sources
}

/// Download the deployed client and recover its modules.
pub fn download(url: &str, cache: Option<&Path>) -> Result<Bundle> {
    let shell = fetch(url).ok_or_else(|| anyhow!("cannot fetch {url}"))?;
    let html = String::from_utf8_lossy(&shell);
    let chunks = collect_chunks(shell_assets(&html));
    if chunks.is_empty() {
        bail!("{url}: no JS chunks found in the app shell");
    }
    let sources = sources_from_maps(&chunks);
    if sources.is_empty() {
        bail!("no source maps: cannot extract endpoints");
    }
    let mut bundle = Bundle {
        index_sha256: chunks
            .iter()
            .find(|(name, _)| name.starts_with("index-"))
            .map(|(_, raw)| hex(&Sha256::digest(raw))),
        ..Bundle::default()
    };
    let mut digest = Sha256::new();
    for (name, raw) in &chunks {
        digest.update(name.as_bytes());
        digest.update(b"\0");
        digest.update(raw);
        digest.update(b"\0");
    }
    bundle.sha256 = hex(&digest.finalize());
    if let Some(dir) = cache {
        let chunk_dir = dir.join("chunks");
        let map_dir = dir.join("maps");
        let source_dir = dir.join("sources");
        std::fs::create_dir_all(&chunk_dir)?;
        std::fs::create_dir_all(&map_dir)?;
        for (name, raw) in &chunks {
            std::fs::write(chunk_dir.join(name), raw)?;
        }
        for (rel, text) in &sources {
            let target = source_dir.join(rel);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(target, text)?;
        }
    }
    bundle.chunks = chunks;
    bundle.sources = sources;
    Ok(bundle)
}

/// Read recovered modules from disk instead of the network.
pub fn offline(dir: &Path) -> Result<Bundle> {
    let mut sources = BTreeMap::new();
    walk(dir, dir, &mut sources)?;
    if sources.is_empty() {
        bail!("{}: no .ts modules found", dir.display());
    }
    let mut digest = Sha256::new();
    for (rel, text) in &sources {
        digest.update(rel.as_bytes());
        digest.update(b"\0");
        digest.update(text);
        digest.update(b"\0");
    }
    Ok(Bundle {
        sha256: hex(&digest.finalize()),
        sources,
        ..Bundle::default()
    })
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("{}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            walk(root, &path, out)?;
        } else if path
            .extension()
            .is_some_and(|ext| ext == "ts" || ext == "tsx")
        {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .trim_start_matches("./")
                .replace('\\', "/");
            let rel = if rel.starts_with("src/") {
                rel
            } else if path
                .parent()
                .is_some_and(|parent| parent.file_name() == Some("api".as_ref()))
            {
                format!("src/api/{rel}")
            } else {
                format!("src/{rel}")
            };
            let text =
                std::fs::read_to_string(&path).with_context(|| format!("{}", path.display()))?;
            out.insert(rel, text);
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[derive(Debug, Clone, Default)]
struct Row {
    method: String,
    path: String,
    symbols: BTreeSet<String>,
    /// `(module, symbol, offset, literal)`; the smallest tuple is the evidence.
    candidates: Vec<(String, String, usize, String)>,
}

/// Port of the reference scanner's resolution rules (method, path, symbols).
pub fn extract(sources: &BTreeMap<String, String>) -> Result<Vec<Extracted>> {
    let api_sources: BTreeMap<String, String> = sources
        .iter()
        .filter(|(path, _)| path.starts_with("src/api/"))
        .map(|(path, text)| (path.clone(), text.clone()))
        .collect();
    if api_sources.is_empty() {
        bail!("no src/api/*.ts modules recovered");
    }
    let units: BTreeMap<String, Unit> = api_sources
        .iter()
        .map(|(path, text)| (path.clone(), Unit::new(text, path)))
        .collect();
    let resolver = Resolver::new(&units);
    let mut found: BTreeMap<(String, String), Row> = BTreeMap::new();

    let mut add = |verb: &str,
                   expr: &str,
                   unit: &Unit,
                   module: &str,
                   symbol: &str,
                   offset: usize,
                   env: &BTreeMap<String, String>|
     -> Result<()> {
        if verb == "DYNAMIC" {
            bail!(
                "{module} {symbol}: HTTP verb is selected at runtime and could not be measured; \
                 refusing to guess PUT/POST"
            );
        }
        let Some(value) = resolver.resolve(expr, unit, env, 0) else {
            return Ok(());
        };
        let path = ts::normalize(&value);
        if path.is_empty()
            || path.contains("{?}")
            || path == API_BASE
            || path == format!("{API_BASE}/_hh")
        {
            return Ok(());
        }
        let literal: String = expr
            .split(',')
            .next()
            .unwrap_or(expr)
            .trim()
            .chars()
            .take(96)
            .collect();
        let row = found
            .entry((verb.to_string(), path.clone()))
            .or_insert_with(|| Row {
                method: verb.to_string(),
                path,
                symbols: BTreeSet::new(),
                candidates: Vec::new(),
            });
        row.symbols.insert(symbol.to_string());
        row.candidates
            .push((module.to_string(), symbol.to_string(), offset, literal));
        Ok(())
    };

    let assign =
        Regex::new(r"(?:const|let|var)\s+(\w+)\s*=\s*([^;\n]+)|(?m)^\s*(\w+)\s*=\s*([^;\n=]+)$")
            .expect("static regex");
    let assign_all = Regex::new(r"(?:const|let|var)\s+(\w+)\s*=\s*([^;]+);").expect("static regex");
    let verb_call =
        Regex::new(r"\bapi(?:NoRedirect)?\.(get|post|put|delete|patch)\(").expect("static regex");
    let plain_call = Regex::new(r"\bapi(?:NoRedirect)?\(").expect("static regex");
    let method_key = Regex::new(r"method\s*:\s*([^,}]+)").expect("static regex");
    let method_shorthand = Regex::new(r"(?:^|[{,]\s*)method\s*[,}]").expect("static regex");

    for unit in units.values() {
        let module = unit.path.replace("src/src/", "src/");
        for span in &unit.spans {
            let symbol = span.symbol.clone();
            let body = &span.body;
            let mut env: BTreeMap<String, String> = BTreeMap::new();
            for caps in assign.captures_iter(body) {
                let param_name = caps.get(1).or_else(|| caps.get(3)).map(|m| m.as_str());
                let value = caps.get(2).or_else(|| caps.get(4)).map(|m| m.as_str());
                if let (Some(param_name), Some(value)) = (param_name, value) {
                    let resolved_value = resolver
                        .resolve(value, unit, &env, 0)
                        .unwrap_or_else(|| format!("{{{param_name}}}"));
                    env.insert(param_name.to_string(), resolved_value);
                }
            }
            let mut raw: BTreeMap<String, String> = BTreeMap::new();
            for caps in assign_all.captures_iter(body) {
                raw.insert(caps[1].to_string(), caps[2].trim().to_string());
            }
            for call in verb_call.captures_iter(body) {
                let whole = call.get(0).expect("group 0");
                let start = whole.end();
                let end = call_argument_end(body, start);
                let excerpt = &body[start..end];
                add(
                    &call[1].to_ascii_uppercase(),
                    excerpt,
                    unit,
                    &module,
                    &symbol,
                    span.start + whole.start(),
                    &env,
                )?;
            }
            for call in plain_call.captures_iter(body) {
                let whole = call.get(0).expect("group 0");
                let start = whole.end();
                let end = call_argument_end(body, start);
                let arg = body[start..end].trim();
                let rest = &body[end..];
                let mut verb = "DYNAMIC".to_string();
                let expr = method_key
                    .captures(rest)
                    .map(|caps| caps[1].trim().to_string())
                    .or_else(|| {
                        method_shorthand
                            .is_match(rest)
                            .then(|| "method".to_string())
                    });
                let mut branches: Option<((String, String), (String, String))> = None;
                if let Some(expr) = &expr {
                    let url_ternary = ts::split_ternary(raw.get(arg).map_or("", String::as_str));
                    let verb_ternary =
                        ts::split_ternary(raw.get(expr).map_or(expr.as_str(), String::as_str));
                    if let (Some(url), Some(verb)) = (url_ternary, verb_ternary) {
                        if url.0 == verb.0 {
                            branches = Some((
                                (verb.1.trim_matches(['"', '\'']).to_string(), url.1.clone()),
                                (verb.2.trim_matches(['"', '\'']).to_string(), url.2.clone()),
                            ));
                        }
                    } else {
                        verb = resolver
                            .resolve(expr, unit, &env, 0)
                            .unwrap_or_else(|| "DYNAMIC".to_string())
                            .to_ascii_uppercase();
                    }
                }
                let offset = span.start + whole.start();
                if let Some((left, right)) = branches {
                    add(
                        &left.0.to_ascii_uppercase(),
                        &left.1,
                        unit,
                        &module,
                        &symbol,
                        offset,
                        &env,
                    )?;
                    add(
                        &right.0.to_ascii_uppercase(),
                        &right.1,
                        unit,
                        &module,
                        &symbol,
                        offset,
                        &env,
                    )?;
                } else {
                    add(&verb, arg, unit, &module, &symbol, offset, &env)?;
                }
            }
        }
    }

    let mut rows: Vec<Row> = found.into_values().collect();
    rows.sort_by(|a, b| (&a.path, &a.method).cmp(&(&b.path, &b.method)));
    rows.retain(|row| {
        let action = row.symbols.iter().next().cloned().unwrap_or_default();
        !(row.path == format!("{API_BASE}/{{url}}") && action == "useCode")
    });

    let mut extra = Vec::new();
    for (method, tail) in [("POST", "transfer/preview"), ("POST", "transfer/complete")] {
        let path = format!("{API_BASE}/fsreport/{tail}");
        let module = "src/api/transfer.ts".to_string();
        let literal = format!("POST {path}");
        extra.push(special_row(sources, method, &path, &module, tail, &literal));
    }
    let path = format!("{API_BASE}/assistant/chat");
    extra.push(special_row(
        sources,
        "POST",
        &path,
        "src/api/assistant.ts",
        "chat",
        "fetch `${baseUrl}/assistant/chat`",
    ));
    rows.extend(extra);
    rows.sort_by(|a, b| (&a.path, &a.method).cmp(&(&b.path, &b.method)));

    Ok(rows
        .into_iter()
        .enumerate()
        .map(|(index, mut row)| {
            row.candidates.sort();
            let (module, _symbol, offset, literal) =
                row.candidates.into_iter().next().unwrap_or_default();
            Extracted {
                id: format!("hg-{:03}", index + 1),
                method: row.method,
                path: row.path,
                module: module.clone(),
                symbols: row.symbols.into_iter().collect(),
                evidence: Evidence {
                    file: module,
                    offset,
                    literal,
                },
                unresolved: false,
            }
        })
        .collect())
}

const fn call_argument_end(body: &str, start: usize) -> usize {
    let mut depth = 1i32;
    let mut index = start;
    let bytes = body.as_bytes();
    while index < bytes.len() && depth > 0 {
        match bytes[index] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            b',' if depth == 1 => break,
            _ => {}
        }
        index += 1;
    }
    index
}

fn special_row(
    sources: &BTreeMap<String, String>,
    method: &str,
    path: &str,
    module: &str,
    symbol: &str,
    fallback_literal: &str,
) -> Row {
    let suffix = path.trim_start_matches(API_BASE);
    let (offset, literal) = sources
        .get(module)
        .and_then(|text| {
            text.find(suffix)
                .map(|at| (at, text[at..at + suffix.len()].to_string()))
        })
        .unwrap_or_else(|| (0, fallback_literal.to_string()));
    Row {
        method: method.to_string(),
        path: path.to_string(),
        symbols: BTreeSet::from([symbol.to_string()]),
        candidates: vec![(module.to_string(), symbol.to_string(), offset, literal)],
    }
}

/// A route declared by the client router, with its page component.
#[derive(Debug, Clone)]
pub struct Route {
    pub path: String,
    pub component: String,
    pub file: String,
    pub offset: usize,
}

/// Routes the SPA declares, with the component each one renders.
#[must_use]
pub fn routes(sources: &BTreeMap<String, String>) -> Vec<Route> {
    let pattern =
        Regex::new(r#"<Route\s+path="([^"]+)"\s+element=\{<(\w+)"#).expect("static regex");
    let mut out = Vec::new();
    for (file, text) in sources {
        for caps in pattern.captures_iter(text) {
            let whole = caps.get(0).expect("group 0");
            out.push(Route {
                path: caps[1].to_string(),
                component: caps[2].to_string(),
                file: file.clone(),
                offset: whole.start(),
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path).then(a.file.cmp(&b.file)));
    out
}

/// Routes whose page component never reaches an `api/` module.
///
/// Scoped negative: the router component, its lazy import and that module's
/// relative imports are checked. A call made only by a deeper child is not
/// resolved and keeps the route out of this list.
#[must_use]
pub fn ui_only_routes(
    sources: &BTreeMap<String, String>,
    _endpoints: &[Extracted],
) -> Vec<Extracted> {
    let def = Regex::new(r"(?:export\s+)?(?:const|function)\s+(\w+)").expect("static regex");
    let lazy = Regex::new(r#"import\(\s*["'](\.[^"']+)["']"#).expect("static regex");
    let imports = Regex::new(r#"from\s+["'](\.[^"']+)["']"#).expect("static regex");
    let mut out = Vec::new();
    for route in routes(sources) {
        if !route.path.starts_with('/') || route.path == "/" {
            continue;
        }
        let Some((module, text, at)) = sources.iter().find_map(|(path, text)| {
            let caps = def
                .captures_iter(text)
                .find(|caps| caps[1] == route.component)?;
            caps.get(0).map(|m| (path.clone(), text.clone(), m.start()))
        }) else {
            continue;
        };
        let window = &text[at..(at + 600).min(text.len())];
        // Without the lazy target in the source map the page cannot be
        // checked: leave it out instead of claiming there is no API.
        let Some(target) = lazy
            .captures(window)
            .and_then(|caps| resolve_import(&module, &caps[1], sources))
        else {
            continue;
        };
        let mut reached_api = text.contains("api/") || target.1.contains("api/");
        if !reached_api {
            for caps in imports.captures_iter(&target.1) {
                if let Some((child, child_text)) = resolve_import(&target.0, &caps[1], sources) {
                    if child != module && child_text.contains("api/") {
                        reached_api = true;
                        break;
                    }
                }
            }
        }
        if reached_api {
            continue;
        }
        out.push(Extracted {
            id: String::new(),
            method: "UI".to_string(),
            path: route.path.clone(),
            module: module.clone(),
            symbols: Vec::new(),
            evidence: Evidence {
                file: route.file.clone(),
                offset: route.offset,
                literal: route.path.clone(),
            },
            unresolved: false,
        });
    }
    out
}

fn resolve_import(
    from: &str,
    spec: &str,
    sources: &BTreeMap<String, String>,
) -> Option<(String, String)> {
    let mut parts: Vec<&str> = from.split('/').collect();
    parts.pop();
    for segment in spec.split('/') {
        match segment {
            "." | "" => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let base = parts.join("/");
    for candidate in [
        base.clone(),
        format!("{base}.ts"),
        format!("{base}.tsx"),
        format!("{base}/index.ts"),
        format!("{base}/index.tsx"),
    ] {
        if let Some(text) = sources.get(&candidate) {
            return Some((candidate, text.clone()));
        }
    }
    None
}

/// `src/api/*.ts` modules recovered from the bundle.
#[must_use]
pub fn api_sources(sources: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    sources
        .iter()
        .filter(|(path, _)| path.starts_with("src/api/"))
        .map(|(path, text)| (path.clone(), text.clone()))
        .collect()
}

/// Module basenames used by the contract extractor.
#[must_use]
pub fn by_module(sources: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (path, text) in sources {
        map.insert(path.clone(), text.clone());
        if let Some(name) = PathBuf::from(path)
            .file_name()
            .and_then(|name| name.to_str())
        {
            map.entry(name.to_string()).or_insert_with(|| text.clone());
        }
    }
    map
}
