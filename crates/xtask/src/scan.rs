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
use crate::ts::{self, Resolver, Span, Unit};

/// Base URL serving the deployed JavaScript chunks.
pub const ASSET_HOST: &str = "https://static.hourglass-app.com/prod/app/assets/";
/// Base URL of the deployed app that hosts the shell HTML assets.
const ASSET_APP_BASE: &str = "https://static.hourglass-app.com/prod/app/";
/// User agent sent with every asset request.
const UA: &str = "Mozilla/5.0";

/// One API call recovered from a recovered TypeScript module.
#[derive(Debug, Clone, Default)]
pub struct Extracted {
    /// Stable catalog id assigned after sorting.
    pub id: String,
    /// HTTP verb, or `DYNAMIC` when unresolved.
    pub method: String,
    /// Normalized `/api/v0.2/...` path template.
    pub path: String,
    /// Module path that declared the call.
    pub module: String,
    /// TypeScript symbols associated with the call.
    pub symbols: Vec<String>,
    /// Source location and excerpt backing the row.
    pub evidence: Evidence,
    /// Set when the action exists only in the UI.
    pub unresolved: bool,
}

/// Downloaded chunks and recovered modules for one scan.
#[derive(Debug, Default)]
pub struct Bundle {
    /// JavaScript chunks keyed by asset file name.
    pub chunks: BTreeMap<String, Vec<u8>>,
    /// Recovered TypeScript sources keyed by normalized relative path.
    pub sources: BTreeMap<String, String>,
    /// SHA-256 of the entry chunk, when one was found.
    pub index_sha256: Option<String>,
    /// Combined digest over the downloaded chunks or offline sources.
    pub sha256: String,
}

/// Fetch one URL with the scanner user agent, returning bytes on success.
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

/// Fetch many URLs concurrently, returning `(url, body)` pairs.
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

/// Extract JavaScript asset URLs referenced by the app shell HTML.
fn shell_assets(html: &str, app_base: &str) -> BTreeSet<String> {
    let pattern =
        Regex::new(&format!("{}[^\"']+\\.js", regex::escape(app_base))).expect("static regex");
    pattern
        .find_iter(html)
        .map(|m| m.as_str().to_string())
        .collect()
}

/// Recursively follow chunk imports from the app shell, up to eight rounds.
fn collect_chunks(seed: BTreeSet<String>, asset_host: &str) -> BTreeMap<String, Vec<u8>> {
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
                next.insert(format!("{asset_host}{}", &caps[1]));
            }
            for caps in local.captures_iter(&text) {
                next.insert(format!("{asset_host}{}", &caps[1]));
            }
        }
        pending = next;
    }
    chunks
}

/// Return the file name portion of an asset URL.
fn name_of(url: &str) -> String {
    url.rsplit('/').next().unwrap_or(url).to_string()
}

/// Fetch and decode source maps for every downloaded chunk.
fn sources_from_maps(
    chunks: &BTreeMap<String, Vec<u8>>,
    asset_host: &str,
) -> BTreeMap<String, String> {
    let names: Vec<String> = chunks
        .keys()
        .map(|name| format!("{asset_host}{name}.map"))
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

/// Combined digest over downloaded chunk names and bytes.
fn chunks_digest(chunks: &BTreeMap<String, Vec<u8>>) -> String {
    let mut digest = Sha256::new();
    for (name, raw) in chunks {
        digest.update(name.as_bytes());
        digest.update(b"\0");
        digest.update(raw);
        digest.update(b"\0");
    }
    hex(&digest.finalize())
}

/// Persist downloaded chunks and recovered sources under `dir`.
fn write_cache(
    dir: &Path,
    chunks: &BTreeMap<String, Vec<u8>>,
    sources: &BTreeMap<String, String>,
) -> Result<()> {
    let chunk_dir = dir.join("chunks");
    let map_dir = dir.join("maps");
    let source_dir = dir.join("sources");
    std::fs::create_dir_all(&chunk_dir)?;
    std::fs::create_dir_all(&map_dir)?;
    for (name, raw) in chunks {
        std::fs::write(chunk_dir.join(name), raw)?;
    }
    for (rel, text) in sources {
        let target = source_dir.join(rel);
        let parent = target.parent().expect("source file has a parent");
        std::fs::create_dir_all(parent)?;
        std::fs::write(target, text)?;
    }
    Ok(())
}

/// Download the deployed client and recover its modules.
pub fn download(url: &str, cache: Option<&Path>) -> Result<Bundle> {
    download_with(url, cache, ASSET_APP_BASE, ASSET_HOST)
}

/// Download the client using explicit shell and asset base URLs.
fn download_with(
    url: &str,
    cache: Option<&Path>,
    app_base: &str,
    asset_host: &str,
) -> Result<Bundle> {
    let shell = fetch(url).ok_or_else(|| anyhow!("cannot fetch {url}"))?;
    let html = String::from_utf8_lossy(&shell);
    let chunks = collect_chunks(shell_assets(&html, app_base), asset_host);
    if chunks.is_empty() {
        bail!("{url}: no JS chunks found in the app shell");
    }
    let sources = sources_from_maps(&chunks, asset_host);
    if sources.is_empty() {
        bail!("no source maps: cannot extract endpoints");
    }
    let index_sha256 = chunks
        .iter()
        .find(|(name, _)| name.starts_with("index-"))
        .map(|(_, raw)| hex(&Sha256::digest(raw)));
    let sha256 = chunks_digest(&chunks);
    if let Some(dir) = cache {
        write_cache(dir, &chunks, &sources)?;
    }
    Ok(Bundle {
        chunks,
        sources,
        index_sha256,
        sha256,
    })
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

/// Check whether a path has a TypeScript source extension.
fn is_typescript_source(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext == "ts" || ext == "tsx")
}

/// Normalize a path below `root` into the `src/...` layout source maps use.
fn module_rel_path(root: &Path, path: &Path) -> String {
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .trim_start_matches("./")
        .replace('\\', "/");
    if rel.starts_with("src/") {
        rel
    } else if path
        .parent()
        .is_some_and(|parent| parent.file_name() == Some("api".as_ref()))
    {
        format!("src/api/{rel}")
    } else {
        format!("src/{rel}")
    }
}

/// Recursively collect TypeScript sources below `dir`.
fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) -> Result<()> {
    let entries = std::fs::read_dir(dir).with_context(|| format!("{}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(root, &path, out)?;
        } else if is_typescript_source(&path) {
            let rel = module_rel_path(root, &path);
            let text =
                std::fs::read_to_string(&path).with_context(|| format!("{}", path.display()))?;
            out.insert(rel, text);
        }
    }
    Ok(())
}

/// Render bytes as lower-case hexadecimal.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Accumulated evidence for one HTTP method and path pair.
#[derive(Debug, Clone, Default)]
struct Row {
    /// HTTP method used for the call.
    method: String,
    /// Normalized API path.
    path: String,
    /// Symbols that reach this method and path.
    symbols: BTreeSet<String>,
    /// `(module, symbol, offset, literal)`; the smallest tuple is the evidence.
    candidates: Vec<(String, String, usize, String)>,
}

/// Static patterns used to recognize API calls and local bindings.
struct Patterns {
    /// Matches single-line `const` and assignment declarations.
    assign: Regex,
    /// Matches `const`/`let`/`var` declarations terminated by semicolons.
    assign_all: Regex,
    /// Matches `api.<verb>(` calls on the default client.
    verb_call: Regex,
    /// Matches `api(` calls that choose the method at runtime.
    plain_call: Regex,
    /// Matches an inline `method: VERB` object option.
    method_key: Regex,
    /// Matches shorthand `method` object properties.
    method_shorthand: Regex,
}

impl Patterns {
    /// Compile the static patterns used by the scanner.
    fn new() -> Self {
        Self {
            assign: Regex::new(
                r"(?:const|let|var)\s+(\w+)\s*=\s*([^;\n]+)|(?m)^\s*(\w+)\s*=\s*([^;\n=]+)$",
            )
            .expect("static regex"),
            assign_all: Regex::new(r"(?:const|let|var)\s+(\w+)\s*=\s*([^;]+);")
                .expect("static regex"),
            verb_call: Regex::new(r"\bapi(?:NoRedirect)?\.(get|post|put|delete|patch)\(")
                .expect("static regex"),
            plain_call: Regex::new(r"\bapi(?:NoRedirect)?\(").expect("static regex"),
            method_key: Regex::new(r"method\s*:\s*([^,}]+)").expect("static regex"),
            method_shorthand: Regex::new(r"(?:^|[{,]\s*)method\s*[,}]").expect("static regex"),
        }
    }
}

/// Collector that resolves API calls across recovered modules into rows.
struct Scanner<'resolver, 'units> {
    /// Path/class resolver built from the recovered modules.
    resolver: &'resolver Resolver<'units>,
    /// Resolved endpoints keyed by method and path.
    found: BTreeMap<(String, String), Row>,
}

/// Two matched `(verb, path)` branches for a ternary-routed call.
type TernaryBranches = ((String, String), (String, String));

/// Per-span inputs shared by the call handlers.
struct SpanContext<'span, 'patterns> {
    /// Module being scanned.
    unit: &'span Unit,
    /// Normalized module path recorded on rows.
    module: &'span str,
    /// Enclosing symbol name recorded on rows.
    symbol: &'span str,
    /// Resolved local assignment environment for the method body.
    env: &'span BTreeMap<String, String>,
    /// Raw assignment text used to inspect ternary expressions.
    raw: &'span BTreeMap<String, String>,
    /// Static patterns used for call recognition.
    patterns: &'patterns Patterns,
}

impl<'resolver, 'units> Scanner<'resolver, 'units> {
    /// Create an empty scanner using `resolver` for template resolution.
    const fn new(resolver: &'resolver Resolver<'units>) -> Self {
        Self {
            resolver,
            found: BTreeMap::new(),
        }
    }

    /// Scan every recovered module in path order.
    fn scan_all(&mut self, units: &BTreeMap<String, Unit>, patterns: &Patterns) -> Result<()> {
        for unit in units.values() {
            self.scan_unit(unit, patterns)?;
        }
        Ok(())
    }

    /// Scan every method span in one recovered module.
    fn scan_unit(&mut self, unit: &Unit, patterns: &Patterns) -> Result<()> {
        let module = unit.path.replace("src/src/", "src/");
        for span in &unit.spans {
            self.scan_span(unit, span, &module, patterns)?;
        }
        Ok(())
    }

    /// Scan the direct and runtime-verb API calls inside one method span.
    fn scan_span(
        &mut self,
        unit: &Unit,
        span: &Span,
        module: &str,
        patterns: &Patterns,
    ) -> Result<()> {
        let body = &span.body;
        let symbol = span.symbol.clone();
        let env = self.env_for(body, unit, patterns);
        let raw = raw_assignments(body, &patterns.assign_all);
        let ctx = SpanContext {
            unit,
            module,
            symbol: &symbol,
            env: &env,
            raw: &raw,
            patterns,
        };
        for call in patterns.verb_call.captures_iter(body) {
            let whole = call.get(0).expect("group 0");
            let start = whole.end();
            let end = call_argument_end(body, start);
            let excerpt = &body[start..end];
            self.add(
                &call[1].to_ascii_uppercase(),
                excerpt,
                span.start + whole.start(),
                &ctx,
            )
            .expect("verb call has a static verb");
        }
        for call in patterns.plain_call.captures_iter(body) {
            self.scan_plain_call(&call, body, span.start, &ctx)?;
        }
        Ok(())
    }

    /// Resolve a call whose verb or URL may be selected with a ternary.
    fn scan_plain_call(
        &mut self,
        call: &regex::Captures<'_>,
        body: &str,
        base_offset: usize,
        ctx: &SpanContext<'_, '_>,
    ) -> Result<()> {
        let whole = call.get(0).expect("group 0");
        let start = whole.end();
        let end = call_argument_end(body, start);
        let arg = body[start..end].trim();
        let rest = &body[end..];
        let expr = ctx
            .patterns
            .method_key
            .captures(rest)
            .map(|caps| caps[1].trim().to_string())
            .or_else(|| {
                ctx.patterns
                    .method_shorthand
                    .is_match(rest)
                    .then(|| "method".to_string())
            });
        let (verb, branches) = self.plain_target(expr.as_deref(), arg, ctx);
        let offset = base_offset + whole.start();
        if let Some((left, right)) = branches {
            self.add(&left.0.to_ascii_uppercase(), &left.1, offset, ctx)?;
            self.add(&right.0.to_ascii_uppercase(), &right.1, offset, ctx)?;
        } else {
            self.add(&verb, arg, offset, ctx)?;
        }
        Ok(())
    }

    /// Resolve the verb and optional matched ternary branches of a plain call.
    fn plain_target(
        &self,
        expr: Option<&str>,
        arg: &str,
        ctx: &SpanContext<'_, '_>,
    ) -> (String, Option<TernaryBranches>) {
        let mut verb = "DYNAMIC".to_string();
        let mut branches = None;
        if let Some(expr) = expr {
            let url_ternary = ts::split_ternary(ctx.raw.get(arg).map_or("", String::as_str));
            let verb_ternary = ts::split_ternary(ctx.raw.get(expr).map_or(expr, String::as_str));
            if let (Some(url), Some(verb_ternary)) = (url_ternary, verb_ternary) {
                if url.0 == verb_ternary.0 {
                    branches = Some((
                        (
                            verb_ternary.1.trim_matches(['"', '\'']).to_string(),
                            url.1.clone(),
                        ),
                        (verb_ternary.2.trim_matches(['"', '\'']).to_string(), url.2),
                    ));
                }
            } else {
                verb = self
                    .resolver
                    .resolve(expr, ctx.unit, ctx.env, 0)
                    .unwrap_or_else(|| "DYNAMIC".to_string())
                    .to_ascii_uppercase();
            }
        }
        (verb, branches)
    }

    /// Resolve local variable assignments in a method body for path building.
    fn env_for(&self, body: &str, unit: &Unit, patterns: &Patterns) -> BTreeMap<String, String> {
        let mut env: BTreeMap<String, String> = BTreeMap::new();
        for caps in patterns.assign.captures_iter(body) {
            let param_name = caps
                .get(1)
                .or_else(|| caps.get(3))
                .expect("assignment name")
                .as_str();
            let value = caps
                .get(2)
                .or_else(|| caps.get(4))
                .expect("assignment value")
                .as_str();
            let resolved_value = self
                .resolver
                .resolve(value, unit, &env, 0)
                .unwrap_or_else(|| format!("{{{param_name}}}"));
            env.insert(param_name.to_string(), resolved_value);
        }
        env
    }

    /// Record one resolved call, skipping non-endpoint and dynamic paths.
    fn add(
        &mut self,
        verb: &str,
        expr: &str,
        offset: usize,
        ctx: &SpanContext<'_, '_>,
    ) -> Result<()> {
        let module = ctx.module;
        let symbol = ctx.symbol;
        if verb == "DYNAMIC" {
            bail!(
                "{module} {symbol}: HTTP verb is selected at runtime and could not be measured; \
                 refusing to guess PUT/POST"
            );
        }
        let Some(value) = self.resolver.resolve(expr, ctx.unit, ctx.env, 0) else {
            return Ok(());
        };
        let path = ts::normalize(&value);
        if path == API_BASE || path == format!("{API_BASE}/_hh") {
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
        let row = self
            .found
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
    }
}

/// Collect semicolon-terminated bindings from a method body.
fn raw_assignments(body: &str, assign_all: &Regex) -> BTreeMap<String, String> {
    let mut raw: BTreeMap<String, String> = BTreeMap::new();
    for caps in assign_all.captures_iter(body) {
        raw.insert(caps[1].to_string(), caps[2].trim().to_string());
    }
    raw
}

/// Sort accumulated rows by path and method for stable ids.
fn sort_rows(rows: &mut [Row]) {
    rows.sort_by(|a, b| (&a.path, &a.method).cmp(&(&b.path, &b.method)));
}

/// Add the hand-known endpoints that the static scan cannot recover.
fn special_rows(sources: &BTreeMap<String, String>) -> Vec<Row> {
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
    extra
}

/// Convert accumulated rows into sorted `Extracted` entries with stable ids.
fn finalize_rows(rows: Vec<Row>) -> Vec<Extracted> {
    rows.into_iter()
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
        .collect()
}

/// Port of the reference scanner's resolution rules (method, path, symbols).
pub fn extract(sources: &BTreeMap<String, String>) -> Result<Vec<Extracted>> {
    let api = api_sources(sources);
    if api.is_empty() {
        bail!("no src/api/*.ts modules recovered");
    }
    let units: BTreeMap<String, Unit> = api
        .iter()
        .map(|(path, text)| (path.clone(), Unit::new(text, path)))
        .collect();
    let resolver = Resolver::new(&units);
    let patterns = Patterns::new();
    let mut scanner = Scanner::new(&resolver);
    scanner.scan_all(&units, &patterns)?;

    let mut rows: Vec<Row> = scanner.found.into_values().collect();
    sort_rows(&mut rows);
    rows.retain(|row| {
        let action = row.symbols.iter().next().cloned().unwrap_or_default();
        !(row.path == format!("{API_BASE}/{{url}}") && action == "useCode")
    });
    rows.extend(special_rows(sources));
    sort_rows(&mut rows);
    Ok(finalize_rows(rows))
}

/// Return the index just past the first argument starting at `start`.
const fn call_argument_end(body: &str, start: usize) -> usize {
    let mut depth = 1i32;
    let mut index = start;
    let bytes = body.as_bytes();
    while index < bytes.len() {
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

/// Build a row anchored to a literal suffix in `module`, with a fallback excerpt.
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
    /// Route literal as written by the router.
    pub path: String,
    /// Page component identifier the route renders.
    pub component: String,
    /// Module file declaring the route.
    pub file: String,
    /// Byte offset of the route declaration in `file`.
    pub offset: usize,
}

/// Collect `<Route>` declarations from one source module.
fn collect_file_routes(file: &str, text: &str, pattern: &Regex, out: &mut Vec<Route>) {
    for caps in pattern.captures_iter(text) {
        let whole = caps.get(0).expect("group 0");
        out.push(Route {
            path: caps[1].to_string(),
            component: caps[2].to_string(),
            file: file.to_string(),
            offset: whole.start(),
        });
    }
}

/// Routes the SPA declares, with the component each one renders.
#[must_use]
pub fn routes(sources: &BTreeMap<String, String>) -> Vec<Route> {
    let pattern =
        Regex::new(r#"<Route\s+path="([^"]+)"\s+element=\{<(\w+)"#).expect("static regex");
    let mut out = Vec::new();
    for (file, text) in sources {
        collect_file_routes(file, text, &pattern, &mut out);
    }
    out.sort_by(|a, b| a.path.cmp(&b.path).then(a.file.cmp(&b.file)));
    out
}

/// Find the page module and declaration offset for a route component.
fn route_page(
    route: &Route,
    sources: &BTreeMap<String, String>,
    def: &Regex,
) -> Option<(String, String, usize)> {
    sources.iter().find_map(|(path, text)| {
        let caps = def
            .captures_iter(text)
            .find(|caps| caps[1] == route.component)?;
        caps.get(0).map(|m| (path.clone(), text.clone(), m.start()))
    })
}

/// Check whether a route's page or its relative imports reach an API module.
fn page_reaches_api(
    module: &str,
    text: &str,
    target: &(String, String),
    imports: &Regex,
    sources: &BTreeMap<String, String>,
) -> bool {
    if text.contains("api/") || target.1.contains("api/") {
        return true;
    }
    imports.captures_iter(&target.1).any(|caps| {
        resolve_import(&target.0, &caps[1], sources)
            .is_some_and(|(child, child_text)| child != module && child_text.contains("api/"))
    })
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
        let Some((module, text, at)) = route_page(&route, sources, &def) else {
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
        if page_reaches_api(&module, &text, &target, &imports, sources) {
            continue;
        }
        out.push(Extracted {
            id: String::new(),
            method: "UI".to_string(),
            path: route.path.clone(),
            module,
            symbols: Vec::new(),
            evidence: Evidence {
                file: route.file.clone(),
                offset: route.offset,
                literal: route.path,
            },
            unresolved: false,
        });
    }
    out
}

/// Resolve a relative import specifier to a recovered source module.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TempDir, TestServer, write_file};
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt as _;

    fn byte_routes(entries: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
        entries
            .iter()
            .map(|(path, body)| ((*path).to_string(), body.as_bytes().to_vec()))
            .collect()
    }

    fn demo_source() -> String {
        r#"class Demo {
    run(id: string) {
        const base = "/api/v0.2";
        const path = base + '/demo/' + id
        api.get(path, { searchParams: { q: id } });
        api.post(base + '/other/' + bad[0], {});
        api.get('/api/v0.2');
        api.get('/api/v0.2/_hh');
        api.get(unknown());
    }
    dynamic(flag: boolean) {
        const url = flag ? '/api/v0.2/demo/a' : '/api/v0.2/demo/b';
        const verb = flag ? 'get' : 'post';
        api(url, { method: verb });
    }
    plainTernary(flag: boolean) {
        const path = flag ? '/api/v0.2/demo/c' : '/api/v0.2/demo/d';
        api(path, { method: 'put' });
    }
    shorthand() {
        const method = 'delete';
        api('/api/v0.2/demo/e', { method });
    }
    inlineTernary(flag: boolean) {
        api('/api/v0.2/demo/g', { method: flag ? 'get' : 'post' });
    }
    pledge() { api.get('/api/v0.2/demo/g'); }
    standalone() {
        path = '/api/v0.2/demo/standalone'
        api.get(path);
    }
    envFallback() {
        const bad = bad[0]
        api.get('/api/v0.2/demo/env');
    }
}
"#
        .to_string()
    }

    fn demo_sources() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("src/api/demo.ts".to_string(), demo_source()),
            (
                "src/api/transfer.ts".to_string(),
                "// /fsreport/transfer/preview\n// /fsreport/transfer/complete\n".to_string(),
            ),
        ])
    }

    fn extraction_error_sources(body: &str) -> BTreeMap<String, String> {
        let source = format!("class Bad {{\n    m() {{\n        {body}\n    }}\n}}\n");
        BTreeMap::from([("src/api/bad.ts".to_string(), source)])
    }

    fn truncated_server() -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("truncated listener");
        let addr = listener.local_addr().expect("truncated addr");
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("truncated accept");
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nx");
        });
        (format!("http://{addr}/"), handle)
    }

    #[test]
    fn fetch_handles_success_missing_and_truncated_responses() {
        let server = TestServer::start(byte_routes(&[("/ok", "hello")]));
        assert_eq!(fetch(&server.url("/ok")), Some(b"hello".to_vec()));
        assert_eq!(fetch(&server.url("/missing")), None);
        assert_eq!(fetch_many(&[], 4), Vec::new());
        let mut results = fetch_many(&[server.url("/ok"), server.url("/missing")], 8);
        results.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, server.url("/missing"));
        assert!(results[0].1.is_none());
        assert_eq!(results[1].1, Some(b"hello".to_vec()));
        let (url, handle) = truncated_server();
        assert!(fetch(&url).is_none());
        handle.join().expect("truncated server join");
    }

    #[test]
    fn shell_assets_extracts_matching_script_urls() {
        let app_base = "https://static.hourglass-app.com/prod/app/";
        let html = r#"<script src="https://static.hourglass-app.com/prod/app/index.js"></script>
<script src="https://static.hourglass-app.com/prod/app/assets/chunk-a.js"></script>
<link href="https://static.hourglass-app.com/prod/app/style.css" />"#;
        let assets = shell_assets(html, app_base);
        assert_eq!(assets.len(), 2);
        assert!(assets.contains("https://static.hourglass-app.com/prod/app/index.js"));
        assert!(assets.contains("https://static.hourglass-app.com/prod/app/assets/chunk-a.js"));
        assert_eq!(name_of("plain.js"), "plain.js");
        assert_eq!(name_of("https://host/assets/a.js"), "a.js");
    }

    #[test]
    fn collect_chunks_follows_asset_and_local_imports() {
        let server = TestServer::start(byte_routes(&[
            (
                "/app/assets/a.js",
                r#"const b = import("assets/b.js"); const c = import("./c.js");"#,
            ),
            ("/app/assets/b.js", "export const b = 1;"),
            ("/app/assets/c.js", "export const c = 2;"),
        ]));
        let asset_host = format!("{}/app/assets/", server.base());
        let seed = BTreeSet::from([format!("{asset_host}a.js"), format!("{asset_host}d.js")]);
        let chunks = collect_chunks(seed, &asset_host);
        let keys: Vec<&str> = chunks.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["a.js", "b.js", "c.js"]);
    }

    #[test]
    fn sources_from_maps_decodes_valid_and_skips_invalid_payloads() {
        let valid = r#"{"sources":["../src/api/a.ts","/root.ts","","../empty.ts",5,"num.ts","../src/api/a.ts"],"sourcesContent":["contentA","contentRoot","ignored","","bad",7,"duplicate"]}"#;
        let server = TestServer::start(byte_routes(&[
            ("/assets/a.js.map", valid),
            ("/assets/b.js.map", "not json"),
            ("/assets/c.js.map", "{}"),
            ("/assets/d.js.map", r#"{"sources":["x.ts"]}"#),
        ]));
        let asset_host = format!("{}/assets/", server.base());
        let chunks: BTreeMap<String, Vec<u8>> = ["a.js", "b.js", "c.js", "d.js", "f.js"]
            .iter()
            .map(|name| ((*name).to_string(), Vec::new()))
            .collect();
        let sources = sources_from_maps(&chunks, &asset_host);
        assert_eq!(sources.len(), 2);
        assert_eq!(
            sources.get("src/api/a.ts").map(String::as_str),
            Some("contentA")
        );
        assert_eq!(
            sources.get("root.ts").map(String::as_str),
            Some("contentRoot")
        );
    }

    #[test]
    fn write_cache_reports_file_errors() {
        let map_blocked = TempDir::new("cache-map");
        write_file(&map_blocked.path().join("maps"), "blocked");
        write_cache(map_blocked.path(), &BTreeMap::new(), &BTreeMap::new())
            .expect_err("blocked maps dir");
        let chunk_blocked = TempDir::new("cache-chunk");
        std::fs::create_dir_all(chunk_blocked.path().join("chunks/a.js")).expect("blocked chunk");
        let chunks = BTreeMap::from([("a.js".to_string(), b"chunk".to_vec())]);
        write_cache(chunk_blocked.path(), &chunks, &BTreeMap::new())
            .expect_err("blocked chunk write");
        let source_dir_blocked = TempDir::new("cache-source-dir");
        write_file(&source_dir_blocked.path().join("sources"), "blocked");
        let sources = BTreeMap::from([("a.ts".to_string(), "text".to_string())]);
        write_cache(source_dir_blocked.path(), &BTreeMap::new(), &sources)
            .expect_err("blocked source dir");
        let source_write_blocked = TempDir::new("cache-source-file");
        std::fs::create_dir_all(source_write_blocked.path().join("sources/a.ts"))
            .expect("blocked source file");
        write_cache(source_write_blocked.path(), &BTreeMap::new(), &sources)
            .expect_err("blocked source write");
    }

    #[test]
    fn digests_and_cache_writes_are_deterministic() {
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&[0, 15, 255]), "000fff");
        let chunks = BTreeMap::from([("a.js".to_string(), b"chunk".to_vec())]);
        let digest = chunks_digest(&chunks);
        assert_eq!(digest.len(), 64);
        let temp = TempDir::new("cache");
        let sources = BTreeMap::from([(
            "src/api/a.ts".to_string(),
            "export const a = 1;".to_string(),
        )]);
        write_cache(temp.path(), &chunks, &sources).expect("write cache");
        assert_eq!(
            std::fs::read(temp.path().join("chunks/a.js")).expect("chunk"),
            b"chunk"
        );
        assert!(temp.path().join("maps").is_dir());
        assert_eq!(
            std::fs::read_to_string(temp.path().join("sources/src/api/a.ts")).expect("source"),
            "export const a = 1;"
        );
    }

    #[test]
    fn download_with_recovers_chunks_sources_and_cache() {
        let server = TestServer::start_with(download_routes);
        let app_base = format!("{}/prod/app/", server.base());
        let asset_host = format!("{}/prod/app/assets/", server.base());
        let cache = TempDir::new("download");
        let bundle = download_with(
            &server.url("/index.html"),
            Some(cache.path()),
            &app_base,
            &asset_host,
        )
        .expect("download with cache");
        assert_eq!(bundle.chunks.len(), 3);
        assert!(bundle.chunks.contains_key("index-abc.js"));
        assert_eq!(
            bundle.sources.get("src/api/one.ts").map(String::as_str),
            Some("export const one = 1;")
        );
        assert_eq!(
            bundle.sources.get("src/api/two.ts").map(String::as_str),
            Some("export const two = 2;")
        );
        assert!(
            bundle
                .index_sha256
                .as_ref()
                .is_some_and(|sha| sha.len() == 64)
        );
        assert_eq!(bundle.sha256.len(), 64);
        assert!(cache.path().join("chunks/index-abc.js").is_file());
        assert!(cache.path().join("sources/src/api/one.ts").is_file());
        let plain = download_with(&server.url("/plain.html"), None, &app_base, &asset_host)
            .expect("download plain");
        assert!(plain.index_sha256.is_none());
        assert_eq!(plain.chunks.len(), 1);
        let blocked = TempDir::new("blocked-cache");
        let cache_file = blocked.path().join("cache-file");
        write_file(&cache_file, "blocked");
        download_with(
            &server.url("/plain.html"),
            Some(&cache_file),
            &app_base,
            &asset_host,
        )
        .expect_err("cache error");
    }

    #[test]
    fn download_with_reports_fetch_and_content_errors() {
        let err = download_with("not a url", None, "http://x/", "http://x/").expect_err("bad url");
        assert!(err.to_string().contains("cannot fetch"), "{err}");
        let server = TestServer::start_with(error_routes);
        let app_base = format!("{}/prod/app/", server.base());
        let asset_host = format!("{}/prod/app/assets/", server.base());
        let empty = download_with(&server.url("/empty"), None, &app_base, &asset_host)
            .expect_err("empty shell");
        assert!(empty.to_string().contains("no JS chunks found"), "{empty}");
        let maps = download_with(&server.url("/shell"), None, &app_base, &asset_host)
            .expect_err("missing maps");
        assert!(maps.to_string().contains("no source maps"), "{maps}");
        let wrapped = download(&server.url("/empty"), None).expect_err("wrapped empty");
        assert!(
            wrapped.to_string().contains("no JS chunks found"),
            "{wrapped}"
        );
    }

    #[test]
    fn offline_walks_ts_sources_and_reports_empty_or_broken_trees() {
        let temp = TempDir::new("offline");
        write_file(&temp.path().join("src/api/a.ts"), "export const a = 1;");
        write_file(&temp.path().join("api/b.tsx"), "export const b = 2;");
        write_file(
            &temp.path().join("other/nested/c.ts"),
            "export const c = 3;",
        );
        write_file(&temp.path().join("other/note.txt"), "ignored");
        write_file(&temp.path().join("plain.ts"), "export const p = 4;");
        std::fs::write(temp.path().join("README"), b"ignored").expect("README");
        let bundle = offline(temp.path()).expect("offline");
        assert_eq!(bundle.chunks.len(), 0);
        assert_eq!(bundle.sha256.len(), 64);
        let keys: Vec<&str> = bundle.sources.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec![
                "src/api/a.ts",
                "src/api/api/b.tsx",
                "src/other/nested/c.ts",
                "src/plain.ts"
            ]
        );
        let empty = TempDir::new("empty-offline");
        let err = offline(empty.path()).expect_err("empty offline");
        assert!(err.to_string().contains("no .ts modules found"), "{err}");
        let missing = offline(&temp.path().join("missing")).expect_err("missing dir");
        assert!(missing.to_string().contains("missing"), "{missing}");
        let broken = TempDir::new("broken-offline");
        std::fs::write(broken.path().join("bad.ts"), [0xff, 0xfe]).expect("broken source");
        offline(broken.path()).expect_err("broken source");
        let locked = TempDir::new("locked-offline");
        let blocked = locked.path().join("blocked");
        std::fs::create_dir_all(&blocked).expect("blocked dir");
        write_file(&blocked.join("hidden.ts"), "export const h = 1;");
        let mut permissions = std::fs::metadata(&blocked).expect("metadata").permissions();
        permissions.set_mode(0o000);
        std::fs::set_permissions(&blocked, permissions).expect("lock dir");
        let result = offline(locked.path());
        let mut restore = std::fs::metadata(&blocked).expect("metadata").permissions();
        restore.set_mode(0o755);
        std::fs::set_permissions(&blocked, restore).expect("unlock dir");
        result.expect_err("unreadable directory");
    }

    #[test]
    fn module_rel_path_handles_outside_root_and_missing_parents() {
        assert_eq!(
            module_rel_path(Path::new("/a"), Path::new("/b/c.ts")),
            "src//b/c.ts"
        );
        assert_eq!(module_rel_path(Path::new("/a"), Path::new("/")), "src//");
    }

    #[test]
    fn call_argument_end_tracks_nesting() {
        let cases = [
            ("abc);rest", 0, 3),
            ("abc,rest", 0, 3),
            ("a(b,c),rest", 0, 6),
            ("a{b[c]},rest", 0, 7),
            ("unbalanced(", 0, 11),
        ];
        for (body, start, expected) in cases {
            assert_eq!(call_argument_end(body, start), expected, "{body}");
        }
    }

    #[test]
    fn extract_recovers_paths_verbs_ternaries_and_specials() {
        let rows = extract(&demo_sources()).expect("extract demo");
        assert_eq!(rows.len(), 12);
        let by_key: BTreeMap<(String, String), &Extracted> = rows
            .iter()
            .map(|row| ((row.method.clone(), row.path.clone()), row))
            .collect();
        for (method, path, symbols) in [
            ("GET", "/api/v0.2/demo/{id}", vec!["run"]),
            ("GET", "/api/v0.2/demo/a", vec!["dynamic"]),
            ("POST", "/api/v0.2/demo/b", vec!["dynamic"]),
            ("PUT", "/api/v0.2/demo/c", vec!["plainTernary"]),
            ("DELETE", "/api/v0.2/demo/e", vec!["shorthand"]),
            ("GET", "/api/v0.2/demo/g", vec!["inlineTernary", "pledge"]),
            ("GET", "/api/v0.2/demo/standalone", vec!["standalone"]),
            ("GET", "/api/v0.2/demo/env", vec!["envFallback"]),
            ("POST", "/api/v0.2/other/{param}", vec!["run"]),
        ] {
            let row = by_key
                .get(&(method.to_string(), path.to_string()))
                .expect("row present");
            assert_eq!(row.symbols, symbols);
            assert!(!row.unresolved);
            assert!(row.id.starts_with("hg-"));
        }
        let preview = by_key
            .get(&(
                "POST".to_string(),
                "/api/v0.2/fsreport/transfer/preview".to_string(),
            ))
            .expect("preview");
        assert_eq!(preview.module, "src/api/transfer.ts");
        assert_eq!(preview.evidence.literal, "/fsreport/transfer/preview");
        let chat = by_key
            .get(&("POST".to_string(), "/api/v0.2/assistant/chat".to_string()))
            .expect("chat");
        assert_eq!(chat.evidence.offset, 0);
        assert_eq!(chat.evidence.literal, "fetch `${baseUrl}/assistant/chat`");
    }

    #[test]
    fn extract_bails_on_dynamic_verbs_and_requires_api_sources() {
        let bodies = [
            "api('/api/v0.2/x');",
            "const u = flag ? '/a' : '/b'; const v = other ? 'get' : 'post'; api(u, { method: v });",
            "api('/x', { method: bad[0] });",
            "const u = flag ? '/a' : '/b'; const v = flag ? 'DYNAMIC' : 'get'; api(u, { method: v });",
            "const u = flag ? '/a' : '/b'; const v = flag ? 'get' : 'DYNAMIC'; api(u, { method: v });",
        ];
        for body in bodies {
            let err = extract(&extraction_error_sources(body)).expect_err("dynamic verb");
            assert!(
                err.to_string().contains("HTTP verb is selected at runtime"),
                "{body}: {err}"
            );
        }
        let plain = BTreeMap::from([("src/main.ts".to_string(), "const x = 1;".to_string())]);
        let err = extract(&plain).expect_err("no api sources");
        assert!(err.to_string().contains("no src/api"), "{err}");
    }

    #[test]
    fn special_row_uses_literal_suffix_or_fallback() {
        let sources = BTreeMap::from([(
            "src/api/mod.ts".to_string(),
            "no matching suffix".to_string(),
        )]);
        let fallback = special_row(
            &sources,
            "GET",
            "/api/v0.2/x",
            "src/api/mod.ts",
            "sym",
            "fallback",
        );
        assert_eq!(fallback.candidates[0].2, 0);
        assert_eq!(fallback.candidates[0].3, "fallback");
        let missing = special_row(
            &BTreeMap::new(),
            "GET",
            "/api/v0.2/x",
            "missing.ts",
            "sym",
            "fallback2",
        );
        assert_eq!(missing.candidates[0].3, "fallback2");
    }

    #[test]
    fn extract_retains_placeholder_row_unless_action_is_use_code() {
        let source_for = |symbol: &str| {
            BTreeMap::from([(
                "src/api/special.ts".to_string(),
                format!(
                    "class Special {{\n    {symbol}() {{ api.get('/api/v0.2/{{url}}'); }}\n}}\n"
                ),
            )])
        };
        let retained = extract(&source_for("otherCode")).expect("extract retained");
        assert!(retained.iter().any(
            |row| row.path == "/api/v0.2/{url}" && row.symbols == vec!["otherCode".to_string()]
        ));
        let removed = extract(&source_for("useCode")).expect("extract removed");
        assert!(!removed.iter().any(|row| row.path == "/api/v0.2/{url}"));
    }

    #[test]
    fn finalize_rows_handles_empty_candidates() {
        let rows = finalize_rows(vec![Row {
            method: "GET".to_string(),
            path: "/api/v0.2/x".to_string(),
            symbols: BTreeSet::new(),
            candidates: Vec::new(),
        }]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].evidence.file, "");
        assert_eq!(rows[0].evidence.offset, 0);
    }

    #[test]
    fn routes_records_and_sorts_router_declarations() {
        let sources = BTreeMap::from([
            (
                "src/router.tsx".to_string(),
                "<Route path=\"/b\" element={<Beta />} />\n<Route path=\"/a\" element={<Alpha />} />"
                    .to_string(),
            ),
            (
                "src/other.tsx".to_string(),
                "<Route path=\"/a\" element={<AlphaOther />} />".to_string(),
            ),
            ("src/empty.ts".to_string(), "nothing".to_string()),
        ]);
        let routes = routes(&sources);
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0].path, "/a");
        assert_eq!(routes[0].file, "src/other.tsx");
        assert_eq!(routes[0].component, "AlphaOther");
        assert_eq!(routes[1].file, "src/router.tsx");
        assert_eq!(routes[1].component, "Alpha");
        assert_eq!(routes[2].path, "/b");
        assert_eq!(routes[2].component, "Beta");
    }

    #[test]
    fn ui_only_routes_filters_reachable_and_keeps_candidates() {
        let sources = ui_fixture_sources();
        let found = ui_only_routes(&sources, &[]);
        let paths: Vec<&str> = found.iter().map(|row| row.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/candidate",
                "/import-candidate",
                "/import-missing",
                "/import-self"
            ]
        );
        assert!(found.iter().all(|row| row.method == "UI"));
        assert!(
            found
                .iter()
                .all(|row| row.evidence.file == "src/router.tsx")
        );
        assert_eq!(found[0].module, "src/pages/candidate.tsx");
    }

    #[test]
    fn resolve_import_tries_candidate_extensions_and_segments() {
        let mut sources = BTreeMap::new();
        for (key, value) in [
            ("x/hit", "base"),
            ("ts/hit.ts", "ts"),
            ("tsx/hit.tsx", "tsx"),
            ("idx/hit/index.ts", "idx"),
            ("idxtsx/hit/index.tsx", "idxtsx"),
            ("a/target", "up"),
            ("a/sub/leaf.ts", "segments"),
        ] {
            sources.insert(key.to_string(), value.to_string());
        }
        assert_eq!(resolve_import("x.ts", "./hit", &sources), None);
        assert_eq!(
            resolve_import("x/from.ts", "./hit", &sources).map(|item| item.1),
            Some("base".to_string())
        );
        let mut only_ts = BTreeMap::from([("x/hit.ts".to_string(), "ts".to_string())]);
        assert_eq!(
            resolve_import("x/from.ts", "./hit", &only_ts).map(|item| item.1),
            Some("ts".to_string())
        );
        only_ts.clear();
        only_ts.insert("x/hit.tsx".to_string(), "tsx".to_string());
        assert_eq!(
            resolve_import("x/from.ts", "./hit", &only_ts).map(|item| item.1),
            Some("tsx".to_string())
        );
        let index_ts = BTreeMap::from([("x/hit/index.ts".to_string(), "idx".to_string())]);
        assert_eq!(
            resolve_import("x/from.ts", "./hit", &index_ts).map(|item| item.1),
            Some("idx".to_string())
        );
        let index_tsx = BTreeMap::from([("x/hit/index.tsx".to_string(), "idxtsx".to_string())]);
        assert_eq!(
            resolve_import("x/from.ts", "./hit", &index_tsx).map(|item| item.1),
            Some("idxtsx".to_string())
        );
        let other = BTreeMap::from([
            ("a/target".to_string(), "up".to_string()),
            ("a/sub/leaf.ts".to_string(), "segments".to_string()),
        ]);
        assert_eq!(
            resolve_import("a/b/c.ts", "../target", &other).map(|item| item.0),
            Some("a/target".to_string())
        );
        assert_eq!(
            resolve_import("a/b.ts", "./sub//leaf", &other).map(|item| item.0),
            Some("a/sub/leaf.ts".to_string())
        );
        assert_eq!(resolve_import("single.ts", "../up", &other), None);
    }

    #[test]
    fn api_sources_and_by_module_filter_and_index_sources() {
        let sources = BTreeMap::from([
            (String::new(), "empty".to_string()),
            ("a.ts".to_string(), "root".to_string()),
            ("src/api/a.ts".to_string(), "api".to_string()),
            ("src/other.ts".to_string(), "other".to_string()),
        ]);
        let api = api_sources(&sources);
        assert_eq!(api.len(), 1);
        assert_eq!(api.get("src/api/a.ts").map(String::as_str), Some("api"));
        let indexed = by_module(&sources);
        assert_eq!(indexed.get("a.ts").map(String::as_str), Some("root"));
        assert_eq!(indexed.get("other.ts").map(String::as_str), Some("other"));
        assert_eq!(indexed.get("src/api/a.ts").map(String::as_str), Some("api"));
    }

    fn download_routes(base: &str) -> BTreeMap<String, Vec<u8>> {
        let app_base = format!("{base}/prod/app/");
        let html = format!(
            r#"<script src="{app_base}index-abc.js"></script><script src="{app_base}main.js"></script>"#
        );
        byte_routes(&[
            ("/index.html", &html),
            (
                "/prod/app/index-abc.js",
                r#"const extra = import("assets/extra.js");"#,
            ),
            ("/prod/app/main.js", "export const m = 1;"),
            ("/prod/app/assets/extra.js", "export const e = 2;"),
            (
                "/prod/app/assets/index-abc.js.map",
                r#"{"sources":["../src/api/one.ts"],"sourcesContent":["export const one = 1;"]}"#,
            ),
            (
                "/prod/app/assets/main.js.map",
                r#"{"sources":["/src/api/two.ts"],"sourcesContent":["export const two = 2;"]}"#,
            ),
            (
                "/plain.html",
                &format!(r#"<script src="{app_base}plain.js"></script>"#),
            ),
            ("/prod/app/plain.js", "export const p = 1;"),
            (
                "/prod/app/assets/plain.js.map",
                r#"{"sources":["../src/api/plain.ts"],"sourcesContent":["export const p = 1;"]}"#,
            ),
        ])
    }

    fn error_routes(base: &str) -> BTreeMap<String, Vec<u8>> {
        let app_base = format!("{base}/prod/app/");
        let shell = format!(r#"<script src="{app_base}only.js"></script>"#);
        byte_routes(&[
            ("/empty", "<html>no scripts</html>"),
            ("/shell", &shell),
            ("/prod/app/only.js", "export const only = 1;"),
        ])
    }

    fn ui_router_source() -> &'static str {
        r#"<Route path="relative" element={<NoLazy />} />
<Route path="/" element={<NoLazy />} />
<Route path="/missing" element={<MissingComp />} />
<Route path="/nolazy" element={<NoLazy />} />
<Route path="/badlazy" element={<BadLazy />} />
<Route path="/api-text" element={<ApiText />} />
<Route path="/target-api" element={<TargetApi />} />
<Route path="/import-api" element={<ImportApi />} />
<Route path="/import-self" element={<SelfImport />} />
<Route path="/import-missing" element={<MissingImport />} />
<Route path="/candidate" element={<Candidate />} />
<Route path="/import-candidate" element={<ImportCandidate />} />
"#
    }

    fn ui_fixture_sources() -> BTreeMap<String, String> {
        let mut sources = BTreeMap::new();
        sources.insert("src/router.tsx".to_string(), ui_router_source().to_string());
        for (path, body) in [
            (
                "src/pages/nolazy.tsx",
                "export function NoLazy() { return null; }",
            ),
            (
                "src/pages/badlazy.tsx",
                "export function BadLazy() { return import(\"./missing-page\"); }",
            ),
            (
                "src/pages/api-text.tsx",
                "// calls api/ directly\nexport function ApiText() { return import(\"./page-api-text\"); }",
            ),
            ("src/pages/page-api-text.tsx", "export const target = 1;"),
            (
                "src/pages/target-api.tsx",
                "export function TargetApi() { return import(\"./page-target-api\"); }",
            ),
            ("src/pages/page-target-api.tsx", "// reaches api/ code"),
            (
                "src/pages/import-api.tsx",
                "export function ImportApi() { return import(\"./page-import-api\"); }",
            ),
            (
                "src/pages/page-import-api.tsx",
                "import { child } from \"./child-api\";",
            ),
            ("src/pages/child-api.tsx", "// api/ helper"),
            (
                "src/pages/import-self.tsx",
                "export function SelfImport() { return import(\"./import-self\"); }\nimport { x } from \"./import-self\";",
            ),
            (
                "src/pages/import-missing.tsx",
                "export function MissingImport() { return import(\"./page-missing-import\"); }",
            ),
            (
                "src/pages/page-missing-import.tsx",
                "import { x } from \"./does-not-exist\";",
            ),
            (
                "src/pages/candidate.tsx",
                "export function Candidate() { return import(\"./page-candidate\"); }",
            ),
            ("src/pages/page-candidate.tsx", "export const ready = true;"),
            (
                "src/pages/import-candidate.tsx",
                "export function ImportCandidate() { return import(\"./page-import-candidate\"); }",
            ),
            (
                "src/pages/page-import-candidate.tsx",
                "import { plain } from \"./child-no-api\";",
            ),
            ("src/pages/child-no-api.tsx", "export const plain = 1;"),
        ] {
            sources.insert(path.to_string(), body.to_string());
        }
        sources
    }
}
