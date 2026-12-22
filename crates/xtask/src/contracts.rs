//! Recover each endpoint's request contract from its original TS method:
//! signature parameters, `searchParams` keys and `json` body fields.

use std::collections::BTreeMap;

use regex::Regex;

use crate::catalog::{ContractEntry, Contracts, ContractsMeta};
use crate::scan::{Extracted, api_sources, by_module};
use crate::ts::{find_block, split_top};

/// Compile one of the static extraction regexes, failing fast on a bad pattern.
fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex compiles")
}

/// Extract plain parameter names from a TypeScript signature list.
fn params_from_signature(signature: &str) -> Vec<String> {
    let mut names = Vec::new();
    for part in split_top(signature, ',') {
        let part = part.trim();
        if part.is_empty() || part.starts_with("...") {
            continue;
        }
        let name = part.split([':', '=']).next().unwrap_or("").trim();
        if regex(r"^[A-Za-z_$][\w$]*$").is_match(name) {
            names.push(name.to_string());
        }
    }
    names
}

/// Find the first method matching `names` and return its parameters, body and annotation.
fn method_span(source: &str, names: &[String]) -> Option<(Vec<String>, String, String)> {
    for name in names {
        let pattern = regex(&format!(
            r"(?:async\s+)?{}\s*\(([^)]*)\)([^{{;]*)\{{",
            regex::escape(name)
        ));
        if let Some(caps) = pattern.captures(source) {
            let open = caps.get(0).map_or(0, |m| m.end() - 1);
            let end = find_block(source, open);
            return Some((
                params_from_signature(&caps[1]),
                source[open + 1..end].to_string(),
                caps[2].trim().to_string(),
            ));
        }
    }
    None
}

/// Read the top-level property names of the object literal starting at `start`.
fn object_fields(source: &str, start: usize) -> Vec<String> {
    let end = find_block(source, start);
    let inner = &source[start + 1..end];
    let mut fields = Vec::new();
    for part in split_top(inner, ',') {
        let part = part.trim();
        if part.is_empty() || part.starts_with("...") || part.starts_with("//") {
            continue;
        }
        let key = part
            .split([':', '?'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(['\'', '"']);
        if regex(r"^[A-Za-z_$][\w$-]*$").is_match(key) && !fields.iter().any(|seen| seen == key) {
            fields.push(key.to_string());
        }
    }
    fields
}

/// Resolve an identifier to its `const`/`let`/`var` object literal and read its fields.
fn assigned_object_fields(source: &str, name: &str) -> Vec<String> {
    let pattern = regex(&format!(
        r"(?:const|let|var)\s+{}\s*(?::[^=;\n]+)?=\s*\{{",
        regex::escape(name)
    ));
    pattern
        .find(source)
        .map_or_default(|m| object_fields(source, m.end() - 1))
}

/// Collect sorted, unique keys passed through `searchParams`.
fn query_keys(source: &str, body: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for caps in regex(r"searchParams\s*:\s*\{").captures_iter(body) {
        let whole = caps.get(0).expect("group 0");
        keys.extend(object_fields(body, whole.end() - 1));
    }
    for caps in regex(r"searchParams\s*:\s*([A-Za-z_$][\w$]*)").captures_iter(body) {
        keys.extend(assigned_object_fields(source, &caps[1]));
    }
    keys.sort();
    keys.dedup();
    keys
}

/// Collect sorted, unique keys passed through the `json` body option.
fn body_fields(source: &str, body: &str) -> Vec<String> {
    let mut fields = Vec::new();
    for caps in regex(r"\bjson\s*:\s*\{").captures_iter(body) {
        let whole = caps.get(0).expect("group 0");
        fields.extend(object_fields(body, whole.end() - 1));
    }
    for caps in regex(r"\bjson\s*:\s*([A-Za-z_$][\w$]*)").captures_iter(body) {
        fields.extend(assigned_object_fields(source, &caps[1]));
    }
    fields.sort();
    fields.dedup();
    fields
}

/// Resolve a `Promise<Type>` return annotation and the fields of that type.
fn response_shape(source: &str, annotation: &str) -> (Option<String>, Vec<String>) {
    let Some(caps) = regex(r"^:?\s*Promise\s*<\s*([A-Za-z_$][\w$]*)\s*>$").captures(annotation)
    else {
        return (None, Vec::new());
    };
    let name = caps[1].to_string();
    let declaration = regex(&format!(
        r"(?:interface|type)\s+{}\b[^{{;]*\{{",
        regex::escape(&name)
    ));
    let fields = declaration
        .find(source)
        .map_or_default(|m| object_fields(source, m.end() - 1));
    (Some(name), fields)
}

/// Locate the source module for an endpoint by full path or basename.
fn module_source(modules: &BTreeMap<String, String>, endpoint: &Extracted) -> String {
    modules
        .get(&endpoint.module)
        .or_else(|| {
            endpoint
                .module
                .rsplit('/')
                .next()
                .and_then(|name| modules.get(name))
        })
        .cloned()
        .unwrap_or_default()
}

/// Symbols to try when locating the TS method, including the primary action.
fn symbol_candidates(endpoint: &Extracted) -> Vec<String> {
    let mut names = endpoint.symbols.clone();
    if names.is_empty() {
        names.push(endpoint_action(endpoint));
    }
    names
}

/// Build a contract from a located method signature and body.
fn contract_from_span(source: &str, span: (Vec<String>, String, String)) -> ContractEntry {
    let (signature, method_body, annotation) = span;
    let params = signature
        .into_iter()
        .filter(|name| !matches!(name.as_str(), "this" | "options" | "config"))
        .collect();
    let query = query_keys(source, &method_body);
    let body = body_fields(source, &method_body);
    let body_required = !body.is_empty()
        || regex(r"\bjson\s*:").is_match(&method_body)
        || method_body.contains("JSON.stringify(");
    let (response_type, response_fields) = response_shape(source, &annotation);
    ContractEntry {
        params,
        query,
        body,
        body_required,
        response_type,
        response_fields,
    }
}

/// Extract the contract for one endpoint, falling back to body probing.
fn contract_for(source: &str, endpoint: &Extracted) -> ContractEntry {
    if let Some(span) = method_span(source, &symbol_candidates(endpoint)) {
        return contract_from_span(source, span);
    }
    ContractEntry {
        body_required: source.contains("JSON.stringify("),
        ..ContractEntry::default()
    }
}

/// One contract per endpoint id. Missing modules yield an empty contract.
#[must_use]
pub fn extract(sources: &BTreeMap<String, String>, endpoints: &[Extracted]) -> Contracts {
    let modules = by_module(&api_sources(sources));
    let mut contracts = BTreeMap::new();
    for endpoint in endpoints {
        let source = module_source(&modules, endpoint);
        contracts.insert(endpoint.id.clone(), contract_for(&source, endpoint));
    }
    Contracts {
        meta: ContractsMeta {
            source: "src/api/*.ts from the public source maps".to_string(),
            modules: api_sources(sources).len(),
            endpoints: contracts.len(),
            method: "signature params, searchParams keys, json body keys, response type"
                .to_string(),
        },
        endpoints: contracts,
    }
}

/// The endpoint's primary TS action name, or an empty string when absent.
fn endpoint_action(endpoint: &Extracted) -> String {
    endpoint.symbols.first().cloned().unwrap_or_default()
}

/// Kept separate so the catalog can be built before contracts exist.
#[must_use]
pub fn filled(contracts: &Contracts) -> usize {
    contracts
        .endpoints
        .values()
        .filter(|entry| {
            !entry.params.is_empty() || !entry.query.is_empty() || !entry.body.is_empty()
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Evidence;

    #[test]
    fn params_from_signature_parses_simple_names() {
        let names = params_from_signature("a, ...rest, , b: string = 'x', this, 9bad, $ok");
        assert_eq!(
            names,
            vec![
                "a".to_string(),
                "b".to_string(),
                "this".to_string(),
                "$ok".to_string()
            ]
        );
    }

    #[test]
    fn method_span_finds_later_symbol_and_handles_missing() {
        let source = "class X {\n  async first(id: string) { return 1; }\n  second(): Promise<T> { return 2; }\n}";
        let span = method_span(source, &["missing".to_string(), "second".to_string()])
            .expect("second method");
        assert_eq!(span.0, Vec::<String>::new());
        assert!(span.1.contains("return 2"));
        assert_eq!(span.2, ": Promise<T>");
        assert!(method_span(source, &["absent".to_string()]).is_none());
    }

    #[test]
    fn object_fields_filters_invalid_and_duplicate_keys() {
        let source = "x{...spread, foo: 1, 'bar': 2, foo: 3, 9bad: 4, // skip,\n baz?: 5, }tail";
        let fields = object_fields(source, 1);
        assert_eq!(
            fields,
            vec!["foo".to_string(), "bar".to_string(), "baz".to_string()]
        );
    }

    #[test]
    fn assigned_object_fields_resolves_declared_literal() {
        let source = "const payload: Body = { a: 1, b: 2 };";
        assert_eq!(
            assigned_object_fields(source, "payload"),
            vec!["a".to_string(), "b".to_string()]
        );
        assert_eq!(
            assigned_object_fields(source, "missing"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn query_keys_merges_object_and_identifier_sources() {
        let source = "const params = { c: 3, a: 1 };";
        let body = "api.get('/x', { searchParams: { b: 2, a: 1 }, searchParams: params });";
        assert_eq!(
            query_keys(source, body),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
        assert_eq!(query_keys(source, "api.get('/x');"), Vec::<String>::new());
    }

    #[test]
    fn body_fields_merges_object_and_identifier_sources() {
        let source = "const payload = { b: 2, a: 1 };";
        let body = "api.post('/x', { json: { a: 1 }, json: payload });";
        assert_eq!(
            body_fields(source, body),
            vec!["a".to_string(), "b".to_string()]
        );
        assert_eq!(body_fields(source, "api.post('/x');"), Vec::<String>::new());
    }

    #[test]
    fn response_shape_handles_present_and_missing_declarations() {
        let source = "export interface Resp { a: string, b: number }";
        assert_eq!(
            response_shape(source, ": Promise<Resp>"),
            (
                Some("Resp".to_string()),
                vec!["a".to_string(), "b".to_string()]
            )
        );
        assert_eq!(
            response_shape(source, "Promise<Unknown>"),
            (Some("Unknown".to_string()), Vec::new())
        );
        assert_eq!(response_shape(source, "void"), (None, Vec::new()));
    }

    #[test]
    fn module_source_uses_path_then_basename_then_default() {
        let mut modules = BTreeMap::new();
        modules.insert("a/foo.ts".to_string(), "full".to_string());
        modules.insert("foo.ts".to_string(), "base".to_string());
        let full = endpoint("e1", "a/foo.ts", &["m"]);
        let base = endpoint("e2", "other/foo.ts", &["m"]);
        let missing = endpoint("e3", "missing.ts", &["m"]);
        assert_eq!(module_source(&modules, &full), "full");
        assert_eq!(module_source(&modules, &base), "base");
        assert_eq!(module_source(&modules, &missing), "");
    }

    #[test]
    fn symbol_candidates_includes_empty_action_when_no_symbols() {
        let with_symbol = endpoint("e1", "a.ts", &["first", "second"]);
        let without = endpoint("e2", "a.ts", &[]);
        assert_eq!(
            symbol_candidates(&with_symbol),
            vec!["first".to_string(), "second".to_string()]
        );
        assert_eq!(symbol_candidates(&without), vec![String::new()]);
    }

    #[test]
    fn contract_from_span_reads_params_and_required_body() {
        let source = "interface Resp { a: string }\nconst payload = { q: 1 };";
        let span = (
            vec![
                "this".to_string(),
                "id".to_string(),
                "options".to_string(),
                "config".to_string(),
            ],
            "api.post('/x', { searchParams: { q: 2 }, json: { a: 1 } });".to_string(),
            ": Promise<Resp>".to_string(),
        );
        let entry = contract_from_span(source, span);
        assert_eq!(entry.params, vec!["id".to_string()]);
        assert_eq!(entry.query, vec!["q".to_string()]);
        assert_eq!(entry.body, vec!["a".to_string()]);
        assert!(entry.body_required);
        assert_eq!(entry.response_type.as_deref(), Some("Resp"));
        assert_eq!(entry.response_fields, vec!["a".to_string()]);
    }

    #[test]
    fn contract_from_span_detects_body_required_variants() {
        let regex_only = contract_from_span(
            "",
            (
                Vec::new(),
                "api.post('/x', { json: missing });".to_string(),
                String::new(),
            ),
        );
        assert!(regex_only.body_required);
        let stringify = contract_from_span(
            "",
            (
                Vec::new(),
                "const raw = JSON.stringify(x);".to_string(),
                String::new(),
            ),
        );
        assert!(stringify.body_required);
        let empty = contract_from_span("", (Vec::new(), "return 1;".to_string(), String::new()));
        assert!(!empty.body_required);
        assert!(empty.response_type.is_none());
    }

    #[test]
    fn extract_builds_contracts_for_found_and_missing_methods() {
        let mut sources = BTreeMap::new();
        sources.insert(
            "src/api/foo.ts".to_string(),
            "class Foo {\n  async getFoo(id: string) {\n    return api.get('/x', { searchParams: params, json: { a: 1 } });\n  }\n}\n".to_string(),
        );
        sources.insert(
            "src/api/bar.ts".to_string(),
            "const raw = JSON.stringify(x);".to_string(),
        );
        let endpoints = vec![
            endpoint("e1", "src/api/foo.ts", &["getFoo"]),
            endpoint("e2", "other/foo.ts", &["missing"]),
            endpoint("e3", "bar.ts", &[]),
            endpoint("e4", "missing.ts", &["absent"]),
        ];
        let contracts = extract(&sources, &endpoints);
        assert_eq!(contracts.meta.modules, 2);
        assert_eq!(contracts.meta.endpoints, 4);
        let first = contracts.endpoints.get("e1").expect("e1 contract");
        assert_eq!(first.params, vec!["id".to_string()]);
        assert!(first.body_required);
        let stringified = contracts.endpoints.get("e3").expect("e3 contract");
        assert!(stringified.body_required);
        let absent = contracts.endpoints.get("e4").expect("e4 contract");
        assert!(!absent.body_required);
    }

    #[test]
    fn endpoint_action_and_filled_count_contracts() {
        let empty = endpoint("e1", "a.ts", &[]);
        let present = endpoint("e2", "a.ts", &["go"]);
        assert_eq!(endpoint_action(&empty), "");
        assert_eq!(endpoint_action(&present), "go");
        let mut contracts = Contracts {
            meta: ContractsMeta {
                source: String::new(),
                modules: 0,
                endpoints: 2,
                method: String::new(),
            },
            endpoints: BTreeMap::new(),
        };
        contracts
            .endpoints
            .insert("empty".to_string(), ContractEntry::default());
        contracts.endpoints.insert(
            "query".to_string(),
            ContractEntry {
                query: vec!["q".to_string()],
                ..ContractEntry::default()
            },
        );
        contracts.endpoints.insert(
            "body".to_string(),
            ContractEntry {
                body: vec!["b".to_string()],
                ..ContractEntry::default()
            },
        );
        contracts.endpoints.insert(
            "params".to_string(),
            ContractEntry {
                params: vec!["p".to_string()],
                ..ContractEntry::default()
            },
        );
        assert_eq!(filled(&contracts), 3);
    }

    fn endpoint(id: &str, module: &str, symbols: &[&str]) -> Extracted {
        Extracted {
            id: id.to_string(),
            method: "GET".to_string(),
            path: "/api/v0.2/x".to_string(),
            module: module.to_string(),
            symbols: symbols.iter().map(ToString::to_string).collect(),
            evidence: Evidence::default(),
            unresolved: false,
        }
    }
}
