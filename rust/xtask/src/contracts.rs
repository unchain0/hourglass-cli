//! Recover each endpoint's request contract from its original TS method:
//! signature parameters, `searchParams` keys and `json` body fields.

use std::collections::BTreeMap;

use regex::Regex;

use crate::catalog::{ContractEntry, Contracts, ContractsMeta};
use crate::scan::{Extracted, api_sources, by_module};
use crate::ts::{find_block, split_top};

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex compiles")
}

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

fn assigned_object_fields(source: &str, name: &str) -> Vec<String> {
    let pattern = regex(&format!(
        r#"(?:const|let|var)\s+{}\s*(?::[^=;\n]+)?=\s*\{{"#,
        regex::escape(name)
    ));
    pattern
        .find(source)
        .map(|m| object_fields(source, m.end() - 1))
        .unwrap_or_default()
}

fn query_keys(source: &str, body: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for caps in regex(r"searchParams\s*:\s*\{").captures_iter(body) {
        if let Some(whole) = caps.get(0) {
            keys.extend(object_fields(body, whole.end() - 1));
        }
    }
    for caps in regex(r"searchParams\s*:\s*([A-Za-z_$][\w$]*)").captures_iter(body) {
        keys.extend(assigned_object_fields(source, &caps[1]));
    }
    keys.sort();
    keys.dedup();
    keys
}

fn body_fields(source: &str, body: &str) -> Vec<String> {
    let mut fields = Vec::new();
    for caps in regex(r"\bjson\s*:\s*\{").captures_iter(body) {
        if let Some(whole) = caps.get(0) {
            fields.extend(object_fields(body, whole.end() - 1));
        }
    }
    for caps in regex(r"\bjson\s*:\s*([A-Za-z_$][\w$]*)").captures_iter(body) {
        fields.extend(assigned_object_fields(source, &caps[1]));
    }
    fields.sort();
    fields.dedup();
    fields
}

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
        .map(|m| object_fields(source, m.end() - 1))
        .unwrap_or_default();
    (Some(name), fields)
}

/// One contract per endpoint id. Missing modules yield an empty contract.
#[must_use]
pub fn extract(sources: &BTreeMap<String, String>, endpoints: &[Extracted]) -> Contracts {
    let modules = by_module(&api_sources(sources));
    let mut contracts = BTreeMap::new();
    for endpoint in endpoints {
        let source = modules
            .get(&endpoint.module)
            .or_else(|| {
                endpoint
                    .module
                    .rsplit('/')
                    .next()
                    .and_then(|name| modules.get(name))
            })
            .cloned()
            .unwrap_or_default();
        let names: Vec<String> = {
            let mut names: Vec<String> = endpoint.symbols.clone();
            if !names.iter().any(|name| name == &endpoint_action(endpoint)) {
                names.push(endpoint_action(endpoint));
            }
            names
        };
        let span = method_span(&source, &names);
        let (mut params, mut query, mut body, mut body_required, response_type, response_fields) =
            (Vec::new(), Vec::new(), Vec::new(), false, None, Vec::new());
        if let Some((signature, method_body, annotation)) = span {
            params = signature
                .into_iter()
                .filter(|name| !matches!(name.as_str(), "this" | "options" | "config"))
                .collect();
            query = query_keys(&source, &method_body);
            body = body_fields(&source, &method_body);
            body_required = !body.is_empty()
                || regex(r"\bjson\s*:").is_match(&method_body)
                || method_body.contains("JSON.stringify(");
            let (kind, fields) = response_shape(&source, &annotation);
            contracts.insert(
                endpoint.id.clone(),
                ContractEntry {
                    params,
                    query,
                    body,
                    body_required,
                    response_type: kind,
                    response_fields: fields,
                },
            );
            continue;
        }
        if source.contains("JSON.stringify(") {
            body_required = true;
        }
        contracts.insert(
            endpoint.id.clone(),
            ContractEntry {
                params,
                query,
                body,
                body_required,
                response_type,
                response_fields,
            },
        );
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
