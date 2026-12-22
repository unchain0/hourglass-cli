//! Schema of the parity catalog and the invariants every rebuild must keep.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// Base path shared by every versioned API endpoint.
pub const API_BASE: &str = "/api/v0.2";
/// Number of endpoints the measured client surface must contain.
pub const EXPECTED_ENDPOINTS: usize = 343;
/// Expected per-method endpoint counts enforced by [`validate`].
pub const EXPECTED_METHODS: &[(&str, usize)] = &[
    ("DELETE", 57),
    ("GET", 116),
    ("PATCH", 2),
    ("POST", 86),
    ("PUT", 82),
];

/// Request field names recovered for one endpoint's contract.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RequestFields {
    /// Path placeholders the command must fill, in template order.
    #[serde(default)]
    pub params: Vec<String>,
    /// Query-string keys read by the TypeScript method.
    #[serde(default)]
    pub query: Vec<String>,
    /// Top-level keys of the JSON request body.
    #[serde(default)]
    pub body: Vec<String>,
}

/// Source location and excerpt that produced an endpoint row.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Evidence {
    /// Recovered module path containing the call.
    pub file: String,
    /// Byte offset of the `api.<verb>(` call inside `file`.
    pub offset: usize,
    /// Source excerpt that produced the row.
    pub literal: String,
}

/// One measured endpoint plus its generated command metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointRow {
    /// Stable catalog id in the form `hg-NNN`.
    pub id: String,
    /// Primary TypeScript symbol that performs the call.
    pub action: String,
    /// Client route that reaches the endpoint, when one was matched.
    pub ui_route: Option<String>,
    /// `file:offset` of the router entry backing `ui_route`.
    #[serde(default)]
    pub ui_route_evidence: Option<String>,
    /// HTTP verb as written by the client.
    pub method: String,
    /// Normalized `/api/v0.2/...` path with `{name}` placeholders.
    pub path_template: String,
    /// `session`, `webauthn` or `anonymous`.
    pub auth: String,
    /// Recovered request contract for the endpoint.
    pub request_fields: RequestFields,
    /// Declared response type name, when the method returns a typed promise.
    #[serde(default)]
    pub response_type: Option<String>,
    /// Top-level fields of the response type, when it could be resolved.
    #[serde(default)]
    pub response_fields: Vec<String>,
    /// Source location and excerpt that produced the row.
    pub evidence: Evidence,
    /// Recovered TypeScript module path.
    pub module: String,
    /// TypeScript symbols that call this endpoint.
    pub symbols: Vec<String>,
    /// Matching Go client symbol, when one is known.
    #[serde(default)]
    pub go_symbol: Option<String>,
    /// Generated command path shown by the CLI.
    pub cli_command: String,
    /// `covered`, `missing`, `no_api` or `unresolved`.
    pub status: String,
    /// Resource segment the command is grouped under.
    pub resource: String,
    /// `read` for GET endpoints, `write` otherwise.
    pub scope: String,
    /// Command implementation marker, when set.
    #[serde(default)]
    pub command: Option<String>,
    /// Why the command is deferred, when known.
    #[serde(default)]
    pub deferred_reason: Option<String>,
}

/// Aggregated counts over a catalog's endpoints and UI-only actions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stats {
    /// Number of measured API endpoints.
    pub endpoints: usize,
    /// Endpoint counts keyed by HTTP method.
    pub by_method: BTreeMap<String, usize>,
    /// Endpoint counts keyed by resource segment.
    pub by_resource: BTreeMap<String, usize>,
    /// Endpoint counts keyed by coverage status.
    pub by_status: BTreeMap<String, usize>,
    /// Endpoints that have a matching Go client symbol.
    pub with_go_symbol: usize,
    /// Endpoints matched to a client router path.
    pub with_ui_route: usize,
    /// Routes whose page module makes no direct API call (not proof of no endpoint).
    pub ui_without_direct_api: usize,
    /// Route literals declared by the client router.
    pub ui_routes: usize,
}

/// Build provenance for `endpoints.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    /// Site URL the client was read from.
    pub site: String,
    /// API base path every endpoint is measured under.
    pub api_base: String,
    /// ISO date (`YYYY-MM-DD`) when the catalog was generated.
    pub generated_at: String,
    /// Human summary of the extraction pipeline.
    pub method: String,
    /// Number of JavaScript chunks downloaded.
    pub chunks: usize,
    /// Number of original TypeScript modules recovered.
    pub sources: usize,
    /// Number of recovered modules under `src/api/`.
    pub api_sources: usize,
    /// SHA-256 of the entry chunk, when one was found.
    pub index_sha256: Option<String>,
    /// Combined SHA-256 over the downloaded chunks or offline sources.
    pub bundle_sha256: String,
    /// `network` for downloaded bundles, `sources-dir` for offline input.
    pub source_mode: String,
}

/// Root document of `endpoints.json` and the report input.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    /// Build provenance and download metadata.
    pub meta: Meta,
    /// Aggregated endpoint and route counts.
    pub stats: Stats,
    /// Measured API endpoints in catalog order.
    pub endpoints: Vec<EndpointRow>,
    /// UI actions measured in the bundle that no API endpoint backs.
    #[serde(default)]
    pub ui_actions: Vec<EndpointRow>,
}

/// Request and response contract recovered for a single endpoint.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContractEntry {
    /// Signature parameter names, excluding framework options.
    #[serde(default)]
    pub params: Vec<String>,
    /// Query-string keys sent by the method.
    #[serde(default)]
    pub query: Vec<String>,
    /// Top-level JSON body keys sent by the method.
    #[serde(default)]
    pub body: Vec<String>,
    /// Whether the method always sends a JSON body.
    #[serde(default)]
    pub body_required: bool,
    /// Declared `Promise<Type>` response type name.
    #[serde(default)]
    pub response_type: Option<String>,
    /// Top-level fields of the response type, when resolved.
    #[serde(default)]
    pub response_fields: Vec<String>,
}

/// Provenance for the contracts document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractsMeta {
    /// Description of where contracts were extracted from.
    pub source: String,
    /// Number of `src/api` modules scanned.
    pub modules: usize,
    /// Number of endpoint contracts recorded.
    pub endpoints: usize,
    /// Human summary of the contract extraction rules.
    pub method: String,
}

/// Root document of `contracts.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contracts {
    /// Build provenance for the contract extractor.
    pub meta: ContractsMeta,
    /// Contracts keyed by endpoint id.
    pub endpoints: BTreeMap<String, ContractEntry>,
}

/// Reject a catalog that no longer describes the measured surface.
pub fn validate(catalog: &Catalog) -> Result<()> {
    let rows = &catalog.endpoints;
    if rows.len() != EXPECTED_ENDPOINTS {
        bail!(
            "catalog has {} endpoints, expected {EXPECTED_ENDPOINTS}",
            rows.len()
        );
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut methods: BTreeMap<&str, usize> = BTreeMap::new();
    for row in rows {
        if !ids.insert(row.id.as_str()) {
            bail!("duplicate id {}", row.id);
        }
        if !row.path_template.starts_with("/api/v0.2/") {
            bail!("{}: path outside /api/v0.2: {}", row.id, row.path_template);
        }
        let names = placeholders(&row.path_template);
        let unique: std::collections::BTreeSet<String> = names.iter().cloned().collect();
        if unique.len() != names.len() {
            bail!(
                "{}: repeated placeholder in {}; each segment needs its own value",
                row.id,
                row.path_template
            );
        }
        *methods.entry(row.method.as_str()).or_default() += 1;
        if !matches!(
            row.status.as_str(),
            "covered" | "missing" | "no_api" | "unresolved"
        ) {
            bail!("{}: unknown status {}", row.id, row.status);
        }
    }
    for (method, expected) in EXPECTED_METHODS {
        let got = methods.get(method).copied().unwrap_or_default();
        if got != *expected {
            bail!("method histogram drifted: {method} {got}, expected {expected}");
        }
    }
    Ok(())
}

/// Deterministic slug per resource, matching the CLI command names.
pub fn assign_slugs(rows: &[&EndpointRow]) -> BTreeMap<String, String> {
    let mut slugs: BTreeMap<String, String> = rows
        .iter()
        .map(|row| (row.id.clone(), crate::ts::kebab(&row.action)))
        .collect();
    disambiguate_by_method(rows, &mut slugs);
    disambiguate_by_index(rows, &mut slugs);
    slugs
}

/// Group rows by resource and slug without changing input order.
fn groups_by_slug<'rows, 'row>(
    rows: &'rows [&'row EndpointRow],
    slugs: &BTreeMap<String, String>,
) -> BTreeMap<(String, String), Vec<&'row EndpointRow>> {
    let mut groups: BTreeMap<(String, String), Vec<&'row EndpointRow>> = BTreeMap::new();
    for row in rows {
        let slug = slugs.get(&row.id).cloned().unwrap_or_default();
        groups
            .entry((row.resource.clone(), slug))
            .or_default()
            .push(row);
    }
    groups
}

/// Append the lower-case HTTP method to slugs shared within one resource.
fn disambiguate_by_method(rows: &[&EndpointRow], slugs: &mut BTreeMap<String, String>) {
    for group in groups_by_slug(rows, slugs).values() {
        if group.len() == 1 {
            continue;
        }
        for row in group {
            if let Some(slug) = slugs.get_mut(&row.id) {
                *slug = format!("{slug}-{}", row.method.to_ascii_lowercase());
            }
        }
    }
}

/// Append a 1-based id order to slugs that still collide after method naming.
fn disambiguate_by_index(rows: &[&EndpointRow], slugs: &mut BTreeMap<String, String>) {
    for group in groups_by_slug(rows, slugs).values() {
        if group.len() == 1 {
            continue;
        }
        let mut sorted = group.clone();
        sorted.sort_by(|a, b| a.id.cmp(&b.id));
        for (index, row) in sorted.into_iter().enumerate() {
            if let Some(slug) = slugs.get_mut(&row.id) {
                *slug = format!("{slug}-{}", index + 1);
            }
        }
    }
}

/// Path placeholders are the only values a command may require.
pub fn path_params(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    for name in placeholders(path) {
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Every `{name}` in a path, including two placeholders in one segment.
#[must_use]
pub fn placeholders(path: &str) -> Vec<String> {
    let pattern = regex::Regex::new(r"\{([^}]+)\}").expect("static regex");
    pattern
        .captures_iter(path)
        .map(|caps| caps[1].to_string())
        .collect()
}

/// `session` unless the Go client performs the call before a session exists.
#[must_use]
pub fn auth_for(path: &str) -> &'static str {
    if path.contains("/auth/webauthn/login/") || path.contains("/auth/webauthn/register/") {
        "webauthn"
    } else {
        "session"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{fixture_catalog, fixture_row};

    #[test]
    fn validate_accepts_fixture_catalog() {
        let catalog = fixture_catalog();
        validate(&catalog).expect("fixture validates");
        assert_eq!(catalog.endpoints.len(), EXPECTED_ENDPOINTS);
    }

    #[test]
    fn validate_rejects_wrong_endpoint_count() {
        let mut catalog = fixture_catalog();
        catalog.endpoints.pop();
        let err = validate(&catalog).expect_err("short catalog");
        assert!(err.to_string().contains("expected 343"), "{err}");
    }

    #[test]
    fn validate_rejects_duplicate_id() {
        let mut catalog = fixture_catalog();
        catalog.endpoints[1].id = catalog.endpoints[0].id.clone();
        let err = validate(&catalog).expect_err("duplicate id");
        assert!(err.to_string().contains("duplicate id"), "{err}");
    }

    #[test]
    fn validate_rejects_path_outside_api() {
        let mut catalog = fixture_catalog();
        catalog.endpoints[0].path_template = "/outside".to_string();
        let err = validate(&catalog).expect_err("outside path");
        assert!(err.to_string().contains("path outside"), "{err}");
    }

    #[test]
    fn validate_rejects_repeated_placeholder() {
        let mut catalog = fixture_catalog();
        catalog.endpoints[0].path_template = "/api/v0.2/a/{id}/{id}".to_string();
        let err = validate(&catalog).expect_err("duplicate placeholder");
        assert!(err.to_string().contains("repeated placeholder"), "{err}");
    }

    #[test]
    fn validate_rejects_unknown_status() {
        let mut catalog = fixture_catalog();
        catalog.endpoints[0].status = "strange".to_string();
        let err = validate(&catalog).expect_err("unknown status");
        assert!(err.to_string().contains("unknown status"), "{err}");
    }

    #[test]
    fn validate_accepts_all_known_statuses() {
        let mut catalog = fixture_catalog();
        for (index, status) in ["missing", "no_api", "unresolved"].iter().enumerate() {
            catalog.endpoints[index].status = (*status).to_string();
        }
        validate(&catalog).expect("known statuses validate");
    }

    #[test]
    fn validate_rejects_method_histogram_drift() {
        let mut catalog = fixture_catalog();
        let row = catalog
            .endpoints
            .iter_mut()
            .find(|row| row.method == "PUT")
            .expect("PUT row");
        row.method = "GET".to_string();
        let err = validate(&catalog).expect_err("histogram drift");
        assert!(
            err.to_string().contains("method histogram drifted"),
            "{err}"
        );
    }

    #[test]
    fn assign_slugs_handles_collisions_and_unique_actions() {
        let rows = [
            slug_row("b", "res", "dup", "GET"),
            slug_row("a", "res", "dup", "GET"),
            slug_row("c", "res", "dup", "POST"),
            slug_row("d", "other", "solo", "GET"),
        ];
        let refs: Vec<&EndpointRow> = rows.iter().collect();
        let slugs = assign_slugs(&refs);
        assert_eq!(slugs.get("a").map(String::as_str), Some("dup-get-1"));
        assert_eq!(slugs.get("b").map(String::as_str), Some("dup-get-2"));
        assert_eq!(slugs.get("c").map(String::as_str), Some("dup-post"));
        assert_eq!(slugs.get("d").map(String::as_str), Some("solo"));
    }

    #[test]
    fn slug_helpers_accept_missing_map_entries() {
        let rows = [
            slug_row("x", "res", "dup", "GET"),
            slug_row("y", "res", "dup", "GET"),
        ];
        let refs: Vec<&EndpointRow> = rows.iter().collect();
        let mut slugs = BTreeMap::new();
        let groups = groups_by_slug(&refs, &slugs);
        assert_eq!(groups.len(), 1);
        disambiguate_by_method(&refs, &mut slugs);
        disambiguate_by_index(&refs, &mut slugs);
        assert_eq!(slugs.len(), 0);
    }

    #[test]
    fn path_params_deduplicates_placeholders() {
        let params = path_params("/api/v0.2/{id}/same/{id}/{name}");
        assert_eq!(params, vec!["id".to_string(), "name".to_string()]);
        assert_eq!(path_params("/api/v0.2/static"), Vec::<String>::new());
    }

    #[test]
    fn placeholders_ignores_empty_braces() {
        assert_eq!(
            placeholders("/api/v0.2/{} /{first}/{second}"),
            vec!["first".to_string(), "second".to_string()]
        );
    }

    #[test]
    fn auth_for_detects_webauthn_routes() {
        assert_eq!(auth_for("/api/v0.2/auth/webauthn/login/begin"), "webauthn");
        assert_eq!(
            auth_for("/api/v0.2/auth/webauthn/register/begin"),
            "webauthn"
        );
        assert_eq!(auth_for("/api/v0.2/smpw/list"), "session");
    }

    fn slug_row(id: &str, resource: &str, action: &str, method: &str) -> EndpointRow {
        let mut row = fixture_row(0, method, resource);
        row.id = id.to_string();
        row.action = action.to_string();
        row.symbols = vec![action.to_string()];
        row
    }
}
