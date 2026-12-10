//! Schema of the parity catalog and the invariants every rebuild must keep.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

pub const API_BASE: &str = "/api/v0.2";
pub const EXPECTED_ENDPOINTS: usize = 343;
pub const EXPECTED_METHODS: &[(&str, usize)] = &[
    ("DELETE", 57),
    ("GET", 116),
    ("PATCH", 2),
    ("POST", 86),
    ("PUT", 82),
];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RequestFields {
    #[serde(default)]
    pub params: Vec<String>,
    #[serde(default)]
    pub query: Vec<String>,
    #[serde(default)]
    pub body: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Evidence {
    pub file: String,
    /// Byte offset of the `api.<verb>(` call inside `file`.
    pub offset: usize,
    /// Source excerpt that produced the row.
    pub literal: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointRow {
    pub id: String,
    pub action: String,
    pub ui_route: Option<String>,
    #[serde(default)]
    pub ui_route_evidence: Option<String>,
    pub method: String,
    pub path_template: String,
    /// `session`, `webauthn` or `anonymous`.
    pub auth: String,
    pub request_fields: RequestFields,
    #[serde(default)]
    pub response_type: Option<String>,
    #[serde(default)]
    pub response_fields: Vec<String>,
    pub evidence: Evidence,
    pub module: String,
    pub symbols: Vec<String>,
    #[serde(default)]
    pub go_symbol: Option<String>,
    pub cli_command: String,
    /// `covered`, `missing`, `no_api` or `unresolved`.
    pub status: String,
    pub resource: String,
    pub scope: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub deferred_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stats {
    pub endpoints: usize,
    pub by_method: BTreeMap<String, usize>,
    pub by_resource: BTreeMap<String, usize>,
    pub by_status: BTreeMap<String, usize>,
    pub with_go_symbol: usize,
    pub with_ui_route: usize,
    /// Routes whose page module makes no direct API call (not proof of no endpoint).
    pub ui_without_direct_api: usize,
    /// Route literals declared by the client router.
    pub ui_routes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    pub site: String,
    pub api_base: String,
    pub generated_at: String,
    pub method: String,
    pub chunks: usize,
    pub sources: usize,
    pub api_sources: usize,
    pub index_sha256: Option<String>,
    pub bundle_sha256: String,
    pub source_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    pub meta: Meta,
    pub stats: Stats,
    pub endpoints: Vec<EndpointRow>,
    /// UI actions measured in the bundle that no API endpoint backs.
    #[serde(default)]
    pub ui_actions: Vec<EndpointRow>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContractEntry {
    #[serde(default)]
    pub params: Vec<String>,
    #[serde(default)]
    pub query: Vec<String>,
    #[serde(default)]
    pub body: Vec<String>,
    #[serde(default)]
    pub body_required: bool,
    #[serde(default)]
    pub response_type: Option<String>,
    #[serde(default)]
    pub response_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractsMeta {
    pub source: String,
    pub modules: usize,
    pub endpoints: usize,
    pub method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contracts {
    pub meta: ContractsMeta,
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
    let mut slugs: BTreeMap<String, String> = BTreeMap::new();
    for row in rows {
        let base = crate::ts::kebab(&row.action);
        slugs.insert(row.id.clone(), base);
    }
    let mut groups: BTreeMap<(String, String), Vec<&EndpointRow>> = BTreeMap::new();
    for row in rows {
        let slug = slugs.get(&row.id).cloned().unwrap_or_default();
        groups
            .entry((row.resource.clone(), slug))
            .or_default()
            .push(row);
    }
    for rows in groups.values() {
        if rows.len() == 1 {
            continue;
        }
        for row in rows {
            if let Some(slug) = slugs.get_mut(&row.id) {
                *slug = format!("{slug}-{}", row.method.to_ascii_lowercase());
            }
        }
    }
    let mut again: BTreeMap<(String, String), Vec<&EndpointRow>> = BTreeMap::new();
    for row in rows {
        let slug = slugs.get(&row.id).cloned().unwrap_or_default();
        again
            .entry((row.resource.clone(), slug))
            .or_default()
            .push(row);
    }
    for rows in again.values() {
        if rows.len() == 1 {
            continue;
        }
        let mut sorted = rows.clone();
        sorted.sort_by(|a, b| a.id.cmp(&b.id));
        for (index, row) in sorted.into_iter().enumerate() {
            if let Some(slug) = slugs.get_mut(&row.id) {
                *slug = format!("{slug}-{}", index + 1);
            }
        }
    }
    slugs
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
