//! Emit the typed endpoint registry from the catalog and its contracts.

use std::collections::BTreeMap;

use crate::catalog::{Catalog, Contracts, EndpointRow, assign_slugs, path_params, validate};
use anyhow::Result;

/// Rust keywords and reserved words that need an `r_` prefix in module names.
const RESERVED: &[&str] = &[
    "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for",
    "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return",
    "self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use", "where",
    "while", "async", "await", "dyn", "abstract", "become", "box", "do", "final", "macro",
    "override", "priv", "typeof", "unsized", "virtual", "yield", "try",
];

/// Map an HTTP verb to its generated `Method` variant name.
fn method_variant(method: &str) -> &'static str {
    match method {
        "POST" => "Post",
        "PUT" => "Put",
        "DELETE" => "Delete",
        "PATCH" => "Patch",
        _ => "Get",
    }
}

/// Render a string as a Rust string literal.
fn rust_str(value: &str) -> String {
    serde_json::to_string(value).expect("string literal serializes")
}

/// Render a slice of strings as a Rust `&[&str]` literal.
fn rust_list(values: &[String]) -> String {
    let parts: Vec<String> = values.iter().map(|value| rust_str(value)).collect();
    format!("&[{}]", parts.join(", "))
}

/// Precomputed generated row data for one catalog endpoint.
struct RenderRow<'endpoint> {
    /// Catalog row being rendered.
    row: &'endpoint EndpointRow,
    /// Unique command slug inside the resource.
    slug: String,
    /// Path placeholder names taken from the template.
    params: Vec<String>,
    /// Query keys recovered from the contract.
    query: Vec<String>,
    /// JSON body keys recovered from the contract.
    body: Vec<String>,
    /// Whether the method sends a JSON body.
    body_required: bool,
}

/// Build the generated row data, joining catalog rows with their contracts.
fn render_rows<'endpoint>(
    catalog: &'endpoint Catalog,
    contracts: &Contracts,
    slugs: &BTreeMap<String, String>,
) -> Vec<RenderRow<'endpoint>> {
    catalog
        .endpoints
        .iter()
        .map(|row| {
            let contract = contracts.endpoints.get(&row.id);
            let body = contract.map_or_default(|c| c.body.clone());
            RenderRow {
                slug: slugs.get(&row.id).cloned().unwrap_or_default(),
                params: path_params(&row.path_template),
                query: contract.map_or_default(|c| c.query.clone()),
                body_required: contract.is_some_and(|c| c.body_required) || !body.is_empty(),
                body,
                row,
            }
        })
        .collect()
}

/// Group rendered rows by resource and sort each group deterministically.
fn group_by_resource<'rows, 'endpoint>(
    rows: &'rows [RenderRow<'endpoint>],
) -> BTreeMap<&'rows str, Vec<&'rows RenderRow<'endpoint>>> {
    let mut by_resource: BTreeMap<&'rows str, Vec<&'rows RenderRow<'endpoint>>> = BTreeMap::new();
    for row in rows {
        by_resource
            .entry(row.row.resource.as_str())
            .or_default()
            .push(row);
    }
    for list in by_resource.values_mut() {
        list.sort_by(|a, b| {
            (&a.row.path_template, &a.row.method, &a.row.id).cmp(&(
                &b.row.path_template,
                &b.row.method,
                &b.row.id,
            ))
        });
    }
    by_resource
}

/// All generated files, keyed by file name under `src/api/`.
pub fn render(
    catalog: &Catalog,
    contracts: &Contracts,
    digest: &str,
) -> Result<BTreeMap<String, String>> {
    validate(catalog)?;
    let refs: Vec<&EndpointRow> = catalog.endpoints.iter().collect();
    let slugs = assign_slugs(&refs);
    let rows = render_rows(catalog, contracts, &slugs);
    let by_resource = group_by_resource(&rows);

    let mut files = BTreeMap::new();
    let mut modules = Vec::new();
    let mut resources = Vec::new();
    for (resource, list) in &by_resource {
        let module = module_name(resource);
        modules.push(format!(
            "/// Generated endpoints for the `{resource}` resource.\npub mod {module};"
        ));
        resources.push(format!(
            "    Resource {{ name: {}, endpoints: {module}::ENDPOINTS }},",
            rust_str(resource)
        ));
        files.insert(format!("{module}.rs"), render_module(resource, list));
    }
    files.insert(
        "mod.rs".to_string(),
        mod_header(
            digest,
            &modules.join("\n"),
            &format!("{}\n", resources.join("\n")),
        ),
    );
    Ok(files)
}

/// Render one `EndpointSpec` entry as generated Rust source lines.
fn render_endpoint(row: &RenderRow) -> Vec<String> {
    vec![
        "    EndpointSpec {".to_string(),
        format!("        id: {},", rust_str(&row.row.id)),
        format!("        resource: {},", rust_str(&row.row.resource)),
        format!("        action: {},", rust_str(&row.row.action)),
        format!("        slug: {},", rust_str(&row.slug)),
        format!(
            "        method: Method::{},",
            method_variant(&row.row.method)
        ),
        format!("        path: {},", rust_str(&row.row.path_template)),
        format!("        params: {},", rust_list(&row.params)),
        format!("        query: {},", rust_list(&row.query)),
        format!("        body: {},", rust_list(&row.body)),
        format!("        body_required: {},", row.body_required),
        format!(
            "        scope: Scope::{},",
            if row.row.scope == "read" {
                "Read"
            } else {
                "Write"
            }
        ),
        "    },".to_string(),
    ]
}

/// Render one resource module containing its sorted `ENDPOINTS` slice.
fn render_module(resource: &str, rows: &[&RenderRow]) -> String {
    let mut lines = vec![
        "// @generated by `cargo xtask parity gen`; do not edit.".to_string(),
        format!("// resource: {resource}"),
        String::new(),
        format!("//! Generated endpoints for the `{resource}` resource."),
        String::new(),
        "use super::{EndpointSpec, Method, Scope};".to_string(),
        String::new(),
        "#[rustfmt::skip]".to_string(),
        format!("/// Measured endpoints for the `{resource}` resource."),
        "pub const ENDPOINTS: &[EndpointSpec] = &[".to_string(),
    ];
    for row in rows {
        lines.extend(render_endpoint(row));
    }
    lines.push("];".to_string());
    lines.push(String::new());
    lines.join("\n")
}

/// Turn a resource name into a valid Rust module identifier.
fn module_name(resource: &str) -> String {
    let mut name: String = resource
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect();
    if name.is_empty()
        || name.starts_with(|ch: char| ch.is_ascii_digit())
        || RESERVED.contains(&name.as_str())
    {
        name = format!("r_{name}");
    }
    name
}

/// Render `mod.rs` from the provenance digest, module list and resource list.
fn mod_header(digest: &str, modules: &str, resources: &str) -> String {
    let head = format!(
        "// @generated by `cargo xtask parity gen`; do not edit.\n// inputs: crates/hourglass/parity/endpoints.json + crates/hourglass/parity/contracts.json\n// catalog sha256: {digest}\n\nuse std::fmt;\n\n{modules}\n\n"
    );
    format!("{head}{MOD_API_HEADER}{resources}{MOD_API_FOOTER}")
}

/// Generated type declarations and the start of the resource table.
const MOD_API_HEADER: &str = r#"/// HTTP verb the site uses for an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// HTTP `GET` request.
    Get,
    /// HTTP `POST` request.
    Post,
    /// HTTP `PUT` request.
    Put,
    /// HTTP `DELETE` request.
    Delete,
    /// HTTP `PATCH` request.
    Patch,
}

impl Method {
    /// Returns the uppercase HTTP verb name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Patch => "PATCH",
        }
    }

    /// Returns whether the verb mutates server state.
    #[must_use]
    pub const fn is_write(self) -> bool {
        !matches!(self, Self::Get)
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Read endpoints run directly; writes require an explicit confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Read-only request.
    Read,
    /// State-changing request requiring explicit confirmation.
    Write,
}

/// One measured site endpoint plus the contract recovered from its TS module.
#[derive(Debug, Clone, Copy)]
pub struct EndpointSpec {
    /// Stable endpoint identifier from the catalog.
    pub id: &'static str,
    /// Resource module name.
    pub resource: &'static str,
    /// Action name recorded in the catalog.
    pub action: &'static str,
    /// Kebab-case action name, unique inside its resource.
    pub slug: &'static str,
    /// HTTP method used by the endpoint.
    pub method: Method,
    /// Path template with `{name}` placeholders.
    pub path: &'static str,
    /// Path placeholder names in template order.
    pub params: &'static [&'static str],
    /// Query parameter keys accepted by the endpoint.
    pub query: &'static [&'static str],
    /// JSON body keys recovered from the contract.
    pub body: &'static [&'static str],
    /// The TS module sends a JSON body, even when its fields are not literal.
    pub body_required: bool,
    /// Whether the endpoint mutates server state.
    pub scope: Scope,
}

impl EndpointSpec {
    /// Returns whether this endpoint performs a write.
    #[must_use]
    pub const fn is_write(&self) -> bool {
        self.method.is_write()
    }

    /// `resource slug`, the command name shown by `parity` and `--help`.
    #[must_use]
    pub fn command(&self) -> String {
        format!("{} {}", self.resource, self.slug)
    }
}

/// Resource label and its generated endpoint slice.
pub struct Resource {
    /// Resource name shared by endpoint modules and commands.
    pub name: &'static str,
    /// Endpoints belonging to this resource.
    pub endpoints: &'static [EndpointSpec],
}

/// Generated resource table in deterministic resource order.
#[rustfmt::skip]
pub const RESOURCES: &[Resource] = &[
"#;

/// Generated lookup helpers appended after the resource table.
const MOD_API_FOOTER: &str = "];\n\n/// Every generated endpoint, in resource order.\npub fn all() -> impl Iterator<Item = &'static EndpointSpec> {\n    RESOURCES\n        .iter()\n        .flat_map(|resource| resource.endpoints.iter())\n}\n\n/// Finds an endpoint by resource and slug.\n#[must_use]\npub fn find(resource: &str, slug: &str) -> Option<&'static EndpointSpec> {\n    all().find(|spec| spec.resource == resource && spec.slug == slug)\n}\n\n/// Finds an endpoint by catalog identifier.\n#[must_use]\npub fn by_id(id: &str) -> Option<&'static EndpointSpec> {\n    all().find(|spec| spec.id == id)\n}\n";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{ContractEntry, ContractsMeta};
    use crate::test_support::{fixture_catalog, fixture_contracts, fixture_row};

    #[test]
    fn method_variant_and_literals_cover_edge_cases() {
        assert_eq!(method_variant("POST"), "Post");
        assert_eq!(method_variant("PUT"), "Put");
        assert_eq!(method_variant("DELETE"), "Delete");
        assert_eq!(method_variant("PATCH"), "Patch");
        assert_eq!(method_variant("GET"), "Get");
        assert_eq!(method_variant("OTHER"), "Get");
        assert_eq!(rust_str("a\"b\n"), "\"a\\\"b\\n\"");
        assert_eq!(rust_list(&[]), "&[]");
        assert_eq!(rust_list(&["x".to_string()]), "&[\"x\"]");
    }

    #[test]
    fn module_name_sanitizes_identifiers() {
        assert_eq!(module_name("good"), "good");
        assert_eq!(module_name(""), "r_");
        assert_eq!(module_name("1bad"), "r_1bad");
        assert_eq!(module_name("type"), "r_type");
        assert_eq!(module_name("a-b"), "a_b");
    }

    #[test]
    fn render_rows_joins_contracts_and_sorts_resources() {
        let mut rows = Vec::new();
        for index in 0..4 {
            let mut row = fixture_row(index, "GET", "res");
            row.id = format!("e{index}");
            row.path_template = format!("/api/v0.2/res/p{}", 4 - index);
            row.cli_command = String::new();
            rows.push(row);
        }
        rows[1].method = "POST".to_string();
        let catalog = Catalog {
            endpoints: rows,
            ..fixture_catalog()
        };
        let mut contracts = Contracts {
            meta: ContractsMeta {
                source: String::new(),
                modules: 0,
                endpoints: 0,
                method: String::new(),
            },
            endpoints: BTreeMap::new(),
        };
        contracts
            .endpoints
            .insert("e1".to_string(), ContractEntry::default());
        contracts.endpoints.insert(
            "e2".to_string(),
            ContractEntry {
                query: vec!["q".to_string()],
                body: vec!["body".to_string()],
                ..ContractEntry::default()
            },
        );
        contracts.endpoints.insert(
            "e3".to_string(),
            ContractEntry {
                body_required: true,
                ..ContractEntry::default()
            },
        );
        let slugs = BTreeMap::from([("e0".to_string(), "custom".to_string())]);
        let rendered = render_rows(&catalog, &contracts, &slugs);
        assert_eq!(rendered.len(), 4);
        assert_eq!(rendered[0].slug, "custom");
        assert_eq!(rendered[1].slug, "");
        assert!(!rendered[1].body_required);
        assert!(rendered[2].body_required);
        assert_eq!(rendered[2].query, vec!["q".to_string()]);
        assert!(rendered[3].body_required);
        let groups = group_by_resource(&rendered);
        let res = groups.get("res").expect("resource group");
        assert_eq!(res.len(), 4);
        assert_eq!(res[0].row.id, "e3");
    }

    #[test]
    fn render_rejects_invalid_catalog() {
        let mut catalog = fixture_catalog();
        catalog.endpoints.pop();
        let contracts = fixture_contracts(&catalog);
        render(&catalog, &contracts, "digest").expect_err("invalid catalog");
    }

    #[test]
    fn render_emits_modules_and_mod_header() {
        let mut catalog = fixture_catalog();
        catalog.endpoints[0].id = "special-id".to_string();
        catalog.endpoints[1].id = "with-body".to_string();
        let mut contracts = fixture_contracts(&catalog);
        contracts.endpoints.remove("special-id");
        contracts.endpoints.insert(
            "with-body".to_string(),
            ContractEntry {
                query: vec!["q".to_string()],
                body: vec!["body".to_string()],
                body_required: false,
                ..ContractEntry::default()
            },
        );
        contracts.endpoints.insert(
            "top".to_string(),
            ContractEntry {
                body_required: true,
                ..ContractEntry::default()
            },
        );
        let files = render(&catalog, &contracts, "abc123").expect("render");
        let mod_rs = files.get("mod.rs").expect("mod.rs");
        assert!(mod_rs.contains("abc123"));
        assert!(mod_rs.contains("pub mod assistant;"));
        let auth = files.get("auth.rs").expect("auth module");
        assert!(auth.contains("with-body"));
        assert!(auth.contains("body_required: true"));
        assert!(auth.contains("scope: Scope::Write"));
    }

    #[test]
    fn mod_header_renders_expected_layout() {
        let header = mod_header(
            "deadbeef",
            "pub mod x;",
            "    Resource { name: \"x\", endpoints: x::ENDPOINTS },\n",
        );
        assert!(header.starts_with("// @generated by `cargo xtask parity gen`"));
        assert!(header.contains("catalog sha256: deadbeef"));
        assert!(header.contains("pub mod x;"));
        assert!(header.contains("pub const RESOURCES: &[Resource] = &[\n"));
        assert!(header.contains("Resource { name: \"x\", endpoints: x::ENDPOINTS },"));
    }
}
