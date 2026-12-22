use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{Error, Result, api, conform};

/// One endpoint discovered in the web client.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Endpoint {
    /// Stable endpoint id shared with the generated registry.
    pub id: String,
    /// HTTP method.
    pub method: String,
    /// Path template with `{name}` placeholders.
    #[serde(rename = "path_template")]
    pub path: String,
    /// API resource bucket.
    #[serde(default)]
    pub resource: String,
    /// Site module that declares the call.
    #[serde(default)]
    pub module: String,
    /// Action name in that module.
    #[serde(default)]
    pub action: String,
    /// Read or write scope.
    #[serde(default)]
    pub scope: String,
    /// TypeScript symbols associated with the endpoint.
    #[serde(default)]
    pub symbols: Vec<String>,
    /// Explicit command name, when the catalog supplies one.
    #[serde(default)]
    pub command: Option<String>,
    /// Reason coverage is intentionally deferred, if any.
    #[serde(default)]
    pub deferred_reason: Option<String>,
}

/// Parsed `endpoints.json` catalog plus its metadata blocks.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Catalog {
    /// Build metadata that is not part of coverage.
    #[serde(default)]
    pub meta: serde_json::Value,
    /// Aggregate counts recorded when the catalog was generated.
    #[serde(default)]
    pub stats: serde_json::Value,
    /// Every measured endpoint.
    pub endpoints: Vec<Endpoint>,
}

/// Hand-written commands that are not generic generated calls.
#[derive(Debug, Clone, Copy)]
pub struct Command {
    /// Command name shown to users.
    pub name: &'static str,
    /// `(method, path)` pairs the command executes.
    pub endpoints: &'static [(&'static str, &'static str)],
}

/// Registry of hand-written commands checked for coverage.
pub const COMMANDS: &[Command] = &[
    Command {
        name: "auth webauthn",
        endpoints: &[
            ("GET", "/api/v0.2/auth/webauthn/login/begin"),
            ("POST", "/api/v0.2/auth/webauthn/login/finish"),
        ],
    },
    Command {
        name: "auth status",
        endpoints: &[("GET", "/api/v0.2/auth/webauthn/passkeys")],
    },
    Command {
        name: "rejections list",
        endpoints: &[(
            "GET",
            "/api/v0.2/scheduling/notifications/{from}_{to}/{type}",
        )],
    },
    Command {
        name: "notifications list",
        endpoints: &[
            ("GET", "/api/v0.2/scheduling/notifications/{from}_{to}"),
            (
                "GET",
                "/api/v0.2/scheduling/notifications/{from}_{to}/{type}",
            ),
        ],
    },
];

/// An endpoint with no command mapping in the registry.
#[derive(Debug, Clone, Serialize)]
pub struct Missing {
    /// Endpoint id.
    pub id: String,
    /// HTTP method.
    pub method: String,
    /// Path template.
    #[serde(rename = "path_template")]
    pub path: String,
    /// Site module that declares the call.
    pub module: String,
    /// Action name in that module.
    pub action: String,
}

/// A mapped endpoint without a replayed site fixture.
#[derive(Debug, Clone, Serialize)]
pub struct Unverified {
    /// Endpoint id.
    pub id: String,
    /// Command that maps the endpoint.
    pub command: String,
    /// HTTP method.
    pub method: String,
    /// Path template.
    #[serde(rename = "path_template")]
    pub path: String,
    /// API resource bucket.
    pub resource: String,
}

/// Coverage and conformance totals for the whole catalog.
#[derive(Debug, Clone, Serialize)]
pub struct Outcome {
    /// Endpoints in the catalog.
    pub total: usize,
    /// Endpoint has a command: generated `api <resource> <slug>` or hand-written.
    pub mapped: usize,
    /// Endpoint has a recorded site fixture replayed by a test.
    pub verified: usize,
    /// Endpoint's command produces the exact request its TS module produces.
    pub conformant: usize,
    /// Endpoints with no command at all.
    pub missing: Vec<Missing>,
    /// Mapped endpoints without a replayed fixture.
    pub unverified: Vec<Unverified>,
    /// Offline contract mismatches; empty when `conformant == total`.
    pub conformance: Vec<conform::Failure>,
    /// Per-resource breakdown of the totals.
    pub by_resource: BTreeMap<String, ResourceCoverage>,
}

/// Coverage counters for one API resource.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ResourceCoverage {
    /// Endpoints in the resource.
    pub total: usize,
    /// Endpoints with a command.
    pub mapped: usize,
    /// Endpoints with a replayed fixture.
    pub verified: usize,
    /// Endpoints whose request matches the recovered contract.
    pub conformant: usize,
}

impl Outcome {
    /// Percentage of endpoints with a command.
    #[must_use]
    pub fn coverage_percent(&self) -> f64 {
        percent(self.mapped, self.total)
    }

    /// Percentage of endpoints with a replayed fixture.
    #[must_use]
    pub fn verified_percent(&self) -> f64 {
        percent(self.verified, self.total)
    }

    /// Every endpoint has a command. Progress, not delivery.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }

    /// Every endpoint has a replayed site fixture.
    #[must_use]
    pub const fn is_verified(&self) -> bool {
        self.verified == self.total && self.total > 0
    }

    /// Every command sends exactly the request its TS module sends. This is
    /// offline proof of method, path, query and body; it still replays nothing.
    #[must_use]
    pub const fn is_conformant(&self) -> bool {
        self.conformant == self.total && self.total > 0
    }
}

/// Computes `part / total` as a percentage, returning zero when total is zero.
#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    clippy::float_arithmetic,
    reason = "parity report percentage mirrors the Go output"
)]
fn percent(part: usize, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    (part as f64 / total as f64) * 100.0
}

/// Load the catalog embedded at build time.
pub fn embedded() -> Result<Catalog> {
    from_json(include_str!("../parity/endpoints.json"))
}

/// Parses a catalog and rejects an empty endpoint list.
pub fn from_json(raw: &str) -> Result<Catalog> {
    let catalog: Catalog = serde_json::from_str(raw)?;
    if catalog.endpoints.is_empty() {
        return Err(Error::Message("parity catalog has no endpoints".into()));
    }
    Ok(catalog)
}

/// Endpoint ids whose contract is replayed from a recorded site fixture.
#[must_use]
pub fn verified() -> BTreeSet<String> {
    verified_from(include_str!("../verified.json"))
}

/// Parses verified endpoint ids from a fixture-registry JSON document.
fn verified_from(raw: &str) -> BTreeSet<String> {
    let payload: serde_json::Value = serde_json::from_str(raw).unwrap_or_default();
    payload
        .get("endpoints")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|row| row.get("id").and_then(serde_json::Value::as_str))
        .map(ToString::to_string)
        .collect()
}

/// Compare the catalog against the generated registry, hand-written commands
/// and the verified-fixture registry.
#[must_use]
pub fn check(catalog: &Catalog, commands: &[Command]) -> Outcome {
    let generated: Vec<&'static str> = api::all().map(|spec| spec.id).collect();
    let mut outcome = check_with(catalog, commands, &generated, &verified());
    for row in outcome.by_resource.values_mut() {
        row.conformant = row.total;
    }
    apply_conformance(&mut outcome, conform::measure());
    outcome
}

/// Applies offline conformance results to an outcome's totals and failures.
fn apply_conformance(outcome: &mut Outcome, report: Result<conform::Report>) {
    match report {
        Ok(report) => {
            outcome.conformant = report.conformant;
            for failure in &report.failures {
                if let Some(spec) = api::by_id(&failure.id)
                    && let Some(row) = outcome.by_resource.get_mut(spec.resource)
                {
                    row.conformant = row.conformant.saturating_sub(1);
                }
            }
            outcome.conformance = report.failures;
        }
        Err(err) => outcome.conformance.push(conform::Failure {
            id: "-".into(),
            command: "-".into(),
            reason: err.to_string(),
        }),
    }
}

/// Measures coverage and verification counts against explicit registries.
#[must_use]
pub fn check_with(
    catalog: &Catalog,
    commands: &[Command],
    generated: &[&'static str],
    verified: &BTreeSet<String>,
) -> Outcome {
    let generated: BTreeSet<&str> = generated.iter().copied().collect();
    let covered = command_index(commands);

    let mut missing = Vec::new();
    let mut unverified = Vec::new();
    let mut by_resource: BTreeMap<String, ResourceCoverage> = BTreeMap::new();
    let mut mapped = 0;
    let mut verified_count = 0;
    for endpoint in &catalog.endpoints {
        let known = is_known(endpoint, &covered, &generated);
        let is_verified = verified.contains(&endpoint.id);
        let resource = by_resource.entry(endpoint.resource.clone()).or_default();
        resource.total += 1;
        if known {
            mapped += 1;
            resource.mapped += 1;
            if is_verified {
                resource.verified += 1;
            } else {
                unverified.push(unverified_entry(endpoint, &covered));
            }
        } else {
            missing.push(missing_entry(endpoint));
        }
        if is_verified {
            verified_count += 1;
        }
    }

    Outcome {
        total: catalog.endpoints.len(),
        mapped,
        verified: verified_count,
        conformant: 0,
        missing,
        unverified,
        conformance: Vec::new(),
        by_resource,
    }
}

/// Indexes hand-written command endpoints by method and path.
fn command_index(commands: &[Command]) -> BTreeMap<(&'static str, &'static str), &'static str> {
    let mut covered = BTreeMap::new();
    for command in commands {
        for &(method, path) in command.endpoints {
            covered.insert((method, path), command.name);
        }
    }
    covered
}

/// True when an endpoint is covered by an explicit, hand-written or generated command.
fn is_known(
    endpoint: &Endpoint,
    covered: &BTreeMap<(&str, &str), &str>,
    generated: &BTreeSet<&str>,
) -> bool {
    endpoint.command.as_deref().is_some()
        || covered.contains_key(&(endpoint.method.as_str(), endpoint.path.as_str()))
        || generated.contains(endpoint.id.as_str())
}

/// Builds the unverified-entry report for an endpoint.
fn unverified_entry(endpoint: &Endpoint, covered: &BTreeMap<(&str, &str), &str>) -> Unverified {
    Unverified {
        id: endpoint.id.clone(),
        command: endpoint_command(endpoint, covered),
        method: endpoint.method.clone(),
        path: endpoint.path.clone(),
        resource: endpoint.resource.clone(),
    }
}

/// Finds the command name covering an endpoint, if one exists.
fn endpoint_command(endpoint: &Endpoint, covered: &BTreeMap<(&str, &str), &str>) -> String {
    endpoint
        .command
        .clone()
        .or_else(|| api::by_id(&endpoint.id).map(super::api::EndpointSpec::command))
        .or_else(|| {
            covered
                .get(&(endpoint.method.as_str(), endpoint.path.as_str()))
                .map(|name| (*name).to_string())
        })
        .unwrap_or_default()
}

/// Builds the missing-entry report for an endpoint.
fn missing_entry(endpoint: &Endpoint) -> Missing {
    Missing {
        id: endpoint.id.clone(),
        method: endpoint.method.clone(),
        path: endpoint.path.clone(),
        module: endpoint.module.clone(),
        action: endpoint.action.clone(),
    }
}

/// Unique modules that still carry unmapped endpoints, strongest first.
#[must_use]
pub fn missing_by_module(outcome: &Outcome) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for row in &outcome.missing {
        *counts.entry(row.module.clone()).or_default() += 1;
    }
    let mut rows: Vec<_> = counts.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    rows
}

/// Resources with unverified endpoints, strongest first.
#[must_use]
pub fn unverified_by_resource(outcome: &Outcome) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for row in &outcome.unverified {
        *counts.entry(row.resource.clone()).or_default() += 1;
    }
    let mut rows: Vec<_> = counts.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    rows
}

/// Endpoints the site performs client-side only; these can never have an API
/// command and are reported separately from gaps.
#[must_use]
pub fn client_only() -> BTreeSet<&'static str> {
    BTreeSet::from([
        "xlsx/docx/pdf export (jspdf, xlsx, docx chunks)",
        "print layout (printer chunk)",
        "map rendering (maplibre-gl)",
        "locale and theme preferences (localStorage)",
        "passkey creation via the browser credential API",
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO: &str = r#"{
      "endpoints": [
        {"id":"hg-001","method":"GET","path_template":"/api/v0.2/a","resource":"a","module":"m.ts","action":"getA"},
        {"id":"hg-002","method":"POST","path_template":"/api/v0.2/b/{id}","resource":"b","module":"m.ts","action":"saveB"}
      ]
    }"#;

    const ONE: Command = Command {
        name: "a get",
        endpoints: &[("GET", "/api/v0.2/a")],
    };

    #[test]
    fn fails_when_an_endpoint_has_no_command() {
        let catalog = from_json(TWO).expect("catalog");
        let outcome = check_with(&catalog, &[ONE], &[], &BTreeSet::new());
        assert_eq!(outcome.total, 2);
        assert_eq!(outcome.mapped, 1);
        assert_eq!(outcome.verified, 0);
        assert!(!outcome.is_complete());
        assert!(!outcome.is_verified());
        assert_eq!(outcome.missing[0].path, "/api/v0.2/b/{id}");
        assert_eq!(outcome.by_resource["a"].mapped, 1);
        assert_eq!(outcome.by_resource["b"].total, 1);
    }

    #[test]
    fn mapped_is_not_verified() {
        let catalog = from_json(TWO).expect("catalog");
        let generated = ["hg-001", "hg-002"];
        let outcome = check_with(&catalog, &[ONE], &generated, &BTreeSet::new());
        assert!(outcome.is_complete());
        assert_eq!(outcome.mapped, 2);
        assert_eq!(outcome.verified, 0);
        assert!(!outcome.is_verified());
        assert_eq!(outcome.unverified.len(), 2);
        assert!(outcome.unverified[0].command.contains(' '));
    }

    #[test]
    fn passes_only_when_every_endpoint_is_verified() {
        let catalog = from_json(TWO).expect("catalog");
        let generated = ["hg-001", "hg-002"];
        let verified = BTreeSet::from(["hg-001".to_string(), "hg-002".to_string()]);
        let outcome = check_with(&catalog, &[ONE], &generated, &verified);
        assert!(outcome.is_verified());
        assert!((outcome.verified_percent() - 100.0).abs() < f64::EPSILON);
    }

    #[test]
    fn explicit_command_field_also_counts() {
        let raw =
            r#"{"endpoints":[{"id":"x","method":"PUT","path_template":"/p","command":"manual"}]}"#;
        let catalog = from_json(raw).expect("catalog");
        let outcome = check_with(&catalog, &[], &[], &BTreeSet::new());
        assert!(outcome.is_complete());
        assert_eq!(outcome.unverified[0].command, "manual");
    }

    #[test]
    fn embedded_catalog_is_the_measured_surface() {
        let catalog = embedded().expect("embedded catalog");
        assert_eq!(catalog.endpoints.len(), 343);
        assert_eq!(
            catalog
                .endpoints
                .iter()
                .filter(|e| e.method == "GET")
                .count(),
            116
        );
    }

    #[test]
    fn generated_registry_maps_every_endpoint() {
        let catalog = embedded().expect("embedded catalog");
        let outcome = check(&catalog, COMMANDS);
        assert_eq!(outcome.total, 343);
        assert_eq!(outcome.mapped, 343);
        assert!(outcome.missing.is_empty());
        assert_eq!(outcome.verified, verified().len());
        assert_eq!(outcome.conformant, 343);
        assert!(outcome.conformance.is_empty(), "{:?}", outcome.conformance);
        assert!(outcome.is_conformant());
    }

    fn endpoint(id: &str, resource: &str, module: &str, command: Option<&str>) -> Endpoint {
        Endpoint {
            id: id.into(),
            method: "GET".into(),
            path: format!("/api/v0.2/{id}"),
            resource: resource.into(),
            module: module.into(),
            action: "get".into(),
            scope: "read".into(),
            symbols: Vec::new(),
            command: command.map(ToString::to_string),
            deferred_reason: None,
        }
    }

    fn catalog(endpoints: Vec<Endpoint>) -> Catalog {
        Catalog {
            meta: serde_json::Value::Null,
            stats: serde_json::Value::Null,
            endpoints,
        }
    }

    #[test]
    fn outcome_percentages_handle_zero_and_nonzero_totals() {
        let mut empty = Outcome {
            total: 0,
            mapped: 0,
            verified: 0,
            conformant: 0,
            missing: Vec::new(),
            unverified: Vec::new(),
            conformance: Vec::new(),
            by_resource: BTreeMap::new(),
        };
        assert!((empty.coverage_percent() - 0.0).abs() < f64::EPSILON);
        assert!(!empty.is_verified());
        assert!(!empty.is_conformant());
        empty.total = 4;
        empty.mapped = 2;
        empty.verified = 1;
        assert!((empty.coverage_percent() - 50.0).abs() < f64::EPSILON);
        assert!((empty.verified_percent() - 25.0).abs() < f64::EPSILON);
    }

    #[test]
    fn from_json_and_verified_parse_inputs() {
        from_json("not json").expect_err("invalid json");
        let empty = from_json(r#"{"endpoints":[]}"#).unwrap_err();
        assert!(empty.to_string().contains("no endpoints"), "{empty}");
        let ids = verified_from(r#"{"endpoints":[{"id":"a"},{"other":1},{"id":5}]}"#);
        assert_eq!(ids, BTreeSet::from(["a".to_string()]));
        assert_eq!(verified_from("not json").len(), 0);
        assert_eq!(verified_from(r#"{"endpoints":{}}"#).len(), 0);
    }

    #[test]
    fn missing_and_unverified_breakdowns_sort_counts() {
        let missing_catalog = catalog(vec![
            endpoint("m1-a", "r1", "m1", None),
            endpoint("m1-b", "r1", "m1", None),
            endpoint("m2-a", "r2", "m2", None),
            endpoint("m2-b", "r2", "m2", None),
            endpoint("m3-a", "r3", "m3", None),
        ]);
        let missing = check_with(&missing_catalog, &[], &[], &BTreeSet::new());
        assert_eq!(
            missing_by_module(&missing),
            vec![
                ("m1".to_string(), 2),
                ("m2".to_string(), 2),
                ("m3".to_string(), 1),
            ]
        );

        let unverified_catalog = catalog(vec![
            endpoint("u1-a", "r1", "m1", Some("manual")),
            endpoint("u1-b", "r1", "m1", Some("manual")),
            endpoint("u2-a", "r2", "m2", Some("manual")),
            endpoint("u2-b", "r2", "m2", Some("manual")),
            endpoint("u3-a", "r3", "m3", Some("manual")),
        ]);
        let unverified = check_with(&unverified_catalog, &[], &[], &BTreeSet::new());
        assert_eq!(
            unverified_by_resource(&unverified),
            vec![
                ("r1".to_string(), 2),
                ("r2".to_string(), 2),
                ("r3".to_string(), 1),
            ]
        );
    }

    #[test]
    fn hand_written_and_generated_names_cover_fallback() {
        let hand = catalog(vec![endpoint("custom-handwritten-xyz", "r", "m", None)]);
        let command = Command {
            name: "manual",
            endpoints: &[("GET", "/api/v0.2/custom-handwritten-xyz")],
        };
        let outcome = check_with(&hand, &[command], &[], &BTreeSet::new());
        assert_eq!(outcome.unverified[0].command, "manual");

        let ghost = catalog(vec![endpoint("ghost-generated-id-none", "r", "m", None)]);
        let outcome = check_with(&ghost, &[], &["ghost-generated-id-none"], &BTreeSet::new());
        assert_eq!(outcome.unverified[0].command, "");
    }

    #[test]
    fn apply_conformance_updates_counts_and_records_errors() {
        let spec = api::all().next().expect("generated spec");
        let mut outcome = check_with(&catalog(Vec::new()), &[], &[], &BTreeSet::new());
        outcome.by_resource.insert(
            spec.resource.to_string(),
            ResourceCoverage {
                total: 2,
                mapped: 2,
                verified: 0,
                conformant: 2,
            },
        );
        let report = conform::Report {
            total: 2,
            conformant: 1,
            failures: vec![
                conform::Failure {
                    id: spec.id.to_string(),
                    command: spec.command(),
                    reason: "drift".into(),
                },
                conform::Failure {
                    id: "missing-api-id".into(),
                    command: "?".into(),
                    reason: "none".into(),
                },
            ],
        };
        apply_conformance(&mut outcome, Ok(report));
        assert_eq!(outcome.conformant, 1);
        assert_eq!(outcome.by_resource[spec.resource].conformant, 1);
        assert_eq!(outcome.conformance.len(), 2);

        let mut bare = check_with(&catalog(Vec::new()), &[], &[], &BTreeSet::new());
        apply_conformance(
            &mut bare,
            Ok(conform::Report {
                total: 1,
                conformant: 0,
                failures: vec![conform::Failure {
                    id: spec.id.to_string(),
                    command: spec.command(),
                    reason: "other".into(),
                }],
            }),
        );
        assert!(bare.by_resource.is_empty());

        apply_conformance(&mut bare, Err(crate::Error::Message("boom".into())));
        assert!(bare.conformance.iter().any(|failure| failure.id == "-"));
        assert!(
            bare.conformance
                .iter()
                .any(|failure| failure.reason.contains("boom"))
        );
    }

    #[test]
    fn client_only_lists_browser_features() {
        let only = client_only();
        assert_eq!(only.len(), 5);
        assert!(only.contains("map rendering (maplibre-gl)"));
    }
}
