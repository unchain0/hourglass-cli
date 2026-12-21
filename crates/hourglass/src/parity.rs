use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{Error, Result, api, conform};

/// One endpoint discovered in the web client.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Endpoint {
    pub id: String,
    pub method: String,
    #[serde(rename = "path_template")]
    pub path: String,
    #[serde(default)]
    pub resource: String,
    #[serde(default)]
    pub module: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub symbols: Vec<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub deferred_reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Catalog {
    #[serde(default)]
    pub meta: serde_json::Value,
    #[serde(default)]
    pub stats: serde_json::Value,
    pub endpoints: Vec<Endpoint>,
}

/// Hand-written commands that are not generic generated calls.
#[derive(Debug, Clone, Copy)]
pub struct Command {
    pub name: &'static str,
    /// `(method, path)` pairs the command executes.
    pub endpoints: &'static [(&'static str, &'static str)],
}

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

#[derive(Debug, Clone, Serialize)]
pub struct Missing {
    pub id: String,
    pub method: String,
    #[serde(rename = "path_template")]
    pub path: String,
    pub module: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Unverified {
    pub id: String,
    pub command: String,
    pub method: String,
    #[serde(rename = "path_template")]
    pub path: String,
    pub resource: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Outcome {
    pub total: usize,
    /// Endpoint has a command: generated `api <resource> <slug>` or hand-written.
    pub mapped: usize,
    /// Endpoint has a recorded site fixture replayed by a test.
    pub verified: usize,
    /// Endpoint's command produces the exact request its TS module produces.
    pub conformant: usize,
    pub missing: Vec<Missing>,
    pub unverified: Vec<Unverified>,
    /// Offline contract mismatches; empty when `conformant == total`.
    pub conformance: Vec<conform::Failure>,
    pub by_resource: BTreeMap<String, ResourceCoverage>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ResourceCoverage {
    pub total: usize,
    pub mapped: usize,
    pub verified: usize,
    pub conformant: usize,
}

impl Outcome {
    #[must_use]
    pub fn coverage_percent(&self) -> f64 {
        percent(self.mapped, self.total)
    }

    #[must_use]
    pub fn verified_percent(&self) -> f64 {
        percent(self.verified, self.total)
    }

    /// Every endpoint has a command. Progress, not delivery.
    #[must_use]
    pub fn is_complete(&self) -> bool {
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
    from_json(include_str!("../../../parity/endpoints.json"))
}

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
    let raw = include_str!("../verified.json");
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
    match conform::measure() {
        Ok(report) => {
            outcome.conformant = report.conformant;
            for failure in &report.failures {
                if let Some(spec) = api::by_id(&failure.id) {
                    if let Some(row) = outcome.by_resource.get_mut(spec.resource) {
                        row.conformant = row.conformant.saturating_sub(1);
                    }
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
    outcome
}

#[must_use]
pub fn check_with(
    catalog: &Catalog,
    commands: &[Command],
    generated: &[&'static str],
    verified: &BTreeSet<String>,
) -> Outcome {
    let generated: BTreeSet<&str> = generated.iter().copied().collect();
    let mut covered: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    for command in commands {
        for (method, path) in command.endpoints {
            covered.insert((method, path), command.name);
        }
    }

    let mut missing = Vec::new();
    let mut unverified = Vec::new();
    let mut by_resource: BTreeMap<String, ResourceCoverage> = BTreeMap::new();
    let mut mapped = 0;
    let mut verified_count = 0;
    for endpoint in &catalog.endpoints {
        let known = endpoint.command.as_deref().is_some()
            || covered.contains_key(&(endpoint.method.as_str(), endpoint.path.as_str()))
            || generated.contains(endpoint.id.as_str());
        let is_verified = verified.contains(&endpoint.id);

        let resource = by_resource.entry(endpoint.resource.clone()).or_default();
        resource.total += 1;
        if known {
            mapped += 1;
            resource.mapped += 1;
            if is_verified {
                resource.verified += 1;
            } else {
                unverified.push(Unverified {
                    id: endpoint.id.clone(),
                    command: endpoint
                        .command
                        .clone()
                        .or_else(|| api::by_id(&endpoint.id).map(super::api::EndpointSpec::command))
                        .or_else(|| {
                            covered
                                .get(&(endpoint.method.as_str(), endpoint.path.as_str()))
                                .map(|name| (*name).to_string())
                        })
                        .unwrap_or_default(),
                    method: endpoint.method.clone(),
                    path: endpoint.path.clone(),
                    resource: endpoint.resource.clone(),
                });
            }
        } else {
            missing.push(Missing {
                id: endpoint.id.clone(),
                method: endpoint.method.clone(),
                path: endpoint.path.clone(),
                module: endpoint.module.clone(),
                action: endpoint.action.clone(),
            });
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
}
