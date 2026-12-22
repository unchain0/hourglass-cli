//! Offline conformance: the measured surface plus the recovered TS contract
//! define the exact request every command must produce.
//!
//! The expectation is built from `endpoints.json` (method, path template) and
//! `contracts.json` (query keys, JSON body fields) alone. It never reads the
//! generated registry, so a one-character drift in `src/api/*.rs` shows up as a
//! mismatch instead of being compared against itself.
//!
//! Nothing here opens a socket: [`crate::conform::measure()`] runs the same comparison against
//! the in-process request plan, and `tests/conformance.rs` runs it against a
//! local mock server that captures the bytes that actually go on the wire.

use std::collections::{BTreeMap, BTreeSet};

use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    Error, Result,
    api::EndpointSpec,
    client::{Call, Plan},
};

/// Measured endpoint catalog embedded at build time.
const ENDPOINTS: &str = include_str!("../parity/endpoints.json");
/// Recovered TypeScript query and body contract embedded at build time.
const CONTRACTS: &str = include_str!("../parity/contracts.json");

/// Stand-in origin for an in-process plan; never resolved or connected to.
pub const BASE: &str = "http://conform.invalid";

/// One measured endpoint plus the query and body its TS module declares.
#[derive(Debug, Clone, Serialize)]
pub struct Case {
    /// Endpoint id.
    pub id: String,
    /// HTTP method.
    pub method: String,
    /// Path template.
    pub path: String,
    /// Query parameter names the module reads.
    pub query: Vec<String>,
    /// JSON body field names the module sends.
    pub body: Vec<String>,
    /// The module sends a JSON body even when its fields are not literal.
    pub body_required: bool,
}

/// The request the site's client would send for one endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    /// HTTP method.
    pub method: String,
    /// Filled path with sample values.
    pub path: String,
    /// Sorted, decoded `(key, value)` pairs.
    pub query: Vec<(String, String)>,
    /// JSON body, absent when the module sends none.
    pub body: Option<Value>,
}

/// The request the CLI actually produced, from a plan or from the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// HTTP method.
    pub method: String,
    /// Decoded path.
    pub path: String,
    /// Sorted, decoded `(key, value)` pairs.
    pub query: Vec<(String, String)>,
    /// Parsed JSON body, absent when the request had none.
    pub body: Option<Value>,
}

/// One endpoint whose request does not match the contract.
#[derive(Debug, Clone, Serialize)]
pub struct Failure {
    /// Endpoint id.
    pub id: String,
    /// Command that maps the endpoint.
    pub command: String,
    /// First difference found between expected and observed.
    pub reason: String,
}

/// Conformance across the whole catalog.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Endpoints checked.
    pub total: usize,
    /// Endpoints whose request matched.
    pub conformant: usize,
    /// One entry per mismatching endpoint.
    pub failures: Vec<Failure>,
}

impl Report {
    /// True when every checked endpoint matched and the catalog is non-empty.
    #[must_use]
    pub const fn is_conformant(&self) -> bool {
        self.total > 0 && self.conformant == self.total
    }
}

/// Subset of `endpoints.json` needed for conformance measurement.
#[derive(Debug, Deserialize)]
struct RawCatalog {
    /// Endpoint rows in catalog order.
    endpoints: Vec<RawEndpoint>,
}

/// Endpoint identity and route extracted from the catalog.
#[derive(Debug, Deserialize)]
struct RawEndpoint {
    /// Endpoint id.
    id: String,
    /// HTTP method.
    method: String,
    /// Path template.
    #[serde(rename = "path_template")]
    path: String,
}

/// Subset of `contracts.json` needed for conformance measurement.
#[derive(Debug, Deserialize)]
struct RawContracts {
    /// Contracts keyed by endpoint id.
    endpoints: BTreeMap<String, RawContract>,
}

/// Query and body contract recovered from one TypeScript module.
#[derive(Debug, Clone, Default, Deserialize)]
struct RawContract {
    /// Query parameter names the module reads.
    #[serde(default)]
    query: Vec<String>,
    /// JSON body field names the module sends.
    #[serde(default)]
    body: Vec<String>,
    /// True when the module sends a body even without literal fields.
    #[serde(default)]
    body_required: bool,
}

/// Deterministic sample value for a path param, query key or body field.
///
/// Values are URL-safe and carry the name they answer for, so a swapped
/// parameter shows up as a different value instead of matching itself.
#[must_use]
pub fn sample(index: usize, prefix: char, name: &str) -> String {
    format!("{prefix}{index:03}-{name}")
}

/// The measured surface joined with the recovered contract, in catalog order.
pub fn cases() -> Result<Vec<Case>> {
    cases_from(ENDPOINTS, CONTRACTS)
}

/// Parses endpoint and contract JSON into conformance cases.
fn cases_from(endpoints: &str, contracts: &str) -> Result<Vec<Case>> {
    let catalog: RawCatalog = serde_json::from_str(endpoints)?;
    let contracts: RawContracts = serde_json::from_str(contracts)?;
    if catalog.endpoints.is_empty() {
        return Err(Error::Message(
            "conformance catalog has no endpoints".into(),
        ));
    }
    Ok(catalog
        .endpoints
        .into_iter()
        .map(|row| {
            let contract = contracts
                .endpoints
                .get(&row.id)
                .cloned()
                .unwrap_or_default();
            Case {
                id: row.id,
                method: row.method,
                path: row.path,
                query: contract.query,
                body: contract.body,
                body_required: contract.body_required,
            }
        })
        .collect())
}

/// Build the values one command must pass for its endpoint.
#[must_use]
pub fn call(spec: &EndpointSpec, index: usize) -> Call {
    // Params are exactly the path placeholders; any other TS signature
    // argument feeds the body and never becomes a discarded `--param`.
    let params = placeholders(spec.path)
        .into_iter()
        .map(|name| (name.to_string(), sample(index, 'v', name)))
        .collect();
    let query = spec
        .query
        .iter()
        .map(|key| ((*key).to_string(), sample(index, 'q', key)))
        .collect();
    let body = body_object(spec.body.iter().copied(), index, spec.body_required);
    Call {
        params,
        query,
        body,
    }
}

/// The request the TS client produces for `case`.
pub fn expected(case: &Case, index: usize) -> Result<Expected> {
    let path = fill(case.path.as_str(), index)?;
    Ok(Expected {
        method: case.method.clone(),
        path,
        query: sorted(
            case.query
                .iter()
                .map(|key| (key.clone(), sample(index, 'q', key)))
                .collect(),
        ),
        body: body_object(
            case.body.iter().map(String::as_str),
            index,
            case.body_required,
        ),
    })
}

/// Builds the sample JSON object for a list of body field names.
fn body_object<'key>(
    keys: impl IntoIterator<Item = &'key str>,
    index: usize,
    required: bool,
) -> Option<Value> {
    let mut map = Map::new();
    for key in keys {
        map.insert(key.to_string(), Value::String(sample(index, 'b', key)));
    }
    if map.is_empty() && !required {
        None
    } else {
        Some(Value::Object(map))
    }
}

/// Fills `{name}` placeholders with per-name sample values.
fn fill(template: &str, index: usize) -> Result<String> {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some((head, tail)) = rest.split_once('{') {
        let Some((name, after)) = tail.split_once('}') else {
            return Err(Error::Message(format!(
                "unbalanced placeholder in `{template}`"
            )));
        };
        if name.is_empty() {
            return Err(Error::Message(format!("empty placeholder in `{template}`")));
        }
        out.push_str(head);
        out.push_str(&sample(index, 'v', name));
        rest = after;
    }
    out.push_str(rest);
    Ok(out)
}

/// Collects placeholder names from a path template.
fn placeholders(template: &str) -> BTreeSet<&str> {
    template
        .split('{')
        .skip(1)
        .filter_map(|rest| rest.split_once('}').map(|(name, _)| name))
        .collect()
}

/// The request a validated plan would send.
#[must_use]
pub fn from_plan(plan: &Plan) -> Observed {
    let (path, query) = split_url(&plan.url);
    Observed {
        method: plan.method.to_string(),
        path,
        query,
        body: plan.body.clone(),
    }
}

/// The request captured by the mock server, byte for byte.
pub fn from_wire(method: &str, url: &str, body: &[u8]) -> Result<Observed> {
    let (path, query) = split_url(url);
    let body = if body.is_empty() {
        None
    } else {
        Some(serde_json::from_slice(body).map_err(|err| {
            Error::Message(format!(
                "captured body is not JSON: {err}: {}",
                String::from_utf8_lossy(body)
            ))
        })?)
    };
    Ok(Observed {
        method: method.to_string(),
        path,
        query,
        body,
    })
}

/// Splits a URL into its path and decoded, sorted query pairs.
fn split_url(url: &str) -> (String, Vec<(String, String)>) {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = after_scheme.find('/').map_or("/", |at| &after_scheme[at..]);
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    (path.to_string(), sorted(pairs(query)))
}

/// Decodes raw `key=value` query segments.
fn pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (
                percent_decode_str(key).decode_utf8_lossy().into_owned(),
                percent_decode_str(value).decode_utf8_lossy().into_owned(),
            )
        })
        .collect()
}

/// Sorts query pairs so comparison is order-independent.
fn sorted(mut pairs: Vec<(String, String)>) -> Vec<(String, String)> {
    pairs.sort();
    pairs
}

/// `None` when the observed request matches; otherwise the first difference.
#[must_use]
pub fn compare(expected: &Expected, observed: &Observed) -> Option<String> {
    if expected.method != observed.method {
        return Some(format!(
            "method: expected {}, observed {}",
            expected.method, observed.method
        ));
    }
    if expected.path != observed.path {
        return Some(format!(
            "path: expected {}, observed {}",
            expected.path, observed.path
        ));
    }
    let want = sorted(expected.query.clone());
    let got = sorted(observed.query.clone());
    if want != got {
        return Some(format!("query: expected {want:?}, observed {got:?}"));
    }
    if expected.body != observed.body {
        return Some(format!(
            "body: expected {}, observed {}",
            display(expected.body.as_ref()),
            display(observed.body.as_ref())
        ));
    }
    None
}

/// Renders an optional JSON body for mismatch messages.
fn display(body: Option<&Value>) -> String {
    body.map_or_else(|| "none".to_string(), ToString::to_string)
}

/// Run every command through the contract without opening a socket.
pub fn measure() -> Result<Report> {
    measure_cases(cases())
}

/// Measures parsed cases, propagating any catalog error.
fn measure_cases(cases: Result<Vec<Case>>) -> Result<Report> {
    let cases = cases?;
    let total = cases.len();
    let mut failures = Vec::new();
    let mut conformant = 0;
    for (index, case) in cases.iter().enumerate() {
        match measure_case(case, index) {
            Ok(()) => conformant += 1,
            Err(failure) => failures.push(failure),
        }
    }
    Ok(Report {
        total,
        conformant,
        failures,
    })
}

/// Looks up the generated command for one case and measures it.
fn measure_case(case: &Case, index: usize) -> std::result::Result<(), Failure> {
    let Some(spec) = crate::api::by_id(&case.id) else {
        return Err(Failure {
            id: case.id.clone(),
            command: String::new(),
            reason: "no command is generated for this endpoint".into(),
        });
    };
    measure_spec(case, index, spec)
}

/// Compares one expected request with the plan built from `spec`.
fn measure_spec(
    case: &Case,
    index: usize,
    spec: &EndpointSpec,
) -> std::result::Result<(), Failure> {
    let failure = |reason: String| Failure {
        id: case.id.clone(),
        command: spec.command(),
        reason,
    };
    let expected = expected(case, index).map_err(|err| failure(err.to_string()))?;
    let call = call(spec, index);
    let plan = call
        .plan(BASE, spec)
        .map_err(|err| failure(err.to_string()))?;
    let observed = from_plan(&plan);
    compare(&expected, &observed).map_or(Ok(()), |reason| Err(failure(reason)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Method, Scope};

    fn make_case(id: &str, method: &str, path: &str) -> Case {
        Case {
            id: id.into(),
            method: method.into(),
            path: path.into(),
            query: Vec::new(),
            body: Vec::new(),
            body_required: false,
        }
    }

    fn case(id: &str) -> (Case, usize) {
        let cases = cases().expect("cases");
        let index = cases
            .iter()
            .position(|case| case.id == id)
            .unwrap_or_else(|| panic!("{id} not in the catalog"));
        (cases[index].clone(), index)
    }

    #[test]
    fn every_placeholder_gets_its_own_value() {
        let spec = EndpointSpec {
            id: "t-1",
            resource: "t",
            action: "get",
            slug: "get",
            method: Method::Get,
            path: "/api/v0.2/t/{from}_{to}/{id}",
            params: &["from", "to", "id"],
            query: &[],
            body: &[],
            body_required: false,
            scope: crate::api::Scope::Read,
        };
        let plan = call(&spec, 7).plan(BASE, &spec).expect("plan");
        assert_eq!(
            plan.url,
            "http://conform.invalid/api/v0.2/t/v007-from_v007-to/v007-id"
        );
    }

    #[test]
    fn each_path_segment_gets_its_own_value() {
        let spec = crate::api::by_id("hg-083").expect("reports save");
        assert_eq!(spec.params, ["userId", "id"]);
        let plan = call(spec, 3).plan(BASE, spec).expect("plan");
        assert_eq!(
            plan.url,
            "http://conform.invalid/api/v0.2/fsreport/reports/v003-userId/v003-id"
        );
    }

    #[test]
    fn one_character_path_mutation_is_caught() {
        let (case, index) = case("hg-017");
        let spec = crate::api::by_id(&case.id).expect("spec");
        let honest = from_plan(&call(spec, index).plan(BASE, spec).expect("plan"));
        assert_eq!(
            compare(&expected(&case, index).expect("expected"), &honest),
            None
        );

        let mut mutated = *spec;
        mutated.path = "/api/v0.2/auth/webauthn/passkeyz";
        let drifted = from_plan(&call(&mutated, index).plan(BASE, &mutated).expect("plan"));
        let reason = compare(&expected(&case, index).expect("expected"), &drifted)
            .expect("mutation must be caught");
        assert!(reason.contains("path"), "{reason}");
        assert!(reason.contains("passkey"), "{reason}");
    }

    #[test]
    fn query_order_does_not_matter() {
        let expected = Expected {
            method: "GET".into(),
            path: "/p".into(),
            query: vec![("a".into(), "1".into()), ("b".into(), "2".into())],
            body: None,
        };
        let observed = Observed {
            method: "GET".into(),
            path: "/p".into(),
            query: vec![("b".into(), "2".into()), ("a".into(), "1".into())],
            body: None,
        };
        assert_eq!(compare(&expected, &observed), None);
    }

    #[test]
    fn wire_observation_parses_percent_encoding() {
        let observed = from_wire(
            "PUT",
            "http://127.0.0.1:9/api/v0.2/a?name=a%20b",
            br#"{"x":"y"}"#,
        )
        .expect("wire");
        assert_eq!(observed.method, "PUT");
        assert_eq!(observed.path, "/api/v0.2/a");
        assert_eq!(observed.query, vec![("name".into(), "a b".into())]);
        assert_eq!(observed.body, Some(serde_json::json!({"x": "y"})));
    }

    #[test]
    fn every_endpoint_conforms_offline() {
        let report = measure().expect("measure");
        assert_eq!(report.total, 343);
        assert!(
            report.is_conformant(),
            "{:?}",
            &report.failures[..report.failures.len().min(3)]
        );
    }

    #[test]
    fn cases_from_rejects_invalid_and_empty_catalogs() {
        cases_from("not json", "{}").expect_err("bad endpoints");
        let endpoints = r#"{"endpoints":[{"id":"a","method":"GET","path_template":"/p"}]}"#;
        cases_from(endpoints, "not json").expect_err("bad contracts");
        let empty = cases_from(r#"{"endpoints":[]}"#, r#"{"endpoints":{}}"#).unwrap_err();
        assert!(empty.to_string().contains("no endpoints"), "{empty}");
        let parsed = cases_from(endpoints, r#"{"endpoints":{}}"#).expect("cases");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "a");
        assert_eq!(parsed[0].query.len(), 0);
        assert!(!parsed[0].body_required);
    }

    #[test]
    fn fill_and_expected_reject_broken_placeholders() {
        let unbalanced = fill("{unclosed", 0).unwrap_err().to_string();
        assert!(
            unbalanced.contains("unbalanced placeholder"),
            "{unbalanced}"
        );
        let empty = fill("{}", 0).unwrap_err().to_string();
        assert!(empty.contains("empty placeholder"), "{empty}");
        expected(&make_case("x", "GET", "{unclosed"), 0).expect_err("unclosed path");
    }

    #[test]
    fn from_wire_rejects_invalid_body_json() {
        let err = from_wire("POST", "http://x.test/api/p", b"not json").unwrap_err();
        assert!(
            err.to_string().contains("captured body is not JSON"),
            "{err}"
        );
        let observed = from_wire("GET", "http://x.test/api/p", b"").expect("empty");
        assert_eq!(observed.body, None);
        assert_eq!(observed.path, "/api/p");
    }

    #[test]
    fn compare_reports_method_query_and_body_differences() {
        let expected = Expected {
            method: "GET".into(),
            path: "/p".into(),
            query: vec![("a".into(), "1".into())],
            body: None,
        };
        let method = Observed {
            method: "POST".into(),
            path: "/p".into(),
            query: vec![("a".into(), "1".into())],
            body: None,
        };
        assert!(
            compare(&expected, &method)
                .expect("method")
                .contains("method:")
        );
        let query = Observed {
            method: "GET".into(),
            path: "/p".into(),
            query: vec![("a".into(), "2".into())],
            body: None,
        };
        assert!(
            compare(&expected, &query)
                .expect("query")
                .contains("query:")
        );
        let body = Observed {
            method: "GET".into(),
            path: "/p".into(),
            query: vec![("a".into(), "1".into())],
            body: Some(serde_json::json!({"x": "y"})),
        };
        let reason = compare(&expected, &body).expect("body");
        assert!(reason.contains("body: expected none"), "{reason}");
        assert!(reason.contains("\"x\":\"y\""), "{reason}");
    }

    #[test]
    fn measure_cases_propagates_error_and_reports_missing_command() {
        let err = measure_cases(Err(crate::Error::Message("boom".into()))).unwrap_err();
        assert!(err.to_string().contains("boom"));
        let report =
            measure_cases(Ok(vec![make_case("missing-id", "GET", "/api/v0.2/a")])).expect("report");
        assert_eq!(report.total, 1);
        assert_eq!(report.conformant, 0);
        assert_eq!(report.failures.len(), 1);
        assert_eq!(report.failures[0].command, "");
        assert!(report.failures[0].reason.contains("no command"));
    }

    #[test]
    fn measure_spec_covers_expected_plan_and_compare_failures() {
        let valid = EndpointSpec {
            id: "bogus",
            resource: "x",
            action: "get",
            slug: "get",
            method: Method::Get,
            path: "/api/v0.2/x",
            params: &[],
            query: &[],
            body: &[],
            body_required: false,
            scope: Scope::Read,
        };
        let good = make_case("bogus", "GET", "/api/v0.2/x");
        measure_spec(&good, 0, &valid).expect("conforming request");

        let expected_err =
            measure_spec(&make_case("bogus", "GET", "{unclosed"), 0, &valid).unwrap_err();
        assert!(
            expected_err.reason.contains("unbalanced"),
            "{expected_err:?}"
        );

        let compare_err =
            measure_spec(&make_case("bogus", "POST", "/api/v0.2/x"), 0, &valid).unwrap_err();
        assert!(compare_err.reason.contains("method:"), "{compare_err:?}");

        let broken = EndpointSpec {
            id: "broken",
            path: "/api/v0.2/x/{id}",
            params: &["other"],
            ..valid
        };
        let plan_err = measure_spec(&good, 0, &broken).unwrap_err();
        assert!(plan_err.reason.contains("unknown param"), "{plan_err:?}");
    }

    #[test]
    fn url_and_query_parsing_handles_bare_paths() {
        assert_eq!(
            split_url("/api/p?flag&a=1"),
            (
                "/api/p".to_string(),
                vec![("a".into(), "1".into()), ("flag".into(), String::new())]
            )
        );
        assert_eq!(split_url("http://host"), ("/".to_string(), Vec::new()));
        assert_eq!(pairs(""), Vec::new());
    }

    #[test]
    #[should_panic(expected = "not in the catalog")]
    fn missing_case_id_panics() {
        let _ = case("does-not-exist");
    }
}
