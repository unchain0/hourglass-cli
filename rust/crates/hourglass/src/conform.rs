//! Offline conformance: the measured surface plus the recovered TS contract
//! define the exact request every command must produce.
//!
//! The expectation is built from `endpoints.json` (method, path template) and
//! `contracts.json` (query keys, JSON body fields) alone. It never reads the
//! generated registry, so a one-character drift in `src/api/*.rs` shows up as a
//! mismatch instead of being compared against itself.
//!
//! Nothing here opens a socket: [`measure`] runs the same comparison against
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

const ENDPOINTS: &str = include_str!("../../../../parity/endpoints.json");
const CONTRACTS: &str = include_str!("../../../../parity/contracts.json");

/// Stand-in origin for an in-process plan; never resolved or connected to.
pub const BASE: &str = "http://conform.invalid";

/// One measured endpoint plus the query and body its TS module declares.
#[derive(Debug, Clone, Serialize)]
pub struct Case {
    pub id: String,
    pub method: String,
    pub path: String,
    pub query: Vec<String>,
    pub body: Vec<String>,
    /// The module sends a JSON body even when its fields are not literal.
    pub body_required: bool,
}

/// The request the site's client would send for one endpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct Expected {
    pub method: String,
    pub path: String,
    /// Sorted, decoded `(key, value)` pairs.
    pub query: Vec<(String, String)>,
    pub body: Option<Value>,
}

/// The request the CLI actually produced, from a plan or from the wire.
#[derive(Debug, Clone, PartialEq)]
pub struct Observed {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub body: Option<Value>,
}

/// One endpoint whose request does not match the contract.
#[derive(Debug, Clone, Serialize)]
pub struct Failure {
    pub id: String,
    pub command: String,
    pub reason: String,
}

/// Conformance across the whole catalog.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub total: usize,
    pub conformant: usize,
    pub failures: Vec<Failure>,
}

impl Report {
    #[must_use]
    pub fn is_conformant(&self) -> bool {
        self.total > 0 && self.conformant == self.total
    }
}

#[derive(Debug, Deserialize)]
struct RawCatalog {
    endpoints: Vec<RawEndpoint>,
}

#[derive(Debug, Deserialize)]
struct RawEndpoint {
    id: String,
    method: String,
    #[serde(rename = "path_template")]
    path: String,
}

#[derive(Debug, Deserialize)]
struct RawContracts {
    endpoints: BTreeMap<String, RawContract>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawContract {
    #[serde(default)]
    query: Vec<String>,
    #[serde(default)]
    body: Vec<String>,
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
    let catalog: RawCatalog = serde_json::from_str(ENDPOINTS)?;
    let contracts: RawContracts = serde_json::from_str(CONTRACTS)?;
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

fn body_object<'a>(
    keys: impl IntoIterator<Item = &'a str>,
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

fn placeholders(template: &str) -> BTreeSet<&str> {
    template
        .split('{')
        .skip(1)
        .filter_map(|rest| rest.split_once('}').map(|(name, _)| name))
        .collect()
}

/// The request a validated plan would send.
pub fn from_plan(plan: &Plan) -> Result<Observed> {
    let (path, query) = split_url(&plan.url)?;
    Ok(Observed {
        method: plan.method.to_string(),
        path,
        query,
        body: plan.body.clone(),
    })
}

/// The request captured by the mock server, byte for byte.
pub fn from_wire(method: &str, url: &str, body: &[u8]) -> Result<Observed> {
    let (path, query) = split_url(url)?;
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

fn split_url(url: &str) -> Result<(String, Vec<(String, String)>)> {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = match after_scheme.find('/') {
        Some(at) => &after_scheme[at..],
        None => "/",
    };
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    Ok((path.to_string(), sorted(pairs(query))))
}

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

fn display(body: Option<&Value>) -> String {
    body.map_or_else(|| "none".to_string(), ToString::to_string)
}

/// Run every command through the contract without opening a socket.
pub fn measure() -> Result<Report> {
    let cases = cases()?;
    let total = cases.len();
    let mut failures = Vec::new();
    let mut conformant = 0;
    for (index, case) in cases.iter().enumerate() {
        let Some(spec) = crate::api::by_id(&case.id) else {
            failures.push(Failure {
                id: case.id.clone(),
                command: String::new(),
                reason: "no command is generated for this endpoint".into(),
            });
            continue;
        };
        let failure = |reason: String| Failure {
            id: case.id.clone(),
            command: spec.command(),
            reason,
        };
        let expected = match expected(case, index) {
            Ok(expected) => expected,
            Err(err) => {
                failures.push(failure(err.to_string()));
                continue;
            }
        };
        let call = call(spec, index);
        let plan = match call.plan(BASE, spec) {
            Ok(plan) => plan,
            Err(err) => {
                failures.push(failure(err.to_string()));
                continue;
            }
        };
        let observed = match from_plan(&plan) {
            Ok(observed) => observed,
            Err(err) => {
                failures.push(failure(err.to_string()));
                continue;
            }
        };
        match compare(&expected, &observed) {
            None => conformant += 1,
            Some(reason) => failures.push(failure(reason)),
        }
    }
    Ok(Report {
        total,
        conformant,
        failures,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Method;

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
        let honest = from_plan(&call(spec, index).plan(BASE, spec).expect("plan")).expect("plan");
        assert_eq!(
            compare(&expected(&case, index).expect("expected"), &honest),
            None
        );

        let mut mutated = *spec;
        mutated.path = "/api/v0.2/auth/webauthn/passkeyz";
        let drifted =
            from_plan(&call(&mutated, index).plan(BASE, &mutated).expect("plan")).expect("plan");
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
}
