//! Generic typed call over the generated endpoint registry.
//!
//! Reads run immediately; writes become a dry-run plan unless the caller passes
//! an explicit confirmation. The request shape (path params, query, JSON body)
//! is validated against the generated [`api::EndpointSpec`] before any socket is
//! opened, so a typo cannot silently hit a different route.

use std::collections::BTreeMap;

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use reqwest::Method as HttpMethod;
use serde_json::{Map, Value};

use crate::{
    Error, Result,
    api::{EndpointSpec, Method},
    session::Session,
};

/// Reserved characters that must not survive inside a path segment.
const PATH_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Path set plus the query separators.
const QUERY_SET: &AsciiSet = &PATH_SET.add(b'&').add(b'=').add(b'+');

/// Values for one endpoint call, already parsed from `--param`/`--query`.
#[derive(Debug, Clone, Default)]
pub struct Call {
    /// Path parameter values keyed by placeholder name.
    pub params: BTreeMap<String, String>,
    /// Query values keyed by parameter name.
    pub query: BTreeMap<String, String>,
    /// JSON request body for writes, if any.
    pub body: Option<Value>,
}

/// A request that was validated but not sent.
#[derive(Clone)]
pub struct Plan {
    /// HTTP method name.
    pub method: &'static str,
    /// Fully built URL with encoded path and query.
    pub url: String,
    /// JSON request body, if any.
    pub body: Option<Value>,
}

impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plan")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("body", &self.body.as_ref().map(crate::redact::value))
            .finish()
    }
}

/// Result of executing a call: either a local dry-run plan or a live response.
#[derive(Debug)]
pub enum Outcome {
    /// Validated request that was not sent because confirmation was missing.
    DryRun(Plan),
    /// Live response status and text body.
    Response {
        /// HTTP status code.
        status: u16,
        /// Response body text.
        body: String,
    },
}

impl Call {
    /// Build and validate the request for `spec` against `base`.
    pub fn plan(&self, base: &str, spec: &EndpointSpec) -> Result<Plan> {
        check_param_names(spec, &self.params)?;
        check_placeholders(spec)?;
        let path = fill_path(spec, &self.params)?;
        let query = encode_query(&self.query, spec)?;
        validate_body(spec, self.body.as_ref())?;
        Ok(Plan {
            method: spec.method.as_str(),
            url: format!("{}{path}{query}", base.trim_end_matches('/')),
            body: self.body.clone(),
        })
    }
}

/// Rejects `--param` keys the endpoint does not declare.
fn check_param_names(spec: &EndpointSpec, params: &BTreeMap<String, String>) -> Result<()> {
    for name in params.keys() {
        if !spec.params.contains(&name.as_str()) {
            return Err(Error::Message(format!(
                "{} {}: unknown param `{name}`; expected {:?}",
                spec.resource, spec.slug, spec.params
            )));
        }
    }
    Ok(())
}

/// Rejects any placeholder that does not occur exactly once in the path.
fn check_placeholders(spec: &EndpointSpec) -> Result<()> {
    for name in spec.params {
        if spec.path.matches(&format!("{{{name}}}")).count() != 1 {
            return Err(Error::Message(format!(
                "{} {}: placeholder `{name}` repeats in {}; one value per segment",
                spec.resource, spec.slug, spec.path
            )));
        }
    }
    Ok(())
}

/// Substitutes each path placeholder with its percent-encoded value.
fn fill_path(spec: &EndpointSpec, params: &BTreeMap<String, String>) -> Result<String> {
    let mut path = spec.path.to_string();
    for name in spec.params {
        let value = params.get(*name).ok_or_else(|| {
            Error::Message(format!(
                "{} {}: missing --param {name}=<value>",
                spec.resource, spec.slug
            ))
        })?;
        path = path.replace(
            &format!("{{{name}}}"),
            &utf8_percent_encode(value, PATH_SET).to_string(),
        );
    }
    if path.contains('{') {
        return Err(Error::Message(format!(
            "{} {}: unfilled placeholder in {}; the contract needs {:?}",
            spec.resource, spec.slug, path, spec.params
        )));
    }
    Ok(path)
}

/// Validates query keys and encodes them, returning a leading `?` or empty text.
fn encode_query(query: &BTreeMap<String, String>, spec: &EndpointSpec) -> Result<String> {
    if let Some(unknown) = query.keys().find(|key| !spec.query.contains(&key.as_str())) {
        return Err(Error::Message(format!(
            "{} {}: unknown query `{unknown}`; the module reads {:?}",
            spec.resource, spec.slug, spec.query
        )));
    }
    if query.is_empty() {
        return Ok(String::new());
    }
    let encoded = query
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                utf8_percent_encode(key, QUERY_SET),
                utf8_percent_encode(value, QUERY_SET)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    Ok(format!("?{encoded}"))
}

/// Validate the JSON body against the contract recovered from the TS module.
///
/// A write with declared fields accepts exactly those fields; a write the
/// module sends an opaque object to still requires a body; every other write
/// must not carry one. No socket is opened before this passes.
fn validate_body(spec: &EndpointSpec, body: Option<&Value>) -> Result<()> {
    if spec.method == Method::Get {
        return check_get_body(spec, body);
    }
    let Some(value) = body else {
        return check_missing_body(spec);
    };
    let Value::Object(map) = value else {
        return Err(Error::Message(format!(
            "{} {}: body must be a JSON object",
            spec.resource, spec.slug
        )));
    };
    if spec.body.is_empty() {
        return check_opaque_body(spec);
    }
    validate_body_fields(spec, map)
}

/// Refuses a body on a GET request.
fn check_get_body(spec: &EndpointSpec, body: Option<&Value>) -> Result<()> {
    if body.is_some() {
        Err(Error::Message(format!(
            "{} {}: GET does not take a body",
            spec.resource, spec.slug
        )))
    } else {
        Ok(())
    }
}

/// Refuses a write with no body unless the contract declares none.
fn check_missing_body(spec: &EndpointSpec) -> Result<()> {
    if spec.body.is_empty() && !spec.body_required {
        Ok(())
    } else {
        Err(Error::Message(format!(
            "{} {}: this write requires a JSON object body; the module sends {}",
            spec.resource,
            spec.slug,
            match spec.body {
                [] => "an object".to_string(),
                fields => format!("{fields:?}"),
            }
        )))
    }
}

/// Accepts or refuses an untyped body based on the recovered contract.
fn check_opaque_body(spec: &EndpointSpec) -> Result<()> {
    if spec.body_required {
        Ok(())
    } else {
        Err(Error::Message(format!(
            "{} {}: the contract declares no body for this endpoint",
            spec.resource, spec.slug
        )))
    }
}

/// Checks declared fields: no extras and no missing keys.
fn validate_body_fields(spec: &EndpointSpec, map: &Map<String, Value>) -> Result<()> {
    let unknown: Vec<&str> = map
        .keys()
        .filter(|key| !spec.body.contains(&key.as_str()))
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        return Err(Error::Message(format!(
            "{} {}: unknown body field(s) {unknown:?}; the module sends {:?}",
            spec.resource, spec.slug, spec.body
        )));
    }
    let missing: Vec<&str> = spec
        .body
        .iter()
        .copied()
        .filter(|key| !map.contains_key(*key))
        .collect();
    if !missing.is_empty() {
        return Err(Error::Message(format!(
            "{} {}: missing body field(s) {missing:?}",
            spec.resource, spec.slug
        )));
    }
    Ok(())
}

/// Authenticated client over the generated endpoint registry.
#[derive(Debug)]
pub struct Client {
    /// Shared authenticated session, including base URL and cookies.
    session: Session,
}

impl Client {
    /// Creates a client for `base`, which must pass the origin allowlist.
    pub fn new(base: &str) -> Result<Self> {
        Ok(Self {
            session: Session::new(base)?,
        })
    }

    /// Reuse an existing authenticated session.
    #[must_use]
    pub const fn with_session(session: Session) -> Self {
        Self { session }
    }

    /// Validate, then run the call unless it is an unconfirmed write.
    pub async fn execute(
        &self,
        spec: &EndpointSpec,
        call: &Call,
        confirmed: bool,
    ) -> Result<Outcome> {
        let plan = call.plan(self.session.base(), spec)?;
        if spec.is_write() && !confirmed {
            return Ok(Outcome::DryRun(plan));
        }
        let method = match spec.method {
            Method::Get => HttpMethod::GET,
            Method::Post => HttpMethod::POST,
            Method::Put => HttpMethod::PUT,
            Method::Delete => HttpMethod::DELETE,
            Method::Patch => HttpMethod::PATCH,
        };
        let path = plan
            .url
            .strip_prefix(self.session.base())
            .unwrap_or(&plan.url);
        let (status, body) = self.session.call(method, path, plan.body.as_ref()).await?;
        Ok(Outcome::Response { status, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Scope;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method as http_method, path as http_path},
    };

    const SPEC: EndpointSpec = EndpointSpec {
        id: "t-001",
        resource: "scheduling",
        action: "saveThing",
        slug: "save-thing",
        method: Method::Put,
        path: "/api/v0.2/scheduling/things/{id}",
        params: &["id"],
        query: &["lgroup"],
        body: &["name"],
        body_required: true,
        scope: Scope::Write,
    };

    #[test]
    fn substitutes_and_encodes_params() {
        let mut call = Call::default();
        call.params.insert("id".into(), "a/b c".into());
        call.query.insert("lgroup".into(), "12".into());
        call.body = Some(serde_json::json!({"name": "x"}));
        let plan = call.plan("https://x.test/", &SPEC).expect("plan");
        assert_eq!(
            plan.url,
            "https://x.test/api/v0.2/scheduling/things/a%2Fb%20c?lgroup=12"
        );
        assert_eq!(plan.method, "PUT");
    }

    #[test]
    fn rejects_missing_unknown_and_body_on_get() {
        let call = Call::default();
        let err = call.plan("https://x.test", &SPEC).expect_err("missing");
        assert!(err.to_string().contains("missing --param id"), "{err}");

        let mut wrong = Call::default();
        wrong.params.insert("nope".into(), "1".into());
        let err = wrong.plan("https://x.test", &SPEC).expect_err("unknown");
        assert!(err.to_string().contains("unknown param"), "{err}");

        let mut get = SPEC;
        get.method = Method::Get;
        let mut with_body = Call::default();
        with_body.params.insert("id".into(), "1".into());
        with_body.body = Some(serde_json::json!({"x": 1}));
        let err = with_body.plan("https://x.test", &get).expect_err("body");
        assert!(
            err.to_string().contains("GET does not take a body"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn write_without_confirmation_stays_local() {
        let client = Client::new("http://127.0.0.1:9").expect("client");
        let mut call = Call::default();
        call.params.insert("id".into(), "7".into());
        call.body = Some(serde_json::json!({"name": "x"}));
        let outcome = client.execute(&SPEC, &call, false).await.expect("plan");
        assert!(matches!(outcome, Outcome::DryRun(_)));
    }

    #[test]
    fn validates_body_against_the_contract() {
        let plan = |body: serde_json::Value| {
            let mut call = Call::default();
            call.params.insert("id".into(), "1".into());
            call.body = Some(body);
            call.plan("https://x.test", &SPEC)
        };
        let err = plan(serde_json::json!({})).expect_err("missing field");
        assert!(err.to_string().contains("missing body field"), "{err}");
        let err = plan(serde_json::json!({"name": "x", "extra": 1})).expect_err("extra");
        assert!(err.to_string().contains("unknown body field"), "{err}");
        plan(serde_json::json!({"name": "x"})).unwrap();
        let mut no_body = Call::default();
        no_body.params.insert("id".into(), "1".into());
        let err = no_body.plan("https://x.test", &SPEC).expect_err("body");
        assert!(
            err.to_string().contains("requires a JSON object body"),
            "{err}"
        );
    }

    #[test]
    fn opaque_body_is_required_but_unguarded() {
        let opaque = EndpointSpec {
            body: &[],
            body_required: true,
            ..SPEC
        };
        let mut call = Call::default();
        call.params.insert("id".into(), "1".into());
        let err = call.plan("https://x.test", &opaque).expect_err("no body");
        assert!(
            err.to_string().contains("requires a JSON object body"),
            "{err}"
        );
        call.body = Some(serde_json::json!({"anything": 1}));
        call.plan("https://x.test", &opaque).unwrap();
    }

    #[test]
    fn a_declared_no_body_write_refuses_a_body() {
        let bare = EndpointSpec {
            body: &[],
            body_required: false,
            ..SPEC
        };
        let mut call = Call::default();
        call.params.insert("id".into(), "1".into());
        call.plan("https://x.test", &bare).unwrap();
        call.body = Some(serde_json::json!({"x": 1}));
        let err = call
            .plan("https://x.test", &bare)
            .expect_err("no body allowed");
        assert!(err.to_string().contains("declares no body"), "{err}");
    }

    #[test]
    fn a_repeated_placeholder_is_refused() {
        let repeated = EndpointSpec {
            id: "t-002",
            path: "/api/v0.2/fsreport/reports/{id}/{id}",
            params: &["id"],
            body: &[],
            body_required: false,
            method: Method::Delete,
            ..SPEC
        };
        let mut call = Call::default();
        call.params.insert("id".into(), "7".into());
        let err = call.plan("https://x.test", &repeated).expect_err("repeat");
        assert!(err.to_string().contains("one value per segment"), "{err}");
    }

    #[test]
    fn query_is_refused_when_the_contract_reads_none() {
        let no_query = EndpointSpec {
            query: &[],
            body_required: false,
            ..SPEC
        };
        let mut call = Call::default();
        call.params.insert("id".into(), "1".into());
        call.query.insert("lgroup".into(), "12".into());
        let err = call.plan("https://x.test", &no_query).expect_err("query");
        assert!(err.to_string().contains("unknown query"), "{err}");
    }

    #[test]
    fn debug_output_redacts_the_body() {
        let plan = Plan {
            method: "PUT",
            url: "https://x.test/things/1".into(),
            body: Some(serde_json::json!({"name": "x", "newPassword": "hunter2"})),
        };
        let debug = format!("{plan:?}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(debug.contains(crate::redact::MASK), "{debug}");
    }

    fn closed_base() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        format!("http://{addr}")
    }

    #[test]
    fn refuses_unfilled_placeholders_and_non_object_bodies() {
        let broken_path = EndpointSpec {
            id: "t-003",
            path: "/api/v0.2/scheduling/things/{id}/{extra}",
            params: &["id"],
            query: &[],
            body: &[],
            body_required: false,
            method: Method::Get,
            ..SPEC
        };
        let mut call = Call::default();
        call.params.insert("id".into(), "1".into());
        let err = call
            .plan("https://x.test", &broken_path)
            .expect_err("unfilled");
        assert!(err.to_string().contains("unfilled placeholder"), "{err}");

        let mut scalar = Call::default();
        scalar.params.insert("id".into(), "1".into());
        scalar.body = Some(serde_json::json!("not an object"));
        let err = scalar
            .plan("https://x.test", &SPEC)
            .expect_err("not object");
        assert!(
            err.to_string().contains("body must be a JSON object"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn client_rejects_invalid_base_and_preplanning_errors() {
        assert!(
            Client::new("not-a-url")
                .expect_err("invalid base")
                .to_string()
                .contains("invalid base URL")
        );

        let client = Client::new("http://127.0.0.1:9").expect("client");
        let missing = Call::default();
        let err = client
            .execute(&SPEC, &missing, true)
            .await
            .expect_err("plan error");
        assert!(err.to_string().contains("missing --param"), "{err}");
    }

    #[tokio::test]
    async fn confirmed_write_attempts_network_call() {
        let client = Client::new(&closed_base()).expect("client");
        let mut call = Call::default();
        call.params.insert("id".into(), "1".into());
        call.body = Some(serde_json::json!({"name": "x"}));
        let err = client
            .execute(&SPEC, &call, true)
            .await
            .expect_err("network error");
        assert_ne!(err.to_string(), "");
    }

    #[tokio::test]
    async fn with_session_runs_request_and_surfaces_network_error() {
        let base = closed_base();
        let session = Session::new(&base).expect("session");
        let client = Client::with_session(session);
        let get = EndpointSpec {
            id: "t-get",
            resource: "scheduling",
            action: "listThings",
            slug: "list-things",
            method: Method::Get,
            path: "/api/v0.2/scheduling/things",
            params: &[],
            query: &[],
            body: &[],
            body_required: false,
            scope: Scope::Read,
        };
        let call = Call::default();
        let err = client
            .execute(&get, &call, false)
            .await
            .expect_err("network error");
        assert_ne!(err.to_string(), "");
    }

    #[test]
    fn method_display_formats_every_verb() {
        let cases = [
            (Method::Get, "GET"),
            (Method::Post, "POST"),
            (Method::Put, "PUT"),
            (Method::Delete, "DELETE"),
            (Method::Patch, "PATCH"),
        ];
        for (method, verb) in cases {
            assert_eq!(method.as_str(), verb);
            assert_eq!(method.to_string(), verb);
            assert_eq!(format!("{method}"), verb);
        }
    }

    #[tokio::test]
    async fn execute_returns_responses_for_every_method() {
        let server = MockServer::start().await;
        let cases = [
            (Method::Get, "GET", "/api/v0.2/client-get"),
            (Method::Post, "POST", "/api/v0.2/client-post"),
            (Method::Put, "PUT", "/api/v0.2/client-put"),
            (Method::Delete, "DELETE", "/api/v0.2/client-delete"),
            (Method::Patch, "PATCH", "/api/v0.2/client-patch"),
        ];
        let client = Client::new(&server.uri()).expect("client");
        for (method, verb, endpoint) in cases {
            Mock::given(http_method(verb))
                .and(http_path(endpoint))
                .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
                .mount(&server)
                .await;
            let spec = EndpointSpec {
                id: "t-method",
                resource: "scheduling",
                action: "methodTest",
                slug: "method-test",
                method,
                path: endpoint,
                params: &[],
                query: &[],
                body: &[],
                body_required: false,
                scope: if method.is_write() {
                    Scope::Write
                } else {
                    Scope::Read
                },
            };
            let outcome = client
                .execute(&spec, &Call::default(), true)
                .await
                .expect("response");
            assert!(matches!(
                outcome,
                Outcome::Response { status: 200, body } if body == "ok"
            ));
        }
    }
}
