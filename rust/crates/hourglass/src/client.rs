//! Generic typed call over the generated endpoint registry.
//!
//! Reads run immediately; writes become a dry-run plan unless the caller passes
//! an explicit confirmation. The request shape (path params, query, JSON body)
//! is validated against the generated [`api::EndpointSpec`] before any socket is
//! opened, so a typo cannot silently hit a different route.

use std::collections::BTreeMap;

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use reqwest::Method as HttpMethod;
use serde_json::Value;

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
    pub params: BTreeMap<String, String>,
    pub query: BTreeMap<String, String>,
    pub body: Option<Value>,
}

/// A request that was validated but not sent.
#[derive(Clone)]
pub struct Plan {
    pub method: &'static str,
    pub url: String,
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

#[derive(Debug)]
pub enum Outcome {
    DryRun(Plan),
    Response { status: u16, body: String },
}

impl Call {
    /// Build and validate the request for `spec` against `base`.
    pub fn plan(&self, base: &str, spec: &EndpointSpec) -> Result<Plan> {
        let base = base.trim_end_matches('/');
        for name in self.params.keys() {
            if !spec.params.contains(&name.as_str()) {
                return Err(Error::Message(format!(
                    "{} {}: unknown param `{name}`; expected {:?}",
                    spec.resource, spec.slug, spec.params
                )));
            }
        }
        let mut path = spec.path.to_string();
        for name in spec.params {
            if spec.path.matches(&format!("{{{name}}}")).count() != 1 {
                return Err(Error::Message(format!(
                    "{} {}: placeholder `{name}` repeats in {}; one value per segment",
                    spec.resource, spec.slug, spec.path
                )));
            }
        }
        for name in spec.params {
            let value = self.params.get(*name).ok_or_else(|| {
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
        if let Some(unknown) = self
            .query
            .keys()
            .find(|key| !spec.query.contains(&key.as_str()))
        {
            return Err(Error::Message(format!(
                "{} {}: unknown query `{unknown}`; the module reads {:?}",
                spec.resource, spec.slug, spec.query
            )));
        }
        let mut url = format!("{base}{path}");
        if !self.query.is_empty() {
            let query = self
                .query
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
            url.push('?');
            url.push_str(&query);
        }
        validate_body(spec, self.body.as_ref())?;
        Ok(Plan {
            method: spec.method.as_str(),
            url,
            body: self.body.clone(),
        })
    }
}

/// Validate the JSON body against the contract recovered from the TS module.
///
/// A write with declared fields accepts exactly those fields; a write the
/// module sends an opaque object to still requires a body; every other write
/// must not carry one. No socket is opened before this passes.
fn validate_body(spec: &EndpointSpec, body: Option<&Value>) -> Result<()> {
    if spec.method == Method::Get {
        return if body.is_some() {
            Err(Error::Message(format!(
                "{} {}: GET does not take a body",
                spec.resource, spec.slug
            )))
        } else {
            Ok(())
        };
    }
    let Some(value) = body else {
        return if spec.body.is_empty() && !spec.body_required {
            Ok(())
        } else {
            Err(Error::Message(format!(
                "{} {}: this write requires a JSON object body; the module sends {}",
                spec.resource,
                spec.slug,
                match spec.body {
                    [] => "an object".to_string(),
                    fields => format!("{:?}", fields),
                }
            )))
        };
    };
    let Value::Object(map) = value else {
        return Err(Error::Message(format!(
            "{} {}: body must be a JSON object",
            spec.resource, spec.slug
        )));
    };
    if spec.body.is_empty() {
        return if spec.body_required {
            Ok(())
        } else {
            Err(Error::Message(format!(
                "{} {}: the contract declares no body for this endpoint",
                spec.resource, spec.slug
            )))
        };
    }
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
    session: Session,
}

impl Client {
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
        assert!(plan(serde_json::json!({"name": "x"})).is_ok());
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
        assert!(call.plan("https://x.test", &opaque).is_ok());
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
        assert!(call.plan("https://x.test", &bare).is_ok());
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
}
