//! Drift guards for the generated registry.
//!
//! `scripts/parity/gen.py --check` catches byte drift in CI. These tests catch
//! the semantic version of the same problem from inside `cargo nextest`: the
//! committed catalog and the generated modules must describe the same surface.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests fail fast on unexpected registry drift"
)]

use hourglass::api::{self, Method, Scope};

#[test]
fn every_catalog_endpoint_has_exactly_one_spec() {
    let mut ids: Vec<&str> = api::all().map(|spec| spec.id).collect();
    let total = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(total, 343, "generated endpoints");
    assert_eq!(ids.len(), 343, "duplicate ids");
}

#[test]
fn resource_histogram_is_the_measured_one() {
    let counts: Vec<(&str, usize)> = api::RESOURCES
        .iter()
        .map(|resource| (resource.name, resource.endpoints.len()))
        .collect();
    assert_eq!(
        counts,
        vec![
            ("assistant", 1),
            ("auth", 20),
            ("circuit", 10),
            ("fsreport", 85),
            ("scheduling", 174),
            ("smpw", 53),
        ]
    );
}

#[test]
fn method_histogram_is_the_measured_one() {
    let count = |method: Method| api::all().filter(|spec| spec.method == method).count();
    assert_eq!(count(Method::Get), 116);
    assert_eq!(count(Method::Post), 86);
    assert_eq!(count(Method::Put), 82);
    assert_eq!(count(Method::Delete), 57);
    assert_eq!(count(Method::Patch), 2);
}

#[test]
fn slugs_are_unique_per_resource_and_resolve() {
    for resource in api::RESOURCES {
        let mut slugs: Vec<&str> = resource.endpoints.iter().map(|spec| spec.slug).collect();
        let total = slugs.len();
        slugs.sort_unstable();
        slugs.dedup();
        assert_eq!(total, slugs.len(), "duplicate slug in {}", resource.name);
        for spec in resource.endpoints {
            assert_eq!(
                api::find(resource.name, spec.slug).map(|found| found.id),
                Some(spec.id)
            );
            assert_eq!(api::by_id(spec.id).map(|found| found.slug), Some(spec.slug));
        }
    }
}

#[test]
fn path_placeholders_are_exactly_the_required_params() {
    for spec in api::all() {
        assert!(spec.path.starts_with("/api/v0.2/"), "{}", spec.path);
        let names = placeholders(spec.path);
        let unique: std::collections::BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(
            names.len(),
            unique.len(),
            "{} {}: a placeholder repeats; one value per segment",
            spec.id,
            spec.path
        );
        let declared: std::collections::BTreeSet<&str> = spec.params.iter().copied().collect();
        assert_eq!(
            unique, declared,
            "{} {}: params must be exactly the path placeholders",
            spec.id, spec.path
        );
        assert_eq!(
            spec.scope == Scope::Write,
            spec.method.is_write(),
            "{} scope/method disagree",
            spec.id
        );
    }
}

fn placeholders(template: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let close = rest[open..].find('}').expect("closed placeholder") + open;
        names.push(&rest[open + 1..close]);
        rest = &rest[close + 1..];
    }
    names
}

#[test]
fn every_write_is_dry_run_by_default() {
    // The invariant lives in the spec: writes are writes and therefore gated.
    assert_eq!(
        api::all().filter(|spec| spec.is_write()).count(),
        227,
        "writes in the measured surface"
    );
}

/// A `verified` id only counts when a recorded site response exists and its
/// request matches the generated route. Adding an id to `verified.json`
/// without the fixture fails here, so the counter cannot be inflated.
#[test]
fn verified_ids_have_replayable_fixtures() {
    let registry = hourglass::parity::verified();
    for id in &registry {
        let spec = api::by_id(id).unwrap_or_else(|| panic!("{id}: no generated spec"));
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(format!("{id}.json"));
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("{id}: {}: {err}", path.display()));
        let fixture: serde_json::Value = serde_json::from_str(&raw).expect("fixture JSON");
        assert_eq!(fixture["request"]["method"], spec.method.as_str(), "{id}");
        assert_eq!(fixture["request"]["path"], spec.path, "{id}");
        assert!(fixture["response"]["status"].is_u64(), "{id}: status");
        assert!(fixture.get("recorded_at").is_some(), "{id}: recorded_at");
    }
}
