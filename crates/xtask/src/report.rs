//! The human report that ships next to `endpoints.json`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::catalog::{Catalog, Stats};

/// Format a count and total as a display percentage.
#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    clippy::float_arithmetic,
    reason = "report percentages are display-only f64 values"
)]
fn share(count: usize, total: usize) -> f64 {
    (count as f64 / total as f64) * 100.0
}

/// Render the report as Markdown for the parity catalog.
#[must_use]
pub fn render(catalog: &Catalog) -> String {
    let mut out = String::new();
    write_header(&mut out, catalog);
    write_surface(&mut out, &catalog.stats);
    write_coverage(&mut out, catalog);
    write_ui_actions(&mut out, catalog);
    write_modules(&mut out, catalog);
    write_footer(&mut out);
    out
}

/// Write provenance metadata and the report title.
fn write_header(out: &mut String, catalog: &Catalog) {
    let meta = &catalog.meta;
    let _ = writeln!(out, "# Hourglass API parity — {}\n", meta.generated_at);
    let _ = writeln!(out, "Site: <{}>  ", meta.site);
    let _ = writeln!(
        out,
        "Bundle: `{}`  ",
        &meta.bundle_sha256[..16.min(meta.bundle_sha256.len())]
    );
    if let Some(index) = &meta.index_sha256 {
        let _ = writeln!(out, "Index chunk: `{}`  ", &index[..16.min(index.len())]);
    }
    let _ = writeln!(
        out,
        "Chunks: {} · modules: {} · `src/api` modules: {} · mode: {}\n",
        meta.chunks, meta.sources, meta.api_sources, meta.source_mode
    );
}

/// Write endpoint counts by HTTP method and by resource.
fn write_surface(out: &mut String, stats: &Stats) {
    let _ = writeln!(out, "## Surface\n");
    let _ = writeln!(out, "| method | endpoints |");
    let _ = writeln!(out, "|---|---|");
    for (method, count) in &stats.by_method {
        let _ = writeln!(out, "| {method} | {count} |");
    }
    let _ = writeln!(out, "\n| resource | endpoints |");
    let _ = writeln!(out, "|---|---|");
    for (resource, count) in &stats.by_resource {
        let _ = writeln!(out, "| {resource} | {count} |");
    }
}

/// Write status distribution and coverage summary.
fn write_coverage(out: &mut String, catalog: &Catalog) {
    let stats = &catalog.stats;
    let total = stats.endpoints.max(1);
    let covered = stats.by_status.get("covered").copied().unwrap_or_default();
    let missing = stats.by_status.get("missing").copied().unwrap_or_default();
    let unresolved = stats
        .by_status
        .get("unresolved")
        .copied()
        .unwrap_or_default();
    let _ = writeln!(out, "\n## Coverage\n");
    let _ = writeln!(out, "| status | endpoints | share |\n|---|---|---|");
    for (status, count) in &stats.by_status {
        let _ = writeln!(out, "| {status} | {count} | {:.1}% |", share(*count, total));
    }
    let _ = writeln!(
        out,
        "\nCovered by a generated CLI command: **{covered}/{total}** ({:.1}%). \
         Missing command: {missing}. Unresolved path: {unresolved}. \
         UI route with evidence: {}.\n",
        share(covered, total),
        stats.with_ui_route
    );
    let _ = writeln!(
        out,
        "Every covered endpoint is reachable as `hourglass <resource> <slug>` \
         (`hourglass api <resource> <slug>` for resources without a named subcommand). \
         Writes are dry-run until `--yes`.\n"
    );
}

/// Write the candidate UI-only routes table, if any were measured.
fn write_ui_actions(out: &mut String, catalog: &Catalog) {
    let _ = writeln!(out, "## Routes without a direct API call\n");
    if catalog.ui_actions.is_empty() {
        let _ = writeln!(out, "None.\n");
    } else {
        let _ = writeln!(
            out,
            "The page module of these routes (router literal, lazy import and the module's \
             relative imports) reaches no `api/` module. A call made only by a deeper child \
             is not resolved, so this is a candidate list, not proof that no endpoint exists. \
             Proven `no_api` actions: 0.\n"
        );
        let _ = writeln!(out, "| id | route | evidence |");
        let _ = writeln!(out, "|---|---|---|");
        for row in &catalog.ui_actions {
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}:{}` |",
                row.id, row.path_template, row.evidence.file, row.evidence.offset
            );
        }
        let _ = writeln!(out);
    }
}

/// Write endpoint counts grouped by recovered source module.
fn write_modules(out: &mut String, catalog: &Catalog) {
    let mut by_module: BTreeMap<&str, usize> = BTreeMap::new();
    for row in &catalog.endpoints {
        *by_module.entry(row.module.as_str()).or_default() += 1;
    }
    let _ = writeln!(out, "## Where the surface was read\n");
    let _ = writeln!(out, "| module | endpoints |");
    let _ = writeln!(out, "|---|---|");
    for (module, count) in &by_module {
        let _ = writeln!(out, "| `{module}` | {count} |");
    }
}

/// Write the reproduce instructions footer.
fn write_footer(out: &mut String) {
    let _ = writeln!(
        out,
        "\n## Reproduce\n\n```\ncargo xtask parity scan      # download, extract, rebuild catalog + contracts\ncargo xtask parity gen       # rewrite src/api/*.rs\ncargo xtask parity check     # drift gate (offline)\n```\n"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{fixture_catalog, fixture_row};

    #[test]
    fn render_prints_surface_and_empty_ui_routes() {
        let catalog = fixture_catalog();
        let report = render(&catalog);
        assert!(report.starts_with("# Hourglass API parity — 2026-01-01"));
        assert!(report.contains("Index chunk: `0123456789abcdef`"));
        assert!(report.contains("| method | endpoints |"));
        assert!(report.contains("| resource | endpoints |"));
        assert!(report.contains("| covered | 343 | 100.0% |"));
        assert!(report.contains("UI route with evidence: 0."));
        assert!(report.contains("## Routes without a direct API call"));
        assert!(report.contains("None."));
        assert!(report.contains("| `src/api/assistant.ts` | 1 |"));
        assert!(report.contains("cargo xtask parity check     # drift gate (offline)"));
    }

    #[test]
    fn render_prints_ui_rows_and_missing_metadata() {
        let mut catalog = fixture_catalog();
        catalog.meta.index_sha256 = None;
        catalog.meta.bundle_sha256 = "abc".to_string();
        catalog.stats.by_status =
            BTreeMap::from([("missing".to_string(), 1), ("unresolved".to_string(), 2)]);
        catalog.stats.with_ui_route = 5;
        let mut action = fixture_row(0, "UI", "ui");
        action.id = "ui-001".to_string();
        action.path_template = "/dashboard".to_string();
        action.evidence.file = "src/pages/dashboard.tsx".to_string();
        action.evidence.offset = 12;
        catalog.ui_actions.push(action);
        let report = render(&catalog);
        assert!(!report.contains("Index chunk:"));
        assert!(report.contains("Bundle: `abc`"));
        assert!(report.contains("| missing | 1 |"));
        assert!(report.contains("Covered by a generated CLI command: **0/343** (0.0%)."));
        assert!(report.contains("Missing command: 1. Unresolved path: 2."));
        assert!(report.contains("| ui-001 | `/dashboard` | `src/pages/dashboard.tsx:12` |"));
    }

    #[test]
    fn share_computes_display_percentage() {
        assert_eq!(share(1, 2), 50.0);
        assert_eq!(share(0, 1), 0.0);
    }
}
