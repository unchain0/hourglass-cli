//! The human report that ships next to `endpoints.json`.

use std::collections::BTreeMap;
use std::fmt::Write;

use crate::catalog::Catalog;

#[must_use]
pub fn render(catalog: &Catalog) -> String {
    let mut out = String::new();
    let stats = &catalog.stats;
    let meta = &catalog.meta;
    let total = stats.endpoints.max(1);
    let covered = stats.by_status.get("covered").copied().unwrap_or_default();
    let missing = stats.by_status.get("missing").copied().unwrap_or_default();
    let unresolved = stats
        .by_status
        .get("unresolved")
        .copied()
        .unwrap_or_default();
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
    let _ = writeln!(out, "\n## Coverage\n");
    let _ = writeln!(out, "| status | endpoints | share |\n|---|---|---|");
    for (status, count) in &stats.by_status {
        let _ = writeln!(
            out,
            "| {status} | {count} | {:.1}% |",
            (*count as f64 / total as f64) * 100.0
        );
    }
    let _ = writeln!(
        out,
        "\nCovered by a generated CLI command: **{covered}/{total}** ({:.1}%). \
         Missing command: {missing}. Unresolved path: {unresolved}. \
         Go symbols reused: {} of {total}. UI route with evidence: {}.\n",
        (covered as f64 / total as f64) * 100.0,
        stats.with_go_symbol,
        stats.with_ui_route
    );
    let _ = writeln!(
        out,
        "Every covered endpoint is reachable as `hourglass <resource> <slug>` \
         (`hourglass api <resource> <slug>` for resources without a named subcommand). \
         Writes are dry-run until `--yes`.\n"
    );
    let go_rows: Vec<&crate::catalog::EndpointRow> = catalog
        .endpoints
        .iter()
        .filter(|row| row.go_symbol.is_some())
        .collect();
    let _ = writeln!(out, "## Already covered by the Go tree\n");
    if go_rows.is_empty() {
        let _ = writeln!(out, "None matched an endpoint annotation.\n");
    } else {
        let _ = writeln!(out, "| endpoint | method | path | Go symbol |");
        let _ = writeln!(out, "|---|---|---|---|");
        for row in go_rows {
            let _ = writeln!(
                out,
                "| {} | {} | `{}` | `{}` |",
                row.id,
                row.method,
                row.path_template,
                row.go_symbol.as_deref().unwrap_or("")
            );
        }
        let _ = writeln!(out);
    }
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
    let _ = writeln!(
        out,
        "\n## Reproduce\n\n```\ncargo xtask parity scan      # download, extract, rebuild catalog + contracts\ncargo xtask parity gen       # rewrite src/api/*.rs\ncargo xtask parity check     # drift gate (offline)\n```\n"
    );
    out
}
