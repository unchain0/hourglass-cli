//! Repository tasks for the Hourglass parity catalog.
//!
//! ```text
//! cargo xtask parity scan    # download the client, rebuild the catalog under crates/hourglass/parity/
//! cargo xtask parity gen     # rewrite crates/hourglass/src/api/*.rs
//! cargo xtask parity check   # offline drift gate
//! ```

#![expect(
    clippy::expect_used,
    clippy::unwrap_in_result,
    reason = "offline generator fails fast on embedded regexes and internal invariants"
)]

mod catalog;
mod contracts;
mod emit;
mod report;
mod scan;
#[cfg(test)]
mod test_support;
mod ts;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use clap::{Args, Parser, Subcommand};
use sha2::{Digest as _, Sha256};

use catalog::{Catalog, EndpointRow, Meta, RequestFields, Stats};

/// Top-level command-line entry point.
#[derive(Debug, Parser)]
#[command(name = "xtask", about = "Hourglass repository tasks")]
struct Cli {
    /// Subcommand selected by the caller.
    #[command(subcommand)]
    command: Command,
}

/// Repository task groups exposed under `cargo xtask`.
#[derive(Debug, Subcommand)]
enum Command {
    /// Rebuild or verify the API parity artifacts.
    Parity {
        /// Parity subcommand to run.
        #[command(subcommand)]
        action: Parity,
    },
}

/// Parity catalog operations.
#[derive(Debug, Subcommand)]
enum Parity {
    /// Download the deployed client and rebuild catalog, contracts and report.
    Scan(ScanArgs),
    /// Emit the typed endpoint registry from the catalog.
    Gen(GenArgs),
    /// Offline gate: generated files, catalog and statuses agree.
    Check,
}

/// Arguments for `parity scan`.
#[derive(Debug, Args)]
struct ScanArgs {
    /// Site whose client is read.
    #[arg(long, default_value = "https://app.hourglass-app.com/")]
    url: String,
    /// Read recovered modules from disk instead of the network.
    #[arg(long)]
    sources_dir: Option<PathBuf>,
    /// Keep downloaded chunks and recovered modules here.
    #[arg(long)]
    cache: Option<PathBuf>,
    /// Compare the rebuilt catalog instead of writing it.
    #[arg(long)]
    check: bool,
    /// Path of `endpoints.json` to write or check.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Path of `contracts.json` to write.
    #[arg(long)]
    contracts_out: Option<PathBuf>,
    /// Path of `report.md` to write.
    #[arg(long)]
    report_out: Option<PathBuf>,
}

/// Arguments for `parity gen`.
#[derive(Debug, Args)]
struct GenArgs {
    /// Verify generated files without rewriting them.
    #[arg(long)]
    check: bool,
}

/// Workspace root derived from the xtask crate manifest directory.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("xtask manifest lives under crates/<name>")
        .to_path_buf()
}

/// Parse the command line and dispatch to the parity tasks.
fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Parity { action } => match action {
            Parity::Scan(args) => run_scan(&args),
            Parity::Gen(args) => run_gen(args.check),
            Parity::Check => run_check(),
        },
    }
}

/// Default catalog, contracts and report paths under the parity directory.
fn paths(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let parity = root.join("crates/hourglass/parity");
    (
        parity.join("endpoints.json"),
        parity.join("contracts.json"),
        parity.join("report.md"),
    )
}

/// Read the client bundle from disk or download it from the site.
fn load_bundle(args: &ScanArgs) -> Result<scan::Bundle> {
    args.sources_dir.as_deref().map_or_else(
        || scan::download(&args.url, args.cache.as_deref()),
        scan::offline,
    )
}

/// Build catalog rows by joining extracted calls with contracts and router hints.
fn build_rows(
    extracted: &[scan::Extracted],
    contracts: &catalog::Contracts,
    hints: &[scan::Route],
) -> Vec<EndpointRow> {
    let mut rows: Vec<EndpointRow> = Vec::new();
    for item in extracted {
        let action = item.symbols.first().cloned().unwrap_or_default();
        let resource = item.path.split('/').nth(3).unwrap_or("").to_string();
        let contract = contracts
            .endpoints
            .get(&item.id)
            .cloned()
            .unwrap_or_default();
        let method = item.method.clone();
        let (ui_route, ui_route_evidence) = route_for(&action, &resource, hints);
        rows.push(EndpointRow {
            id: item.id.clone(),
            action,
            ui_route,
            ui_route_evidence,
            auth: catalog::auth_for(&item.path).to_string(),
            request_fields: RequestFields {
                params: contract.params.clone(),
                query: contract.query.clone(),
                body: contract.body.clone(),
            },
            response_type: contract.response_type.clone(),
            response_fields: contract.response_fields,
            evidence: item.evidence.clone(),
            method,
            path_template: item.path.clone(),
            module: item.module.clone(),
            symbols: item.symbols.clone(),
            go_symbol: None,
            cli_command: String::new(),
            status: if item.unresolved {
                "unresolved"
            } else {
                "covered"
            }
            .to_string(),
            resource,
            scope: if item.method == "GET" {
                "read"
            } else {
                "write"
            }
            .to_string(),
            command: None,
            deferred_reason: None,
        });
    }
    rows
}

/// Assign unique slugs and CLI command strings to each catalog row.
fn assign_commands(rows: &mut [EndpointRow]) {
    let slugs = {
        let refs: Vec<&EndpointRow> = rows.iter().collect();
        catalog::assign_slugs(&refs)
    };
    for row in rows {
        let slug = slugs.get(&row.id).cloned().unwrap_or_default();
        row.cli_command = match row.resource.as_str() {
            "scheduling" | "fsreport" | "smpw" | "circuit" | "assistant" => {
                format!("hourglass {} {slug}", row.resource)
            }
            _ => format!("hourglass api {} {slug}", row.resource),
        };
        if row.action.is_empty() {
            row.status = "unresolved".to_string();
        }
    }
}

/// Build rows for UI routes whose page module reaches no API call.
fn build_ui_actions(
    sources: &BTreeMap<String, String>,
    extracted: &[scan::Extracted],
) -> Vec<EndpointRow> {
    let mut ui_actions = Vec::new();
    for (index, item) in scan::ui_only_routes(sources, extracted)
        .into_iter()
        .enumerate()
    {
        ui_actions.push(EndpointRow {
            id: format!("ui-{:03}", index + 1),
            action: item.path.clone(),
            ui_route: Some(item.path.clone()),
            ui_route_evidence: Some(format!("{}:{}", item.evidence.file, item.evidence.offset)),
            auth: "n/a".to_string(),
            request_fields: RequestFields::default(),
            response_type: None,
            response_fields: Vec::new(),
            evidence: item.evidence,
            method: "UI".to_string(),
            path_template: item.path,
            module: item.module,
            symbols: Vec::new(),
            go_symbol: None,
            cli_command: String::new(),
            status: "unresolved".to_string(),
            resource: "ui".to_string(),
            scope: "read".to_string(),
            command: None,
            deferred_reason: None,
        });
    }
    ui_actions
}

/// Extract the surface fields that must match across catalog rebuilds.
fn comparable_surface(catalog: &Catalog) -> serde_json::Value {
    serde_json::json!({
        "endpoints": catalog.endpoints,
        "ui_actions": catalog.ui_actions,
        "counts": {
            "endpoints": catalog.stats.endpoints,
            "by_method": catalog.stats.by_method,
            "by_resource": catalog.stats.by_resource,
            "by_status": catalog.stats.by_status,
            "with_go_symbol": catalog.stats.with_go_symbol,
            "with_ui_route": catalog.stats.with_ui_route,
            "ui_without_direct_api": catalog.stats.ui_without_direct_api,
        },
    })
}

/// Fail when the committed catalog's surface differs from the rebuilt one.
fn check_surface(out: &Path, catalog: &Catalog) -> Result<()> {
    let raw = std::fs::read_to_string(out).unwrap_or_default();
    // Provenance (date, chunk hashes, how the modules were read) is not
    // surface: only endpoints, ui actions and their counts must match.
    let same = match serde_json::from_str::<Catalog>(&raw) {
        Ok(committed) => comparable_surface(&committed) == comparable_surface(catalog),
        Err(err) => {
            eprintln!("cannot read {}: {err}", out.display());
            false
        }
    };
    if !same {
        bail!(
            "{} drifted from the live client; rerun `cargo xtask parity scan`",
            out.display()
        );
    }
    println!(
        "ok: {} endpoints still match {}",
        catalog.endpoints.len(),
        out.display()
    );
    Ok(())
}

/// Download or read the client, rebuild the catalog, and write or check outputs.
fn run_scan(args: &ScanArgs) -> Result<()> {
    let root = root();
    run_scan_at(args, &root)
}

/// Run `parity scan` against an explicit workspace root.
fn run_scan_at(args: &ScanArgs, root: &Path) -> Result<()> {
    let (default_out, default_contracts, default_report) = paths(root);
    let out = args.out.clone().unwrap_or(default_out);
    let contracts_out = args.contracts_out.clone().unwrap_or(default_contracts);
    let report_out = args.report_out.clone().unwrap_or(default_report);

    let bundle = load_bundle(args)?;
    let extracted = scan::extract(&bundle.sources)?;
    let contracts = contracts::extract(&bundle.sources, &extracted);
    let hints = scan::routes(&bundle.sources);
    let ui_route_count = hints.len();

    let mut rows = build_rows(&extracted, &contracts, &hints);
    assign_commands(&mut rows);
    let ui_actions = build_ui_actions(&bundle.sources, &extracted);

    let catalog = build_catalog(&args.url, &bundle, rows, ui_actions, ui_route_count);
    catalog::validate(&catalog)?;
    let report = report::render(&catalog);

    let (catalog_json, contracts_json) = serialize_catalog(&catalog, &contracts);

    if args.check {
        return check_surface(&out, &catalog);
    }

    write_scan_outputs(
        &out,
        &contracts_out,
        &report_out,
        &catalog_json,
        &contracts_json,
        &report,
    )?;
    let digest = digest_of(catalog_json.as_bytes(), contracts_json.as_bytes());
    write_generated(root, &catalog, &contracts, &digest)?;
    println!(
        "wrote {}: {} endpoints, {} ui-only, contracts {}, report {}",
        out.display(),
        catalog.endpoints.len(),
        catalog.ui_actions.len(),
        contracts::filled(&contracts),
        report_out.display()
    );
    Ok(())
}

/// Action tokens used to match router paths, ignoring generic stop words.
fn action_tokens(action: &str) -> Vec<String> {
    const STOP: &[&str] = &[
        "get", "list", "save", "set", "by", "id", "date", "the", "all",
    ];
    ts::kebab(action)
        .split('-')
        .filter(|token| !STOP.contains(token))
        .map(ToString::to_string)
        .collect()
}

/// Path segments that can contribute to a route match.
fn route_segments(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|part| !part.is_empty() && !part.starts_with(':'))
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Score a route by resource segment and shared action tokens.
fn route_score(resource: &str, segments: &[String], tokens: &[String]) -> usize {
    let resource_bonus = if segments.first().is_some_and(|first| first == resource) {
        2
    } else {
        0
    };
    let overlap = segments
        .iter()
        .filter(|segment| tokens.iter().any(|token| token == *segment))
        .count();
    resource_bonus + overlap
}

/// Return whether a candidate outranks the current best route.
fn outranks(score: usize, length_rank: usize, best: Option<(usize, usize, &scan::Route)>) -> bool {
    best.is_none_or(|(best_score, best_len, _)| {
        score > best_score || (score == best_score && length_rank > best_len)
    })
}

/// Match an action to the best router path by resource and token overlap.
fn route_for(
    action: &str,
    resource: &str,
    routes: &[scan::Route],
) -> (Option<String>, Option<String>) {
    let tokens = action_tokens(action);
    let mut best: Option<(usize, usize, &scan::Route)> = None;
    for route in routes {
        let segments = route_segments(&route.path);
        let score = route_score(resource, &segments, &tokens);
        if score == 0 {
            continue;
        }
        let length_rank = usize::MAX - route.path.len();
        if outranks(score, length_rank, best) {
            best = Some((score, length_rank, route));
        }
    }
    best.map_or((None, None), |(_, _, route)| {
        (
            Some(route.path.clone()),
            Some(format!("{}:{}", route.file, route.offset)),
        )
    })
}

/// Assemble the catalog document and aggregate its statistics.
fn build_catalog(
    url: &str,
    bundle: &scan::Bundle,
    rows: Vec<EndpointRow>,
    ui_actions: Vec<EndpointRow>,
    ui_routes: usize,
) -> Catalog {
    let mut by_method: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_resource: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
    let mut with_go_symbol = 0;
    let mut with_ui_route = 0;
    for row in &rows {
        *by_method.entry(row.method.clone()).or_default() += 1;
        *by_resource.entry(row.resource.clone()).or_default() += 1;
        *by_status.entry(row.status.clone()).or_default() += 1;
        if row.go_symbol.is_some() {
            with_go_symbol += 1;
        }
        if row.ui_route.is_some() {
            with_ui_route += 1;
        }
    }
    let stats = Stats {
        endpoints: rows.len(),
        by_method,
        by_resource,
        by_status,
        with_go_symbol,
        with_ui_route,
        ui_without_direct_api: ui_actions.len(),
        ui_routes,
    };
    let meta = Meta {
        site: url.trim_end_matches('/').to_string(),
        api_base: catalog::API_BASE.to_string(),
        generated_at: chrono::Local::now().date_naive().to_string(),
        method: "shell -> recursive chunk scan -> public source maps -> static API extraction"
            .to_string(),
        chunks: bundle.chunks.len(),
        sources: bundle.sources.len(),
        api_sources: scan::api_sources(&bundle.sources).len(),
        index_sha256: bundle.index_sha256.clone(),
        bundle_sha256: bundle.sha256.clone(),
        source_mode: if bundle.chunks.is_empty() {
            "sources-dir".to_string()
        } else {
            "network".to_string()
        },
    };
    Catalog {
        meta,
        stats,
        endpoints: rows,
        ui_actions,
    }
}

/// Short SHA-256 digest over the catalog and contracts bytes.
fn digest_of(catalog: &[u8], contracts: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut hasher = Sha256::new();
    hasher.update(catalog);
    hasher.update(b"\0");
    hasher.update(contracts);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Read and validate the catalog and contracts, returning them with their digest.
fn load_catalog_inputs(root: &Path) -> Result<(Catalog, catalog::Contracts, String)> {
    let (catalog_path, contracts_path, _) = paths(root);
    let catalog_raw = std::fs::read(&catalog_path).with_context(|| {
        format!(
            "{}: run `cargo xtask parity scan` first",
            catalog_path.display()
        )
    })?;
    let contracts_raw = std::fs::read(&contracts_path)?;
    let catalog: Catalog = serde_json::from_slice(&catalog_raw)?;
    let contracts: catalog::Contracts = serde_json::from_slice(&contracts_raw)?;
    catalog::validate(&catalog)?;
    let digest = digest_of(&catalog_raw, &contracts_raw);
    Ok((catalog, contracts, digest))
}

/// Verify generated files against the rendered output without writing them.
fn check_generated(dir: &Path, files: &BTreeMap<String, String>) -> Result<()> {
    let mut stale = Vec::new();
    for (name, content) in files {
        let path = dir.join(name);
        if std::fs::read_to_string(&path).ok().as_deref() != Some(content.as_str()) {
            stale.push(name.clone());
        }
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let is_rust = std::path::Path::new(&name)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"));
            if is_rust && !files.contains_key(&name) {
                stale.push(name);
            }
        }
    }
    if !stale.is_empty() {
        stale.sort();
        bail!(
            "generated artifacts drift: {}; run `cargo xtask parity gen`",
            stale.join(", ")
        );
    }
    println!(
        "ok: {} generated files match endpoints.json + contracts.json",
        files.len()
    );
    Ok(())
}

/// Render and write or check the generated `src/api` modules.
fn run_gen(check: bool) -> Result<()> {
    let root = root();
    run_gen_at(&root, check)
}

/// Run `parity gen` against an explicit workspace root.
fn run_gen_at(root: &Path, check: bool) -> Result<()> {
    let (catalog, contracts, digest) = load_catalog_inputs(root)?;
    let files = emit::render(&catalog, &contracts, &digest).expect("validated catalog renders");
    let dir = root.join("crates/hourglass/src/api");

    if check {
        return check_generated(&dir, &files);
    }
    write_files(&dir, &files)?;
    println!("wrote {} files to {}", files.len(), dir.display());
    Ok(())
}

/// Fail unless every endpoint is covered and has a contract.
fn ensure_complete(catalog: &Catalog, contracts: &catalog::Contracts) -> Result<()> {
    let missing: Vec<&str> = catalog
        .endpoints
        .iter()
        .filter(|row| row.status != "covered")
        .map(|row| row.id.as_str())
        .collect();
    if !missing.is_empty() {
        bail!("endpoints without a command: {}", missing.join(", "));
    }
    let contractless: Vec<&str> = catalog
        .endpoints
        .iter()
        .filter(|row| !contracts.endpoints.contains_key(&row.id))
        .map(|row| row.id.as_str())
        .collect();
    if !contractless.is_empty() {
        bail!("endpoints without a contract: {}", contractless.join(", "));
    }
    Ok(())
}

/// Fail when per-resource endpoint counts drift from the expected surface.
fn check_histogram(catalog: &Catalog) -> Result<()> {
    let mut per_resource: BTreeMap<&str, usize> = BTreeMap::new();
    for row in &catalog.endpoints {
        *per_resource.entry(row.resource.as_str()).or_default() += 1;
    }
    for (resource, expected) in [
        ("assistant", 1),
        ("auth", 20),
        ("circuit", 10),
        ("fsreport", 85),
        ("scheduling", 174),
        ("smpw", 53),
    ] {
        if per_resource.get(resource).copied().unwrap_or_default() != expected {
            bail!("resource histogram drifted for {resource}");
        }
    }
    Ok(())
}

/// Run the offline parity drift gate over catalog, contracts and generated files.
fn run_check() -> Result<()> {
    let root = root();
    run_check_at(&root)
}

/// Run `parity check` against an explicit workspace root.
fn run_check_at(root: &Path) -> Result<()> {
    let (catalog_path, contracts_path, _) = paths(root);
    let catalog: Catalog = serde_json::from_slice(&std::fs::read(&catalog_path)?)?;
    let contracts: catalog::Contracts = serde_json::from_slice(&std::fs::read(&contracts_path)?)?;
    catalog::validate(&catalog)?;
    ensure_complete(&catalog, &contracts)?;
    // Cheap semantic guards: the same ones the crate's nextest run verifies.
    check_histogram(&catalog)?;
    run_gen_at(root, true)?;
    println!(
        "parity ok: {} endpoints, {} covered, {} ui-only",
        catalog.endpoints.len(),
        catalog
            .stats
            .by_status
            .get("covered")
            .copied()
            .unwrap_or_default(),
        catalog.ui_actions.len()
    );
    Ok(())
}

/// Serialize a value as pretty JSON with a trailing newline.
fn to_json<T>(value: &T) -> Result<String>
where
    T: serde::Serialize,
{
    let mut json = serde_json::to_string_pretty(value)?;
    json.push('\n');
    Ok(json)
}

/// Serialize the catalog and contracts pair in that order.
fn serialize_catalog(catalog: &Catalog, contracts: &catalog::Contracts) -> (String, String) {
    (
        to_json(catalog).expect("catalog serializes"),
        to_json(contracts).expect("contracts serialize"),
    )
}

/// Write the catalog, contracts and report outputs.
fn write_scan_outputs(
    out: &Path,
    contracts_out: &Path,
    report_out: &Path,
    catalog_json: &str,
    contracts_json: &str,
    report: &str,
) -> Result<()> {
    write(out, catalog_json)?;
    write(contracts_out, contracts_json)?;
    write(report_out, report)?;
    Ok(())
}

/// Write UTF-8 content to `path`, creating parent directories.
fn write(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, content).with_context(|| format!("{}", path.display()))
}

/// Write every rendered generated file into `dir`.
fn write_files(dir: &Path, files: &BTreeMap<String, String>) -> Result<()> {
    for (name, content) in files {
        write(&dir.join(name), content)?;
    }
    Ok(())
}

/// Render and write the generated `src/api` modules for a finished scan.
fn write_generated(
    root: &Path,
    catalog: &Catalog,
    contracts: &catalog::Contracts,
    digest: &str,
) -> Result<()> {
    let files = emit::render(catalog, contracts, digest)?;
    let dir = root.join("crates/hourglass/src/api");
    write_files(&dir, &files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{ContractEntry, Evidence};
    use crate::test_support::{
        TempDir, fixture_catalog, fixture_contracts, fixture_row, write_file, write_scan_sources,
    };

    fn scan_args(sources_dir: Option<PathBuf>) -> ScanArgs {
        ScanArgs {
            url: "https://example.test/".to_string(),
            sources_dir,
            cache: None,
            check: false,
            out: None,
            contracts_out: None,
            report_out: None,
        }
    }

    fn write_parity(root: &Path, catalog: &Catalog, contracts: &catalog::Contracts) {
        let base = root.join("crates/hourglass/parity");
        write_file(
            &base.join("endpoints.json"),
            &serde_json::to_string_pretty(catalog).expect("catalog json"),
        );
        write_file(
            &base.join("contracts.json"),
            &serde_json::to_string_pretty(contracts).expect("contracts json"),
        );
    }

    #[test]
    fn root_and_paths_point_at_parity_artifacts() {
        let workspace = root();
        let (endpoints, contracts, report) = paths(&workspace);
        assert!(endpoints.is_file());
        assert!(contracts.is_file());
        assert!(endpoints.ends_with("crates/hourglass/parity/endpoints.json"));
        assert!(contracts.ends_with("crates/hourglass/parity/contracts.json"));
        assert!(report.ends_with("crates/hourglass/parity/report.md"));
    }

    #[test]
    fn load_bundle_reads_offline_or_downloads() {
        let temp = TempDir::new("bundle");
        write_file(&temp.path().join("src/api/a.ts"), "export const a = 1;");
        let mut args = scan_args(Some(temp.path().to_path_buf()));
        let bundle = load_bundle(&args).expect("offline bundle");
        assert_eq!(bundle.sources.len(), 1);
        args.sources_dir = None;
        args.url = "not a url".to_string();
        let err = load_bundle(&args).expect_err("download error");
        assert!(err.to_string().contains("cannot fetch"), "{err}");
    }

    #[test]
    fn build_rows_joins_contracts_and_routes() {
        let contracts = catalog::Contracts {
            meta: catalog::ContractsMeta {
                source: String::new(),
                modules: 1,
                endpoints: 1,
                method: String::new(),
            },
            endpoints: BTreeMap::from([(
                "e1".to_string(),
                ContractEntry {
                    params: vec!["id".to_string()],
                    query: vec!["q".to_string()],
                    body: vec!["body".to_string()],
                    body_required: true,
                    response_type: Some("Resp".to_string()),
                    response_fields: vec!["field".to_string()],
                },
            )]),
        };
        let extracted = vec![
            scan::Extracted {
                id: "e1".to_string(),
                method: "GET".to_string(),
                path: "/api/v0.2/svc/thing".to_string(),
                module: "src/api/svc.ts".to_string(),
                symbols: vec!["getThing".to_string()],
                evidence: Evidence {
                    file: "src/api/svc.ts".to_string(),
                    offset: 3,
                    literal: "api.get(...)".to_string(),
                },
                unresolved: false,
            },
            scan::Extracted {
                id: "e2".to_string(),
                method: "POST".to_string(),
                path: "/api/v0.2/other/x".to_string(),
                module: "src/api/other.ts".to_string(),
                symbols: Vec::new(),
                evidence: Evidence::default(),
                unresolved: true,
            },
        ];
        let hints = vec![scan::Route {
            path: "/api/v0.2/svc/thing".to_string(),
            component: "Thing".to_string(),
            file: "src/router.tsx".to_string(),
            offset: 5,
        }];
        let rows = build_rows(&extracted, &contracts, &hints);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].action, "getThing");
        assert_eq!(rows[0].ui_route.as_deref(), Some("/api/v0.2/svc/thing"));
        assert_eq!(
            rows[0].ui_route_evidence.as_deref(),
            Some("src/router.tsx:5")
        );
        assert_eq!(rows[0].request_fields.params, vec!["id".to_string()]);
        assert_eq!(rows[0].status, "covered");
        assert_eq!(rows[0].scope, "read");
        assert_eq!(rows[0].auth, "session");
        assert_eq!(rows[1].action, "");
        assert_eq!(rows[1].status, "unresolved");
        assert_eq!(rows[1].scope, "write");
        assert_eq!(rows[1].request_fields.params, Vec::<String>::new());
    }

    #[test]
    fn build_rows_defaults_missing_resource_segment() {
        let contracts = catalog::Contracts {
            meta: catalog::ContractsMeta {
                source: String::new(),
                modules: 0,
                endpoints: 0,
                method: String::new(),
            },
            endpoints: BTreeMap::new(),
        };
        let extracted = vec![scan::Extracted {
            id: "e1".to_string(),
            method: "GET".to_string(),
            path: "/api".to_string(),
            module: "src/api/x.ts".to_string(),
            symbols: Vec::new(),
            evidence: Evidence::default(),
            unresolved: false,
        }];
        let rows = build_rows(&extracted, &contracts, &[]);
        assert_eq!(rows[0].resource, "");
        assert_eq!(rows[0].action, "");
        assert_eq!(rows[0].ui_route, None);
    }

    #[test]
    fn assign_commands_and_ui_actions_cover_resources() {
        let mut rows = Vec::new();
        for (index, resource, action, method) in [
            (0, "assistant", "getThing", "GET"),
            (1, "scheduling", "run", "POST"),
            (2, "fsreport", "build", "GET"),
            (3, "smpw", "deploy", "POST"),
            (4, "circuit", "toggle", "POST"),
            (5, "auth", "login", "POST"),
            (6, "misc", "", "GET"),
        ] {
            let mut row = fixture_row(index, method, resource);
            row.action = action.to_string();
            rows.push(row);
        }
        assign_commands(&mut rows);
        assert_eq!(rows[0].cli_command, "hourglass assistant get-thing");
        assert_eq!(rows[5].cli_command, "hourglass api auth login");
        assert_eq!(rows[6].status, "unresolved");
        let mut sources = BTreeMap::new();
        sources.insert(
            "src/router.tsx".to_string(),
            "<Route path=\"/page\" element={<Page />} />".to_string(),
        );
        sources.insert(
            "src/page.tsx".to_string(),
            "export function Page() { return import(\"./page-body\"); }".to_string(),
        );
        sources.insert(
            "src/page-body.tsx".to_string(),
            "export const x = 1;".to_string(),
        );
        let actions = build_ui_actions(&sources, &[]);
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].id, "ui-001");
        assert_eq!(actions[0].method, "UI");
        assert_eq!(actions[0].action, "/page");
        assert_eq!(actions[0].ui_route.as_deref(), Some("/page"));
        assert_eq!(build_ui_actions(&BTreeMap::new(), &[]).len(), 0);
    }

    #[test]
    fn check_surface_accepts_matching_and_rejects_bad_input() {
        let catalog = fixture_catalog();
        let temp = TempDir::new("surface");
        let out = temp.path().join("endpoints.json");
        write_file(
            &out,
            &serde_json::to_string_pretty(&catalog).expect("catalog json"),
        );
        check_surface(&out, &catalog).expect("matching surface");
        let err = check_surface(&temp.path().join("missing.json"), &catalog)
            .expect_err("missing catalog");
        assert!(
            err.to_string().contains("drifted from the live client"),
            "{err}"
        );
        let invalid = temp.path().join("invalid.json");
        write_file(&invalid, "not json");
        let err = check_surface(&invalid, &catalog).expect_err("invalid catalog");
        assert!(
            err.to_string().contains("drifted from the live client"),
            "{err}"
        );
        let mut drifted = fixture_catalog();
        drifted.endpoints[0].status = "missing".to_string();
        let err = check_surface(&out, &drifted).expect_err("drifted surface");
        assert!(
            err.to_string().contains("drifted from the live client"),
            "{err}"
        );
    }

    #[test]
    fn route_helpers_score_filter_and_rank() {
        assert_eq!(action_tokens("getSavedById"), vec!["saved".to_string()]);
        assert_eq!(
            action_tokens("createThing"),
            vec!["create".to_string(), "thing".to_string()]
        );
        assert_eq!(action_tokens("get"), Vec::<String>::new());
        assert_eq!(
            route_segments("/svc/:id/Thing"),
            vec!["svc".to_string(), "thing".to_string()]
        );
        let tokens = vec!["thing".to_string()];
        let segments = vec!["svc".to_string(), "thing".to_string()];
        assert_eq!(route_score("svc", &segments, &tokens), 3);
        assert_eq!(route_score("other", &segments, &tokens), 1);
        assert_eq!(route_score("other", &segments, &["none".to_string()]), 0);
        assert_eq!(route_score("svc", &[], &tokens), 0);
        let route = scan::Route {
            path: "/p".to_string(),
            component: "C".to_string(),
            file: "f".to_string(),
            offset: 1,
        };
        assert!(outranks(3, 0, None));
        let best = Some((2, 5, &route));
        assert!(outranks(3, 0, best));
        assert!(!outranks(1, 0, best));
        assert!(outranks(2, 6, best));
        assert!(!outranks(2, 5, best));
    }

    #[test]
    fn route_for_matches_best_route_or_none() {
        let routes = vec![
            scan::Route {
                path: "/api/scheduling/:id".to_string(),
                component: "A".to_string(),
                file: "a.ts".to_string(),
                offset: 1,
            },
            scan::Route {
                path: "/api/scheduling/list".to_string(),
                component: "B".to_string(),
                file: "b.ts".to_string(),
                offset: 2,
            },
            scan::Route {
                path: "/scheduling/x".to_string(),
                component: "C".to_string(),
                file: "c.ts".to_string(),
                offset: 3,
            },
        ];
        let (path, evidence) = route_for("getScheduling", "scheduling", &routes);
        assert_eq!(path.as_deref(), Some("/scheduling/x"));
        assert_eq!(evidence.as_deref(), Some("c.ts:3"));
        let (tie_path, tie_evidence) = route_for("getScheduling", "other", &routes[..2]);
        assert_eq!(tie_path.as_deref(), Some("/api/scheduling/:id"));
        assert_eq!(tie_evidence.as_deref(), Some("a.ts:1"));
        let (none_path, none_evidence) = route_for("unknownAction", "nothing", &routes);
        assert!(none_path.is_none());
        assert!(none_evidence.is_none());
    }

    #[test]
    fn build_catalog_aggregates_stats_and_meta() {
        let mut first = fixture_row(0, "GET", "assistant");
        first.go_symbol = Some("GetAssistant".to_string());
        first.ui_route = Some("/a".to_string());
        first.ui_route_evidence = Some("x:1".to_string());
        let second = fixture_row(1, "POST", "auth");
        let mut bundle = scan::Bundle::default();
        bundle
            .sources
            .insert("src/api/a.ts".to_string(), "x".to_string());
        let catalog = build_catalog(
            "https://example.test/",
            &bundle,
            vec![first.clone(), second.clone()],
            vec![first],
            7,
        );
        assert_eq!(catalog.meta.site, "https://example.test");
        assert_eq!(catalog.meta.source_mode, "sources-dir");
        assert_eq!(catalog.meta.chunks, 0);
        assert_eq!(catalog.meta.sources, 1);
        assert_eq!(catalog.meta.api_sources, 1);
        assert_eq!(catalog.stats.endpoints, 2);
        assert_eq!(catalog.stats.with_go_symbol, 1);
        assert_eq!(catalog.stats.with_ui_route, 1);
        assert_eq!(catalog.stats.ui_without_direct_api, 1);
        assert_eq!(catalog.stats.ui_routes, 7);
        assert_eq!(catalog.stats.by_method.get("GET"), Some(&1));
        assert_eq!(catalog.stats.by_method.get("POST"), Some(&1));
        assert_eq!(catalog.stats.by_resource.get("assistant"), Some(&1));
        assert_eq!(catalog.stats.by_resource.get("auth"), Some(&1));
        bundle.chunks.insert("a.js".to_string(), vec![1]);
        let catalog2 = build_catalog("https://example.test", &bundle, vec![second], Vec::new(), 0);
        assert_eq!(catalog2.meta.site, "https://example.test");
        assert_eq!(catalog2.meta.source_mode, "network");
        let digest = digest_of(b"a", b"b");
        assert_eq!(digest.len(), 16);
        assert_ne!(digest, digest_of(b"a", b"c"));
    }

    #[test]
    fn load_catalog_inputs_and_run_gen_work_on_fixture_root() {
        let temp = TempDir::new("gen");
        let catalog = fixture_catalog();
        let contracts = fixture_contracts(&catalog);
        write_parity(temp.path(), &catalog, &contracts);
        let (loaded, loaded_contracts, digest) = load_catalog_inputs(temp.path()).expect("inputs");
        assert_eq!(loaded.endpoints.len(), 343);
        assert_eq!(loaded_contracts.endpoints.len(), 343);
        assert_eq!(digest.len(), 16);
        run_gen_at(temp.path(), false).expect("write generated");
        let api_dir = temp.path().join("crates/hourglass/src/api");
        assert!(api_dir.join("mod.rs").is_file());
        assert!(api_dir.join("assistant.rs").is_file());
        run_gen_at(temp.path(), true).expect("check generated");
    }

    #[test]
    fn check_generated_reports_stale_extra_and_missing_dirs() {
        let dir = TempDir::new("gen-check");
        write_file(&dir.path().join("a.rs"), "wrong");
        write_file(&dir.path().join("extra.rs"), "extra");
        write_file(&dir.path().join("note.txt"), "ignored");
        write_file(&dir.path().join("README"), "ignored");
        let mut files = BTreeMap::new();
        files.insert("a.rs".to_string(), "right".to_string());
        let err = check_generated(dir.path(), &files).expect_err("stale");
        let msg = err.to_string();
        assert!(msg.contains("a.rs"));
        assert!(msg.contains("extra.rs"));
        write_file(&dir.path().join("a.rs"), "right");
        std::fs::remove_file(dir.path().join("extra.rs")).expect("remove extra");
        check_generated(dir.path(), &files).expect("clean dir");
        let err = check_generated(&dir.path().join("missing"), &files).expect_err("missing dir");
        assert!(err.to_string().contains("a.rs"));
    }

    #[test]
    fn load_catalog_inputs_reports_read_parse_and_validation_errors() {
        let empty = TempDir::new("empty-inputs");
        let err = load_catalog_inputs(empty.path()).expect_err("missing catalog");
        assert!(
            err.to_string()
                .contains("run `cargo xtask parity scan` first"),
            "{err}"
        );
        let temp = TempDir::new("bad-inputs");
        let parity = temp.path().join("crates/hourglass/parity");
        let catalog = fixture_catalog();
        let contracts = fixture_contracts(&catalog);
        write_file(
            &parity.join("endpoints.json"),
            &serde_json::to_string_pretty(&catalog).expect("catalog json"),
        );
        load_catalog_inputs(temp.path()).expect_err("missing contracts");
        write_file(&parity.join("contracts.json"), "{bad");
        load_catalog_inputs(temp.path()).expect_err("invalid contracts json");
        write_file(
            &parity.join("contracts.json"),
            &serde_json::to_string_pretty(&contracts).expect("contracts json"),
        );
        write_file(&parity.join("endpoints.json"), "{bad");
        load_catalog_inputs(temp.path()).expect_err("invalid catalog json");
        let mut bad = fixture_catalog();
        bad.endpoints.pop();
        write_file(
            &parity.join("endpoints.json"),
            &serde_json::to_string_pretty(&bad).expect("bad catalog json"),
        );
        let err = load_catalog_inputs(temp.path()).expect_err("invalid catalog");
        assert!(err.to_string().contains("expected 343"), "{err}");
    }

    #[test]
    fn ensure_complete_and_check_histogram_reject_drift() {
        let catalog = fixture_catalog();
        let contracts = fixture_contracts(&catalog);
        ensure_complete(&catalog, &contracts).expect("complete");
        let mut status_bad = fixture_catalog();
        status_bad.endpoints[0].status = "missing".to_string();
        let err = ensure_complete(&status_bad, &contracts).expect_err("missing status");
        assert!(
            err.to_string().contains("endpoints without a command"),
            "{err}"
        );
        let mut contractless = fixture_contracts(&catalog);
        contractless.endpoints.remove(&catalog.endpoints[0].id);
        let err = ensure_complete(&catalog, &contractless).expect_err("contractless");
        assert!(
            err.to_string().contains("endpoints without a contract"),
            "{err}"
        );
        check_histogram(&catalog).expect("histogram");
        let mut drift = fixture_catalog();
        drift.endpoints[0].resource = "auth".to_string();
        let err = check_histogram(&drift).expect_err("histogram drift");
        assert!(
            err.to_string()
                .contains("resource histogram drifted for assistant"),
            "{err}"
        );
    }

    #[test]
    fn run_check_at_validates_fixture_root() {
        let temp = TempDir::new("check-root");
        let catalog = fixture_catalog();
        let contracts = fixture_contracts(&catalog);
        write_parity(temp.path(), &catalog, &contracts);
        run_gen_at(temp.path(), false).expect("gen");
        run_check_at(temp.path()).expect("check fixture root");
        let empty = TempDir::new("check-missing");
        assert!(run_check_at(empty.path()).is_err());
        let partial = TempDir::new("check-partial");
        let parity = partial.path().join("crates/hourglass/parity");
        write_file(
            &parity.join("endpoints.json"),
            &serde_json::to_string_pretty(&catalog).expect("catalog json"),
        );
        assert!(run_check_at(partial.path()).is_err());
    }

    #[test]
    fn json_and_write_helpers_handle_paths() {
        let catalog = fixture_catalog();
        let contracts = fixture_contracts(&catalog);
        let (catalog_json, contracts_json) = serialize_catalog(&catalog, &contracts);
        assert!(catalog_json.ends_with('\n'));
        assert!(contracts_json.ends_with('\n'));
        serde_json::from_str::<Catalog>(&catalog_json).expect("catalog json");
        let temp = TempDir::new("write");
        let out = temp.path().join("nested/out.json");
        let cout = temp.path().join("nested/contracts.json");
        let report = temp.path().join("nested/report.md");
        write_scan_outputs(
            &out,
            &cout,
            &report,
            &catalog_json,
            &contracts_json,
            "report",
        )
        .expect("write outputs");
        assert_eq!(std::fs::read_to_string(&out).expect("out"), catalog_json);
        assert_eq!(std::fs::read_to_string(&report).expect("report"), "report");
        let files = BTreeMap::from([("a.rs".to_string(), "one".to_string())]);
        let dir = temp.path().join("files");
        write_files(&dir, &files).expect("write files");
        assert_eq!(
            std::fs::read_to_string(dir.join("a.rs")).expect("a.rs"),
            "one"
        );
        let err = write(temp.path(), "x").expect_err("write dir fails");
        assert!(err.to_string().contains(&temp.path().display().to_string()));
        assert!(write(Path::new(""), "x").is_err());
        let blocked_parent = temp.path().join("blocked-parent");
        write_file(&blocked_parent, "file");
        write(&blocked_parent.join("child"), "x").expect_err("blocked parent");
        write_scan_outputs(
            temp.path(),
            &cout,
            &report,
            &catalog_json,
            &contracts_json,
            "report",
        )
        .expect_err("write outputs into directory fails");
        let ok_out = temp.path().join("ok.json");
        write_scan_outputs(
            &ok_out,
            temp.path(),
            &report,
            &catalog_json,
            &contracts_json,
            "report",
        )
        .expect_err("contracts write into directory fails");
        write_scan_outputs(
            &ok_out,
            &cout,
            temp.path(),
            &catalog_json,
            &contracts_json,
            "report",
        )
        .expect_err("report write into directory fails");
        let blocked = TempDir::new("blocked-generated");
        write_file(&blocked.path().join("crates/hourglass/src/api"), "blocked");
        write_generated(blocked.path(), &catalog, &contracts, "digest")
            .expect_err("blocked generated dir");
        let mut invalid = fixture_catalog();
        invalid.endpoints.pop();
        let invalid_contracts = fixture_contracts(&invalid);
        write_generated(temp.path(), &invalid, &invalid_contracts, "digest")
            .expect_err("invalid catalog render");
    }

    #[test]
    fn workspace_wrappers_run_checked_commands() {
        run_gen(true).expect("workspace gen check");
        run_check().expect("workspace parity check");
    }

    #[test]
    fn to_json_reports_serialization_errors() {
        struct Failing;
        impl serde::Serialize for Failing {
            fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                Err(serde::ser::Error::custom("boom"))
            }
        }
        let err = to_json(&Failing).expect_err("serialization error");
        assert!(err.to_string().contains("boom"), "{err}");
    }

    #[test]
    fn run_check_at_rejects_incomplete_and_drifted_fixtures() {
        let incomplete = TempDir::new("check-incomplete");
        let mut catalog = fixture_catalog();
        let contracts = fixture_contracts(&catalog);
        catalog.endpoints[0].status = "missing".to_string();
        write_parity(incomplete.path(), &catalog, &contracts);
        run_check_at(incomplete.path()).expect_err("incomplete fixture");
        let drifted = TempDir::new("check-drift");
        let mut catalog = fixture_catalog();
        catalog.endpoints[0].resource = "auth".to_string();
        let contracts = fixture_contracts(&catalog);
        write_parity(drifted.path(), &catalog, &contracts);
        run_check_at(drifted.path()).expect_err("drifted fixture");
        let stale = TempDir::new("check-stale");
        let catalog = fixture_catalog();
        let contracts = fixture_contracts(&catalog);
        write_parity(stale.path(), &catalog, &contracts);
        run_gen_at(stale.path(), false).expect("gen");
        write_file(
            &stale.path().join("crates/hourglass/src/api/mod.rs"),
            "stale",
        );
        run_check_at(stale.path()).expect_err("stale generated");
        let invalid = TempDir::new("check-invalid");
        let mut bad_catalog = fixture_catalog();
        bad_catalog.endpoints.pop();
        let bad_contracts = fixture_contracts(&bad_catalog);
        write_parity(invalid.path(), &bad_catalog, &bad_contracts);
        run_check_at(invalid.path()).expect_err("invalid catalog");
        let missing = TempDir::new("gen-missing");
        run_gen_at(missing.path(), false).expect_err("missing inputs");
        let bad_json = TempDir::new("check-bad-json");
        let parity = bad_json.path().join("crates/hourglass/parity");
        write_file(&parity.join("endpoints.json"), "{bad");
        write_file(&parity.join("contracts.json"), "{}");
        run_check_at(bad_json.path()).expect_err("invalid catalog json");
        let bad_contracts = TempDir::new("check-bad-contracts");
        let catalog = fixture_catalog();
        let parity = bad_contracts.path().join("crates/hourglass/parity");
        write_file(
            &parity.join("endpoints.json"),
            &serde_json::to_string_pretty(&catalog).expect("catalog json"),
        );
        write_file(&parity.join("contracts.json"), "{bad");
        run_check_at(bad_contracts.path()).expect_err("invalid contracts json");
        let blocked = TempDir::new("gen-blocked");
        let catalog = fixture_catalog();
        let contracts = fixture_contracts(&catalog);
        write_parity(blocked.path(), &catalog, &contracts);
        write_file(&blocked.path().join("crates/hourglass/src/api"), "blocked");
        run_gen_at(blocked.path(), false).expect_err("blocked write");
    }

    #[test]
    fn run_scan_at_rejects_invalid_catalog_fixture() {
        let root = TempDir::new("invalid-scan-root");
        let sources = TempDir::new("invalid-scan-sources");
        write_file(
            &sources.path().join("src/api/one.ts"),
            "class One {\n    getOne() { api.get('/api/v0.2/svc/one'); }\n}\n",
        );
        let args = scan_args(Some(sources.path().to_path_buf()));
        let err = run_scan_at(&args, root.path()).expect_err("validation error");
        assert!(err.to_string().contains("expected 343"), "{err}");
        let missing = scan_args(Some(root.path().join("missing-sources")));
        run_scan_at(&missing, root.path()).expect_err("missing sources");
        let bad_sources = TempDir::new("bad-scan-sources");
        write_file(
            &bad_sources.path().join("src/api/bad.ts"),
            "class Bad {\n    run() { api('/api/v0.2/dynamic'); }\n}\n",
        );
        let bad_args = scan_args(Some(bad_sources.path().to_path_buf()));
        run_scan_at(&bad_args, root.path()).expect_err("dynamic verb");
    }

    #[test]
    fn run_scan_at_reports_output_and_generated_errors() {
        let sources = TempDir::new("scan-output-sources");
        write_scan_sources(sources.path());
        let root = TempDir::new("scan-output-root");
        let mut args = scan_args(Some(sources.path().to_path_buf()));
        args.out = Some(root.path().to_path_buf());
        run_scan_at(&args, root.path()).expect_err("output is directory");
        let blocked = TempDir::new("scan-generated-blocked");
        write_file(&blocked.path().join("crates/hourglass/src/api"), "blocked");
        let args = scan_args(Some(sources.path().to_path_buf()));
        run_scan_at(&args, blocked.path()).expect_err("blocked generated dir");
    }

    #[test]
    fn run_scan_at_builds_catalog_report_and_generated_modules() {
        let root = TempDir::new("scan-root");
        let sources = TempDir::new("scan-sources");
        write_scan_sources(sources.path());
        let args = scan_args(Some(sources.path().to_path_buf()));
        run_scan_at(&args, root.path()).expect("scan");
        let parity = root.path().join("crates/hourglass/parity");
        let out = parity.join("endpoints.json");
        assert!(out.is_file());
        assert!(parity.join("contracts.json").is_file());
        assert!(parity.join("report.md").is_file());
        let api_dir = root.path().join("crates/hourglass/src/api");
        assert!(api_dir.join("mod.rs").is_file());
        assert!(api_dir.join("svc.rs").is_file());
        let mut check = scan_args(Some(sources.path().to_path_buf()));
        check.check = true;
        check.out = Some(out);
        check.contracts_out = Some(parity.join("contracts.json"));
        check.report_out = Some(parity.join("report.md"));
        run_scan_at(&check, root.path()).expect("scan check");
        run_scan(&check).expect("scan wrapper check");
    }
}
