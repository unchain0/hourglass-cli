//! Repository tasks for the Hourglass parity catalog.
//!
//! ```text
//! cargo xtask parity scan    # download the client, rebuild endpoints + contracts + report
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
mod ts;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use clap::{Args, Parser, Subcommand};
use sha2::{Digest as _, Sha256};

use catalog::{Catalog, EndpointRow, Meta, RequestFields, Stats};

#[derive(Debug, Parser)]
#[command(name = "xtask", about = "Hourglass repository tasks")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Rebuild or verify the API parity artifacts.
    Parity {
        #[command(subcommand)]
        action: Parity,
    },
}

#[derive(Debug, Subcommand)]
enum Parity {
    /// Download the deployed client and rebuild catalog, contracts and report.
    Scan(ScanArgs),
    /// Emit the typed endpoint registry from the catalog.
    Gen(GenArgs),
    /// Offline gate: generated files, catalog and statuses agree.
    Check,
}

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
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    contracts_out: Option<PathBuf>,
    #[arg(long)]
    report_out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct GenArgs {
    #[arg(long)]
    check: bool,
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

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

fn paths(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    (
        root.join("parity/endpoints.json"),
        root.join("parity/contracts.json"),
        root.join("parity/report.md"),
    )
}

fn run_scan(args: &ScanArgs) -> Result<()> {
    let root = root();
    let (default_out, default_contracts, default_report) = paths(&root);
    let out = args.out.clone().unwrap_or(default_out);
    let contracts_out = args.contracts_out.clone().unwrap_or(default_contracts);
    let report_out = args.report_out.clone().unwrap_or(default_report);

    let bundle = match &args.sources_dir {
        Some(dir) => scan::offline(dir)?,
        None => scan::download(&args.url, args.cache.as_deref())?,
    };
    let extracted = scan::extract(&bundle.sources)?;
    let contracts = contracts::extract(&bundle.sources, &extracted);
    let hints = scan::routes(&bundle.sources);
    let ui_route_count = hints.len();

    let mut rows: Vec<EndpointRow> = Vec::new();
    for item in &extracted {
        let action = item.symbols.first().cloned().unwrap_or_default();
        let resource = item.path.split('/').nth(3).unwrap_or("").to_string();
        let contract = contracts
            .endpoints
            .get(&item.id)
            .cloned()
            .unwrap_or_default();
        let method = item.method.clone();
        let (ui_route, ui_route_evidence) = route_for(&action, &resource, &hints);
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
            response_fields: contract.response_fields.clone(),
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

    let refs: Vec<&EndpointRow> = rows.iter().collect();
    let slugs = catalog::assign_slugs(&refs);
    for row in &mut rows {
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

    let mut ui_actions = Vec::new();
    for (index, item) in scan::ui_only_routes(&bundle.sources, &extracted)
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

    let catalog = build_catalog(&args.url, &bundle, rows, ui_actions, ui_route_count);
    catalog::validate(&catalog)?;
    let report = report::render(&catalog);

    let catalog_json = to_json(&catalog)?;
    let contracts_json = to_json(&contracts)?;

    if args.check {
        let raw = std::fs::read_to_string(&out).unwrap_or_default();
        // Provenance (date, chunk hashes, how the modules were read) is not
        // surface: only endpoints, ui actions and their counts must match.
        let surface = |catalog: &Catalog| {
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
        };
        let same = match serde_json::from_str::<Catalog>(&raw) {
            Ok(committed) => surface(&committed) == surface(&catalog),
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
        return Ok(());
    }

    write(&out, &catalog_json)?;
    write(&contracts_out, &contracts_json)?;
    write(&report_out, &report)?;
    let digest = digest_of(catalog_json.as_bytes(), contracts_json.as_bytes());
    write_generated(&root, &catalog, &contracts, &digest)?;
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

fn route_for(
    action: &str,
    resource: &str,
    routes: &[scan::Route],
) -> (Option<String>, Option<String>) {
    const STOP: &[&str] = &[
        "get", "list", "save", "set", "by", "id", "date", "the", "all",
    ];
    let tokens: Vec<String> = ts::kebab(action)
        .split('-')
        .filter(|token| !token.is_empty() && !STOP.contains(token))
        .map(ToString::to_string)
        .collect();
    let mut best: Option<(usize, usize, &scan::Route)> = None;
    for route in routes {
        let segments: Vec<String> = route
            .path
            .split('/')
            .filter(|part| !part.is_empty() && !part.starts_with(':'))
            .map(str::to_ascii_lowercase)
            .collect();
        let mut score = 0;
        if segments.first().is_some_and(|first| first == resource) {
            score += 2;
        }
        score += segments
            .iter()
            .filter(|segment| tokens.iter().any(|token| token == *segment))
            .count();
        if score == 0 {
            continue;
        }
        let rank = (score, usize::MAX - route.path.len(), route);
        if best.is_none_or(|(best_score, best_len, _)| {
            score > best_score || (score == best_score && rank.1 > best_len)
        }) {
            best = Some(rank);
        }
    }
    best.map_or((None, None), |(_, _, route)| {
        (
            Some(route.path.clone()),
            Some(format!("{}:{}", route.file, route.offset)),
        )
    })
}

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

fn run_gen(check: bool) -> Result<()> {
    let root = root();
    let (catalog_path, contracts_path, _) = paths(&root);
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
    let files = emit::render(&catalog, &contracts, &digest)?;
    let dir = root.join("crates/hourglass/src/api");

    if check {
        let mut stale = Vec::new();
        for (name, content) in &files {
            let path = dir.join(name);
            if std::fs::read_to_string(&path).ok().as_deref() != Some(content.as_str()) {
                stale.push(name.clone());
            }
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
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
        return Ok(());
    }
    for (name, content) in &files {
        write(&dir.join(name), content)?;
    }
    println!("wrote {} files to {}", files.len(), dir.display());
    Ok(())
}

fn run_check() -> Result<()> {
    let root = root();
    let (catalog_path, contracts_path, _) = paths(&root);
    let catalog: Catalog = serde_json::from_slice(&std::fs::read(&catalog_path)?)?;
    let contracts: catalog::Contracts = serde_json::from_slice(&std::fs::read(&contracts_path)?)?;
    catalog::validate(&catalog)?;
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
    // Cheap semantic guards: the same ones the crate's nextest run verifies.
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
    run_gen(true)?;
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

fn to_json<T>(value: &T) -> Result<String>
where
    T: serde::Serialize,
{
    let mut json = serde_json::to_string_pretty(value)?;
    json.push('\n');
    Ok(json)
}

fn write(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, content).with_context(|| format!("{}", path.display()))
}

fn write_generated(
    root: &Path,
    catalog: &Catalog,
    contracts: &catalog::Contracts,
    digest: &str,
) -> Result<()> {
    let files = emit::render(catalog, contracts, digest)?;
    let dir = root.join("crates/hourglass/src/api");
    for (name, content) in &files {
        write(&dir.join(name), content)?;
    }
    Ok(())
}
