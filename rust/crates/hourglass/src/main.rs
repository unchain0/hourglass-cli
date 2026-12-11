use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use chrono::{Duration, Local, NaiveDate};
use clap::{Args, Parser, Subcommand};
use hourglass::{
    Error, Result, WEB_ORIGIN, api,
    client::{Call, Client, Outcome},
    models::{BeginResponse, Rejection, StoredCredentials, Tokens},
    parity,
    session::Session,
    webauthn,
};
use serde_json::{Value, json};

#[derive(Debug, Parser)]
#[command(
    name = "hourglass",
    version,
    about = "Hourglass from the terminal: generated API calls, passkey auth, parity"
)]
struct Cli {
    /// Web origin that serves the API.
    #[arg(
        long,
        global = true,
        env = "HOURGLASS_URL",
        default_value = "https://app.hourglass-app.com"
    )]
    base_url: String,

    /// Machine-readable output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Authentication (WebAuthn assertion with the stored credential).
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Declined assignments for a date range.
    Rejections {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        /// Notification type; repeatable. Defaults to the declined feed.
        #[arg(long = "type")]
        kinds: Vec<String>,
    },
    /// Notification rows for a date range.
    Notifications {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        /// Notification type; omit for the unfiltered feed.
        #[arg(long = "type")]
        kind: Option<String>,
    },
    /// Generated endpoints for `scheduling` (174).
    Scheduling {
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Generated endpoints for `fsreport` (85).
    Fsreport {
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Generated endpoints for `smpw` (53).
    Smpw {
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Generated endpoints for `circuit` (10).
    Circuit {
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Generated endpoints for `assistant` (1).
    Assistant {
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Any generated endpoint by resource and slug, `auth` included.
    #[command(name = "api")]
    Call {
        resource: String,
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Compare the measured site surface with the commands and fixtures.
    Parity,
}

#[derive(Debug, Args)]
struct ApiArgs {
    /// Action slug; omit to list the resource's endpoints.
    action: Option<String>,
    /// Path parameter, `key=value`; repeatable.
    #[arg(long = "param", value_parser = pair)]
    param: Vec<(String, String)>,
    /// Query parameter, `key=value`; repeatable.
    #[arg(long = "query", value_parser = pair)]
    query: Vec<(String, String)>,
    /// JSON body: a literal, or `@path` to a file.
    #[arg(long)]
    body: Option<String>,
    /// Print the request without sending it.
    #[arg(long)]
    dry_run: bool,
    /// Execute a write. Reads run without it.
    #[arg(long, conflicts_with = "dry_run")]
    yes: bool,
}

#[derive(Debug, Subcommand)]
enum AuthAction {
    /// Run the WebAuthn assertion and persist the renewed cookies.
    Webauthn {
        #[arg(long, env = "WEBAUTHN_CREDENTIALS_PATH")]
        credentials: Option<PathBuf>,
        #[arg(long, env = "WEBAUTHN_TOKENS_PATH")]
        tokens: Option<PathBuf>,
        #[arg(long, env = "TOKENS_PATH")]
        tokens_out: Option<PathBuf>,
    },
    /// Check the session against the passkey listing endpoint.
    Status {
        #[arg(long, env = "WEBAUTHN_TOKENS_PATH")]
        tokens: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(parity_failed) => {
            if parity_failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("hourglass: {err}");
            ExitCode::from(2)
        }
    }
}

async fn run(cli: Cli) -> Result<bool> {
    let base = cli.base_url.clone();
    let as_json = cli.json;
    match cli.command {
        Command::Auth { action } => run_auth(&base, action).await.map(|()| false),
        Command::Rejections { from, to, kinds } => {
            run_rejections(&base, as_json, from, to, &kinds).await?;
            Ok(false)
        }
        Command::Notifications { from, to, kind } => {
            run_notifications(&base, as_json, from, to, kind.as_deref()).await?;
            Ok(false)
        }
        Command::Scheduling { args } => run_api(&base, "scheduling", args, as_json)
            .await
            .map(|()| false),
        Command::Fsreport { args } => run_api(&base, "fsreport", args, as_json)
            .await
            .map(|()| false),
        Command::Smpw { args } => run_api(&base, "smpw", args, as_json).await.map(|()| false),
        Command::Circuit { args } => run_api(&base, "circuit", args, as_json)
            .await
            .map(|()| false),
        Command::Assistant { args } => run_api(&base, "assistant", args, as_json)
            .await
            .map(|()| false),
        Command::Call { resource, args } => run_api(&base, &resource, args, as_json)
            .await
            .map(|()| false),
        Command::Parity => Ok(run_parity(as_json)?),
    }
}

async fn run_auth(base_url: &str, action: AuthAction) -> Result<()> {
    match action {
        AuthAction::Webauthn {
            credentials,
            tokens,
            tokens_out,
        } => {
            let credentials =
                credentials.unwrap_or_else(|| data_dir().join("webauthn-credentials.json"));
            let tokens_out = tokens_out.unwrap_or_else(|| data_dir().join("auth-tokens.json"));
            let mut stored = load_credentials(&credentials)?;
            let credential = stored.first().cloned().ok_or_else(|| {
                Error::Message(format!("no credential in {}", credentials.display()))
            })?;

            let session = Session::new(base_url)?;
            if let Some(path) = tokens {
                if path.exists() {
                    session.set_tokens(&load_tokens(&path)?)?;
                }
            }

            let begin: BeginResponse = session
                .get_json("/api/v0.2/auth/webauthn/login/begin")
                .await?;
            if !begin.public_key.rp_id.is_empty() && begin.public_key.rp_id != credential.rp_id {
                return Err(Error::Webauthn(format!(
                    "site asked for rpId `{}`, credential is bound to `{}`",
                    begin.public_key.rp_id, credential.rp_id
                )));
            }
            // The origin is a constant. It is never derived from the server reply.
            let assertion = webauthn::create_assertion(&credential, &begin, WEB_ORIGIN)?;
            session
                .post_no_content("/api/v0.2/auth/webauthn/login/finish", &assertion.payload)
                .await?;

            let mut renewed = session.tokens();
            if !renewed.is_usable() {
                return Err(Error::Message(
                    "finish returned no hglogin/XSRF cookies".into(),
                ));
            }
            renewed.expires_at = None;
            write_json(&tokens_out, &renewed)?;

            stored.credentials[0].sign_count = assertion.next_sign_count;
            stored.updated_at = Some(chrono::Utc::now());
            write_json(&credentials, &stored)?;

            println!(
                "webauthn: ok credential={} sign_count={} tokens={}",
                credential.id,
                assertion.next_sign_count,
                tokens_out.display()
            );
            Ok(())
        }
        AuthAction::Status { tokens } => {
            let session = Session::new(base_url)?;
            if let Some(path) = tokens {
                if path.exists() {
                    session.set_tokens(&load_tokens(&path)?)?;
                }
            }
            let passkeys: Vec<serde_json::Value> =
                session.get_json("/api/v0.2/auth/webauthn/passkeys").await?;
            println!(
                "auth: ok passkeys={} xsrf={} login={}",
                passkeys.len(),
                yes_no(session.xsrf().is_some()),
                yes_no(session.cookie("hglogin").is_some())
            );
            Ok(())
        }
    }
}

async fn run_api(base_url: &str, resource: &str, args: ApiArgs, as_json: bool) -> Result<()> {
    let Some(action) = args.action.clone() else {
        return list_resource(resource, as_json);
    };
    let spec = api::find(resource, &action).ok_or_else(|| {
        let mut available: Vec<&str> = api::all()
            .filter(|spec| spec.resource == resource)
            .map(|spec| spec.slug)
            .collect();
        available.sort_unstable();
        let preview = available
            .iter()
            .take(24)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        Error::Message(format!(
            "unknown action `{action}` for {resource}; {} actions: {preview}{}",
            available.len(),
            if available.len() > 24 { ", ..." } else { "" }
        ))
    })?;

    let mut call = Call::default();
    call.params.extend(args.param);
    call.query.extend(args.query);
    call.body = args.body.as_deref().map(parse_body).transpose()?;

    if args.dry_run {
        print_plan(&call.plan(base_url, spec)?, as_json);
        return Ok(());
    }

    let client = Client::with_session(session_with_tokens(base_url)?);
    match client.execute(spec, &call, args.yes).await? {
        Outcome::DryRun(plan) => print_plan(&plan, as_json),
        Outcome::Response { status, body } => {
            if as_json {
                let parsed: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!(body));
                println!(
                    "{}",
                    json!({"status": status, "body": hourglass::redact::value(&parsed)})
                );
            } else {
                println!("{status}");
                println!("{}", pretty_body(&body));
            }
        }
    }
    Ok(())
}

fn list_resource(resource: &str, as_json: bool) -> Result<()> {
    let mut specs: Vec<&api::EndpointSpec> = api::all()
        .filter(|spec| spec.resource == resource)
        .collect();
    specs.sort_by_key(|spec| spec.slug);
    if specs.is_empty() {
        return Err(Error::Message(format!(
            "no generated resource `{resource}`; try: {}",
            api::RESOURCES
                .iter()
                .map(|entry| entry.name)
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    if as_json {
        let rows: Vec<Value> = specs
            .iter()
            .map(|spec| {
                json!({
                    "action": spec.action,
                    "slug": spec.slug,
                    "method": spec.method.as_str(),
                    "path": spec.path,
                    "params": spec.params,
                    "query": spec.query,
                    "body": spec.body,
                    "scope": match spec.scope {
                        api::Scope::Read => "read",
                        api::Scope::Write => "write",
                    },
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    println!("{:<34} {:<7} {:<6} path", "action", "method", "scope");
    for spec in specs {
        println!(
            "{:<34} {:<7} {:<6} {}",
            spec.slug,
            spec.method.as_str(),
            match spec.scope {
                api::Scope::Read => "read",
                api::Scope::Write => "write",
            },
            spec.path
        );
    }
    Ok(())
}

fn print_plan(plan: &hourglass::client::Plan, as_json: bool) {
    if as_json {
        println!(
            "{}",
            json!({
                "dry_run": true,
                "method": plan.method,
                "url": plan.url,
                "body": plan.body.as_ref().map(hourglass::redact::value),
            })
        );
        return;
    }
    println!("dry-run {} {}", plan.method, plan.url);
    if let Some(body) = &plan.body {
        println!(
            "body: {}",
            serde_json::to_string_pretty(&hourglass::redact::value(body)).unwrap_or_default()
        );
    }
    if plan.method != "GET" {
        eprintln!("pass --yes to execute");
    }
}

fn pretty_body(body: &str) -> String {
    serde_json::from_str::<Value>(body).map_or_else(
        |_| body.to_string(),
        |value| {
            serde_json::to_string_pretty(&hourglass::redact::value(&value))
                .unwrap_or_else(|_| body.to_string())
        },
    )
}

fn pair(value: &str) -> std::result::Result<(String, String), String> {
    value
        .split_once('=')
        .map(|(key, val)| (key.to_string(), val.to_string()))
        .ok_or_else(|| format!("expected key=value, got `{value}`"))
}

fn parse_body(raw: &str) -> Result<Value> {
    let text = if let Some(path) = raw.strip_prefix('@') {
        fs::read_to_string(path).map_err(|err| Error::Message(format!("{path}: {err}")))?
    } else {
        raw.to_string()
    };
    serde_json::from_str(&text).map_err(|err| Error::Message(format!("invalid JSON body: {err}")))
}

async fn run_rejections(
    base_url: &str,
    as_json: bool,
    from: Option<String>,
    to: Option<String>,
    kinds: &[String],
) -> Result<()> {
    let (from, to) = range(from, to)?;
    let session = session_with_tokens(base_url)?;
    let rows = session.rejections(&from, &to, kinds).await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    print_rows(&rows, |row: &Rejection| {
        format!(
            "{}\t{}\t{}\t{}\t{}",
            row.when, row.section, row.who, row.what, row.status
        )
    });
    Ok(())
}

async fn run_notifications(
    base_url: &str,
    as_json: bool,
    from: Option<String>,
    to: Option<String>,
    kind: Option<&str>,
) -> Result<()> {
    let (from, to) = range(from, to)?;
    let session = session_with_tokens(base_url)?;
    let rows = session.notifications(&from, &to, kind).await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    print_rows(&rows, |row: &hourglass::Notification| {
        format!(
            "{}\t{}\t{}\t{}\t{}",
            row.date, row.kind, row.part, row.status, row.assignee
        )
    });
    Ok(())
}

fn print_rows<T>(rows: &[T], line: impl Fn(&T) -> String) {
    for row in rows {
        println!("{}", line(row));
    }
    eprintln!("{} row(s)", rows.len());
}

#[allow(clippy::cast_precision_loss)]
fn percent_of(part: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64 / total as f64) * 100.0
    }
}

fn run_parity(as_json: bool) -> Result<bool> {
    let catalog = parity::embedded()?;
    let outcome = parity::check(&catalog, parity::COMMANDS);

    if as_json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!(
            "endpoints={} mapped={} verified={} conformant={} missing={} unverified={}",
            outcome.total,
            outcome.mapped,
            outcome.verified,
            outcome.conformant,
            outcome.missing.len(),
            outcome.unverified.len()
        );
        println!(
            "mapped={:.1}% verified={:.1}% conformant={:.1}%",
            outcome.coverage_percent(),
            outcome.verified_percent(),
            percent_of(outcome.conformant, outcome.total)
        );
        println!(
            "{:<14} {:>5} {:>7} {:>9} {:>8}",
            "resource", "total", "mapped", "conformant", "verified"
        );
        for (resource, row) in &outcome.by_resource {
            println!(
                "{:<14} {:>5} {:>7} {:>9} {:>8}",
                resource, row.total, row.mapped, row.conformant, row.verified
            );
        }
        if !outcome.conformance.is_empty() {
            println!("\ncontract mismatches:");
            for failure in outcome.conformance.iter().take(20) {
                println!("  {} {}: {}", failure.id, failure.command, failure.reason);
            }
        }
        if !outcome.missing.is_empty() {
            println!("\nmissing by module:");
            for (module, count) in parity::missing_by_module(&outcome) {
                println!("  {count:>4}  {module}");
            }
            println!("\nfirst 40 uncovered endpoints:");
            for row in outcome.missing.iter().take(40) {
                println!(
                    "  {} {} ({} {})",
                    row.method, row.path, row.action, row.module
                );
            }
        }
        if !outcome.unverified.is_empty() {
            println!("\nunverified by resource:");
            for (resource, count) in parity::unverified_by_resource(&outcome) {
                println!("  {count:>4}  {resource}");
            }
        }
        println!("\nclient-side only (no API):");
        for item in parity::client_only() {
            println!("  - {item}");
        }
        if !outcome.is_conformant() {
            println!(
                "\nFAIL: conformant {}/{} endpoint(s). A command must produce the \
                 request its TS module produces before it counts.",
                outcome.conformant, outcome.total
            );
        }
        if !outcome.is_verified() {
            println!(
                "note: verified {}/{} — replaying a recorded site fixture needs an \
                 authorized session; conformance is offline proof only.",
                outcome.verified, outcome.total
            );
        }
    }
    Ok(!outcome.is_conformant())
}

fn session_with_tokens(base_url: &str) -> Result<Session> {
    let session = Session::new(base_url)?;
    let path = data_dir().join("auth-tokens.json");
    if path.exists() {
        session.set_tokens(&load_tokens(&path)?)?;
    }
    Ok(session)
}

fn range(from: Option<String>, to: Option<String>) -> Result<(String, String)> {
    let today = Local::now().date_naive();
    let to = to.unwrap_or_else(|| today.format("%Y-%m-%d").to_string());
    let from = from.unwrap_or_else(|| (today - Duration::days(14)).format("%Y-%m-%d").to_string());
    for value in [&from, &to] {
        NaiveDate::parse_from_str(value, "%Y-%m-%d")
            .map_err(|err| Error::Message(format!("bad date {value}: {err}")))?;
    }
    if from > to {
        return Err(Error::Message(format!("from {from} is after to {to}")));
    }
    Ok((from, to))
}

fn load_credentials(path: &Path) -> Result<StoredCredentials> {
    check_private(path)?;
    let raw = fs::read_to_string(path)
        .map_err(|err| Error::Message(format!("{}: {err}", path.display())))?;
    Ok(serde_json::from_str(&raw)?)
}

fn load_tokens(path: &Path) -> Result<Tokens> {
    check_private(path)?;
    let raw = fs::read_to_string(path)
        .map_err(|err| Error::Message(format!("{}: {err}", path.display())))?;
    Ok(serde_json::from_str(&raw)?)
}

/// Credential and token files are owner-only. Reading one that is group or
/// world readable fails before any secret is parsed.
fn check_private(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::Message(format!(
            "{}: mode {mode:03o} is group/world readable; run `chmod 600 {}`",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    use std::{
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let raw = serde_json::to_vec_pretty(value)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&raw)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("HOURGLASS_DATA_DIR") {
        return PathBuf::from(dir);
    }
    std::env::var_os("HOME").map_or_else(
        || PathBuf::from(".hourglass-rpa"),
        |home| PathBuf::from(home).join(".hourglass-rpa"),
    )
}

const fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn range_defaults_and_validates() {
        let (from, to) = range(None, None).expect("range");
        assert!(from < to);
        let err = range(Some("2026-02-01".into()), Some("2026-01-01".into())).expect_err("order");
        assert!(err.to_string().contains("after"));
        let err = range(Some("01/02/2026".into()), None).expect_err("format");
        assert!(err.to_string().contains("bad date"));
    }

    #[test]
    fn tokens_round_trip_and_stay_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("tokens.json");
        let tokens = Tokens {
            hg_login: "login".into(),
            xsrf_token: "xsrf-123".into(),
            expires_at: None,
            origin: Some("https://app.hourglass-app.com".into()),
        };
        write_json(&path, &tokens).expect("write");
        assert_eq!(
            fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(load_tokens(&path).expect("read").hg_login, "login");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let err = load_tokens(&path).expect_err("world readable");
        assert!(err.to_string().contains("chmod 600"), "{err}");
    }

    #[test]
    fn pair_rejects_values_without_keys() {
        assert_eq!(pair("a=b").expect("pair"), ("a".into(), "b".into()));
        let err = pair("novalue").expect_err("missing separator");
        assert!(err.contains("key=value"), "{err}");
    }

    #[test]
    fn body_accepts_literal_and_file() {
        assert_eq!(parse_body(r#"{"a":1}"#).expect("literal"), json!({"a": 1}));
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("body.json");
        fs::write(&path, r#"{"b":2}"#).expect("write");
        assert_eq!(
            parse_body(&format!("@{}", path.display())).expect("file"),
            json!({"b": 2})
        );
        assert!(
            parse_body("{")
                .expect_err("invalid")
                .to_string()
                .contains("invalid JSON")
        );
    }

    #[test]
    fn json_parity_output_is_serializable() {
        let catalog = parity::embedded().expect("catalog");
        let outcome = parity::check(&catalog, parity::COMMANDS);
        let raw = serde_json::to_value(&outcome).expect("json");
        assert_eq!(raw["total"], json!(343));
        assert_eq!(raw["mapped"], json!(343));
        assert_eq!(
            raw["verified"],
            json!(u64::try_from(parity::verified().len()).expect("fits"))
        );
        assert_eq!(raw["conformant"], json!(343));
        assert_eq!(raw["conformance"], json!([]));
    }
}
