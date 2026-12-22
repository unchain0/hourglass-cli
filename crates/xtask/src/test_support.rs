//! Shared fixtures and helpers for xtask unit tests.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::catalog::{
    Catalog, ContractEntry, Contracts, ContractsMeta, EXPECTED_METHODS, EndpointRow, Evidence,
    Meta, RequestFields, Stats,
};

/// Per-test temporary directory removed when the guard is dropped.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Create a unique temporary directory labelled for easier debugging.
    pub fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "xtask-tests-{}-{serial}-{label}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    /// Return the temporary directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Write a file, creating its parent directories first.
pub fn write_file(path: &Path, content: &str) {
    let parent = path.parent().expect("fixture path parent");
    std::fs::create_dir_all(parent).expect("create parent dir");
    std::fs::write(path, content).expect("write fixture file");
}

/// Small local HTTP server serving a fixed route table for scan tests.
pub struct TestServer {
    base: String,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TestServer {
    /// Start a server returning `200 OK` for configured paths and `404` otherwise.
    pub fn start(routes: BTreeMap<String, Vec<u8>>) -> Self {
        Self::start_with(|_| routes)
    }

    /// Start a server whose routes can reference the bound base URL.
    pub fn start_with(build: impl FnOnce(&str) -> BTreeMap<String, Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().expect("listener address");
        let base = format!("http://{addr}");
        let routes = Arc::new(build(&base));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                if let Ok((mut stream, _)) = listener.accept() {
                    serve_request(&mut stream, &routes);
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            }
        });
        Self {
            base,
            stop,
            handle: Some(handle),
        }
    }

    /// Return the base URL without a trailing slash.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Build an absolute URL for `path` on this server.
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let handle = self.handle.take().expect("server handle");
        let _ = handle.join();
    }
}

/// Read one HTTP request and write the configured response.
fn serve_request(stream: &mut std::net::TcpStream, routes: &BTreeMap<String, Vec<u8>>) {
    let mut buffer = [0u8; 8192];
    let read = stream.read(&mut buffer).unwrap_or(0);
    let request = String::from_utf8_lossy(&buffer[..read]);
    let target = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let path = target.split('?').next().unwrap_or(target);
    let body = routes.get(path);
    let (status, reason, payload): (u16, &str, &[u8]) = body
        .map_or((404, "Not Found", b"not found".as_slice()), |bytes| {
            (200, "OK", bytes.as_slice())
        });
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(payload);
    let _ = stream.flush();
}

/// Build the per-method endpoint sequence matching [`EXPECTED_METHODS`].
fn method_sequence() -> Vec<&'static str> {
    let mut methods = Vec::new();
    for (method, count) in EXPECTED_METHODS {
        for _ in 0..*count {
            methods.push(*method);
        }
    }
    methods
}

/// Build the resource sequence matching the offline histogram guard.
pub fn resource_sequence() -> Vec<&'static str> {
    let mut resources = Vec::new();
    for (resource, count) in [
        ("assistant", 1),
        ("auth", 20),
        ("circuit", 10),
        ("fsreport", 85),
        ("scheduling", 174),
        ("smpw", 53),
    ] {
        for _ in 0..count {
            resources.push(resource);
        }
    }
    resources
}

/// Build one row for the valid catalog fixture.
pub fn fixture_row(index: usize, method: &str, resource: &str) -> EndpointRow {
    let action = format!("action{index:03}");
    let path = format!("/api/v0.2/{resource}/item{index:03}");
    EndpointRow {
        id: format!("hg-{:03}", index + 1),
        action: action.clone(),
        ui_route: None,
        ui_route_evidence: None,
        method: method.to_string(),
        path_template: path.clone(),
        auth: "session".to_string(),
        request_fields: RequestFields::default(),
        response_type: None,
        response_fields: Vec::new(),
        evidence: Evidence {
            file: format!("src/api/{resource}.ts"),
            offset: index,
            literal: path,
        },
        module: format!("src/api/{resource}.ts"),
        symbols: vec![action],
        go_symbol: None,
        cli_command: String::new(),
        status: "covered".to_string(),
        resource: resource.to_string(),
        scope: if method == "GET" { "read" } else { "write" }.to_string(),
        command: None,
        deferred_reason: None,
    }
}

/// Build a valid 343-row catalog matching every validation invariant.
pub fn fixture_catalog() -> Catalog {
    let methods = method_sequence();
    let resources = resource_sequence();
    let rows: Vec<EndpointRow> = methods
        .iter()
        .zip(&resources)
        .enumerate()
        .map(|(index, (method, resource))| fixture_row(index, method, resource))
        .collect();
    let mut by_method = BTreeMap::new();
    let mut by_resource = BTreeMap::new();
    let mut by_status = BTreeMap::new();
    for row in &rows {
        *by_method.entry(row.method.clone()).or_default() += 1;
        *by_resource.entry(row.resource.clone()).or_default() += 1;
        *by_status.entry(row.status.clone()).or_default() += 1;
    }
    let stats = Stats {
        endpoints: rows.len(),
        by_method,
        by_resource,
        by_status,
        with_go_symbol: 0,
        with_ui_route: 0,
        ui_without_direct_api: 0,
        ui_routes: 0,
    };
    Catalog {
        meta: Meta {
            site: "https://example.test".to_string(),
            api_base: "/api/v0.2".to_string(),
            generated_at: "2026-01-01".to_string(),
            method: "fixture".to_string(),
            chunks: 1,
            sources: 2,
            api_sources: 1,
            index_sha256: Some("0123456789abcdef0123456789abcdef".to_string()),
            bundle_sha256: "fedcba9876543210fedcba9876543210".to_string(),
            source_mode: "sources-dir".to_string(),
        },
        stats,
        endpoints: rows,
        ui_actions: Vec::new(),
    }
}

/// Build contracts covering every endpoint in `catalog`.
pub fn fixture_contracts(catalog: &Catalog) -> Contracts {
    let endpoints: BTreeMap<String, ContractEntry> = catalog
        .endpoints
        .iter()
        .map(|row| (row.id.clone(), ContractEntry::default()))
        .collect();
    Contracts {
        meta: ContractsMeta {
            source: "fixture".to_string(),
            modules: 1,
            endpoints: endpoints.len(),
            method: "fixture".to_string(),
        },
        endpoints,
    }
}

/// Write a valid client source tree under `root` for scan tests.
pub fn write_scan_sources(root: &Path) -> PathBuf {
    let mut source = String::from("class FixtureApi {\n");
    let mut index = 0usize;
    for (method, count) in EXPECTED_METHODS {
        let api_count = if *method == "POST" { count - 3 } else { *count };
        for _ in 0..api_count {
            let verb = method.to_ascii_lowercase();
            let _ = write!(
                source,
                "    m{index:03}() {{\n        api.{verb}('/api/v0.2/svc/e{index:03}');\n    }}\n"
            );
            index += 1;
        }
    }
    source.push_str("}\n");
    let path = root.join("src/api/fixture.ts");
    write_file(&path, &source);
    root.to_path_buf()
}
