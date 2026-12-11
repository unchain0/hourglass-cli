//! What the Go tree already covers, read from its own endpoint annotations.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Result;
use regex::Regex;

/// `(method, shape)` -> `Client.Method`, e.g.
/// `("GET", "/scheduling/av_attendant/{}")` -> `hourglass.Client.GetAVAttendants`.
pub type Inventory = BTreeMap<(String, String), String>;

pub fn read(root: &Path) -> Result<Inventory> {
    let mut files = Vec::new();
    for relative in ["src/services/hourglass", "src/services/cartimport"] {
        let dir = root.join(relative);
        if dir.is_dir() {
            collect(&dir, &mut files)?;
        }
    }
    let endpoint = Regex::new(r"//\s*Endpoint:\s*(GET|POST|PUT|DELETE|PATCH)\s+(/api/v0\.2/\S+)")
        .expect("static regex");
    let function = Regex::new(r"func\s+\([^)]*\*?Client\)\s+(\w+)\s*\(").expect("static regex");
    let mut inventory = Inventory::new();
    for file in files {
        let text = std::fs::read_to_string(&file)?;
        for caps in endpoint.captures_iter(&text) {
            let whole = caps.get(0).expect("group 0");
            let rest = &text[whole.end()..];
            let window = rest.find("// Endpoint:").unwrap_or(rest.len()).min(600);
            let Some(owner) = function
                .captures(&rest[..window])
                .map(|caps| caps[1].to_string())
            else {
                continue;
            };
            let path = caps[2].split('?').next().unwrap_or(&caps[2]).to_string();
            let shape = shape_of(&path);
            inventory.insert(
                (caps[1].to_string(), shape),
                format!("hourglass.Client.{owner}"),
            );
        }
    }
    Ok(inventory)
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "go")
            && !path.to_string_lossy().ends_with("_test.go")
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Compare routes by segment kind, so `{start}_{end}` matches `%s_%s`.
#[must_use]
pub fn shape_of(path: &str) -> String {
    let mut out = Vec::new();
    for (index, segment) in path.split('/').enumerate() {
        if index < 3 {
            out.push(segment.to_string());
            continue;
        }
        out.push(shape_segment(segment));
    }
    out.join("/")
}

fn shape_segment(segment: &str) -> String {
    let chars: Vec<char> = segment.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '{' {
            while index < chars.len() && chars[index] != '}' {
                index += 1;
            }
            index += 1;
            out.push_str("{}");
        } else if chars[index] == '%' {
            index += 1;
            while index < chars.len() && chars[index].is_ascii_alphabetic() {
                index += 1;
            }
            out.push_str("{}");
        } else {
            out.push(chars[index]);
            index += 1;
        }
    }
    out
}

/// Match a catalog path against the inventory, preferring an exact literal path.
#[must_use]
pub fn symbol_for(inventory: &Inventory, method: &str, path: &str) -> Option<String> {
    let key = (method.to_string(), shape_of(path));
    if let Some(symbol) = inventory.get(&key) {
        return Some(symbol.clone());
    }
    let exact = (
        method.to_string(),
        path.split('?').next().unwrap_or(path).to_string(),
    );
    inventory.get(&exact).cloned()
}
